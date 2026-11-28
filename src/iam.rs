// SPDX-License-Identifier: AGPL-3.0-or-later
//! `MeshIAM` — Sovereign Quorum-Replicated Identity, Group & Hierarchical ACL Engine (`v2.5.4`).
//!
//! Design Laws:
//! 1. **ACL-Free by Default (`acl_enabled = false`)**: Every new or existing MeshFS volume/share
//!    operates WITHOUT ACL restrictions by default, preserving 100% zero-friction compatibility
//!    across Proxmox VE, S3, Windows (`Z:\`), macOS Finder, and Linux FUSE mounts.
//! 2. **Opt-In Hierarchical Enforcement**: Once enabled on a volume (`meshfs acl enable <vol>` or
//!    `meshfs acl set <vol> ...`), permissions (`deny`, `r`, `append`, `rw`, `admin`) evaluate
//!    with explicit-`deny` precedence and most-specific path override (file rule overrides parent
//!    folder rule).
//! 3. **Access-Based Enumeration (ABE)**: Directory and S3 `ListObjects`/`ListObjectsV2` listings
//!    automatically hide folders and files for which the caller's user/groups hold no read right.
//! 4. **Autonomous or Federated**: Works standalone with zero Microsoft Active Directory / CAL
//!    licenses, and optionally maps external LDAP DNs or OIDC `groups` claims to `MeshIAM` groups.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AclPermission {
    Deny = 0,
    Read = 1,
    Append = 2,
    #[serde(alias = "readwrite", alias = "read-write")]
    Rw = 3,
    Admin = 4,
}

impl AclPermission {
    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "deny" | "none" => Ok(Self::Deny),
            "r" | "read" | "ro" | "readonly" => Ok(Self::Read),
            "a" | "append" | "worm-drop" | "dropbox" => Ok(Self::Append),
            "rw" | "write" | "readwrite" | "read-write" => Ok(Self::Rw),
            "admin" | "full" => Ok(Self::Admin),
            other => Err(format!(
                "invalid ACL permission '{}' (expected: deny, r, append, rw, admin)",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Read => "r",
            Self::Append => "append",
            Self::Rw => "rw",
            Self::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessOp {
    Read,
    CreateNew,
    Overwrite,
    Delete,
    ManageAcl,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamUser {
    pub user_id: String,
    #[serde(default)]
    pub display_name: String,
    pub access_key: String,
    /// Keyed BLAKE3 verifier or token hash (`blake3(secret)`)
    pub secret_blake3: String,
    #[serde(default)]
    pub groups: BTreeSet<String>,
    #[serde(default)]
    pub external_subject: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamGroup {
    pub group_id: String,
    #[serde(default)]
    pub description: String,
    /// Optional Active Directory LDAP group DN or OIDC `groups` claim value mapped to this group
    #[serde(default)]
    pub external_mapping: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRule {
    /// Normalized path (`/` for volume root, `/Compta`, `/Compta/Cloture-2025.pdf`)
    pub path: String,
    /// Subject specifier: `user:<id>`, `group:<id>`, or `*`
    pub subject: String,
    pub permission: AclPermission,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeAclPolicy {
    /// **FALSE BY DEFAULT**: share has NO ACL restrictions unless explicitly enabled!
    #[serde(default)]
    pub acl_enabled: bool,
    #[serde(default)]
    pub rules: Vec<AclRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IamStoreState {
    #[serde(default)]
    pub users: BTreeMap<String, IamUser>,
    #[serde(default)]
    pub groups: BTreeMap<String, IamGroup>,
    #[serde(default)]
    pub volume_policies: BTreeMap<String, VolumeAclPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IamMutation {
    UpsertGroup {
        group_id: String,
        description: String,
        external_mapping: Option<String>,
    },
    DeleteGroup {
        group_id: String,
    },
    UpsertUser {
        user_id: String,
        display_name: String,
        access_key: String,
        secret_blake3: String,
        groups: Vec<String>,
        external_subject: Option<String>,
    },
    DeleteUser {
        user_id: String,
    },
    SetAclEnabled {
        volume: String,
        enabled: bool,
    },
    SetAclRule {
        volume: String,
        path: String,
        subject: String,
        permission: AclPermission,
    },
    RemoveAclRule {
        volume: String,
        path: String,
        subject: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDecision {
    pub allowed: bool,
    pub effective_permission: Option<String>,
    pub reason: String,
}

pub fn hash_user_secret(user_id: &str, raw_secret: &str) -> String {
    let key = blake3::derive_key(
        "podmesh-meshfs-iam-v2.5.4-user-secret",
        user_id.trim().as_bytes(),
    );
    blake3::keyed_hash(&key, raw_secret.as_bytes())
        .to_hex()
        .to_string()
}

pub fn normalize_acl_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." {
            continue;
        }
        if s == ".." {
            parts.pop();
            continue;
        }
        parts.push(s);
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

pub fn normalize_principal_user_id(principal_id: &str) -> String {
    let p = principal_id.trim();
    if let Some(u) = p.strip_prefix("user:") {
        u.trim().to_string()
    } else if let Some(s) = p.strip_prefix("s3:") {
        s.trim().to_string()
    } else {
        p.to_string()
    }
}

/// Checks whether `rule_path` applies to `target_path` (either exact match or directory ancestor),
/// returning `Some(specificity_score)` where higher = more specific (`usize::MAX` for exact match).
fn path_match_specificity(rule_path: &str, target_path: &str) -> Option<usize> {
    let rp = normalize_acl_path(rule_path);
    let tp = normalize_acl_path(target_path);
    if rp == tp {
        return Some(usize::MAX);
    }
    if rp == "/" {
        return Some(1);
    }
    let prefix = format!("{}/", rp);
    if tp.starts_with(&prefix) {
        return Some(rp.len() + 1);
    }
    None
}

impl IamStoreState {
    pub fn apply_mutation(&mut self, m: IamMutation, now_rfc3339: &str) {
        match m {
            IamMutation::UpsertGroup {
                group_id,
                description,
                external_mapping,
            } => {
                let gid = group_id.trim().to_string();
                self.groups.insert(
                    gid.clone(),
                    IamGroup {
                        group_id: gid,
                        description,
                        external_mapping,
                        created_at: now_rfc3339.to_string(),
                    },
                );
            }
            IamMutation::DeleteGroup { group_id } => {
                self.groups.remove(group_id.trim());
                for u in self.users.values_mut() {
                    u.groups.remove(group_id.trim());
                }
            }
            IamMutation::UpsertUser {
                user_id,
                display_name,
                access_key,
                secret_blake3,
                groups,
                external_subject,
            } => {
                let uid = user_id.trim().to_string();
                let grp_set: BTreeSet<String> = groups
                    .into_iter()
                    .map(|g| g.trim().to_string())
                    .filter(|g| !g.is_empty())
                    .collect();
                self.users.insert(
                    uid.clone(),
                    IamUser {
                        user_id: uid,
                        display_name,
                        access_key,
                        secret_blake3,
                        groups: grp_set,
                        external_subject,
                        created_at: now_rfc3339.to_string(),
                    },
                );
            }
            IamMutation::DeleteUser { user_id } => {
                self.users.remove(user_id.trim());
            }
            IamMutation::SetAclEnabled { volume, enabled } => {
                let pol = self.volume_policies.entry(volume.trim().to_string()).or_default();
                pol.acl_enabled = enabled;
            }
            IamMutation::SetAclRule {
                volume,
                path,
                subject,
                permission,
            } => {
                let pol = self.volume_policies.entry(volume.trim().to_string()).or_default();
                // Adding an explicit ACL rule opts the volume into ACL enforcement
                pol.acl_enabled = true;
                let norm_path = normalize_acl_path(&path);
                let norm_subj = subject.trim().to_string();
                if let Some(existing) = pol
                    .rules
                    .iter_mut()
                    .find(|r| r.path == norm_path && r.subject == norm_subj)
                {
                    existing.permission = permission;
                } else {
                    pol.rules.push(AclRule {
                        path: norm_path,
                        subject: norm_subj,
                        permission,
                    });
                }
            }
            IamMutation::RemoveAclRule {
                volume,
                path,
                subject,
            } => {
                if let Some(pol) = self.volume_policies.get_mut(volume.trim()) {
                    let norm_path = normalize_acl_path(&path);
                    let norm_subj = subject.trim();
                    pol.rules
                        .retain(|r| !(r.path == norm_path && r.subject == norm_subj));
                    if pol.rules.is_empty() {
                        pol.acl_enabled = false;
                    }
                }
            }
        }
    }

    /// Resolves all effective subjects (`user:<uid>`, `group:<gid>`, `*`) for a principal,
    /// including optional external AD/LDAP/OIDC group claims.
    pub fn subjects_for_principal(
        &self,
        principal_id: &str,
        external_claims: &[String],
    ) -> BTreeSet<String> {
        let uid = normalize_principal_user_id(principal_id);
        let mut subjects = BTreeSet::new();
        subjects.insert("*".to_string());
        if !uid.is_empty() {
            subjects.insert(format!("user:{}", uid));
            if let Some(u) = self.users.get(&uid) {
                for g in &u.groups {
                    subjects.insert(format!("group:{}", g));
                }
            }
            // Also lookup by access_key if principal_id was `s3:<access_key>`
            for u in self.users.values() {
                if u.access_key == uid {
                    subjects.insert(format!("user:{}", u.user_id));
                    for g in &u.groups {
                        subjects.insert(format!("group:{}", g));
                    }
                }
            }
        }
        if !external_claims.is_empty() {
            for g in self.groups.values() {
                if let Some(ref ext) = g.external_mapping {
                    if external_claims.iter().any(|c| c == ext) {
                        subjects.insert(format!("group:{}", g.group_id));
                    }
                }
            }
        }
        subjects
    }

    pub fn is_admin_principal(&self, pid: &str) -> bool {
        let subjs = self.subjects_for_principal(pid, &[]);
        let is_explicit_admin = self.volume_policies.values().any(|p| {
            p.rules
                .iter()
                .any(|r| r.permission == AclPermission::Admin && subjs.contains(&r.subject))
        });
        let is_in_admins_group = subjs.contains("group:admins") || subjs.contains("group:admin");
        is_explicit_admin || is_in_admins_group
    }

    pub fn has_usable_admin(&self) -> bool {
        self.users
            .keys()
            .any(|uid| self.is_admin_principal(&format!("user:{}", uid)))
    }

    pub fn evaluate_access(
        &self,
        volume: &str,
        target_path: &str,
        principal_id: &str,
        external_claims: &[String],
        op: AccessOp,
    ) -> AccessDecision {
        // RULE 1: By default, all shares are ACL-free (`acl_enabled == false`)!
        let Some(pol) = self.volume_policies.get(volume) else {
            return AccessDecision {
                allowed: true,
                effective_permission: Some("open".to_string()),
                reason: "share_acl_disabled_by_default".to_string(),
            };
        };
        if !pol.acl_enabled {
            return AccessDecision {
                allowed: true,
                effective_permission: Some("open".to_string()),
                reason: "share_acl_disabled_by_default".to_string(),
            };
        }

        // Explicit internal Rust calls only (`""` is NEVER treated as internal!)
        if principal_id == "system:internal" {
            return AccessDecision {
                allowed: true,
                effective_permission: Some("admin".to_string()),
                reason: "internal_system_principal".to_string(),
            };
        }
        let effective_principal = if principal_id.trim().is_empty() {
            "anonymous"
        } else {
            principal_id.trim()
        };

        let subjects = self.subjects_for_principal(effective_principal, external_claims);

        // RULE 2: Explicit Deny on ANY matching ancestor or exact path ALWAYS wins!
        for r in &pol.rules {
            if r.permission == AclPermission::Deny
                && subjects.contains(&r.subject)
                && path_match_specificity(&r.path, target_path).is_some()
            {
                return AccessDecision {
                    allowed: false,
                    effective_permission: Some("deny".to_string()),
                    reason: format!("explicit_deny_rule:{}:{}", r.path, r.subject),
                };
            }
        }

        // RULE 3: Among non-Deny matching rules, the MOST SPECIFIC path wins
        // (so a file-level `r` exception overrides a parent folder `rw` grant!).
        // Cluster administrators (`group:admins` / `group:admin`) start with implicit root Admin
        // fallback (`best_spec = 0`), while still respecting explicit narrower rules if set.
        let mut best_spec: usize = 0;
        let mut best_perm: Option<AclPermission> =
            if subjects.contains("group:admins") || subjects.contains("group:admin") {
                Some(AclPermission::Admin)
            } else {
                None
            };

        for r in &pol.rules {
            if !subjects.contains(&r.subject) {
                continue;
            }
            if let Some(spec) = path_match_specificity(&r.path, target_path) {
                if spec > best_spec {
                    best_spec = spec;
                    best_perm = Some(r.permission);
                } else if spec == best_spec {
                    if best_perm.map_or(true, |cur| r.permission > cur) {
                        best_perm = Some(r.permission);
                    }
                }
            }
        }

        let Some(eff) = best_perm else {
            return AccessDecision {
                allowed: false,
                effective_permission: None,
                reason: "no_matching_acl_grant".to_string(),
            };
        };

        let allowed = match op {
            AccessOp::Read => matches!(
                eff,
                AclPermission::Read
                    | AclPermission::Append
                    | AclPermission::Rw
                    | AclPermission::Admin
            ),
            AccessOp::CreateNew => {
                matches!(
                    eff,
                    AclPermission::Append | AclPermission::Rw | AclPermission::Admin
                )
            }
            AccessOp::Overwrite | AccessOp::Delete => {
                matches!(eff, AclPermission::Rw | AclPermission::Admin)
            }
            AccessOp::ManageAcl => matches!(eff, AclPermission::Admin),
        };

        AccessDecision {
            allowed,
            effective_permission: Some(eff.as_str().to_string()),
            reason: if allowed {
                format!("granted_by_{}", eff.as_str())
            } else {
                format!("insufficient_permission_{}_for_{:?}", eff.as_str(), op)
            },
        }
    }

    /// Access-Based Enumeration (ABE): returns `true` if `target_path` (file or folder)
    /// should be visible when `principal_id` lists `volume` (`Z:\`, macOS Finder, S3 `ListObjects`).
    pub fn is_path_visible(
        &self,
        volume: &str,
        target_path: &str,
        principal_id: &str,
        external_claims: &[String],
    ) -> bool {
        let Some(pol) = self.volume_policies.get(volume) else {
            return true;
        };
        if !pol.acl_enabled {
            return true;
        }
        if self
            .evaluate_access(volume, target_path, principal_id, external_claims, AccessOp::Read)
            .allowed
        {
            return true;
        }
        // Also keep a parent folder visible if the user has read access to a subfolder/file inside it
        // (unless explicitly denied on the parent folder itself).
        let subjects = self.subjects_for_principal(principal_id, external_claims);
        let norm_target = normalize_acl_path(target_path);
        for r in &pol.rules {
            if r.permission == AclPermission::Deny
                && subjects.contains(&r.subject)
                && path_match_specificity(&r.path, &norm_target).is_some()
            {
                return false;
            }
        }
        let prefix = if norm_target == "/" {
            "/".to_string()
        } else {
            format!("{}/", norm_target)
        };
        pol.rules.iter().any(|r| {
            r.permission >= AclPermission::Read
                && subjects.contains(&r.subject)
                && r.path.starts_with(&prefix)
        })
    }
}

#[derive(Clone)]
pub struct MeshIamEngine {
    iam_file: PathBuf,
    pub state: Arc<RwLock<IamStoreState>>,
}

impl MeshIamEngine {
    pub fn load_or_init(data_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        let iam_file = data_dir.join("iam.json");
        let initial = if iam_file.exists() {
            let raw = fs::read_to_string(&iam_file)?;
            // Fail-closed on corrupt iam.json so damaged ACL state never silently opens restricted shares!
            serde_json::from_str::<IamStoreState>(&raw).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("corrupt iam.json '{}': {}", iam_file.display(), e),
                )
            })?
        } else {
            IamStoreState::default()
        };
        Ok(Self {
            iam_file,
            state: Arc::new(RwLock::new(initial)),
        })
    }

    pub fn snapshot_state(&self) -> IamStoreState {
        self.state.read().unwrap().clone()
    }

    pub fn redacted_snapshot(&self) -> IamStoreState {
        let mut st = self.state.read().unwrap().clone();
        for u in st.users.values_mut() {
            u.secret_blake3 = "[REDACTED]".to_string();
        }
        st
    }

    pub fn replace_state(&self, new_state: IamStoreState) -> io::Result<()> {
        *self.state.write().unwrap() = new_state.clone();
        self.persist(&new_state)
    }

    pub fn mutate(&self, mutation: IamMutation, now_rfc3339: &str) -> io::Result<IamStoreState> {
        let mut guard = self.state.write().unwrap();
        let mut next = guard.clone();
        next.apply_mutation(mutation, now_rfc3339);
        let has_env_tok = std::env::var("MESHFS_ADMIN_TOKEN")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
        let active = !next.users.is_empty() || next.volume_policies.values().any(|p| p.acl_enabled);
        if !has_env_tok && active && !next.has_usable_admin() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing IAM mutation that leaves zero usable administrators",
            ));
        }
        self.persist(&next)?;
        *guard = next.clone();
        Ok(next)
    }

    fn persist(&self, st: &IamStoreState) -> io::Result<()> {
        use std::io::Write;
        let tmp = self
            .iam_file
            .with_extension(format!("json.tmp.{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(st).map_err(io::Error::other)?;
        {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp)?
            };
            #[cfg(not(unix))]
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &self.iam_file)?;
        #[cfg(unix)]
        if let Some(parent) = self.iam_file.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    pub fn evaluate_access(
        &self,
        volume: &str,
        path: &str,
        principal_id: &str,
        op: AccessOp,
    ) -> AccessDecision {
        self.state
            .read()
            .unwrap()
            .evaluate_access(volume, path, principal_id, &[], op)
    }

    pub fn filter_visible_paths<I: IntoIterator<Item = String>>(
        &self,
        volume: &str,
        paths: I,
        principal_id: &str,
    ) -> Vec<String> {
        let guard = self.state.read().unwrap();
        if !guard
            .volume_policies
            .get(volume)
            .map(|p| p.acl_enabled)
            .unwrap_or(false)
        {
            return paths.into_iter().collect();
        }
        paths
            .into_iter()
            .filter(|p| guard.is_path_visible(volume, p, principal_id, &[]))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_share_is_acl_free() {
        let st = IamStoreState::default();
        let dec = st.evaluate_access(
            "partage-commun",
            "/Projets/plan.dwg",
            "user:anonymous",
            &[],
            AccessOp::Delete,
        );
        assert!(dec.allowed);
        assert_eq!(dec.reason, "share_acl_disabled_by_default");
        assert!(st.is_path_visible("partage-commun", "/Direction/Secret.pdf", "user:stagiaire", &[]));
    }

    #[test]
    fn test_groups_file_override_append_deny_and_abe() {
        let mut st = IamStoreState::default();
        let now = "2026-11-28T10:00:00Z";
        st.apply_mutation(
            IamMutation::UpsertGroup {
                group_id: "compta".into(),
                description: "Comptabilite".into(),
                external_mapping: Some("CN=Compta,OU=Groups,DC=corp,DC=local".into()),
            },
            now,
        );
        st.apply_mutation(
            IamMutation::UpsertGroup {
                group_id: "stagiaires".into(),
                description: "Stagiaires".into(),
                external_mapping: None,
            },
            now,
        );
        st.apply_mutation(
            IamMutation::UpsertUser {
                user_id: "alice".into(),
                display_name: "Alice".into(),
                access_key: "AKIAALICE".into(),
                secret_blake3: "hash".into(),
                groups: vec!["compta".into()],
                external_subject: None,
            },
            now,
        );
        st.apply_mutation(
            IamMutation::UpsertUser {
                user_id: "leo".into(),
                display_name: "Leo Stagiaire".into(),
                access_key: "AKIALEO".into(),
                secret_blake3: "hash".into(),
                groups: vec!["stagiaires".into()],
                external_subject: None,
            },
            now,
        );

        // /Compta -> rw for group:compta, EXCEPT /Compta/Cloture-2025.pdf -> r only!
        st.apply_mutation(
            IamMutation::SetAclRule {
                volume: "entreprise".into(),
                path: "/Compta".into(),
                subject: "group:compta".into(),
                permission: AclPermission::Rw,
            },
            now,
        );
        st.apply_mutation(
            IamMutation::SetAclRule {
                volume: "entreprise".into(),
                path: "/Compta/Cloture-2025.pdf".into(),
                subject: "group:compta".into(),
                permission: AclPermission::Read,
            },
            now,
        );
        // /Factures-Fournisseurs -> append for group:stagiaires
        st.apply_mutation(
            IamMutation::SetAclRule {
                volume: "entreprise".into(),
                path: "/Factures-Fournisseurs".into(),
                subject: "group:stagiaires".into(),
                permission: AclPermission::Append,
            },
            now,
        );
        // /Direction -> rw for group:direction only, plus explicit deny for alice on Salaires.xlsx
        st.apply_mutation(
            IamMutation::SetAclRule {
                volume: "entreprise".into(),
                path: "/Direction".into(),
                subject: "group:direction".into(),
                permission: AclPermission::Rw,
            },
            now,
        );
        st.apply_mutation(
            IamMutation::SetAclRule {
                volume: "entreprise".into(),
                path: "/Direction/Salaires.xlsx".into(),
                subject: "user:alice".into(),
                permission: AclPermission::Deny,
            },
            now,
        );

        // 1. Alice can create/overwrite /Compta/Bilan-2026.xlsx
        assert!(st
            .evaluate_access("entreprise", "/Compta/Bilan-2026.xlsx", "user:alice", &[], AccessOp::Overwrite)
            .allowed);
        // 2. Alice can READ /Compta/Cloture-2025.pdf, but CANNOT overwrite or delete it!
        assert!(st
            .evaluate_access("entreprise", "/Compta/Cloture-2025.pdf", "user:alice", &[], AccessOp::Read)
            .allowed);
        assert!(!st
            .evaluate_access("entreprise", "/Compta/Cloture-2025.pdf", "user:alice", &[], AccessOp::Overwrite)
            .allowed);

        // 3. Leo (stagiaire) can CREATE new files in /Factures-Fournisseurs, but CANNOT overwrite or delete!
        assert!(st
            .evaluate_access("entreprise", "/Factures-Fournisseurs/f01.pdf", "user:leo", &[], AccessOp::CreateNew)
            .allowed);
        assert!(!st
            .evaluate_access("entreprise", "/Factures-Fournisseurs/f01.pdf", "user:leo", &[], AccessOp::Overwrite)
            .allowed);
        assert!(!st
            .evaluate_access("entreprise", "/Factures-Fournisseurs/f01.pdf", "user:leo", &[], AccessOp::Delete)
            .allowed);

        // 4. Access-Based Enumeration: /Direction is completely invisible to Alice and Leo!
        assert!(!st.is_path_visible("entreprise", "/Direction/Strategie.pdf", "user:alice", &[]));
        assert!(st.is_path_visible("entreprise", "/Compta/Bilan-2026.xlsx", "user:alice", &[]));
        assert!(!st.is_path_visible("entreprise", "/Compta/Bilan-2026.xlsx", "user:leo", &[]));

        // 5. External AD/LDAP claim grants group:compta without local user entry!
        let ad_claims = vec!["CN=Compta,OU=Groups,DC=corp,DC=local".to_string()];
        assert!(st
            .evaluate_access("entreprise", "/Compta/Bilan-2026.xlsx", "oidc:martin@corp.local", &ad_claims, AccessOp::Overwrite)
            .allowed);
    }
}
