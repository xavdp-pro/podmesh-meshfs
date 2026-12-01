// SPDX-License-Identifier: AGPL-3.0-or-later
//! 15-Day Disconnected Workspace (`offline-pin`) & Deterministic 3-Way Merkle Reconciliation (`v2.5.4`).
//!
//! Enables laptops and field workstations (Windows, macOS, Linux) to pin selected folders from a
//! multi-terabyte MeshFS pool onto local storage, work 100% offline across arbitrary reboots for
//! weeks, and reconcile cleanly upon reconnection:
//! - `Local != Base && Remote == Base` -> Delta-push ONLY newly created/modified `4 MiB` BLAKE3 chunks!
//! - `Local == Base && Remote != Base` -> Fast-forward pull updated files from cluster.
//! - `Local != Base && Remote != Base && Local != Remote` -> Zero-overwrite conflict preservation:
//!   keeps cluster file intact and saves offline version as `<stem> (offline-<node>-<date>).<ext>`.

use crate::chunk::{blake3_digest, ChunkRef, CHUNK_SIZE};
use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::Path;

pub const PIN_MANIFEST_FILENAME: &str = ".meshfs-offline-pin.json";
pub const DIR_MARKER_FILENAME: &str = ".meshfs-dir";

pub fn empty_blake3_digest() -> String {
    format!("blake3:{}", blake3_digest(b""))
}

pub fn dir_marker_parent(rel_path: &str) -> Option<&str> {
    rel_path
        .strip_suffix(&format!("/{}", DIR_MARKER_FILENAME))
        .filter(|p| !p.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseFileEntry {
    pub path: String,
    pub size: u64,
    pub digest: String,
    pub chunks: Vec<ChunkRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflinePinManifest {
    pub schema: String,
    pub volume: String,
    pub prefix: String,
    pub remote_url: String,
    pub node_label: String,
    pub pinned_at: String,
    pub last_synced_at: String,
    pub base_files: BTreeMap<String, BaseFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalFileScan {
    pub path: String,
    pub size: u64,
    pub digest: String,
    pub chunks: Vec<(ChunkRef, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileOutcome {
    Unchanged,
    PushLocalDelta,
    PullRemoteFastForward,
    DeleteRemote,
    DeleteLocal,
    ConflictPreserved { conflict_copy_path: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OfflineStatusReport {
    pub volume: String,
    pub prefix: String,
    pub workspace: String,
    pub node_label: String,
    pub last_synced_at: String,
    pub modified_locally: Vec<String>,
    pub added_locally: Vec<String>,
    pub deleted_locally: Vec<String>,
    pub unchanged_locally: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OfflineSyncReport {
    pub ok: bool,
    pub volume: String,
    pub prefix: String,
    pub pushed_files: Vec<String>,
    pub pulled_files: Vec<String>,
    pub conflicts_preserved: Vec<String>,
    pub deleted_remote: Vec<String>,
    pub delta_chunks_uploaded: usize,
    pub unchanged_chunks_reused: usize,
    pub bytes_uploaded_on_wire: u64,
    pub logical_bytes_reconciled: u64,
}

pub fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." || s.contains(':') {
            continue;
        }
        if s == ".." {
            parts.pop();
            continue;
        }
        parts.push(s);
    }
    parts.join("/")
}

pub fn matches_pin_prefix(rel_path: &str, prefix: &str) -> bool {
    let norm_p = normalize_rel_path(prefix);
    if norm_p.is_empty() {
        return true;
    }
    let norm_r = normalize_rel_path(rel_path);
    norm_r == norm_p || norm_r.starts_with(&format!("{}/", norm_p))
}

pub fn format_conflict_copy_path_with_hash(
    rel_path: &str,
    node_label: &str,
    date_ymd: &str,
    local_digest: Option<&str>,
) -> String {
    let safe_node: String = node_label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let short_hash = local_digest
        .map(|d| d.strip_prefix("blake3:").unwrap_or(d))
        .filter(|h| !h.is_empty())
        .map(|h| &h[..h.len().min(8)]);
    let p = Path::new(rel_path);
    let parent = p
        .parent()
        .map(|d| d.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let leaf = match short_hash {
        Some(sh) => format!("{} (offline-{}-{}-{}){}", stem, safe_node, date_ymd, sh, ext),
        None => format!("{} (offline-{}-{}){}", stem, safe_node, date_ymd, ext),
    };
    if parent.is_empty() {
        leaf
    } else {
        format!("{}/{}", parent, leaf)
    }
}

pub fn format_conflict_copy_path(rel_path: &str, node_label: &str, date_ymd: &str) -> String {
    format_conflict_copy_path_with_hash(rel_path, node_label, date_ymd, None)
}

/// Pure deterministic 3-way Merkle classifier (`Base` vs `Local` vs `Remote` digests).
pub fn classify_three_way(
    rel_path: &str,
    base_digest: Option<&str>,
    local_digest: Option<&str>,
    remote_digest: Option<&str>,
    node_label: &str,
    date_ymd: &str,
) -> ReconcileOutcome {
    match (base_digest, local_digest, remote_digest) {
        (_, Some(l), Some(r)) if l == r => ReconcileOutcome::Unchanged,
        (None, None, None) => ReconcileOutcome::Unchanged,

        // File existed at pin time:
        (Some(b), Some(l), Some(r)) => {
            if l != b && r == b {
                ReconcileOutcome::PushLocalDelta
            } else if l == b && r != b {
                ReconcileOutcome::PullRemoteFastForward
            } else {
                // l != b && r != b && l != r -> True 3-way edit conflict!
                ReconcileOutcome::ConflictPreserved {
                    conflict_copy_path: format_conflict_copy_path_with_hash(
                        rel_path,
                        node_label,
                        date_ymd,
                        Some(l),
                    ),
                }
            }
        }
        // Deleted locally while untouched on remote -> propagate delete
        (Some(b), None, Some(r)) => {
            if r == b {
                ReconcileOutcome::DeleteRemote
            } else {
                // Remote modified a file that local deleted -> keep remote version safely!
                ReconcileOutcome::PullRemoteFastForward
            }
        }
        // Deleted on remote while untouched locally -> remove local clean copy
        (Some(b), Some(l), None) => {
            if l == b {
                ReconcileOutcome::DeleteLocal
            } else {
                // Modified locally while deleted remotely -> re-publish local work so nothing is lost!
                ReconcileOutcome::PushLocalDelta
            }
        }
        (Some(_), None, None) => ReconcileOutcome::Unchanged,

        // File created after pin:
        (None, Some(_), None) => ReconcileOutcome::PushLocalDelta,
        (None, None, Some(_)) => ReconcileOutcome::PullRemoteFastForward,
        (None, Some(l), Some(_)) => ReconcileOutcome::ConflictPreserved {
            conflict_copy_path: format_conflict_copy_path_with_hash(
                rel_path,
                node_label,
                date_ymd,
                Some(l),
            ),
        },
    }
}

fn scan_file_chunks(full_path: &Path, rel_path: &str) -> io::Result<LocalFileScan> {
    let mut f = fs::File::open(full_path)?;
    let mut whole_hasher = blake3::Hasher::new();
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let mut filled = 0usize;
        while filled < CHUNK_SIZE {
            match f.read(&mut buf[filled..])? {
                0 => break,
                n => filled += n,
            }
        }
        if filled == 0 {
            break;
        }
        let slice = buf[..filled].to_vec();
        whole_hasher.update(&slice);
        let cdigest = format!("blake3:{}", blake3_digest(&slice));
        chunks.push((
            ChunkRef {
                id: cdigest,
                size: filled,
                offset,
            },
            slice,
        ));
        offset += filled as u64;
    }
    let digest = format!("blake3:{}", whole_hasher.finalize().to_hex());
    Ok(LocalFileScan {
        path: rel_path.to_string(),
        size: offset,
        digest,
        chunks,
    })
}

fn scan_workspace_tree(workspace: &Path, prefix: &str) -> io::Result<BTreeMap<String, LocalFileScan>> {
    let mut out = BTreeMap::new();
    let mut all_dirs = BTreeSet::new();
    if !workspace.exists() {
        return Ok(out);
    }
    let mut stack = vec![workspace.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname == PIN_MANIFEST_FILENAME
                || fname == DIR_MARKER_FILENAME
                || fname.ends_with(".meshfs.tmp")
            {
                continue;
            }
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                let rel_dir = p
                    .strip_prefix(workspace)
                    .map_err(io::Error::other)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let norm_dir = normalize_rel_path(&rel_dir);
                if !norm_dir.is_empty() {
                    all_dirs.insert(norm_dir);
                }
                stack.push(p);
            } else if ft.is_file() {
                let rel = p
                    .strip_prefix(workspace)
                    .map_err(io::Error::other)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let norm = normalize_rel_path(&rel);
                if matches_pin_prefix(&norm, prefix) {
                    out.insert(norm.clone(), scan_file_chunks(&p, &norm)?);
                }
            }
        }
    }

    // Track leaf empty directories via virtual `<dir>/.meshfs-dir` entries (0 bytes on wire,
    // zero clutter files created inside the user's local directory!).
    for dir in &all_dirs {
        if !matches_pin_prefix(dir, prefix) {
            continue;
        }
        let dir_slash = format!("{}/", dir);
        let has_child_file = out
            .range(dir_slash.clone()..)
            .next()
            .map(|(k, _)| k.starts_with(&dir_slash))
            .unwrap_or(false);
        let has_child_dir = all_dirs
            .range(dir_slash.clone()..)
            .next()
            .map(|d| d.starts_with(&dir_slash))
            .unwrap_or(false);
        if !has_child_file && !has_child_dir {
            let marker = format!("{}/{}", dir, DIR_MARKER_FILENAME);
            out.insert(
                marker.clone(),
                LocalFileScan {
                    path: marker,
                    size: 0,
                    digest: empty_blake3_digest(),
                    chunks: Vec::new(),
                },
            );
        }
    }

    Ok(out)
}

async fn fetch_remote_volume_files(
    client: &Client,
    remote_url: &str,
    volume: &str,
    prefix: &str,
    auth_token: Option<&str>,
) -> Result<BTreeMap<String, BaseFileEntry>, String> {
    let url = format!("{}/api/v1/meshfs/volumes", remote_url.trim_end_matches('/'));
    let mut req = client.get(&url);
    if let Some(tok) = auth_token {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("GET {} returned {}", url, resp.status()));
    }
    let val: Value = resp.json().await.map_err(|e| e.to_string())?;
    let mut out = BTreeMap::new();
    let Some(vol_val) = val.get("volumes").and_then(|v| v.get(volume)) else {
        return Ok(out);
    };
    let Some(files_obj) = vol_val.get("files").and_then(Value::as_object) else {
        return Ok(out);
    };
    for (raw_k, inode_val) in files_obj {
        let norm = normalize_rel_path(raw_k);
        if !matches_pin_prefix(&norm, prefix) {
            continue;
        }
        let size = inode_val.get("size").and_then(Value::as_u64).unwrap_or(0);
        let digest = inode_val
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let chunks: Vec<ChunkRef> = inode_val
            .get("chunks")
            .cloned()
            .and_then(|c| serde_json::from_value(c).ok())
            .unwrap_or_default();
        out.insert(
            norm.clone(),
            BaseFileEntry {
                path: norm,
                size,
                digest,
                chunks,
            },
        );
    }
    Ok(out)
}

async fn is_truly_absent_on_remote(
    client: &Client,
    remote_url: &str,
    volume: &str,
    rel_path: &str,
    auth_token: Option<&str>,
) -> Result<bool, String> {
    let url = format!("{}/api/v1/meshfs/files/download", remote_url.trim_end_matches('/'));
    for candidate in [rel_path.to_string(), format!("/{}", rel_path)] {
        let mut req = client.get(&url).query(&[("volume", volume), ("path", candidate.as_str())]);
        if let Some(tok) = auth_token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if resp.status().as_u16() != 404 {
            // Either 200 OK (concurrently recreated) or 403 Forbidden (ABE-hidden, NOT deleted!)
            return Ok(false);
        }
    }
    Ok(true)
}

fn base_entry_from_bytes(rel_path: &str, bytes: &[u8]) -> BaseFileEntry {
    let mut whole_hasher = blake3::Hasher::new();
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    for slice in bytes.chunks(CHUNK_SIZE) {
        whole_hasher.update(slice);
        chunks.push(ChunkRef {
            id: format!("blake3:{}", blake3_digest(slice)),
            size: slice.len(),
            offset,
        });
        offset += slice.len() as u64;
    }
    BaseFileEntry {
        path: rel_path.to_string(),
        size: bytes.len() as u64,
        digest: format!("blake3:{}", whole_hasher.finalize().to_hex()),
        chunks,
    }
}

async fn download_remote_file_to_workspace(
    client: &Client,
    remote_url: &str,
    volume: &str,
    rel_path: &str,
    workspace: &Path,
    auth_token: Option<&str>,
) -> Result<BaseFileEntry, String> {
    if let Some(dir_rel) = dir_marker_parent(rel_path) {
        let dst_dir = workspace.join(dir_rel);
        fs::create_dir_all(&dst_dir).map_err(|e| e.to_string())?;
        return Ok(BaseFileEntry {
            path: rel_path.to_string(),
            size: 0,
            digest: empty_blake3_digest(),
            chunks: Vec::new(),
        });
    }
    let url = format!("{}/api/v1/meshfs/files/download", remote_url.trim_end_matches('/'));
    // Try both normalized key and leading-slash key for compatibility
    let mut req1 = client.get(&url).query(&[("volume", volume), ("path", rel_path)]);
    if let Some(tok) = auth_token {
        req1 = req1.bearer_auth(tok);
    }
    let mut resp = req1.send().await.map_err(|e| e.to_string())?;
    if resp.status().as_u16() == 404 {
        let slashed = format!("/{}", rel_path);
        let mut req2 = client
            .get(&url)
            .query(&[("volume", volume), ("path", slashed.as_str())]);
        if let Some(tok) = auth_token {
            req2 = req2.bearer_auth(tok);
        }
        resp = req2.send().await.map_err(|e| e.to_string())?;
    }
    if !resp.status().is_success() {
        return Err(format!(
            "download failed for '{}:{}': {}",
            volume,
            rel_path,
            resp.status()
        ));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    let entry = base_entry_from_bytes(rel_path, &bytes);
    let dst = workspace.join(rel_path);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let fname = dst
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = dst.with_file_name(format!(".{}.meshfs.tmp", fname));
    fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &dst).map_err(|e| e.to_string())?;
    Ok(entry)
}

pub async fn pin_folder_offline(
    workspace: &Path,
    remote_url: &str,
    volume: &str,
    prefix: &str,
    node_label: &str,
    auth_token: Option<&str>,
) -> Result<OfflinePinManifest, String> {
    fs::create_dir_all(workspace).map_err(|e| e.to_string())?;
    let client = Client::new();
    let remote_files =
        fetch_remote_volume_files(&client, remote_url, volume, prefix, auth_token).await?;
    for rel_path in remote_files.keys() {
        download_remote_file_to_workspace(
            &client,
            remote_url,
            volume,
            rel_path,
            workspace,
            auth_token,
        )
        .await?;
    }
    let now = Utc::now().to_rfc3339();
    let manifest = OfflinePinManifest {
        schema: "podmesh.meshfs.offline-pin.v1".to_string(),
        volume: volume.to_string(),
        prefix: normalize_rel_path(prefix),
        remote_url: remote_url.trim_end_matches('/').to_string(),
        node_label: node_label.to_string(),
        pinned_at: now.clone(),
        last_synced_at: now,
        base_files: remote_files,
    };
    save_pin_manifest(workspace, &manifest)?;
    Ok(manifest)
}

pub fn load_pin_manifest(workspace: &Path) -> Result<OfflinePinManifest, String> {
    let p = workspace.join(PIN_MANIFEST_FILENAME);
    let raw = fs::read_to_string(&p).map_err(|e| {
        format!(
            "offline pin manifest '{}' not found (run `meshfs offline pin` first): {}",
            p.display(),
            e
        )
    })?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

pub fn save_pin_manifest(workspace: &Path, manifest: &OfflinePinManifest) -> Result<(), String> {
    let p = workspace.join(PIN_MANIFEST_FILENAME);
    let tmp = workspace.join(".meshfs-offline-pin.json.tmp");
    let bytes = serde_json::to_vec_pretty(manifest).map_err(|e| e.to_string())?;
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &p).map_err(|e| e.to_string())
}

/// Works 100% offline with zero network calls!
pub fn offline_workspace_status(workspace: &Path) -> Result<OfflineStatusReport, String> {
    let manifest = load_pin_manifest(workspace)?;
    let local_files =
        scan_workspace_tree(workspace, &manifest.prefix).map_err(|e| e.to_string())?;

    let mut all_paths: BTreeSet<String> = manifest.base_files.keys().cloned().collect();
    for k in local_files.keys() {
        all_paths.insert(k.clone());
    }

    let mut rep = OfflineStatusReport {
        volume: manifest.volume,
        prefix: manifest.prefix,
        workspace: workspace.display().to_string(),
        node_label: manifest.node_label,
        last_synced_at: manifest.last_synced_at,
        ..Default::default()
    };

    for path in all_paths {
        match (manifest.base_files.get(&path), local_files.get(&path)) {
            (Some(b), Some(l)) => {
                if b.digest == l.digest {
                    rep.unchanged_locally += 1;
                } else {
                    rep.modified_locally.push(path);
                }
            }
            (None, Some(_)) => rep.added_locally.push(path),
            (Some(_), None) => rep.deleted_locally.push(path),
            (None, None) => {}
        }
    }
    Ok(rep)
}

/// Reconciles a 15-day disconnected workspace with the MeshFS cluster using 3-way Merkle digests
/// and delta `4 MiB` chunk uploads (`POST /api/v1/meshfs/cas/chunk/:hash` + `commit-manifest`).
pub async fn sync_offline_workspace(
    workspace: &Path,
    override_remote: Option<&str>,
    principal_id: Option<&str>,
) -> Result<OfflineSyncReport, String> {
    let mut manifest = load_pin_manifest(workspace)?;
    let remote_url = override_remote
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| manifest.remote_url.clone());

    let client = Client::new();
    let local_files =
        scan_workspace_tree(workspace, &manifest.prefix).map_err(|e| e.to_string())?;
    let remote_files = fetch_remote_volume_files(
        &client,
        &remote_url,
        &manifest.volume,
        &manifest.prefix,
        principal_id,
    )
    .await?;

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(manifest.base_files.keys().cloned());
    all_paths.extend(local_files.keys().cloned());
    all_paths.extend(remote_files.keys().cloned());

    let date_ymd = Utc::now().format("%Y-%m-%d").to_string();
    let mut rep = OfflineSyncReport {
        ok: true,
        volume: manifest.volume.clone(),
        prefix: manifest.prefix.clone(),
        ..Default::default()
    };

    let mut committed_base: BTreeMap<String, BaseFileEntry> = BTreeMap::new();
    let mut candidate_prune_dirs: BTreeSet<String> = BTreeSet::new();

    for rel_path in all_paths {
        let b_dig = manifest.base_files.get(&rel_path).map(|e| e.digest.as_str());
        let l_dig = local_files.get(&rel_path).map(|e| e.digest.as_str());
        let r_dig = remote_files.get(&rel_path).map(|e| e.digest.as_str());

        let outcome = classify_three_way(
            &rel_path,
            b_dig,
            l_dig,
            r_dig,
            &manifest.node_label,
            &date_ymd,
        );

        match outcome {
            ReconcileOutcome::Unchanged => {
                if let Some(lscan) = local_files.get(&rel_path) {
                    committed_base.insert(
                        rel_path.clone(),
                        BaseFileEntry {
                            path: rel_path,
                            size: lscan.size,
                            digest: lscan.digest.clone(),
                            chunks: lscan.chunks.iter().map(|(c, _)| c.clone()).collect(),
                        },
                    );
                }
            }
            ReconcileOutcome::PushLocalDelta => {
                if let Some(lscan) = local_files.get(&rel_path) {
                    let expected = if r_dig.is_some() {
                        b_dig.unwrap_or("")
                    } else {
                        ""
                    };
                    let committed = push_delta_file(
                        &client,
                        &remote_url,
                        &manifest.volume,
                        &rel_path,
                        lscan,
                        Some(expected),
                        principal_id,
                        &mut rep,
                    )
                    .await?;
                    if committed || dir_marker_parent(&rel_path).is_some() {
                        if let Some(dir_rel) = dir_marker_parent(&rel_path) {
                            let _ = fs::create_dir_all(workspace.join(dir_rel));
                        }
                        committed_base.insert(
                            rel_path.clone(),
                            BaseFileEntry {
                                path: rel_path.clone(),
                                size: lscan.size,
                                digest: lscan.digest.clone(),
                                chunks: lscan.chunks.iter().map(|(c, _)| c.clone()).collect(),
                            },
                        );
                        rep.pushed_files.push(rel_path);
                    } else {
                        // Remote modified concurrently between listing and commit (409 Conflict):
                        // preserve local offline edits as a conflict copy and pull remote!
                        let conflict_copy_path = format_conflict_copy_path_with_hash(
                            &rel_path,
                            &manifest.node_label,
                            &date_ymd,
                            Some(&lscan.digest),
                        );
                        let src_local = workspace.join(&rel_path);
                        let final_conflict_path = push_conflict_copy_guaranteed(
                            &client,
                            &remote_url,
                            &manifest.volume,
                            workspace,
                            &src_local,
                            &conflict_copy_path,
                            lscan,
                            principal_id,
                            &mut rep,
                        )
                        .await?;
                        committed_base.insert(
                            final_conflict_path.clone(),
                            BaseFileEntry {
                                path: final_conflict_path.clone(),
                                size: lscan.size,
                                digest: lscan.digest.clone(),
                                chunks: lscan.chunks.iter().map(|(c, _)| c.clone()).collect(),
                            },
                        );
                        let pulled = download_remote_file_to_workspace(
                            &client,
                            &remote_url,
                            &manifest.volume,
                            &rel_path,
                            workspace,
                            principal_id,
                        )
                        .await?;
                        committed_base.insert(rel_path, pulled);
                        rep.conflicts_preserved.push(final_conflict_path);
                    }
                }
            }
            ReconcileOutcome::PullRemoteFastForward => {
                let pulled = download_remote_file_to_workspace(
                    &client,
                    &remote_url,
                    &manifest.volume,
                    &rel_path,
                    workspace,
                    principal_id,
                )
                .await?;
                committed_base.insert(rel_path.clone(), pulled);
                rep.pulled_files.push(rel_path);
            }
            ReconcileOutcome::DeleteLocal => {
                // Distinguish true remote deletion (404) from ABE visibility restriction (403)!
                if is_truly_absent_on_remote(
                    &client,
                    &remote_url,
                    &manifest.volume,
                    &rel_path,
                    principal_id,
                )
                .await?
                {
                    if let Some(dir_rel) = dir_marker_parent(&rel_path) {
                        candidate_prune_dirs.insert(dir_rel.to_string());
                    } else {
                        let p = workspace.join(&rel_path);
                        let _ = fs::remove_file(&p);
                        if let Some(parent) = Path::new(&rel_path).parent() {
                            let parent_norm = normalize_rel_path(&parent.to_string_lossy());
                            if !parent_norm.is_empty() {
                                candidate_prune_dirs.insert(parent_norm);
                            }
                        }
                    }
                } else if let Some(b_entry) = manifest.base_files.get(&rel_path) {
                    committed_base.insert(rel_path, b_entry.clone());
                }
            }
            ReconcileOutcome::DeleteRemote => {
                let del_url = format!("{}/api/v1/meshfs/files/delete", remote_url);
                let mut req = client.post(&del_url).json(&json!({
                    "volume": manifest.volume,
                    "path": rel_path,
                    "expected_digest": b_dig.unwrap_or(""),
                }));
                if let Some(tok) = principal_id {
                    req = req.bearer_auth(tok);
                }
                let r = req.send().await.map_err(|e| e.to_string())?;
                if r.status().as_u16() == 409 {
                    // Remote modified concurrently: pull newer remote copy instead of deleting!
                    let pulled = download_remote_file_to_workspace(
                        &client,
                        &remote_url,
                        &manifest.volume,
                        &rel_path,
                        workspace,
                        principal_id,
                    )
                    .await?;
                    committed_base.insert(rel_path.clone(), pulled);
                    rep.pulled_files.push(rel_path);
                } else if !r.status().is_success() {
                    let txt = r.text().await.unwrap_or_default();
                    return Err(format!(
                        "remote delete failed for '{}': {}",
                        rel_path, txt
                    ));
                } else {
                    rep.deleted_remote.push(rel_path);
                }
            }
            ReconcileOutcome::ConflictPreserved { conflict_copy_path } => {
                if let Some(lscan) = local_files.get(&rel_path) {
                    let src_local = workspace.join(&rel_path);
                    let final_conflict_path = push_conflict_copy_guaranteed(
                        &client,
                        &remote_url,
                        &manifest.volume,
                        workspace,
                        &src_local,
                        &conflict_copy_path,
                        lscan,
                        principal_id,
                        &mut rep,
                    )
                    .await?;
                    committed_base.insert(
                        final_conflict_path.clone(),
                        BaseFileEntry {
                            path: final_conflict_path.clone(),
                            size: lscan.size,
                            digest: lscan.digest.clone(),
                            chunks: lscan.chunks.iter().map(|(c, _)| c.clone()).collect(),
                        },
                    );

                    // 3. Pull the authoritative cluster version onto `rel_path`
                    let pulled = download_remote_file_to_workspace(
                        &client,
                        &remote_url,
                        &manifest.volume,
                        &rel_path,
                        workspace,
                        principal_id,
                    )
                    .await?;
                    committed_base.insert(rel_path, pulled);
                    rep.conflicts_preserved.push(final_conflict_path);
                }
            }
        }
    }

    // Prune local directories emptied by remote file/folder deletions (deepest children first),
    // while strictly preserving any directory still backed by an entry in `committed_base`.
    prune_deleted_empty_dirs(workspace, &candidate_prune_dirs, &committed_base);

    // Update base_files strictly from the exact snapshots reconciled above (never rescanning
    // concurrently modified local files into base_files prematurely!).
    manifest.base_files = committed_base;
    manifest.remote_url = remote_url;
    manifest.last_synced_at = Utc::now().to_rfc3339();
    save_pin_manifest(workspace, &manifest)?;

    Ok(rep)
}

fn prune_deleted_empty_dirs<V>(
    workspace: &Path,
    seed_dirs: &BTreeSet<String>,
    committed_base: &BTreeMap<String, V>,
) {
    let mut all_ancestors: Vec<String> = BTreeSet::from_iter(seed_dirs.iter().flat_map(|d| {
        let mut chain = Vec::new();
        let mut cur = Path::new(d.as_str());
        loop {
            let s = normalize_rel_path(&cur.to_string_lossy());
            if s.is_empty() {
                break;
            }
            chain.push(s);
            match cur.parent() {
                Some(p) if !p.as_os_str().is_empty() => cur = p,
                _ => break,
            }
        }
        chain
    }))
    .into_iter()
    .collect();

    // Sort deepest paths first so `A/B/C` is removed before `A/B` and `A`
    all_ancestors.sort_by(|a, b| {
        let depth_a = a.matches('/').count();
        let depth_b = b.matches('/').count();
        depth_b.cmp(&depth_a).then_with(|| b.cmp(a))
    });

    for dir_rel in all_ancestors {
        let dir_slash = format!("{}/", dir_rel);
        let has_committed_descendant = committed_base
            .range(dir_slash.clone()..)
            .next()
            .map(|(k, _)| k.starts_with(&dir_slash))
            .unwrap_or(false);
        if !has_committed_descendant {
            let _ = fs::remove_dir(workspace.join(&dir_rel));
        }
    }
}

async fn push_conflict_copy_guaranteed(
    client: &Client,
    remote_url: &str,
    volume: &str,
    workspace: &Path,
    src_local: &Path,
    initial_conflict_path: &str,
    lscan: &LocalFileScan,
    principal_id: Option<&str>,
    rep: &mut OfflineSyncReport,
) -> Result<String, String> {
    for attempt in 0..16u32 {
        let candidate = if attempt == 0 {
            initial_conflict_path.to_string()
        } else if let Some((stem, ext)) = initial_conflict_path.rsplit_once('.') {
            format!("{}-c{}.{}", stem, attempt, ext)
        } else {
            format!("{}-c{}", initial_conflict_path, attempt)
        };
        let committed = push_delta_file(
            client,
            remote_url,
            volume,
            &candidate,
            lscan,
            Some(""),
            principal_id,
            rep,
        )
        .await?;
        if committed {
            let dst_conflict = workspace.join(&candidate);
            if let Some(parent) = dst_conflict.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::copy(src_local, &dst_conflict).map_err(|e| e.to_string())?;
            return Ok(candidate);
        }
    }
    Err(format!(
        "failed to allocate non-colliding remote conflict copy for '{}'",
        initial_conflict_path
    ))
}

async fn push_delta_file(
    client: &Client,
    remote_url: &str,
    volume: &str,
    target_rel_path: &str,
    lscan: &LocalFileScan,
    expected_digest: Option<&str>,
    principal_id: Option<&str>,
    rep: &mut OfflineSyncReport,
) -> Result<bool, String> {
    let mut chunk_refs = Vec::with_capacity(lscan.chunks.len());
    for (cref, bytes) in &lscan.chunks {
        let clean_hash = cref.id.strip_prefix("blake3:").unwrap_or(&cref.id);
        // Probe if remote CAS already holds this exact 4 MiB chunk!
        let check_url = format!("{}/api/v1/meshfs/cas/exists/{}", remote_url, clean_hash);
        let exists = match client.get(&check_url).send().await {
            Ok(r) if r.status().is_success() => r
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v.get("exists").and_then(Value::as_bool))
                .unwrap_or(false),
            _ => false,
        };
        if exists {
            rep.unchanged_chunks_reused += 1;
        } else {
            let put_chunk_url = format!("{}/api/v1/meshfs/cas/chunk/{}", remote_url, clean_hash);
            let mut req = client
                .post(&put_chunk_url)
                .query(&[("volume", volume), ("path", target_rel_path)])
                .body(bytes.clone());
            if let Some(tok) = principal_id {
                req = req.bearer_auth(tok);
            }
            let r = req.send().await.map_err(|e| e.to_string())?;
            if !r.status().is_success() {
                let txt = r.text().await.unwrap_or_default();
                return Err(format!(
                    "delta chunk upload rejected for '{}': {}",
                    target_rel_path, txt
                ));
            }
            rep.delta_chunks_uploaded += 1;
            rep.bytes_uploaded_on_wire += bytes.len() as u64;
        }
        chunk_refs.push(cref.clone());
    }

    let commit_url = format!("{}/api/v1/meshfs/files/commit-delta", remote_url);
    let mut body_json = json!({
        "volume": volume,
        "path": target_rel_path,
        "size": lscan.size,
        "digest": lscan.digest,
        "chunks": chunk_refs,
    });
    if let Some(exp) = expected_digest {
        body_json["expected_digest"] = json!(exp);
    }
    let mut req = client.post(&commit_url).json(&body_json);
    if let Some(tok) = principal_id {
        req = req.bearer_auth(tok);
    }
    let cresp = req.send().await.map_err(|e| e.to_string())?;
    if cresp.status().as_u16() == 409 {
        return Ok(false);
    }
    if !cresp.status().is_success() {
        let txt = cresp.text().await.unwrap_or_default();
        return Err(format!(
            "delta manifest commit failed for '{}': {}",
            target_rel_path, txt
        ));
    }
    rep.logical_bytes_reconciled += lscan.size;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_three_way_merkle_reconciliation_matrix() {
        // 1. Only offline laptop modified -> PushLocalDelta
        assert_eq!(
            classify_three_way(
                "Clients/plan.dwg",
                Some("blake3:aaa"),
                Some("blake3:bbb"),
                Some("blake3:aaa"),
                "macbook-xav",
                "2026-11-28"
            ),
            ReconcileOutcome::PushLocalDelta
        );

        // 2. Only office cluster modified -> PullRemoteFastForward
        assert_eq!(
            classify_three_way(
                "Clients/plan.dwg",
                Some("blake3:aaa"),
                Some("blake3:aaa"),
                Some("blake3:ccc"),
                "macbook-xav",
                "2026-11-28"
            ),
            ReconcileOutcome::PullRemoteFastForward
        );

        // 3. Both modified differently -> ConflictPreserved without data loss!
        assert_eq!(
            classify_three_way(
                "Clients/devis.pdf",
                Some("blake3:aaa"),
                Some("blake3:bbb"),
                Some("blake3:ccc"),
                "macbook-xav",
                "2026-11-28"
            ),
            ReconcileOutcome::ConflictPreserved {
                conflict_copy_path: "Clients/devis (offline-macbook-xav-2026-11-28-bbb).pdf".into()
            }
        );
    }

    #[test]
    fn test_empty_directory_scan_and_pruning_lifecycle() {
        let tmp = std::env::temp_dir().join(format!(
            "meshfs-empty-dir-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join("README-MESHFS/POUETE POUETE")).unwrap();
        fs::write(tmp.join("README-MESHFS/BIENVENUE.md"), b"hello").unwrap();
        fs::create_dir_all(tmp.join("Clients/2026/Devis Vides")).unwrap();

        let scanned = scan_workspace_tree(&tmp, "").unwrap();
        assert!(scanned.contains_key("README-MESHFS/BIENVENUE.md"));
        // Leaf empty folders get virtual `.meshfs-dir` markers; non-empty parent `README-MESHFS` does not!
        assert!(scanned.contains_key("README-MESHFS/POUETE POUETE/.meshfs-dir"));
        assert!(!scanned.contains_key("README-MESHFS/.meshfs-dir"));
        assert!(scanned.contains_key("Clients/2026/Devis Vides/.meshfs-dir"));
        assert!(!scanned.contains_key("Clients/2026/.meshfs-dir"));
        assert!(!scanned.contains_key("Clients/.meshfs-dir"));
        // And zero physical `.meshfs-dir` file was created on disk!
        assert!(!tmp.join("README-MESHFS/POUETE POUETE/.meshfs-dir").exists());

        // Pruning `Clients/2026/Devis Vides` when no committed_base entry remains removes the whole empty chain
        let mut seeds = BTreeSet::new();
        seeds.insert("Clients/2026/Devis Vides".to_string());
        seeds.insert("README-MESHFS/POUETE POUETE".to_string());
        let mut committed = BTreeMap::new();
        committed.insert("README-MESHFS/BIENVENUE.md".to_string(), ());
        prune_deleted_empty_dirs(&tmp, &seeds, &committed);

        assert!(!tmp.join("Clients").exists());
        assert!(!tmp.join("README-MESHFS/POUETE POUETE").exists());
        assert!(tmp.join("README-MESHFS/BIENVENUE.md").exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
