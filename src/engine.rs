//! MeshFS Engine — Core State and Concurrency Controller
//! Coordinates storage drivers, 4 MiB CAS chunking, Merkle DAG tracking,
//! volume isolation, and peer node synchronization.

use crate::chunk::{blake3_digest, verify_cas_digest, ChunkRef, ChunkStore, CHUNK_SIZE};
use crate::cluster::{Action, Cluster, MAX_INLINE_BYTES};
use crate::merkle::Inode;
use crate::sentinel::{SentinelEngine, SentinelVerdict};
use crate::storage::{StorageDriver, StorageMetrics};
use crate::volume::{Snapshot, Volume};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use tokio::sync::RwLock;

/// Cluster node descriptor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeInfo {
    #[serde(rename = "nodeId")]
    pub node_id: String,
    pub hostname: String,
    pub address: String,
    pub role: String,
    pub status: String,
    #[serde(rename = "joinedAt")]
    pub joined_at: String,
}

/// Persistent JSON state for MeshFS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineState {
    #[serde(rename = "clusterName")]
    pub cluster_name: String,
    #[serde(rename = "nodeId")]
    pub node_id: String,
    pub hostname: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    pub nodes: Vec<NodeInfo>,
    pub volumes: HashMap<String, Volume>,
    pub snapshots: Vec<Snapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcReport {
    pub status: String,
    pub dry_run: bool,
    pub grace_seconds: u64,
    pub referenced_chunks: usize,
    pub scanned_chunks: usize,
    pub deleted_chunks: usize,
    pub reclaimed_bytes: u64,
    pub retained_physical_bytes: u64,
}

fn collect_cas_hashes_from_value(
    val: &serde_json::Value,
    referenced: &mut std::collections::HashSet<String>,
) {
    match val {
        serde_json::Value::String(s) => {
            let clean = ChunkStore::normalize_id(s.as_str());
            if clean.len() == 64
                && clean
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                referenced.insert(clean.to_string());
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_cas_hashes_from_value(item, referenced);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let serde_json::Value::String(s) = v {
                    if s.starts_with("blake3:")
                        || k == "id"
                        || k == "chunk"
                        || k == "hash"
                    {
                        collect_cas_hashes_from_value(v, referenced);
                    }
                } else {
                    collect_cas_hashes_from_value(v, referenced);
                }
            }
        }
        _ => {}
    }
}

fn collect_cas_hashes_from_dir(dir: &Path, referenced: &mut std::collections::HashSet<String>) {
    if !dir.exists() {
        return;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.file_name().and_then(|n| n.to_str()) == Some("chunks") {
                    continue;
                }
                collect_cas_hashes_from_dir(&p, referenced);
            } else if p.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(bytes) = fs::read(&p) {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        collect_cas_hashes_from_value(&val, referenced);
                    }
                }
            }
        }
    }
}

/// MeshFS overall status report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub ok: bool,
    pub service: String,
    pub cluster: String,
    #[serde(rename = "nodeId")]
    pub node_id: String,
    pub hostname: String,
    #[serde(rename = "nodesCount")]
    pub nodes_count: usize,
    #[serde(rename = "volumesCount")]
    pub volumes_count: usize,
    #[serde(rename = "snapshotsCount")]
    pub snapshots_count: usize,
    #[serde(rename = "totalFiles")]
    pub total_files: usize,
    #[serde(rename = "totalLogicalBytes")]
    pub total_logical_bytes: u64,
    #[serde(rename = "physicalCasChunks")]
    pub physical_cas_chunks: usize,
    #[serde(rename = "physicalCasBytes")]
    pub physical_cas_bytes: u64,
    #[serde(rename = "dedupSavedBytes")]
    pub dedup_saved_bytes: u64,
    #[serde(rename = "dedupRatio")]
    pub dedup_ratio: f64,
    #[serde(rename = "selfHealedChunks")]
    pub self_healed_chunks: u64,
    #[serde(rename = "diskTotal")]
    pub disk_total: u64,
    #[serde(rename = "diskUsed")]
    pub disk_used: u64,
    #[serde(rename = "diskFree")]
    pub disk_free: u64,
    #[serde(rename = "usedPercent")]
    pub used_percent: f64,
    #[serde(rename = "storageBackend")]
    pub storage_backend: String,
    #[serde(rename = "reflinkSupported")]
    pub reflink_supported: bool,
    #[serde(rename = "chunkStorePath")]
    pub chunk_store_path: String,
    #[serde(rename = "singleNodeAutonomous")]
    pub single_node_autonomous: bool,
    #[serde(rename = "supportsScaleOut")]
    pub supports_scale_out: bool,
    #[serde(rename = "compatibleWithoutPodmesh")]
    pub compatible_without_podmesh: bool,
    pub replication: Option<serde_json::Value>,
    pub namespace_consistency: String,
}

/// Main Thread-safe MeshFS Engine.
#[derive(Clone)]
pub struct MeshFSEngine {
    pub data_dir: PathBuf,
    pub meta_dir: PathBuf,
    pub state_file: PathBuf,
    pub chunk_store: ChunkStore,
    pub driver: StorageDriver,
    pub state: Arc<RwLock<EngineState>>,
    pub cluster: Arc<OnceLock<Arc<Cluster>>>,
    pub sentinel: Arc<SentinelEngine>,
    pub iam: crate::iam::MeshIamEngine,
}

impl MeshFSEngine {
    /// Initializes a new or existing MeshFS Engine instance.
    pub async fn new(data_dir: &Path, cluster_name: &str, listen_port: u16) -> io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        let meta_dir = data_dir.join("meta");
        fs::create_dir_all(&meta_dir)?;

        let state_file = meta_dir.join("meshfs-state.json");
        let chunk_store = ChunkStore::new(data_dir)?;
        let driver = StorageDriver::detect(&chunk_store.chunks_dir);

        let initial_state = if state_file.exists() {
            serde_json::from_str::<EngineState>(&fs::read_to_string(&state_file)?)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        } else {
            Self::default_state(cluster_name, listen_port)
        };

        let sentinel = Arc::new(SentinelEngine::new());
        let iam = crate::iam::MeshIamEngine::load_or_init(data_dir)?;
        let engine = Self {
            data_dir: data_dir.to_path_buf(),
            meta_dir,
            state_file,
            chunk_store,
            driver,
            state: Arc::new(RwLock::new(initial_state)),
            cluster: Arc::new(OnceLock::new()),
            sentinel,
            iam,
        };

        // Ensure state is persisted
        engine.persist_state().await?;
        Ok(engine)
    }

    /// Generates standard initial state for a sovereign node.
    fn default_state(cluster_name: &str, port: u16) -> EngineState {
        let hostname = match std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
            Ok(h) if !h.is_empty() => h,
            _ => {
                #[cfg(unix)]
                {
                    let mut buf = [0u8; 64];
                    unsafe {
                        if libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) == 0
                        {
                            std::ffi::CStr::from_ptr(buf.as_ptr() as *const libc::c_char)
                                .to_string_lossy()
                                .into_owned()
                        } else {
                            "meshfs-node".to_string()
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    "meshfs-win-node".to_string()
                }
            }
        };

        let now = Utc::now().to_rfc3339();
        let timestamp = Utc::now().timestamp();
        let node_id = format!("node-{}-{}", hostname, timestamp);

        let primary_node = NodeInfo {
            node_id: node_id.clone(),
            hostname: hostname.clone(),
            address: format!("127.0.0.1:{}", port),
            role: "primary".to_string(),
            status: "online".to_string(),
            joined_at: now.clone(),
        };

        let mut default_vol = Volume::new("default");
        default_vol.recompute_merkle();

        let mut volumes = HashMap::new();
        volumes.insert("default".to_string(), default_vol);

        EngineState {
            cluster_name: cluster_name.to_string(),
            node_id,
            hostname,
            created_at: now,
            nodes: vec![primary_node],
            volumes,
            snapshots: Vec::new(),
        }
    }

    /// Atomically writes state to disk (write to tmp file, then rename).
    pub async fn persist_state(&self) -> io::Result<()> {
        let state_guard = self.state.read().await;
        let serialized = serde_json::to_string_pretty(&*state_guard)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

        use std::sync::atomic::{AtomicU64, Ordering};
        static STATE_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);
        let seq = STATE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_file = self.meta_dir.join(format!(
            "meshfs-state.json.tmp.{}.{}.{}",
            std::process::id(),
            seq,
            nanos
        ));
        {
            let mut file = File::create(&tmp_file)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(tmp_file, &self.state_file)?;
        #[cfg(unix)]
        File::open(&self.meta_dir)?.sync_all()?;
        Ok(())
    }

    /// Retrieves comprehensive operational status.
    pub async fn get_status(&self) -> StatusReport {
        let cluster = self.cluster.get();
        let ready = if let Some(c) = cluster {
            c.namespace().await.is_ok()
        } else {
            true
        };
        let state = self.state.read().await;
        let metrics = self
            .driver
            .get_metrics(&self.data_dir)
            .unwrap_or(StorageMetrics {
                total_bytes: 0,
                used_bytes: 0,
                free_bytes: 0,
                used_percent: 0.0,
            });

        let total_files: usize = state.volumes.values().map(|v| v.files.len()).sum();
        let total_logical_bytes: u64 = state.volumes.values().map(|v| v.total_bytes()).sum();
        let (physical_cas_chunks, physical_cas_bytes) = self.chunk_store.count_chunks_and_bytes();
        let dedup_saved_bytes = total_logical_bytes.saturating_sub(physical_cas_bytes);
        let dedup_ratio = if physical_cas_bytes > 0 && total_logical_bytes > 0 {
            (total_logical_bytes as f64) / (physical_cas_bytes as f64)
        } else {
            1.0
        };
        let self_healed_chunks = self
            .chunk_store
            .self_healed_chunks
            .load(std::sync::atomic::Ordering::Relaxed);

        StatusReport {
            ok: ready,
            service: "meshfs-distributed".to_string(),
            cluster: state.cluster_name.clone(),
            node_id: state.node_id.clone(),
            hostname: state.hostname.clone(),
            nodes_count: cluster.map_or(state.nodes.len(), |c| c.config.peers.len()),
            volumes_count: state.volumes.len(),
            snapshots_count: state.snapshots.len(),
            total_files,
            total_logical_bytes,
            physical_cas_chunks,
            physical_cas_bytes,
            dedup_saved_bytes,
            dedup_ratio,
            self_healed_chunks,
            disk_total: metrics.total_bytes,
            disk_used: metrics.used_bytes,
            disk_free: metrics.free_bytes,
            used_percent: metrics.used_percent,
            storage_backend: self.driver.info.backend_type.clone(),
            reflink_supported: self.driver.info.features.reflink_support,
            chunk_store_path: self.chunk_store.chunks_dir.to_string_lossy().to_string(),
            single_node_autonomous: cluster.is_none(),
            supports_scale_out: cluster.is_some(),
            compatible_without_podmesh: true,
            replication: cluster.map(|c| c.metrics()),
            namespace_consistency: if cluster.is_some() {
                "diagnostic local counters; data reads require quorum"
            } else {
                "standalone"
            }
            .to_string(),
        }
    }

    pub async fn set_volume_quota(&self, volume_name: &str, max_bytes: Option<u64>) -> io::Result<Volume> {
        let vol = {
            let mut state = self.state.write().await;
            let v = state
                .volumes
                .entry(volume_name.to_string())
                .or_insert_with(|| Volume::new(volume_name));
            v.max_bytes = max_bytes.filter(|&b| b > 0);
            v.clone()
        };
        self.persist_state().await?;
        Ok(vol)
    }

    pub async fn ensure_volume_quota(
        &self,
        volume_name: &str,
        file_path: &str,
        new_size: u64,
    ) -> io::Result<()> {
        let state = self.state.read().await;
        if let Some(vol) = state.volumes.get(volume_name) {
            if let Some(max_b) = vol.max_bytes {
                if max_b > 0 {
                    let existing_file_size = vol.files.get(file_path).map(|i| i.size).unwrap_or(0);
                    let current_other = vol.total_bytes().saturating_sub(existing_file_size);
                    let projected = current_other.saturating_add(new_size);
                    if projected > max_b {
                        return Err(io::Error::new(
                            io::ErrorKind::Other,
                            format!(
                                "QuotaExceeded: volume '{}' quota is {} bytes, projected usage is {} bytes",
                                volume_name, max_b, projected
                            ),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn run_universal_cas_gc(&self, grace_seconds: u64, dry_run: bool) -> GcReport {
        // Enforce a mandatory 60-second safety floor so in-flight uploads/commits are never raced!
        let effective_grace = grace_seconds.max(60);
        let mut referenced = std::collections::HashSet::new();
        {
            let state = self.state.read().await;
            for vol in state.volumes.values() {
                for inode in vol.files.values() {
                    for c in &inode.chunks {
                        referenced.insert(ChunkStore::normalize_id(&c.id).to_string());
                    }
                }
            }
            for snap in &state.snapshots {
                for inode in snap.files_tree.values() {
                    for c in &inode.chunks {
                        referenced.insert(ChunkStore::normalize_id(&c.id).to_string());
                    }
                }
            }
        }
        // Protect Raft-staged chunks (`MachineData.blobs` and `recent_staging`) so local
        // delta compaction + GC can never unlink an unpublished staged chunk before CommitFile.
        if let Some(cluster) = self.cluster.get() {
            for id in cluster.staged_chunk_ids().await {
                referenced.insert(id);
            }
        }
        collect_cas_hashes_from_dir(&self.meta_dir, &mut referenced);
        collect_cas_hashes_from_dir(&self.data_dir.join("s3").join("buckets"), &mut referenced);
        collect_cas_hashes_from_dir(&self.data_dir.join("s3").join("multipart"), &mut referenced);
        collect_cas_hashes_from_dir(Path::new("/var/lib/pmbs"), &mut referenced);

        let now = std::time::SystemTime::now();
        let mut scanned_chunks = 0usize;
        let mut deleted_chunks = 0usize;
        let mut reclaimed_bytes = 0u64;
        let mut retained_physical_bytes = 0u64;

        if let Ok(entries) = fs::read_dir(&self.chunk_store.chunks_dir) {
            for e in entries.flatten() {
                if e.path().is_dir() {
                    if let Ok(sub) = fs::read_dir(e.path()) {
                        for f in sub.flatten() {
                            let p = f.path();
                            if !p.is_file() {
                                continue;
                            }
                            let fname = f.file_name().to_string_lossy().to_string();
                            let meta = match f.metadata() {
                                Ok(m) => m,
                                Err(_) => continue,
                            };
                            let file_len = meta.len();
                            let age_secs = meta
                                .modified()
                                .ok()
                                .and_then(|m| now.duration_since(m).ok())
                                .map(|d| d.as_secs())
                                .unwrap_or(u64::MAX);

                            if fname.contains(".tmp.") {
                                if age_secs >= effective_grace && !dry_run {
                                    let _ = fs::remove_file(&p);
                                }
                                continue;
                            }

                            scanned_chunks += 1;
                            if referenced.contains(&fname) || age_secs < effective_grace {
                                retained_physical_bytes =
                                    retained_physical_bytes.saturating_add(file_len);
                            } else if !dry_run {
                                // Re-verify under live state read lock right before unlinking!
                                let state = self.state.read().await;
                                let newly_referenced = state.volumes.values().any(|vol| {
                                    vol.files.values().any(|inode| {
                                        inode
                                            .chunks
                                            .iter()
                                            .any(|c| ChunkStore::normalize_id(&c.id) == fname)
                                    })
                                }) || state.snapshots.iter().any(|snap| {
                                    snap.files_tree.values().any(|inode| {
                                        inode
                                            .chunks
                                            .iter()
                                            .any(|c| ChunkStore::normalize_id(&c.id) == fname)
                                    })
                                });
                                let staged_in_raft = match self.cluster.get() {
                                    Some(cluster) => cluster.is_staged_chunk(&fname).await,
                                    None => false,
                                };
                                if newly_referenced || staged_in_raft {
                                    retained_physical_bytes =
                                        retained_physical_bytes.saturating_add(file_len);
                                } else if fs::remove_file(&p).is_ok() {
                                    deleted_chunks += 1;
                                    reclaimed_bytes = reclaimed_bytes.saturating_add(file_len);
                                } else {
                                    retained_physical_bytes =
                                        retained_physical_bytes.saturating_add(file_len);
                                }
                            } else {
                                deleted_chunks += 1;
                                reclaimed_bytes = reclaimed_bytes.saturating_add(file_len);
                            }
                        }
                    }
                }
            }
        }

        GcReport {
            status: "ok".to_string(),
            dry_run,
            grace_seconds,
            referenced_chunks: referenced.len(),
            scanned_chunks,
            deleted_chunks,
            reclaimed_bytes,
            retained_physical_bytes,
        }
    }

    pub async fn materialize_volume_to_dir(&self, volume_name: &str, mount_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(mount_dir)?;
        let files: Vec<String> = {
            let mut state = self.state.write().await;
            let vol = state
                .volumes
                .entry(volume_name.to_string())
                .or_insert_with(|| Volume::new(volume_name));
            vol.files.keys().cloned().collect()
        };
        for rel_path in files {
            let clean = rel_path.trim_start_matches('/');
            if clean.is_empty() || clean.contains("..") {
                continue;
            }
            if let Ok(bytes) = self.get_file(volume_name, &rel_path).await {
                let dest = mount_dir.join(clean);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(dest, bytes)?;
            }
        }
        Ok(())
    }

    pub async fn sync_dir_to_volume(&self, volume_name: &str, mount_dir: &Path) -> io::Result<usize> {
        if !mount_dir.exists() {
            return Ok(0);
        }
        let mut discovered = Vec::new();
        fn walk_dir(root: &Path, cur: &Path, out: &mut Vec<(String, PathBuf)>) {
            if let Ok(entries) = fs::read_dir(cur) {
                for e in entries.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        walk_dir(root, &p, out);
                    } else if p.is_file() {
                        if let Ok(rel) = p.strip_prefix(root) {
                            let rel_str = rel.to_string_lossy().replace('\\', "/");
                            if !rel_str.is_empty() {
                                out.push((rel_str, p));
                            }
                        }
                    }
                }
            }
        }
        walk_dir(mount_dir, mount_dir, &mut discovered);

        let mut synced = 0usize;
        let mut active_paths = std::collections::HashSet::new();
        for (rel_path, full_path) in discovered {
            active_paths.insert(rel_path.clone());
            let bytes = fs::read(&full_path)?;
            self.put_file(volume_name, &rel_path, &bytes).await?;
            synced += 1;
        }

        // Remove deleted files from volume metadata
        {
            let mut state = self.state.write().await;
            if let Some(vol) = state.volumes.get_mut(volume_name) {
                vol.files.retain(|k, _| active_paths.contains(k));
                vol.recompute_merkle();
            }
        }
        self.persist_state().await?;
        Ok(synced)
    }

    /// Ensures that if `file_path` already exists in `volume_name`, its structural/entropy
    /// profile is loaded into `SentinelEngine` before evaluating an overwrite mutation.
    async fn ensure_previous_profile(&self, volume_name: &str, file_path: &str) {
        if self.sentinel.has_file_profile(volume_name, file_path) {
            return;
        }
        let first_chunk_id = {
            let state = self.state.read().await;
            state
                .volumes
                .get(volume_name)
                .and_then(|v| v.files.get(file_path))
                .and_then(|inode| inode.chunks.first())
                .map(|c| c.id.clone())
        };
        if let Some(cid) = first_chunk_id {
            if let Ok(bytes) = self.chunk_store.read_chunk(&cid) {
                self.sentinel
                    .record_clean_write(volume_name, file_path, &bytes);
            }
        }
    }

    /// Freezes an immutable baseline WORM snapshot (`snap_worm_pre_alert_<epoch_ms>_<seq>`) of the
    /// canonical volume if not already frozen for the current alert episode.
    pub(crate) async fn ensure_baseline_worm_snapshot(
        &self,
        volume_name: &str,
    ) -> io::Result<String> {
        if let Some(existing) = self.sentinel.frozen_snapshot_for(volume_name) {
            return Ok(existing);
        }
        let snap_name = crate::sentinel::next_worm_snapshot_name();
        {
            let mut state = self.state.write().await;
            let vol = state
                .volumes
                .entry(volume_name.to_string())
                .or_insert_with(|| Volume::new(volume_name));
            vol.recompute_merkle();
            let snap = Snapshot::create_from_volume(vol, Some(&snap_name));
            state.snapshots.insert(0, snap);
        }
        self.sentinel.set_frozen_snapshot(volume_name, &snap_name);
        Ok(snap_name)
    }

    /// Enforces the strict physical quota cap (`max_quarantine_bytes`) on `<volume>__quarantine`.
    async fn ensure_quarantine_quota(
        &self,
        branch_volume: &str,
        file_path: &str,
        new_size: u64,
        max_quarantine_bytes: u64,
    ) -> io::Result<()> {
        let state = self.state.read().await;
        let current_other = state
            .volumes
            .get(branch_volume)
            .map(|vol| {
                let existing = vol.files.get(file_path).map(|i| i.size).unwrap_or(0);
                vol.total_bytes().saturating_sub(existing)
            })
            .unwrap_or(0);
        if current_other.saturating_add(new_size) > max_quarantine_bytes {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "quarantine branch quota exceeded (ENOSPC)",
            ));
        }
        Ok(())
    }

    /// Stores a file into a volume, splitting it into 4 MiB CAS chunks.
    /// Consults `SentinelEngine` before mutating canonical state ("Fork-on-Alert").
    pub async fn put_file(
        &self,
        volume_name: &str,
        file_path: &str,
        content: &[u8],
    ) -> io::Result<Inode> {
        self.put_file_with_principal(
            volume_name,
            file_path,
            content,
            &crate::sentinel::PrincipalContext::local_fuse(),
        )
        .await
    }

    /// Leader-First Deterministic File Write with Per-Principal Attribution:
    /// `SentinelEngine::inspect_write` and the bounded tarpit sleep execute on the leader
    /// *before* appending the resolved `target_volume` (`Action::Put`) to the OpenRaft log entry,
    /// ensuring state-machine `apply()` is 100% deterministic across all replicas.
    pub async fn put_file_with_principal(
        &self,
        volume_name: &str,
        file_path: &str,
        content: &[u8],
        principal: &crate::sentinel::PrincipalContext,
    ) -> io::Result<Inode> {
        let mut target_volume = volume_name.to_string();
        let mut is_quarantined = false;

        if !volume_name.ends_with("__quarantine") {
            self.ensure_previous_profile(volume_name, file_path).await;
            if let Some(ref copy_src) = principal.copy_source_inode {
                self.ensure_previous_profile(volume_name, copy_src).await;
            }
            if self.sentinel.get_volume_class(volume_name)
                == crate::sentinel::VolumeClass::BlockImage
            {
                let _ = self.ensure_baseline_worm_snapshot(volume_name).await;
            }
            match self
                .sentinel
                .inspect_write(volume_name, file_path, content, principal)
            {
                SentinelVerdict::Allow => {}
                SentinelVerdict::QuarantineFork {
                    branch_volume,
                    reason,
                    tarpit_delay_ms,
                } => {
                    tracing::warn!(
                        volume = %volume_name,
                        branch = %branch_volume,
                        path = %file_path,
                        reason = %reason,
                        "MeshFS Sentinel Fork-on-Alert: freezing canonical snapshot and routing write to quarantine branch"
                    );
                    self.ensure_baseline_worm_snapshot(volume_name).await?;
                    let max_q = self.sentinel.max_quarantine_bytes(volume_name);
                    self.ensure_quarantine_quota(
                        &branch_volume,
                        file_path,
                        content.len() as u64,
                        max_q,
                    )
                    .await?;
                    if tarpit_delay_ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            tarpit_delay_ms.min(crate::sentinel::MAX_TARPIT_DELAY_MS),
                        ))
                        .await;
                    }
                    target_volume = branch_volume;
                    is_quarantined = true;
                }
            }
        }

        if let Some(c) = self.cluster.get() {
            if content.len() > MAX_INLINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "clustered file limit is 16 MiB",
                ));
            }
            let res: Inode = serde_json::from_value(
                c.write(Action::Put {
                    volume: target_volume.clone(),
                    path: file_path.into(),
                    hex: hex::encode(content),
                    at: Utc::now().to_rfc3339(),
                })
                .await?,
            )
            .map_err(io::Error::other)?;
            if !is_quarantined && !volume_name.ends_with("__quarantine") {
                self.sentinel
                    .record_clean_write(volume_name, file_path, content);
            }
            return Ok(res);
        }

        let size = content.len() as u64;
        if !is_quarantined {
            self.ensure_volume_quota(&target_volume, file_path, size)
                .await?;
        }
        let file_digest = format!("blake3:{}", blake3_digest(content));
        let mut chunks = Vec::new();

        let mut offset = 0usize;
        while offset < content.len() {
            let end = (offset + CHUNK_SIZE).min(content.len());
            let slice = &content[offset..end];
            let chunk_id = self.chunk_store.write_chunk(slice)?;

            chunks.push(ChunkRef {
                id: chunk_id,
                size: slice.len(),
                offset: offset as u64,
            });

            offset = end;
        }

        let inode = Inode {
            revision: 0,
            path: file_path.to_string(),
            size,
            digest: file_digest,
            chunks_count: chunks.len(),
            chunks,
            updated_at: Utc::now().to_rfc3339(),
        };

        {
            let mut state = self.state.write().await;
            let max_q = if is_quarantined {
                Some(self.sentinel.max_quarantine_bytes(volume_name))
            } else {
                None
            };
            let vol = state
                .volumes
                .entry(target_volume.clone())
                .or_insert_with(|| Volume::new(&target_volume));
            if let Some(mq) = max_q {
                vol.max_bytes = Some(mq);
            }
            vol.insert_file(inode.clone());
        }

        if !is_quarantined && !volume_name.ends_with("__quarantine") {
            self.sentinel
                .record_clean_write(volume_name, file_path, content);
        }

        self.persist_state().await?;
        Ok(inode)
    }

    /// Stream bytes into bounded replicated blocks; publish the inode only after
    /// every block has committed. Interrupted uploads leave the old path intact.
    /// Consults `SentinelEngine` ("Fork-on-Alert") before publishing.
    pub async fn put_stream<R: tokio::io::AsyncRead + Unpin + Send>(
        &self,
        volume: &str,
        path: &str,
        reader: R,
    ) -> io::Result<Inode> {
        self.put_stream_with_principal(
            volume,
            path,
            reader,
            &crate::sentinel::PrincipalContext::local_fuse(),
        )
        .await
    }

    /// Leader-First Deterministic Stream Upload with Per-Principal Attribution:
    /// Evaluates `SentinelEngine::inspect_write` on the leading chunk and applies the bounded
    /// tarpit sleep on the leader *before* committing `Action::CommitFile` to the Raft log.
    pub async fn put_stream_with_principal<R: tokio::io::AsyncRead + Unpin + Send>(
        &self,
        volume: &str,
        path: &str,
        mut reader: R,
        principal: &crate::sentinel::PrincipalContext,
    ) -> io::Result<Inode> {
        use tokio::io::AsyncReadExt;
        if !volume.ends_with("__quarantine") {
            self.ensure_previous_profile(volume, path).await;
            if let Some(ref copy_src) = principal.copy_source_inode {
                self.ensure_previous_profile(volume, copy_src).await;
            }
            if self.sentinel.get_volume_class(volume) == crate::sentinel::VolumeClass::BlockImage {
                let _ = self.ensure_baseline_worm_snapshot(volume).await;
            }
        }
        let mut target_volume = volume.to_string();
        let mut is_quarantined = false;
        let mut first_chunk_sample: Option<Vec<u8>> = None;
        let max_q = self.sentinel.max_quarantine_bytes(volume);

        let mut buffer = vec![0; CHUNK_SIZE];
        let mut size = 0u64;
        let mut hash = blake3::Hasher::new();
        let mut chunks = Vec::new();
        let mut staged = std::collections::HashSet::new();
        loop {
            let mut used = 0;
            while used < buffer.len() {
                let n = reader.read(&mut buffer[used..]).await?;
                if n == 0 {
                    break;
                }
                used += n;
            }
            if used == 0 {
                break;
            }
            let bytes = &buffer[..used];
            if first_chunk_sample.is_none() {
                first_chunk_sample = Some(bytes[..bytes.len().min(65_536)].to_vec());
                if !volume.ends_with("__quarantine") {
                    if let SentinelVerdict::QuarantineFork {
                        branch_volume,
                        reason,
                        tarpit_delay_ms,
                    } = self.sentinel.inspect_write(volume, path, bytes, principal)
                    {
                        tracing::warn!(
                            volume = %volume,
                            branch = %branch_volume,
                            path = %path,
                            reason = %reason,
                            "MeshFS Sentinel Fork-on-Alert (stream): freezing canonical snapshot and routing stream to quarantine branch"
                        );
                        self.ensure_baseline_worm_snapshot(volume).await?;
                        if tarpit_delay_ms > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                tarpit_delay_ms.min(crate::sentinel::MAX_TARPIT_DELAY_MS),
                            ))
                            .await;
                        }
                        target_volume = branch_volume;
                        is_quarantined = true;
                    }
                }
            }
            hash.update(bytes);
            let digest = format!("blake3:{}", blake3_digest(bytes));
            let id = if let Some(c) = self.cluster.get() {
                if staged.contains(&digest) {
                    digest.clone()
                } else {
                    let id = serde_json::from_value::<String>(
                        c.write(Action::StageChunk {
                            hex: hex::encode(bytes),
                        })
                        .await?,
                    )
                    .map_err(io::Error::other)?;
                    if id != digest {
                        return Err(io::Error::other("committed chunk digest mismatch"));
                    }
                    staged.insert(id.clone());
                    id
                }
            } else {
                self.chunk_store.write_chunk(bytes)?
            };
            chunks.push(ChunkRef {
                id,
                size: used,
                offset: size,
            });
            size = size
                .checked_add(used as u64)
                .ok_or_else(|| io::Error::other("file size overflow"))?;
            if is_quarantined {
                self.ensure_quarantine_quota(&target_volume, path, size, max_q)
                    .await?;
            } else {
                self.ensure_volume_quota(&target_volume, path, size).await?;
            }
        }
        let inode = Inode {
            revision: 0,
            path: path.into(),
            size,
            digest: format!("blake3:{}", hash.finalize().to_hex()),
            chunks_count: chunks.len(),
            chunks,
            updated_at: Utc::now().to_rfc3339(),
        };
        if let Some(c) = self.cluster.get() {
            let committed: Inode = serde_json::from_value(
                c.write(Action::CommitFile {
                    volume: target_volume,
                    inode,
                })
                .await?,
            )
            .map_err(io::Error::other)?;
            if !is_quarantined && !volume.ends_with("__quarantine") {
                if let Some(ref sample) = first_chunk_sample {
                    self.sentinel.record_clean_write(volume, path, sample);
                }
            }
            return Ok(committed);
        }
        {
            let mut s = self.state.write().await;
            let vol = s
                .volumes
                .entry(target_volume.clone())
                .or_insert_with(|| Volume::new(&target_volume));
            if is_quarantined {
                vol.max_bytes = Some(max_q);
            }
            vol.insert_file(inode.clone());
        }
        if !is_quarantined && !volume.ends_with("__quarantine") {
            if let Some(ref sample) = first_chunk_sample {
                self.sentinel.record_clean_write(volume, path, sample);
            }
        }
        self.persist_state().await?;
        Ok(inode)
    }
    pub async fn local_inode(&self, volume: &str, path: &str) -> io::Result<Inode> {
        self.state
            .read()
            .await
            .volumes
            .get(volume)
            .and_then(|v| v.files.get(path))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))
    }
    pub async fn file_inode(&self, volume: &str, path: &str) -> io::Result<Inode> {
        if let Some(c) = self.cluster.get() {
            c.inode(volume, path).await
        } else {
            self.local_inode(volume, path).await
        }
    }
    pub async fn file_chunk(&self, id: &str) -> io::Result<Vec<u8>> {
        if let Some(c) = self.cluster.get() {
            c.chunk(id).await
        } else {
            self.chunk_store.read_chunk(id)
        }
    }
    /// Reassembles a file from its CAS chunks.
    pub async fn get_file(&self, volume_name: &str, file_path: &str) -> io::Result<Vec<u8>> {
        if let Some(c) = self.cluster.get() {
            return c.read(volume_name, file_path).await;
        }
        self.local_get_file(volume_name, file_path).await
    }

    pub(crate) async fn local_get_file(
        &self,
        volume_name: &str,
        file_path: &str,
    ) -> io::Result<Vec<u8>> {
        let state = self.state.read().await;
        let vol = state.volumes.get(volume_name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Volume '{}' not found", volume_name),
            )
        })?;

        let inode = vol.get_file(file_path).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("File '{}:{}' not found", volume_name, file_path),
            )
        })?;

        let mut buffer = Vec::with_capacity(inode.size as usize);
        for chunk_ref in &inode.chunks {
            let data = self.chunk_store.read_chunk(&chunk_ref.id)?;
            buffer.extend_from_slice(&data);
        }

        if buffer.len() as u64 != inode.size
            || !verify_cas_digest(&buffer, ChunkStore::normalize_id(&inode.digest))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file size or digest mismatch",
            ));
        }
        Ok(buffer)
    }

    /// Creates a new logical volume.
    pub async fn create_volume(&self, name: &str) -> io::Result<Volume> {
        if let Some(c) = self.cluster.get() {
            return serde_json::from_value(
                c.write(Action::CreateVolume {
                    name: name.into(),
                    at: Utc::now().to_rfc3339(),
                })
                .await?,
            )
            .map_err(io::Error::other);
        }
        let vol = {
            let mut state = self.state.write().await;
            if let Some(existing) = state.volumes.get(name) {
                return Ok(existing.clone());
            }
            let new_vol = Volume::new(name);
            state.volumes.insert(name.to_string(), new_vol.clone());
            new_vol
        };

        self.persist_state().await?;
        Ok(vol)
    }

    /// Deletes a logical volume.
    pub async fn delete_volume(&self, name: &str) -> io::Result<bool> {
        if let Some(c) = self.cluster.get() {
            return serde_json::from_value(
                c.write(Action::DeleteVolume { name: name.into() }).await?,
            )
            .map_err(io::Error::other);
        }
        let removed = {
            let mut state = self.state.write().await;
            state.volumes.remove(name).is_some()
        };

        if removed {
            self.persist_state().await?;
        }
        Ok(removed)
    }

    /// Lists all volumes.
    pub async fn list_volumes(&self) -> io::Result<HashMap<String, Volume>> {
        if let Some(c) = self.cluster.get() {
            return serde_json::from_value(c.namespace().await?["volumes"].clone())
                .map_err(io::Error::other);
        }
        Ok(self.state.read().await.volumes.clone())
    }

    /// Creates an instant O(1) Copy-on-Write Merkle snapshot.
    pub async fn create_snapshot(
        &self,
        volume_name: &str,
        custom_name: Option<&str>,
    ) -> io::Result<Snapshot> {
        if let Some(c) = self.cluster.get() {
            let id = format!(
                "snapshot-{}",
                Utc::now().timestamp_nanos_opt().unwrap_or_default()
            );
            return serde_json::from_value(
                c.write(Action::Snapshot {
                    volume: volume_name.into(),
                    name: custom_name.unwrap_or(&id).into(),
                    id: id.clone(),
                    at: Utc::now().to_rfc3339(),
                })
                .await?,
            )
            .map_err(io::Error::other);
        }
        let snap = {
            let mut state = self.state.write().await;
            let vol = state.volumes.get_mut(volume_name).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Volume '{}' not found", volume_name),
                )
            })?;

            // Ensure Merkle root is strictly fresh
            vol.recompute_merkle();
            let snapshot = Snapshot::create_from_volume(vol, custom_name);
            state.snapshots.insert(0, snapshot.clone());
            snapshot
        };

        self.persist_state().await?;
        Ok(snap)
    }

    /// Deletes a snapshot by name or ID.
    pub async fn delete_snapshot(
        &self,
        volume_name: &str,
        snapshot_name: &str,
    ) -> io::Result<bool> {
        if snapshot_name.starts_with("snap_worm_pre_alert_")
            && self.sentinel.is_quarantine_active(volume_name)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WORM pre-alert snapshot cannot be deleted while volume quarantine is active",
            ));
        }
        if let Some(c) = self.cluster.get() {
            return serde_json::from_value(
                c.write(Action::DeleteSnapshot {
                    volume: volume_name.into(),
                    name: snapshot_name.into(),
                })
                .await?,
            )
            .map_err(io::Error::other);
        }
        let removed = {
            let mut state = self.state.write().await;
            let initial_len = state.snapshots.len();
            state.snapshots.retain(|s| {
                !(s.volume == volume_name && (s.name == snapshot_name || s.id == snapshot_name))
            });
            state.snapshots.len() < initial_len
        };

        if removed {
            self.persist_state().await?;
        }
        Ok(removed)
    }

    /// Returns Sentinel anti-ransomware and Fork-on-Alert quarantine status for `volume`.
    pub async fn sentinel_status(&self, volume: &str) -> serde_json::Value {
        let mut report = self.sentinel.status(volume);
        let q_vol_name = SentinelEngine::quarantine_volume_name(volume);
        let state = self.state.read().await;
        let (canonical_files, canonical_bytes) = state
            .volumes
            .get(volume)
            .map(|v| (v.files.len(), v.total_bytes()))
            .unwrap_or((0, 0));
        let (quarantine_files, quarantine_bytes) = state
            .volumes
            .get(&q_vol_name)
            .map(|v| (v.files.len(), v.total_bytes()))
            .unwrap_or((0, 0));
        if let Some(obj) = report.as_object_mut() {
            obj.insert(
                "canonical_files_count".to_string(),
                serde_json::json!(canonical_files),
            );
            obj.insert(
                "canonical_logical_bytes".to_string(),
                serde_json::json!(canonical_bytes),
            );
            obj.insert(
                "quarantine_files_count".to_string(),
                serde_json::json!(quarantine_files),
            );
            obj.insert(
                "quarantine_logical_bytes".to_string(),
                serde_json::json!(quarantine_bytes),
            );
        }
        report
    }

    /// Deterministically generates and seeds Kerckhoffs-compliant `blake3::keyed_hash`
    /// canary bait files into `volume` under `dir`.
    pub async fn seed_canaries(&self, volume: &str, dir: &str) -> io::Result<Vec<String>> {
        let canaries = self.sentinel.generate_canaries_for_dir(volume, dir);
        let mut paths = Vec::with_capacity(canaries.len());
        let mut inodes = Vec::with_capacity(canaries.len());

        for (rel_path, payload) in &canaries {
            let chunk_id = self.chunk_store.write_chunk(payload)?;
            let inode = Inode {
                revision: 0,
                path: rel_path.clone(),
                size: payload.len() as u64,
                digest: format!("blake3:{}", blake3_digest(payload)),
                chunks_count: 1,
                chunks: vec![ChunkRef {
                    id: chunk_id,
                    size: payload.len(),
                    offset: 0,
                }],
                updated_at: Utc::now().to_rfc3339(),
            };
            paths.push(rel_path.clone());
            inodes.push(inode);
        }

        {
            let mut state = self.state.write().await;
            let vol = state
                .volumes
                .entry(volume.to_string())
                .or_insert_with(|| Volume::new(volume));
            for inode in inodes {
                vol.insert_file(inode);
            }
        }

        self.sentinel.register_canaries(volume, &canaries);
        self.persist_state().await?;
        Ok(paths)
    }

    /// Renames an inode within `volume_name` (`from_path -> to_path`) while consulting
    /// `SentinelEngine::inspect_metadata_op` and propagating Delta-Entropy lineage via
    /// `SentinelEngine::notify_rename`.
    pub async fn rename_file(
        &self,
        volume_name: &str,
        from_path: &str,
        to_path: &str,
    ) -> io::Result<Inode> {
        self.ensure_previous_profile(volume_name, from_path).await;
        if let SentinelVerdict::QuarantineFork {
            reason,
            tarpit_delay_ms,
            ..
        } = self.sentinel.inspect_metadata_op(
            volume_name,
            from_path,
            crate::sentinel::MetadataOp::Rename {
                to: to_path.to_string(),
            },
        ) {
            let _ = self.ensure_baseline_worm_snapshot(volume_name).await;
            if tarpit_delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(
                    tarpit_delay_ms.min(crate::sentinel::MAX_TARPIT_DELAY_MS),
                ))
                .await;
            }
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
        }

        let clean_from = from_path.trim_start_matches('/').to_string();
        let clean_to = to_path.trim_start_matches('/').to_string();
        let renamed_inode = {
            let mut state = self.state.write().await;
            let vol = state.volumes.get_mut(volume_name).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Volume '{}' not found", volume_name),
                )
            })?;
            let mut inode = vol
                .files
                .remove(&clean_from)
                .or_else(|| vol.files.remove(from_path))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("File '{}:{}' not found", volume_name, from_path),
                    )
                })?;
            inode.path = clean_to.clone();
            inode.updated_at = Utc::now().to_rfc3339();
            vol.insert_file(inode.clone());
            inode
        };

        self.sentinel.notify_rename(volume_name, from_path, to_path);
        self.persist_state().await?;
        Ok(renamed_inode)
    }

    /// False-Positive Recovery: merges all quarantined inodes from `<volume>__quarantine`
    /// back into canonical `<volume>` with zero data loss and clears the Sentinel alert state.
    pub async fn merge_quarantine(&self, volume: &str) -> io::Result<usize> {
        self.merge_quarantine_authorized(volume, None).await
    }

    /// Dual-Authorized & CAS-Verified False-Positive Recovery:
    /// 1. Fails closed by default if `MESHFS_QUARANTINE_APPROVAL_TOKEN` is unset or if
    ///    `approval_token` does not match in constant time (`constant_time_eq`).
    /// 2. Re-verifies cryptographic BLAKE3 chunk integrity (`read_chunk`) of every quarantined
    ///    inode before promoting it into canonical `<volume>`.
    pub async fn merge_quarantine_authorized(
        &self,
        volume: &str,
        approval_token: Option<&str>,
    ) -> io::Result<usize> {
        if !self.sentinel.verify_approval_token(approval_token) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fail-closed: valid dual-authorization approval_token required to merge quarantine branch",
            ));
        }

        let q_vol_name = SentinelEngine::quarantine_volume_name(volume);
        let candidate_inodes: Vec<Inode> = {
            let state = self.state.read().await;
            state
                .volumes
                .get(&q_vol_name)
                .map(|qv| qv.files.values().cloned().collect())
                .unwrap_or_default()
        };

        // Pre-verify cryptographic integrity of every chunk before mutating canonical state
        let mut first_chunks: HashMap<String, Vec<u8>> = HashMap::new();
        for inode in &candidate_inodes {
            for (idx, chunk_ref) in inode.chunks.iter().enumerate() {
                let bytes = self.chunk_store.read_chunk(&chunk_ref.id)?;
                if idx == 0 {
                    first_chunks.insert(inode.path.clone(), bytes);
                }
            }
        }

        let merged_inodes: Vec<Inode> = {
            let mut state = self.state.write().await;
            let q_vol = state.volumes.remove(&q_vol_name);
            let mut collected = Vec::new();
            if let Some(qv) = q_vol {
                let canonical = state
                    .volumes
                    .entry(volume.to_string())
                    .or_insert_with(|| Volume::new(volume));
                for (_, inode) in qv.files {
                    canonical.insert_file(inode.clone());
                    collected.push(inode);
                }
            }
            collected
        };

        for inode in &merged_inodes {
            if let Some(bytes) = first_chunks.get(&inode.path) {
                self.sentinel
                    .record_clean_write(volume, &inode.path, bytes);
            }
        }

        self.sentinel.clear_quarantine(volume);
        self.persist_state().await?;
        Ok(merged_inodes.len())
    }

    /// Confirmed Ransomware Response: discards the `<volume>__quarantine` CoW branch in O(1)
    /// and clears the Sentinel alert state while leaving canonical `<volume>` 100% intact.
    pub async fn discard_quarantine_authorized(
        &self,
        volume: &str,
        approval_token: Option<&str>,
    ) -> io::Result<usize> {
        if !self.sentinel.verify_approval_token(approval_token) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fail-closed: valid dual-authorization approval_token required to discard quarantine branch",
            ));
        }
        self.discard_quarantine(volume).await
    }

    pub async fn discard_quarantine(&self, volume: &str) -> io::Result<usize> {
        let q_vol_name = SentinelEngine::quarantine_volume_name(volume);
        let discarded_count = {
            let mut state = self.state.write().await;
            state
                .volumes
                .remove(&q_vol_name)
                .map(|qv| qv.files.len())
                .unwrap_or(0)
        };

        self.sentinel.clear_quarantine(volume);
        self.persist_state().await?;
        Ok(discarded_count)
    }

    /// Lists snapshots, optionally filtered by volume.
    pub async fn list_snapshots(&self, volume_filter: Option<&str>) -> io::Result<Vec<Snapshot>> {
        let snapshots: Vec<Snapshot> = if let Some(c) = self.cluster.get() {
            serde_json::from_value(c.namespace().await?["snapshots"].clone())
                .map_err(io::Error::other)?
        } else {
            self.state.read().await.snapshots.clone()
        };
        Ok(snapshots
            .into_iter()
            .filter(|s| volume_filter.is_none_or(|v| s.volume == v))
            .collect())
    }

    /// Joins an existing MeshFS cluster node and exchanges node peer records.
    pub async fn join_cluster(
        &self,
        target_address: &str,
        _token: &str,
    ) -> Result<Vec<NodeInfo>, String> {
        let c = self.cluster.get().ok_or(
            "peer discovery alone does not replicate data; configure a fixed cluster explicitly",
        )?;
        let target = target_address.trim_end_matches('/');
        if !c
            .config
            .peers
            .values()
            .any(|p| p.trim_end_matches('/') == target)
        {
            return Err("target is not in the configured membership".into());
        }
        c.namespace().await.map_err(|e| e.to_string())?;
        Ok(c.nodes().await)
    }

    /// Applies an IAM user, group, or ACL mutation through OpenRaft (if clustered) or locally.
    pub async fn apply_iam_mutation(
        &self,
        mutation: crate::iam::IamMutation,
    ) -> io::Result<crate::iam::IamStoreState> {
        let now = Utc::now().to_rfc3339();
        if let Some(c) = self.cluster.get() {
            let val = c
                .write(Action::IamMutate {
                    mutation,
                    at: now,
                })
                .await?;
            if let Some(iam_val) = val.get("iam") {
                return serde_json::from_value(iam_val.clone()).map_err(io::Error::other);
            }
            return Ok(self.iam.snapshot_state());
        }
        self.iam.mutate(mutation, &now)
    }

    /// Deletes a file from a volume (quorum-linearized when clustered), optionally guarded by `expected_digest`.
    pub async fn delete_file(&self, volume: &str, path: &str) -> io::Result<bool> {
        self.delete_file_cas(volume, path, None).await
    }

    pub async fn delete_file_cas(
        &self,
        volume: &str,
        path: &str,
        expected_digest: Option<&str>,
    ) -> io::Result<bool> {
        if let Some(c) = self.cluster.get() {
            let val = c
                .write(Action::DeleteFile {
                    volume: volume.to_string(),
                    path: path.to_string(),
                    expected_digest: expected_digest.map(|s| s.to_string()),
                })
                .await?;
            if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, err));
            }
            return Ok(val.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false));
        }
        let mut removed = false;
        {
            let mut st = self.state.write().await;
            if let Some(v) = st.volumes.get_mut(volume) {
                let clean = path.trim_start_matches('/');
                let slashed = format!("/{}", clean);
                if let Some(exp) = expected_digest {
                    let cur_dig = v
                        .get_file(path)
                        .or_else(|| v.get_file(clean))
                        .or_else(|| v.get_file(&slashed))
                        .map(|f| f.digest.as_str())
                        .unwrap_or("");
                    if cur_dig != exp {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "conflict_expected_digest_mismatch",
                        ));
                    }
                }
                if v.remove_file(path).is_some()
                    || v.remove_file(clean).is_some()
                    || v.remove_file(&slashed).is_some()
                {
                    removed = true;
                }
            }
        }
        if removed {
            self.persist_state().await?;
        }
        Ok(removed)
    }

    /// Commits a delta-uploaded file manifest after verifying every referenced `4 MiB` chunk exists in CAS.
    pub async fn commit_delta_file(
        &self,
        volume: &str,
        path: &str,
        size: u64,
        digest: &str,
        chunks: Vec<ChunkRef>,
        expected_digest: Option<&str>,
    ) -> io::Result<Inode> {
        let mut total = 0u64;
        for c in &chunks {
            if !self.chunk_store.chunk_path(&c.id).exists() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("missing CAS chunk '{}'", c.id),
                ));
            }
            total = total.saturating_add(c.size as u64);
        }
        if total != size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("chunk sizes sum to {}, expected {}", total, size),
            ));
        }
        let chunks: Vec<ChunkRef> = chunks
            .into_iter()
            .map(|mut c| {
                let clean = crate::chunk::ChunkStore::normalize_id(&c.id).to_string();
                c.id = format!("blake3:{}", clean);
                c
            })
            .collect();
        let clean_path = path.trim_start_matches('/').to_string();
        let inode = Inode {
            revision: 0,
            path: clean_path,
            size,
            digest: digest.to_string(),
            chunks_count: chunks.len(),
            chunks,
            updated_at: Utc::now().to_rfc3339(),
        };
        if let Some(c) = self.cluster.get() {
            let val = c
                .write(Action::CommitDeltaFile {
                    volume: volume.to_string(),
                    inode: inode.clone(),
                    expected_digest: expected_digest.map(|s| s.to_string()),
                })
                .await?;
            if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, err));
            }
            return Ok(inode);
        }
        {
            let mut st = self.state.write().await;
            // Re-verify chunk existence INSIDE `state.write()` lock (which excludes GC's `state.read()`
            // unlink block) so an unreferenced old chunk cannot be GC-unlinked right before publication!
            for c in &inode.chunks {
                if !self.chunk_store.chunk_path(&c.id).exists() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("missing CAS chunk '{}' under commit lock", c.id),
                    ));
                }
            }
            let vol = st
                .volumes
                .entry(volume.to_string())
                .or_insert_with(|| Volume::new(volume));
            if let Some(exp) = expected_digest {
                let clean = inode.path.trim_start_matches('/');
                let slashed = format!("/{}", clean);
                let cur_dig = vol
                    .get_file(&inode.path)
                    .or_else(|| vol.get_file(clean))
                    .or_else(|| vol.get_file(&slashed))
                    .map(|f| f.digest.as_str())
                    .unwrap_or("");
                if cur_dig != exp {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "conflict_expected_digest_mismatch",
                    ));
                }
            }
            if let Some(max_b) = vol.max_bytes.filter(|&m| m > 0) {
                let existing = vol.get_file(&inode.path).map(|f| f.size).unwrap_or(0);
                if vol.total_bytes().saturating_sub(existing).saturating_add(size) > max_b {
                    return Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        "volume quota exceeded",
                    ));
                }
            }
            vol.insert_file(inode.clone());
        }
        self.persist_state().await?;
        Ok(inode)
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    #[tokio::test]
    async fn large_stream_and_interrupted_replacement() {
        let dir = std::env::temp_dir().join(format!("meshfs-stream-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let engine = MeshFSEngine::new(&dir, "test", 0).await.unwrap();
        let length = 20 * 1024 * 1024 + 31;
        let inode = engine
            .put_stream("default", "disk.raw", tokio::io::repeat(0x5a).take(length))
            .await
            .unwrap();
        assert_eq!(inode.size, length);
        assert_eq!(inode.chunks.len(), 6);
        let partial = futures_util::stream::iter(vec![
            Ok(bytes::Bytes::from(vec![7u8; CHUNK_SIZE])),
            Err(std::io::Error::other("source disconnected")),
        ]);
        assert!(engine
            .put_stream(
                "default",
                "disk.raw",
                tokio_util::io::StreamReader::new(partial)
            )
            .await
            .is_err());
        assert_eq!(
            engine.local_inode("default", "disk.raw").await.unwrap(),
            inode
        );
        let restored = engine.local_get_file("default", "disk.raw").await.unwrap();
        assert_eq!(restored.len(), length as usize);
        assert!(restored.iter().all(|b| *b == 0x5a));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
