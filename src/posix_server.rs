//! Hierarchical binary POSIX API backend for MeshFS (Solo-mode native remote FUSE).
//!
//! Provides fast, zero-hex binary streaming endpoints (`/api/v1/meshfs/posix/*`)
//! enabling a native Linux FUSE client (`RemotePosixFs`, `meshfs mount-posix`)
//! with full directory trees, random reads/writes (`seek`), atomic renames,
//! `truncate`, and `fsync` commit into 4 MiB BLAKE3 CAS chunks.
//!
//! Note: mutations currently commit directly to the local Solo engine state;
//! OpenRaft cluster replication is intentionally deferred to a future milestone.
//!
//! Write staging lives strictly on the **server** (`<data_dir>/posix-staging/`)
//! so thin clients never spill temporary files onto local SSD storage.
//! On `fsync`, modified files are sealed into immutable 4 MiB BLAKE3 CAS chunks
//! and committed into the MeshFS volume Merkle tree, preserving deduplication
//! and instant Copy-on-Write snapshots.

use crate::chunk::{blake3_digest, ChunkRef, CHUNK_SIZE};
use crate::engine::MeshFSEngine;
use crate::merkle::Inode;
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
static FILE_LOCKS: OnceLock<Mutex<HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn next_temp_suffix() -> String {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("tmp.{}.{}", std::process::id(), seq)
}

fn file_lock(volume: &str, rel_path: &str) -> Arc<tokio::sync::Mutex<()>> {
    let table = FILE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = table.lock().unwrap();
    if guard.len() > 4096 {
        guard.retain(|_, v| Arc::strong_count(v) > 1);
    }
    Arc::clone(
        guard
            .entry((volume.to_string(), rel_path.to_string()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

fn io_err_response(e: io::Error) -> Response {
    let is_enospc = e.raw_os_error() == Some(libc::ENOSPC);
    let code = if is_enospc {
        StatusCode::INSUFFICIENT_STORAGE
    } else if e.kind() == io::ErrorKind::NotFound {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (code, Json(json!({"error": e.to_string()}))).into_response()
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PosixDirStore {
    /// volume -> sorted set of normalized relative directory paths (no leading/trailing slash)
    dirs: BTreeMap<String, BTreeSet<String>>,
}

struct PosixMetaState {
    dirs_file: PathBuf,
    store: PosixDirStore,
}

static POSIX_STATE: OnceLock<Mutex<PosixMetaState>> = OnceLock::new();

fn posix_state(engine: &MeshFSEngine) -> &'static Mutex<PosixMetaState> {
    POSIX_STATE.get_or_init(|| {
        let dirs_file = engine.meta_dir.join("posix-dirs.json");
        let store = if dirs_file.exists() {
            fs::read_to_string(&dirs_file)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            PosixDirStore::default()
        };
        Mutex::new(PosixMetaState { dirs_file, store })
    })
}

fn ensure_solo_mode(engine: &MeshFSEngine) -> Result<(), (StatusCode, &'static str)> {
    if engine.cluster.get().is_some() {
        return Err((
            StatusCode::CONFLICT,
            "RemotePosixFs POSIX mutations are Solo-mode only; OpenRaft cluster mode is not yet supported for /api/v1/meshfs/posix/*",
        ));
    }
    Ok(())
}

static VOLUME_LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

/// Direct-to-CAS sequential streaming state (bypasses staging double-write/re-read/double-hash).
struct PendingCasStream {
    next_offset: u64,
    chunks: Vec<ChunkRef>,
    file_hasher: blake3::Hasher,
    dirty_dirs: std::collections::HashSet<PathBuf>,
}

static CAS_STREAMS: OnceLock<Mutex<HashMap<(String, String), PendingCasStream>>> = OnceLock::new();

fn cas_streams() -> &'static Mutex<HashMap<(String, String), PendingCasStream>> {
    CAS_STREAMS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn volume_lock(volume: &str) -> Arc<tokio::sync::Mutex<()>> {
    let table = VOLUME_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = table.lock().unwrap();
    Arc::clone(
        guard
            .entry(volume.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

fn persist_dirs(st: &PosixMetaState) -> io::Result<()> {
    let tmp = st
        .dirs_file
        .with_extension(format!("json.{}", next_temp_suffix()));
    let bytes = serde_json::to_vec_pretty(&st.store).map_err(io::Error::other)?;
    let mut f = File::create(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, &st.dirs_file)?;
    if let Some(parent) = st.dirs_file.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Maximum single POSIX file size (256 GiB) to prevent sparse-file OOM/CPU bombs.
const MAX_POSIX_FILE_SIZE: u64 = 256 * 1024 * 1024 * 1024;

/// Normalize a POSIX path relative to a volume root. Rejects `..` traversal, `\`, and NUL bytes.
pub fn normalize_posix_path(raw: &str) -> Result<String, &'static str> {
    if raw.contains('\0') {
        return Err("path contains NUL byte");
    }
    if raw.contains('\\') {
        return Err("backslash prohibited in POSIX path");
    }
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return Err("parent directory traversal forbidden"),
            Component::Prefix(_) => return Err("invalid path prefix"),
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or("path must be valid UTF-8")?;
                if !s.is_empty() {
                    parts.push(s);
                }
            }
        }
    }
    Ok(parts.join("/"))
}

fn validate_volume_name(volume: &str) -> Result<(), &'static str> {
    if volume.is_empty()
        || volume.contains('\0')
        || volume.contains('/')
        || volume.contains('\\')
        || volume == "."
        || volume == ".."
    {
        return Err("invalid volume name");
    }
    Ok(())
}

fn staging_dir(engine: &MeshFSEngine, volume: &str) -> PathBuf {
    engine.data_dir.join("posix-staging").join(volume)
}

fn staging_file_path(engine: &MeshFSEngine, volume: &str, rel_path: &str) -> PathBuf {
    let key = blake3_digest(rel_path.as_bytes());
    let prefix = &key[..2];
    staging_dir(engine, volume).join(prefix).join(key)
}

fn staging_meta_path(engine: &MeshFSEngine, volume: &str, rel_path: &str) -> PathBuf {
    let mut p = staging_file_path(engine, volume, rel_path);
    p.set_extension("path");
    p
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn mtime_secs_from_rfc3339(s: &str) -> u64 {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.timestamp().max(0) as u64)
        .unwrap_or(0)
}

fn file_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Fail-closed Bearer / MeshIAM check when `MESHFS_ADMIN_TOKEN` is configured.
fn require_posix_auth(
    engine: &MeshFSEngine,
    headers: &HeaderMap,
) -> Result<String, (StatusCode, &'static str)> {
    let token_required = std::env::var("MESHFS_ADMIN_TOKEN")
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
        || !engine.iam.state.read().unwrap().users.is_empty();

    let caller = crate::server::resolve_iam_caller_pub(engine, headers)?;
    match caller {
        Some(pid) => Ok(pid),
        None if token_required => Err((
            StatusCode::UNAUTHORIZED,
            "missing Authorization Bearer token",
        )),
        None => Ok("anonymous".to_string()),
    }
}

fn ensure_parent_dirs(engine: &MeshFSEngine, volume: &str, rel_path: &str) -> io::Result<()> {
    let mut parents = Vec::new();
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        parents.push(parent.to_string());
        cur = parent;
    }
    if parents.is_empty() {
        return Ok(());
    }
    let st_mtx = posix_state(engine);
    let mut st = st_mtx.lock().unwrap();
    let set = st.store.dirs.entry(volume.to_string()).or_default();
    let mut changed = false;
    for p in parents {
        if set.insert(p) {
            changed = true;
        }
    }
    if changed {
        persist_dirs(&st)?;
    }
    Ok(())
}

/// Materialize an existing CAS-backed file into the server staging file for fast in-place pwrite/truncate.
/// Runs inside a detached task that owns `flock.lock_owned()` so client disconnect/timeout cannot
/// release the lock while an older copy is still running (closing Opus 5.6 P0-2).
async fn materialize_to_staging_locked(
    engine: &MeshFSEngine,
    volume: &str,
    rel_path: &str,
) -> io::Result<PathBuf> {
    let spath = staging_file_path(engine, volume, rel_path);
    if spath.exists() {
        return Ok(spath);
    }
    let existing_chunks: Option<Vec<ChunkRef>> = {
        let state = engine.state.read().await;
        if !state.volumes.contains_key(volume) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "volume not found"));
        }
        state
            .volumes
            .get(volume)
            .and_then(|v| v.files.get(rel_path))
            .map(|i| i.chunks.clone())
    };
    let chunk_store = engine.chunk_store.clone();
    let mpath = staging_meta_path(engine, volume, rel_path);
    let rel_owned = rel_path.to_string();
    let spath_out = spath.clone();
    tokio::task::spawn_blocking(move || -> io::Result<PathBuf> {
        if let Some(parent) = spath.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = spath.with_extension(next_temp_suffix());
        let mut out = File::create(&tmp)?;
        if let Some(chunks) = existing_chunks {
            for c in chunks {
                let data = chunk_store.read_chunk(&c.id)?;
                out.write_all(&data)?;
            }
        }
        out.sync_all()?;
        drop(out);
        let mtmp = mpath.with_extension(next_temp_suffix());
        fs::write(&mtmp, rel_owned.as_bytes())?;
        fs::rename(&mtmp, &mpath)?;
        fs::rename(&tmp, &spath)?;
        Ok(spath)
    })
    .await
    .map_err(io::Error::other)??;
    Ok(spath_out)
}

/// Detached lock-owning materialize helper for client-facing handlers so disconnect cannot drop the lock mid-copy.
async fn materialize_with_owned_lock(
    engine: MeshFSEngine,
    volume: String,
    rel_path: String,
    guard: tokio::sync::OwnedMutexGuard<()>,
) -> io::Result<(PathBuf, tokio::sync::OwnedMutexGuard<()>)> {
    let task = tokio::spawn(async move {
        let res = materialize_to_staging_locked(&engine, &volume, &rel_path).await;
        res.map(|p| (p, guard))
    });
    task.await.map_err(io::Error::other)?
}

/// Commit a direct-to-CAS `PendingCasStream` without re-reading or re-hashing chunks.
async fn commit_cas_stream_locked(
    engine: &MeshFSEngine,
    volume: &str,
    rel_path: &str,
    stream: PendingCasStream,
) -> io::Result<Inode> {
    let dirty_dirs = stream.dirty_dirs;
    tokio::task::spawn_blocking(move || crate::chunk::ChunkStore::sync_shard_dirs(dirty_dirs))
        .await
        .map_err(io::Error::other)??;
    let digest = format!("blake3:{}", stream.file_hasher.finalize().to_hex());
    let inode = Inode {
        revision: 0,
        path: rel_path.to_string(),
        size: stream.next_offset,
        digest,
        chunks_count: stream.chunks.len(),
        chunks: stream.chunks,
        updated_at: now_rfc3339(),
    };
    ensure_parent_dirs(engine, volume, rel_path)?;
    {
        let mut state = engine.state.write().await;
        let Some(vol) = state.volumes.get_mut(volume) else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "volume not found"));
        };
        vol.insert_file(inode.clone());
    }
    engine.persist_state().await?;
    Ok(inode)
}

/// Commit a server-side staging file into immutable 4 MiB BLAKE3 CAS chunks and update the volume manifest.
/// Caller MUST hold `file_lock(volume, rel_path)`!
async fn commit_staging_to_cas_locked(
    engine: &MeshFSEngine,
    volume: &str,
    rel_path: &str,
) -> io::Result<Inode> {
    let spath = staging_file_path(engine, volume, rel_path);
    if !spath.exists() {
        let state = engine.state.read().await;
        return state
            .volumes
            .get(volume)
            .and_then(|v| v.files.get(rel_path).cloned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"));
    }

    let chunk_store = engine.chunk_store.clone();
    let spath_clone = spath.clone();
    let (chunks, offset, digest) = tokio::task::spawn_blocking(move || -> io::Result<(Vec<ChunkRef>, u64, String)> {
        let mut file = File::open(&spath_clone)?;
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut chunks = Vec::new();
        let mut dirty_dirs = std::collections::HashSet::new();
        let mut hasher = blake3::Hasher::new();
        let mut offset = 0u64;

        loop {
            let mut filled = 0usize;
            while filled < CHUNK_SIZE {
                let n = file.read(&mut buf[filled..])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let slice = &buf[..filled];
            hasher.update(slice);
            let (id, dirty_dir) = chunk_store.write_chunk_deferred_dir_sync(slice)?;
            if let Some(d) = dirty_dir {
                dirty_dirs.insert(d);
            }
            chunks.push(ChunkRef {
                id,
                size: filled,
                offset,
            });
            offset += filled as u64;
        }
        crate::chunk::ChunkStore::sync_shard_dirs(dirty_dirs)?;
        let digest = format!("blake3:{}", hasher.finalize().to_hex());
        Ok((chunks, offset, digest))
    })
    .await
    .map_err(io::Error::other)??;
    let inode = Inode {
        revision: 0,
        path: rel_path.to_string(),
        size: offset,
        digest,
        chunks_count: chunks.len(),
        chunks,
        updated_at: now_rfc3339(),
    };

    ensure_parent_dirs(engine, volume, rel_path)?;
    {
        let mut state = engine.state.write().await;
        let Some(vol) = state.volumes.get_mut(volume) else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "volume not found"));
        };
        vol.insert_file(inode.clone());
    }
    engine.persist_state().await?;

    // Remove staging file only after CAS chunks and volume manifest are durably persisted.
    let _ = fs::remove_file(&spath);
    let _ = fs::remove_file(staging_meta_path(engine, volume, rel_path));
    Ok(inode)
}

fn dir_exists_locked(
    dirs: &BTreeSet<String>,
    vol_files: Option<&std::collections::HashMap<String, Inode>>,
    rel_dir: &str,
) -> bool {
    if rel_dir.is_empty() {
        return true;
    }
    if dirs.contains(rel_dir) {
        return true;
    }
    let prefix = format!("{rel_dir}/");
    if dirs.iter().any(|d| d.starts_with(&prefix)) {
        return true;
    }
    if let Some(files) = vol_files {
        if files.keys().any(|k| k.starts_with(&prefix)) {
            return true;
        }
    }
    false
}

/// Helper to read arbitrary byte range from CAS chunks without buffering the entire file.
/// Uses binary search, single-chunk zero-copy fast path, and kernel `posix_fadvise` read-ahead.
fn read_cas_range(engine: &MeshFSEngine, inode: &Inode, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    if offset >= inode.size || length == 0 || inode.chunks.is_empty() {
        return Ok(Vec::new());
    }
    let end = offset.saturating_add(length as u64).min(inode.size);
    let total = (end - offset) as usize;
    let start_idx = inode
        .chunks
        .partition_point(|c| c.offset + c.size as u64 <= offset);

    // Hint the OS page cache to prefetch the next chunk asynchronously during sequential reads.
    #[cfg(unix)]
    if let Some(next_chunk) = inode.chunks.get(start_idx + 1) {
        let clean = crate::chunk::ChunkStore::normalize_id(&next_chunk.id);
        if crate::chunk::ChunkStore::is_valid_hex_id(clean) {
            let p = engine.chunk_store.chunk_path(clean);
            if let Ok(nf) = File::open(&p) {
                use std::os::unix::io::AsRawFd;
                unsafe {
                    libc::posix_fadvise(nf.as_raw_fd(), 0, 0, libc::POSIX_FADV_WILLNEED);
                }
            }
        }
    }

    // Zero-copy fast path when the requested range matches an entire single chunk (100% of sequential 4 MiB reads).
    if let Some(c) = inode.chunks.get(start_idx) {
        if c.offset == offset && c.size == total {
            return engine.chunk_store.read_chunk(&c.id);
        }
    }

    let mut out = Vec::with_capacity(total);
    for chunk in &inode.chunks[start_idx..] {
        let c_start = chunk.offset;
        if c_start >= end {
            break;
        }
        let c_end = c_start + chunk.size as u64;
        let data = engine.chunk_store.read_chunk(&chunk.id)?;
        let take_start = offset.saturating_sub(c_start) as usize;
        let take_end = end.min(c_end).saturating_sub(c_start) as usize;
        out.extend_from_slice(&data[take_start..take_end]);
    }
    Ok(out)
}

/// List all dirty staged relative paths for a volume (for readdir/stat visibility before fsync).
fn list_staged_paths(engine: &MeshFSEngine, volume: &str) -> BTreeMap<String, (u64, u64)> {
    let mut map = BTreeMap::new();
    let root = staging_dir(engine, volume);
    if let Ok(subs) = fs::read_dir(root) {
        for sub in subs.flatten() {
            if let Ok(files) = fs::read_dir(sub.path()) {
                for f in files.flatten() {
                    let p = f.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("path") {
                        if let Ok(rel) = fs::read_to_string(&p) {
                            let data_path = p.with_extension("");
                            if let Ok(meta) = fs::metadata(&data_path) {
                                map.insert(rel, (meta.len(), file_mtime_secs(&meta)));
                            }
                        }
                    }
                }
            }
        }
    }
    map
}

// =============================================================================
// HTTP Request / Query Types & Handlers
// =============================================================================

#[derive(Deserialize)]
pub struct PosixPathQuery {
    pub volume: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub linearizable: bool,
}

#[derive(Deserialize)]
pub struct PosixReadQuery {
    pub volume: String,
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_read_len")]
    pub length: usize,
    #[serde(default)]
    pub expected_digest: Option<String>,
}
fn default_read_len() -> usize {
    4 * 1024 * 1024
}

#[derive(Deserialize)]
pub struct PosixWriteQuery {
    pub volume: String,
    pub path: String,
    #[serde(default)]
    pub offset: u64,
}

#[derive(Deserialize)]
pub struct PosixPathBody {
    pub volume: String,
    pub path: String,
}

#[derive(Deserialize)]
pub struct PosixTruncateBody {
    pub volume: String,
    pub path: String,
    pub size: u64,
}

#[derive(Deserialize)]
pub struct PosixRenameBody {
    pub volume: String,
    pub from: String,
    pub to: String,
}

#[derive(Serialize)]
pub struct PosixDirEntry {
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
    pub mtime: u64,
}

pub async fn posix_stat_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(q): Query<PosixPathQuery>,
) -> Response {
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&q.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&q.path) {
        Ok(p) => p,
        Err(msg) => return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&q.volume, &rel, &caller, crate::iam::AccessOp::Read)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }

    if rel.is_empty() {
        let state = engine.state.read().await;
        if !state.volumes.contains_key(&q.volume) {
            return (StatusCode::NOT_FOUND, Json(json!({"error": "volume not found"}))).into_response();
        }
        return Json(json!({"exists": true, "kind": "dir", "size": 0, "mtime": 0})).into_response();
    }

    if q.linearizable {
        if let Some(cluster) = engine.cluster.get() {
            match tokio::time::timeout(
                std::time::Duration::from_secs(3),
                cluster.raft.ensure_linearizable(),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"error": "linearizable_stat_unavailable", "detail": e.to_string()})),
                    )
                        .into_response();
                }
                Err(_) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"error": "linearizable_stat_timeout"})),
                    )
                        .into_response();
                }
            }
        }
    }

    // Active staging file takes precedence over committed CAS inode (unless caller requested linearizable Raft state).
    let spath = staging_file_path(&engine, &q.volume, &rel);
    if !q.linearizable {
        if let Ok(meta) = fs::metadata(&spath) {
            return Json(json!({
                "exists": true,
                "kind": "file",
                "size": meta.len(),
                "mtime": file_mtime_secs(&meta),
                "staged": true
            }))
            .into_response();
        }
    }

    let state = engine.state.read().await;
    let Some(vol) = state.volumes.get(&q.volume) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "volume not found"}))).into_response();
    };
    if let Some(inode) = vol.files.get(&rel) {
        return Json(json!({
            "exists": true,
            "kind": "file",
            "size": inode.size,
            "mtime": mtime_secs_from_rfc3339(&inode.updated_at),
            "digest": inode.digest
        }))
        .into_response();
    }

    let is_dir = {
        let st = posix_state(&engine).lock().unwrap();
        let empty = BTreeSet::new();
        let dirs = st.store.dirs.get(&q.volume).unwrap_or(&empty);
        dir_exists_locked(dirs, Some(&vol.files), &rel)
    };
    if is_dir {
        return Json(json!({"exists": true, "kind": "dir", "size": 0, "mtime": 0})).into_response();
    }
    let prefix = format!("{rel}/");
    let staged_child = list_staged_paths(&engine, &q.volume)
        .keys()
        .any(|k| k.starts_with(&prefix));
    if staged_child {
        return Json(json!({"exists": true, "kind": "dir", "size": 0, "mtime": 0})).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

pub async fn posix_readdir_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(q): Query<PosixPathQuery>,
) -> Response {
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&q.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&q.path) {
        Ok(p) => p,
        Err(msg) => return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&q.volume, &rel, &caller, crate::iam::AccessOp::Read)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }

    let mut entries: BTreeMap<String, PosixDirEntry> = BTreeMap::new();
    let prefix = if rel.is_empty() {
        String::new()
    } else {
        format!("{rel}/")
    };

    let state = engine.state.read().await;
    let Some(vol) = state.volumes.get(&q.volume) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "volume not found"}))).into_response();
    };

    // 1. Committed CAS files
    for (k, inode) in &vol.files {
        if let Some(rest) = k.strip_prefix(&prefix) {
            if let Some((dir_name, _)) = rest.split_once('/') {
                entries.entry(dir_name.to_string()).or_insert(PosixDirEntry {
                    name: dir_name.to_string(),
                    kind: "dir",
                    size: 0,
                    mtime: 0,
                });
            } else if !rest.is_empty() {
                entries.insert(
                    rest.to_string(),
                    PosixDirEntry {
                        name: rest.to_string(),
                        kind: "file",
                        size: inode.size,
                        mtime: mtime_secs_from_rfc3339(&inode.updated_at),
                    },
                );
            }
        }
    }
    drop(state);

    // 2. Explicit directories (including empty dirs)
    {
        let st = posix_state(&engine).lock().unwrap();
        if let Some(dirs) = st.store.dirs.get(&q.volume) {
            for d in dirs {
                if let Some(rest) = d.strip_prefix(&prefix) {
                    let first = rest.split('/').next().unwrap_or("");
                    if !first.is_empty() {
                        entries.entry(first.to_string()).or_insert(PosixDirEntry {
                            name: first.to_string(),
                            kind: "dir",
                            size: 0,
                            mtime: 0,
                        });
                    }
                }
            }
        }
    }

    // 3. Active server-side staged files override committed size/mtime
    for (k, (size, mtime)) in list_staged_paths(&engine, &q.volume) {
        if let Some(rest) = k.strip_prefix(&prefix) {
            if let Some((dir_name, _)) = rest.split_once('/') {
                entries.entry(dir_name.to_string()).or_insert(PosixDirEntry {
                    name: dir_name.to_string(),
                    kind: "dir",
                    size: 0,
                    mtime: 0,
                });
            } else if !rest.is_empty() {
                entries.insert(
                    rest.to_string(),
                    PosixDirEntry {
                        name: rest.to_string(),
                        kind: "file",
                        size,
                        mtime,
                    },
                );
            }
        }
    }

    // Access-Based Enumeration (ABE) + hide internal `.meshfs-dir` offline marker files.
    let list: Vec<PosixDirEntry> = entries
        .into_values()
        .filter(|e| {
            if e.name == crate::offline::DIR_MARKER_FILENAME {
                return false;
            }
            let child_rel = if rel.is_empty() {
                e.name.clone()
            } else {
                format!("{rel}/{}", e.name)
            };
            engine
                .iam
                .evaluate_access(&q.volume, &child_rel, &caller, crate::iam::AccessOp::Read)
                .allowed
        })
        .collect();
    Json(json!({"entries": list})).into_response()
}

pub async fn posix_mkdir_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(body): Json<PosixPathBody>,
) -> Response {
    if let Err((code, msg)) = ensure_solo_mode(&engine) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&body.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&body.path) {
        Ok(p) if !p.is_empty() => p,
        Ok(_) => return (StatusCode::OK, Json(json!({"ok": true}))).into_response(),
        Err(msg) => return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&body.volume, &rel, &caller, crate::iam::AccessOp::CreateNew)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    {
        let state = engine.state.read().await;
        if !state.volumes.contains_key(&body.volume) {
            return (StatusCode::NOT_FOUND, Json(json!({"error": "volume not found"}))).into_response();
        }
    }
    if let Err(e) = ensure_parent_dirs(&engine, &body.volume, &rel) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response();
    }
    let res = {
        let st_mtx = posix_state(&engine);
        let mut st = st_mtx.lock().unwrap();
        st.store
            .dirs
            .entry(body.volume)
            .or_default()
            .insert(rel);
        persist_dirs(&st)
    };
    match res {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn posix_rmdir_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(body): Json<PosixPathBody>,
) -> Response {
    if let Err((code, msg)) = ensure_solo_mode(&engine) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&body.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&body.path) {
        Ok(p) if !p.is_empty() => p,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid directory path"}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&body.volume, &rel, &caller, crate::iam::AccessOp::Delete)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let prefix = format!("{rel}/");
    {
        let state = engine.state.read().await;
        if let Some(vol) = state.volumes.get(&body.volume) {
            if vol.files.keys().any(|k| k.starts_with(&prefix)) {
                return (StatusCode::CONFLICT, Json(json!({"error": "directory not empty"}))).into_response();
            }
        }
    }
    if list_staged_paths(&engine, &body.volume)
        .keys()
        .any(|k| k.starts_with(&prefix))
    {
        return (StatusCode::CONFLICT, Json(json!({"error": "directory not empty"}))).into_response();
    }
    let res = {
        let st_mtx = posix_state(&engine);
        let mut st = st_mtx.lock().unwrap();
        let Some(dirs) = st.store.dirs.get_mut(&body.volume) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if dirs.iter().any(|d| d.starts_with(&prefix)) {
            return (StatusCode::CONFLICT, Json(json!({"error": "directory not empty"}))).into_response();
        }
        if !dirs.remove(&rel) {
            return StatusCode::NOT_FOUND.into_response();
        }
        persist_dirs(&st)
    };
    match res {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn posix_read_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(q): Query<PosixReadQuery>,
) -> Response {
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&q.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&q.path) {
        Ok(p) if !p.is_empty() => p,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid file path"}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&q.volume, &rel, &caller, crate::iam::AccessOp::Read)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let capped_len = q.length.min(16 * 1024 * 1024);

    // Fast-path: read directly from active server-side staging file if present.
    // Skip when caller requests a digest-pinned committed read so staging never masks a version mismatch.
    // Loop until `to_read` or EOF (never treat a short read as EOF), and fall back to CAS on NotFound TOCTOU.
    let expected_digest = q
        .expected_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let spath = staging_file_path(&engine, &q.volume, &rel);
    if expected_digest.is_none() && spath.exists() {
        let res = tokio::task::spawn_blocking(move || -> io::Result<Option<Vec<u8>>> {
            let mut f = match File::open(&spath) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            let size = f.metadata()?.len();
            if q.offset >= size || capped_len == 0 {
                return Ok(Some(Vec::new()));
            }
            f.seek(SeekFrom::Start(q.offset))?;
            let to_read = (size - q.offset).min(capped_len as u64) as usize;
            let mut buf = vec![0u8; to_read];
            let mut total = 0usize;
            while total < to_read {
                let n = f.read(&mut buf[total..])?;
                if n == 0 {
                    break;
                }
                total += n;
            }
            buf.truncate(total);
            Ok(Some(buf))
        })
        .await;
        match res {
            Ok(Ok(Some(bytes))) => {
                return (
                    [(header::CONTENT_TYPE, "application/octet-stream")],
                    bytes,
                )
                    .into_response();
            }
            Ok(Ok(None)) => { /* fall through to CAS */ }
            Ok(Err(e)) => return io_err_response(e),
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }

    // Standard path: stream requested byte range straight from 4 MiB BLAKE3 CAS chunks.
    let inode_opt = {
        let state = engine.state.read().await;
        state
            .volumes
            .get(&q.volume)
            .and_then(|v| v.files.get(&rel).cloned())
    };
    let Some(inode) = inode_opt else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(exp) = expected_digest {
        if inode.digest != exp {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "expected_digest_mismatch",
                    "expected": exp,
                    "actual": inode.digest,
                })),
            )
                .into_response();
        }
    }
    let eng = engine.clone();
    let res = tokio::task::spawn_blocking(move || read_cas_range(&eng, &inode, q.offset, capped_len))
        .await;
    match res {
        Ok(Ok(bytes)) => (
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn posix_write_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(q): Query<PosixWriteQuery>,
    body: Bytes,
) -> Response {
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&q.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&q.path) {
        Ok(p) if !p.is_empty() => p,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid file path"}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&q.volume, &rel, &caller, crate::iam::AccessOp::Overwrite)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err((code, msg)) = ensure_solo_mode(&engine) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    {
        let state = engine.state.read().await;
        if !state.volumes.contains_key(&q.volume) {
            return (StatusCode::NOT_FOUND, Json(json!({"error": "volume not found"}))).into_response();
        }
    }
    if let Err(e) = ensure_parent_dirs(&engine, &q.volume, &rel) {
        return io_err_response(e);
    }
    let written = body.len();
    let offset = q.offset;
    if offset.saturating_add(written as u64) > MAX_POSIX_FILE_SIZE {
        return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "write exceeds maximum file size"}))).into_response();
    }
    let flock = file_lock(&q.volume, &rel);
    let guard = flock.lock_owned().await;

    // Fast path: direct-to-CAS streaming for sequential 4 MiB chunks (or final tail).
    // Bypasses posix-staging double-write, re-read, and double-hash completely!
    let spath_check = staging_file_path(&engine, &q.volume, &rel);
    let spath_empty_or_absent = match fs::metadata(&spath_check) {
        Ok(m) => m.len() == 0,
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    };
    let stream_key = (q.volume.clone(), rel.clone());
    let has_stream = cas_streams().lock().unwrap().contains_key(&stream_key);
    let direct_cas_enabled = std::env::var("MESHFS_POSIX_DIRECT_CAS")
        .ok()
        .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let can_start_stream = direct_cas_enabled
        && !has_stream
        && offset == 0
        && written == CHUNK_SIZE
        && spath_empty_or_absent;
    let can_continue_stream = direct_cas_enabled
        && has_stream
        && written >= 1
        && written <= CHUNK_SIZE
        && cas_streams()
            .lock()
            .unwrap()
            .get(&stream_key)
            .is_some_and(|s| offset == s.next_offset && (s.next_offset % CHUNK_SIZE as u64) == 0);

    if can_start_stream || can_continue_stream {
        if can_start_stream {
            let _ = fs::remove_file(&spath_check);
            let _ = fs::remove_file(staging_meta_path(&engine, &q.volume, &rel));
        }
        let chunk_store = engine.chunk_store.clone();
        let data = body.clone();
        let res = tokio::task::spawn_blocking(move || -> io::Result<(String, Option<PathBuf>, Bytes)> {
            let (id, dirty_dir) = chunk_store.write_chunk_deferred_dir_sync(&data)?;
            Ok((id, dirty_dir, data))
        })
        .await;
        match res {
            Ok(Ok((id, dirty_dir, data))) => {
                let mut map = cas_streams().lock().unwrap();
                let entry = map.entry(stream_key).or_insert_with(|| PendingCasStream {
                    next_offset: 0,
                    chunks: Vec::new(),
                    file_hasher: blake3::Hasher::new(),
                    dirty_dirs: std::collections::HashSet::new(),
                });
                entry.file_hasher.update(&data);
                if let Some(d) = dirty_dir {
                    entry.dirty_dirs.insert(d);
                }
                entry.chunks.push(ChunkRef {
                    id,
                    size: data.len(),
                    offset,
                });
                entry.next_offset = offset + data.len() as u64;
                drop(guard);
                return Json(json!({"ok": true, "written": written, "directCas": true})).into_response();
            }
            Ok(Err(e)) => return io_err_response(e),
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
        }
    }

    // If a non-sequential write hits an active direct-CAS stream, drop stream metadata and fall back to staging.
    if has_stream {
        cas_streams().lock().unwrap().remove(&stream_key);
    }

    let (spath, _guard) = match materialize_with_owned_lock(engine.clone(), q.volume.clone(), rel.clone(), guard).await {
        Ok(pair) => pair,
        Err(e) => return io_err_response(e),
    };
    let res = tokio::task::spawn_blocking(move || -> io::Result<()> {
        let mut f = OpenOptions::new().read(true).write(true).open(&spath)?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(&body)?;
        Ok(())
    })
    .await;
    match res {
        Ok(Ok(())) => Json(json!({"ok": true, "written": written})).into_response(),
        Ok(Err(e)) => io_err_response(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn posix_truncate_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(body): Json<PosixTruncateBody>,
) -> Response {
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&body.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&body.path) {
        Ok(p) if !p.is_empty() => p,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid file path"}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&body.volume, &rel, &caller, crate::iam::AccessOp::Overwrite)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err((code, msg)) = ensure_solo_mode(&engine) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    {
        let state = engine.state.read().await;
        if !state.volumes.contains_key(&body.volume) {
            return (StatusCode::NOT_FOUND, Json(json!({"error": "volume not found"}))).into_response();
        }
    }
    if let Err(e) = ensure_parent_dirs(&engine, &body.volume, &rel) {
        return io_err_response(e);
    }
    let size = body.size;
    if size > MAX_POSIX_FILE_SIZE {
        return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "truncate size exceeds maximum file size"}))).into_response();
    }
    let flock = file_lock(&body.volume, &rel);
    let _guard = flock.lock().await;
    if size == 0 {
        let spath = staging_file_path(&engine, &body.volume, &rel);
        let mpath = staging_meta_path(&engine, &body.volume, &rel);
        let rel_owned = rel.clone();
        let res = tokio::task::spawn_blocking(move || -> io::Result<()> {
            if let Some(parent) = spath.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = spath.with_extension(next_temp_suffix());
            File::create(&tmp)?;
            let mtmp = mpath.with_extension(next_temp_suffix());
            fs::write(&mtmp, rel_owned.as_bytes())?;
            fs::rename(&mtmp, &mpath)?;
            fs::rename(&tmp, &spath)?;
            Ok(())
        })
        .await;
        return match res {
            Ok(Ok(())) => Json(json!({"ok": true, "size": 0})).into_response(),
            Ok(Err(e)) => io_err_response(e),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
        };
    }
    let spath = match materialize_to_staging_locked(&engine, &body.volume, &rel).await {
        Ok(p) => p,
        Err(e) => return io_err_response(e),
    };
    let res = tokio::task::spawn_blocking(move || -> io::Result<()> {
        let f = OpenOptions::new().read(true).write(true).open(&spath)?;
        f.set_len(size)?;
        Ok(())
    })
    .await;
    match res {
        Ok(Ok(())) => Json(json!({"ok": true, "size": size})).into_response(),
        Ok(Err(e)) => io_err_response(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn posix_fsync_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(body): Json<PosixPathBody>,
) -> Response {
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&body.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&body.path) {
        Ok(p) if !p.is_empty() => p,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid file path"}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&body.volume, &rel, &caller, crate::iam::AccessOp::Overwrite)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err((code, msg)) = ensure_solo_mode(&engine) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    let flock = file_lock(&body.volume, &rel);
    let _guard = flock.lock().await;
    let stream_key = (body.volume.clone(), rel.clone());
    let stream_opt = cas_streams().lock().unwrap().remove(&stream_key);
    if let Some(stream) = stream_opt {
        return match commit_cas_stream_locked(&engine, &body.volume, &rel, stream).await {
            Ok(inode) => Json(json!({"ok": true, "size": inode.size, "digest": inode.digest, "directCas": true})).into_response(),
            Err(e) => io_err_response(e),
        };
    }
    match commit_staging_to_cas_locked(&engine, &body.volume, &rel).await {
        Ok(inode) => Json(json!({"ok": true, "size": inode.size, "digest": inode.digest})).into_response(),
        Err(e) => io_err_response(e),
    }
}

pub async fn posix_unlink_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(body): Json<PosixPathBody>,
) -> Response {
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&body.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let rel = match normalize_posix_path(&body.path) {
        Ok(p) if !p.is_empty() => p,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid file path"}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&body.volume, &rel, &caller, crate::iam::AccessOp::Delete)
        .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err((code, msg)) = ensure_solo_mode(&engine) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    let flock = file_lock(&body.volume, &rel);
    let _guard = flock.lock().await;
    cas_streams().lock().unwrap().remove(&(body.volume.clone(), rel.clone()));
    let spath = staging_file_path(&engine, &body.volume, &rel);
    let mpath = staging_meta_path(&engine, &body.volume, &rel);
    let had_staged = spath.exists();
    let _ = fs::remove_file(&spath);
    let _ = fs::remove_file(&mpath);

    let had_cas = {
        let mut state = engine.state.write().await;
        if let Some(vol) = state.volumes.get_mut(&body.volume) {
            vol.remove_file(&rel).is_some()
        } else {
            false
        }
    };
    if had_cas {
        if let Err(e) = engine.persist_state().await {
            return io_err_response(e);
        }
    }
    if had_staged || had_cas {
        Json(json!({"ok": true})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

pub async fn posix_rename_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(body): Json<PosixRenameBody>,
) -> Response {
    let caller = match require_posix_auth(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => return (code, Json(json!({"error": msg}))).into_response(),
    };
    if let Err(msg) = validate_volume_name(&body.volume) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    let from = match normalize_posix_path(&body.from) {
        Ok(p) if !p.is_empty() => p,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid source path"}))).into_response(),
    };
    let to = match normalize_posix_path(&body.to) {
        Ok(p) if !p.is_empty() => p,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid destination path"}))).into_response(),
    };
    if !engine
        .iam
        .evaluate_access(&body.volume, &from, &caller, crate::iam::AccessOp::Delete)
        .allowed
        || !engine
            .iam
            .evaluate_access(&body.volume, &to, &caller, crate::iam::AccessOp::Overwrite)
            .allowed
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if from == to {
        return Json(json!({"ok": true})).into_response();
    }
    if let Err((code, msg)) = ensure_solo_mode(&engine) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    // Reject self-nesting directory move (e.g. `mv a a/b`)
    if to.starts_with(&format!("{from}/")) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "cannot move directory into itself"}))).into_response();
    }
    // Serialize all namespace mutations per volume so source/dest checks and moves are atomic.
    let vlock = volume_lock(&body.volume);
    let _vguard = vlock.lock().await;

    // Commit staged source file or any staged descendants under `from/` BEFORE checking types/existence.
    let from_prefix = format!("{from}/");
    let to_prefix = format!("{to}/");
    let staged_matches: Vec<String> = list_staged_paths(&engine, &body.volume)
        .into_keys()
        .filter(|k| k == &from || k.starts_with(&from_prefix))
        .collect();
    // Enforce descendant Delete ACL on directory rename before mutating anything.
    {
        let state = engine.state.read().await;
        if let Some(vol) = state.volumes.get(&body.volume) {
            for k in vol.files.keys().filter(|k| k.starts_with(&from_prefix)) {
                if !engine
                    .iam
                    .evaluate_access(&body.volume, k, &caller, crate::iam::AccessOp::Delete)
                    .allowed
                {
                    return StatusCode::FORBIDDEN.into_response();
                }
            }
        }
    }
    for sp in &staged_matches {
        if !engine
            .iam
            .evaluate_access(&body.volume, sp, &caller, crate::iam::AccessOp::Delete)
            .allowed
        {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    for sp in staged_matches {
        let flock = file_lock(&body.volume, &sp);
        let _g = flock.lock().await;
        if let Err(e) = commit_staging_to_cas_locked(&engine, &body.volume, &sp).await {
            return io_err_response(e);
        }
    }

    // Validate source/destination existence and POSIX type compatibility inside the volume lock.
    let (src_is_file, src_is_dir, dst_is_file, dst_is_dir, dst_dir_nonempty) = {
        let state = engine.state.read().await;
        let vol_files = state.volumes.get(&body.volume).map(|v| &v.files);
        let sf = vol_files.is_some_and(|f| f.contains_key(&from));
        let df = vol_files.is_some_and(|f| f.contains_key(&to));
        let st_mtx = posix_state(&engine);
        let st = st_mtx.lock().unwrap();
        let empty = BTreeSet::new();
        let dirs = st.store.dirs.get(&body.volume).unwrap_or(&empty);
        let sd = !sf && dir_exists_locked(dirs, vol_files, &from);
        let dd = !df && dir_exists_locked(dirs, vol_files, &to);
        let dd_nonempty = dd
            && (vol_files.is_some_and(|f| f.keys().any(|k| k.starts_with(&to_prefix)))
                || dirs.iter().any(|d| d.starts_with(&to_prefix)));
        (sf, sd, df, dd, dd_nonempty)
    };
    if !src_is_file && !src_is_dir {
        return StatusCode::NOT_FOUND.into_response();
    }
    if src_is_file && dst_is_dir {
        return (StatusCode::CONFLICT, Json(json!({"error": "EISDIR: cannot overwrite directory with file"}))).into_response();
    }
    if src_is_dir && dst_is_file {
        return (StatusCode::CONFLICT, Json(json!({"error": "ENOTDIR: cannot overwrite file with directory"}))).into_response();
    }
    if src_is_dir && dst_dir_nonempty {
        return (StatusCode::CONFLICT, Json(json!({"error": "ENOTEMPTY: destination directory is not empty"}))).into_response();
    }

    // Safe to remove any stale staged destination file now that source is confirmed.
    let to_lock = file_lock(&body.volume, &to);
    let _to_guard = to_lock.lock().await;
    let _ = fs::remove_file(staging_file_path(&engine, &body.volume, &to));
    let _ = fs::remove_file(staging_meta_path(&engine, &body.volume, &to));

    if let Err(e) = ensure_parent_dirs(&engine, &body.volume, &to) {
        return io_err_response(e);
    }

    let mut moved_any = false;
    {
        let mut state = engine.state.write().await;
        if let Some(vol) = state.volumes.get_mut(&body.volume) {
            if let Some(mut inode) = vol.remove_file(&from) {
                inode.path = to.clone();
                inode.updated_at = now_rfc3339();
                vol.insert_file(inode);
                moved_any = true;
            } else {
                let keys: Vec<String> = vol
                    .files
                    .keys()
                    .filter(|k| k.starts_with(&from_prefix))
                    .cloned()
                    .collect();
                if !keys.is_empty() {
                    for old_k in keys {
                        if let Some(mut inode) = vol.remove_file(&old_k) {
                            let suffix = old_k.strip_prefix(&from_prefix).unwrap();
                            let new_k = format!("{to}/{suffix}");
                            inode.path = new_k.clone();
                            inode.updated_at = now_rfc3339();
                            vol.insert_file(inode);
                        }
                    }
                    moved_any = true;
                }
            }
        }
    }
    // Rename explicit directory markers too and surface any persistence failure
    {
        let st_mtx = posix_state(&engine);
        let mut st = st_mtx.lock().unwrap();
        if let Some(dirs) = st.store.dirs.get_mut(&body.volume) {
            let to_move: Vec<String> = dirs
                .iter()
                .filter(|d| *d == &from || d.starts_with(&from_prefix))
                .cloned()
                .collect();
            if !to_move.is_empty() {
                for old_d in to_move {
                    dirs.remove(&old_d);
                    let new_d = if old_d == from {
                        to.clone()
                    } else {
                        format!("{to}/{}", old_d.strip_prefix(&from_prefix).unwrap())
                    };
                    dirs.insert(new_d);
                }
                if let Err(e) = persist_dirs(&st) {
                    return io_err_response(e);
                }
                moved_any = true;
            }
        }
    }

    if moved_any {
        if let Err(e) = engine.persist_state().await {
            return io_err_response(e);
        }
        Json(json!({"ok": true})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

pub async fn posix_capabilities_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
) -> Response {
    if let Err((code, msg)) = require_posix_auth(&engine, &headers) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    let mode = if engine.cluster.get().is_some() {
        "cluster"
    } else {
        "solo"
    };
    let applied_index: Option<u64> = engine.cluster.get().and_then(|c| {
        c.raft
            .metrics()
            .borrow()
            .last_applied
            .map(|id| id.index)
    });
    let mut features = vec![
        "posix_v1",
        "tls13_pinned",
        "multi_remote_client",
        "offline_dir_marker",
        "cluster_cas_delta",
        "smart_routing",
        "expected_digest_pin",
        "linearizable_stat",
    ];
    if std::env::var("MESHFS_CLUSTER_BINARY_CHUNKS")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false)
    {
        features.push("binary_chunk_repl");
    }
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "mode": mode,
        "applied_index": applied_index,
        "features": features
    }))
    .into_response()
}

pub async fn posix_statfs_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
) -> Response {
    if let Err((code, msg)) = require_posix_auth(&engine, &headers) {
        return (code, Json(json!({"error": msg}))).into_response();
    }
    let st = engine.get_status().await;
    Json(json!({
        "diskTotal": st.disk_total,
        "diskUsed": st.disk_used,
        "diskFree": st.disk_free
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_posix_path_rejects_traversal_and_nul() {
        assert_eq!(normalize_posix_path("/Sources/clip.mp4").unwrap(), "Sources/clip.mp4");
        assert_eq!(normalize_posix_path("a/./b/").unwrap(), "a/b");
        assert_eq!(normalize_posix_path("/").unwrap(), "");
        assert!(normalize_posix_path("../etc/passwd").is_err());
        assert!(normalize_posix_path("a/../../b").is_err());
        assert!(normalize_posix_path("bad\0name").is_err());
    }

    #[test]
    fn validate_volume_name_rejects_unsafe_names() {
        assert!(validate_volume_name("media-work").is_ok());
        assert!(validate_volume_name("").is_err());
        assert!(validate_volume_name("..").is_err());
        assert!(validate_volume_name("a/b").is_err());
        assert!(validate_volume_name("a\\b").is_err());
    }
}
