//! Native hierarchical remote POSIX FUSE adapter (`RemotePosixFs`) for MeshFS (Solo mode).
//!
//! Works against a MeshFS daemon via the zero-hex binary `/api/v1/meshfs/posix/*` REST endpoints:
//! - Full hierarchical directory trees (`mkdir`, `rmdir`, `readdir`, empty dirs)
//! - Zero-hex binary streaming (`application/octet-stream`) over HTTP keep-alive
//! - Strictly bounded **RAM-only** LRU read-ahead cache (`--cache-ram-mb`)
//! - Coalescing RAM write buffer (`--write-buffer-mb`) for Gigabit throughput
//! - Zero temporary files on the client SSD
//! - Atomic renames, `truncate`, `fsync`, and random `seek`
//! - Automatic retry/reconnect with exponential backoff across Ethernet/Wi-Fi transitions

use bytes::Bytes;
use fuser::*;
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    ffi::OsStr,
    io,
    path::Path,
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ATTR_TTL: Duration = Duration::from_secs(5);
const ENTRY_TTL: Duration = Duration::from_secs(5);
const ATTR_CACHE_MAX_ENTRIES: usize = 8192;
const READ_PREFETCH_DEPTH: usize = 3;

#[derive(Debug, Clone, Deserialize)]
struct RemoteStat {
    exists: bool,
    kind: String,
    size: u64,
    #[serde(default)]
    mtime: u64,
    #[serde(default)]
    digest: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteCapabilities {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    applied_index: Option<u64>,
}

/// Pick the lowest-RTT reachable peer that is not lagging behind `max_applied`.
/// Legacy peers omitting `applied_index` remain eligible when no newer peer exists.
pub fn select_best_peer_idx(probes: &[(usize, Duration, Option<u64>)]) -> Option<usize> {
    if probes.is_empty() {
        return None;
    }
    let max_applied = probes.iter().filter_map(|(_, _, a)| *a).max();
    let best = probes
        .iter()
        .filter(|(_, _, a)| match (max_applied, *a) {
            (Some(max_idx), Some(idx)) => idx >= max_idx,
            (Some(_), None) => false,
            (None, _) => true,
        })
        .min_by_key(|(_, rtt, _)| *rtt)
        .or_else(|| probes.iter().min_by_key(|(_, rtt, _)| *rtt))?;
    Some(best.0)
}

/// Client-side dirty state for a file opened in OpenRaft cluster mode.
/// Chunks stay strictly on the client until committed via `POST /cas/chunk/:hash`
/// + `POST /files/commit-delta` (`expected_digest`), preventing leader-kill data loss.
struct ClusterFileState {
    rel_path: String,
    /// Last known server BLAKE3 digest (`""` for a newly created file).
    base_digest: String,
    /// Logical file size including uncommitted writes/truncates.
    size: u64,
    /// Original server size at open/last commit (for reading untouched chunks).
    base_size: u64,
    /// Surviving prefix boundary of the original file (shrunk on truncate, never grown on extend).
    /// Prevents nonzero truncate from zero-filling retained data or resurrecting discarded tails.
    surviving_base_size: u64,
    /// Modified 4 MiB chunks keyed by chunk index (`offset / CHUNK_SIZE`).
    dirty_chunks: BTreeMap<u64, Vec<u8>>,
    dirty: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteDirEntry {
    name: String,
    kind: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    mtime: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteReaddirResp {
    entries: Vec<RemoteDirEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteStatfsResp {
    #[serde(rename = "diskTotal")]
    disk_total: u64,
    #[serde(rename = "diskFree")]
    disk_free: u64,
}

struct WriteBuf {
    rel_path: String,
    offset: u64,
    data: Vec<u8>,
}

pub struct PosixMountOptions {
    pub remote: String,
    pub volume: String,
    pub token: Option<String>,
    pub cache_ram_bytes: usize,
    pub read_ahead_bytes: usize,
    pub write_buffer_bytes: usize,
    pub retry_timeout: Duration,
    pub uid: u32,
    pub gid: u32,
    pub allow_other: bool,
    pub tls_pin: Option<String>,
    pub tls_tofu: bool,
}

pub struct RemotePosixFs {
    /// Multi-remote endpoints with independent per-node TLS 1.3 clients.
    remotes: Vec<(String, Client)>,
    /// Preferred endpoint index for writes / Leader failover.
    active_remote: std::sync::atomic::AtomicUsize,
    /// Lowest-RTT up-to-date endpoint index selected for reads (P2P smart routing).
    active_read_remote: std::sync::atomic::AtomicUsize,
    /// Timestamp of last RTT proximity probe across peers.
    last_rtt_probe: std::sync::Mutex<Option<Instant>>,
    /// True when mounted against an OpenRaft cluster (uses CAS-delta client commits).
    cluster_mode: bool,
    volume: String,
    token: Option<String>,
    cache_ram_bytes: usize,
    read_ahead_bytes: usize,
    write_buffer_bytes: usize,
    retry_timeout: Duration,
    uid: u32,
    gid: u32,

    // Inode <-> normalized relative path mapping (root "/" is ino 1, rel_path "")
    ino_to_path: BTreeMap<u64, String>,
    path_to_ino: HashMap<String, u64>,
    next_ino: u64,

    // Bounded RAM-only read cache: (rel_path, aligned_block_offset) -> zero-copy Bytes
    read_cache: HashMap<(String, u64), Bytes>,
    read_cache_order: VecDeque<(String, u64)>,
    read_cache_used: usize,
    // Bounded async read-ahead prefetcher (depth READ_PREFETCH_DEPTH)
    in_flight_reads: HashMap<(String, u64), (u64, Receiver<Result<Bytes, i32>>)>,
    last_read_pos: Option<(String, u64)>,
    cache_gen: u64,

    // Coalescing sequential write buffers keyed by fh/ino
    write_bufs: HashMap<u64, WriteBuf>,
    dirty_inos: std::collections::HashSet<u64>,
    /// Sticky write/flush errors that must be surfaced on flush()/fsync()
    sticky_errs: HashMap<u64, i32>,
    /// Open writable file-handle reference count per inode
    open_writers: HashMap<u64, usize>,
    /// Per-open-handle write mode keyed by unique `fh` (prevents reader closes from committing mid-write)
    open_handles: HashMap<u64, bool>,
    next_fh: u64,
    /// Client-side dirty chunk buffers used in OpenRaft cluster mode.
    cluster_files: HashMap<u64, ClusterFileState>,
    /// Short-lived bounded metadata cache populated by `readdir` to eliminate N+1 `stat` storms.
    attr_cache: HashMap<String, (Instant, RemoteStat)>,
    /// Last observed remote `(digest, size, mtime)` per file path for close-to-open `read_cache` coherence.
    cached_file_ver: HashMap<String, (String, u64, u64)>,
}

impl RemotePosixFs {
    fn join_path(parent: &str, name: &str) -> String {
        if parent.is_empty() {
            name.to_string()
        } else {
            format!("{parent}/{name}")
        }
    }

    fn alloc_ino(&mut self, rel_path: &str) -> u64 {
        if let Some(&existing) = self.path_to_ino.get(rel_path) {
            return existing;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.ino_to_path.insert(ino, rel_path.to_string());
        self.path_to_ino.insert(rel_path.to_string(), ino);
        ino
    }

    fn observe_remote_stat(&mut self, rel_path: &str, st: &RemoteStat) {
        if !st.exists {
            self.invalidate_cache_for(rel_path);
            self.cached_file_ver.remove(rel_path);
            return;
        }
        if st.kind != "file" {
            return;
        }
        let next_ver = (st.digest.clone(), st.size, st.mtime);
        let changed = self
            .cached_file_ver
            .get(rel_path)
            .is_some_and(|prev| remote_ver_changed(prev, &next_ver));
        if changed {
            self.invalidate_cache_for(rel_path);
        }
        if self.cached_file_ver.len() >= ATTR_CACHE_MAX_ENTRIES
            && !self.cached_file_ver.contains_key(rel_path)
        {
            self.cached_file_ver.clear();
        }
        if !changed && next_ver.0.is_empty() {
            if let Some(prev) = self.cached_file_ver.get(rel_path) {
                if !prev.0.is_empty() {
                    return;
                }
            }
        }
        self.cached_file_ver.insert(rel_path.to_string(), next_ver);
    }

    fn invalidate_cache_for(&mut self, rel_path: &str) {
        self.attr_cache.remove(rel_path);
        if self.read_cache.is_empty() && self.in_flight_reads.is_empty() {
            return;
        }
        self.cache_gen = self.cache_gen.wrapping_add(1);
        let prefix = format!("{rel_path}/");
        self.read_cache.retain(|(p, _), v| {
            let remove = p == rel_path || p.starts_with(&prefix);
            if remove {
                self.read_cache_used = self.read_cache_used.saturating_sub(v.len());
            }
            !remove
        });
        self.read_cache_order
            .retain(|(p, _)| p != rel_path && !p.starts_with(&prefix));
        self.in_flight_reads
            .retain(|(p, _), _| p != rel_path && !p.starts_with(&prefix));
    }

    fn cache_put(&mut self, rel_path: &str, block_off: u64, data: Bytes) {
        if self.cache_ram_bytes == 0 || data.len() > self.cache_ram_bytes {
            return;
        }
        let key = (rel_path.to_string(), block_off);
        if let Some(old) = self.read_cache.remove(&key) {
            self.read_cache_used = self.read_cache_used.saturating_sub(old.len());
            self.read_cache_order.retain(|k| k != &key);
        }
        while self.read_cache_used + data.len() > self.cache_ram_bytes {
            let Some(evict_key) = self.read_cache_order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.read_cache.remove(&evict_key) {
                self.read_cache_used = self.read_cache_used.saturating_sub(evicted.len());
            }
        }
        self.read_cache_used += data.len();
        self.read_cache_order.push_back(key.clone());
        self.read_cache.insert(key, data);
    }

    fn make_attr(&self, ino: u64, is_dir: bool, size: u64, mtime_secs: u64) -> FileAttr {
        let ts = UNIX_EPOCH + Duration::from_secs(mtime_secs);
        FileAttr {
            ino,
            size,
            blocks: (size + 511) / 512,
            atime: ts,
            mtime: ts,
            ctime: ts,
            crtime: ts,
            kind: if is_dir {
                FileType::Directory
            } else {
                FileType::RegularFile
            },
            perm: if is_dir { 0o755 } else { 0o644 },
            nlink: if is_dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 1_048_576,
            flags: 0,
        }
    }

    fn url_for(base: &str, endpoint: &str) -> String {
        format!(
            "{}/api/v1/meshfs/posix/{}",
            base.trim_end_matches('/'),
            endpoint
        )
    }

    fn active_endpoint(&self) -> (&str, &Client) {
        let idx = self
            .active_remote
            .load(std::sync::atomic::Ordering::Relaxed)
            % self.remotes.len();
        let (u, c) = &self.remotes[idx];
        (u.as_str(), c)
    }

    fn url(&self, endpoint: &str) -> String {
        let (base, _) = self.active_endpoint();
        Self::url_for(base, endpoint)
    }

    fn auth(&self, req: reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder {
        if let Some(ref tok) = self.token {
            req.bearer_auth(tok)
        } else {
            req
        }
    }

    fn send_url_with_retry<F>(&self, conflict_errno: i32, build: F) -> Result<Bytes, i32>
    where
        F: Fn(&str, &Client) -> reqwest::blocking::RequestBuilder,
    {
        let deadline = Instant::now() + self.retry_timeout;
        let mut backoff = Duration::from_millis(100);
        let total_remotes = self.remotes.len().max(1);
        loop {
            let idx = self
                .active_remote
                .load(std::sync::atomic::Ordering::Relaxed)
                % total_remotes;
            let (ref active_base, ref active_client) = self.remotes[idx];
            let req = self.auth(build(active_base.as_str(), active_client));
            match req.send() {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if (200..300).contains(&status) {
                        if let Ok(bytes) = resp.bytes() {
                            return Ok(bytes);
                        }
                    } else if status == 404 {
                        return Err(libc::ENOENT);
                    } else if status == 401 || status == 403 {
                        return Err(libc::EACCES);
                    } else if status == 409 {
                        return Err(conflict_errno);
                    } else if status == 400 {
                        return Err(libc::EINVAL);
                    } else if status == 413 {
                        return Err(libc::EFBIG);
                    } else if status == 507 {
                        return Err(libc::ENOSPC);
                    } else if status == 503 && total_remotes > 1 {
                        let body_snip = resp.text().unwrap_or_default();
                        tracing::warn!(remote = %active_base, status, body = %body_snip, "MeshFS remote returned 503; rotating");
                        self.active_remote
                            .store((idx + 1) % total_remotes, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    if total_remotes > 1 {
                        self.active_remote
                            .store((idx + 1) % total_remotes, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(libc::EIO);
            }
            std::thread::sleep(backoff.min(Duration::from_secs(2)));
            backoff = (backoff * 2).min(Duration::from_secs(2));
        }
    }

    fn send_with_retry<F>(&self, build: F) -> Result<Bytes, i32>
    where
        F: Fn(&Client) -> reqwest::blocking::RequestBuilder,
    {
        self.send_url_with_retry(libc::ENOTEMPTY, |_, c| build(c))
    }

    fn api_url(base: &str, api_path: &str) -> String {
        format!("{}/api/v1/meshfs/{}", base.trim_end_matches('/'), api_path)
    }

    fn detect_cluster_mode(&self) -> io::Result<bool> {
        let b = self.send_url_with_retry(libc::ESTALE, |base, c| {
            c.get(Self::url_for(base, "capabilities"))
        });
        match b {
            Ok(bytes) => {
                let cap: RemoteCapabilities = serde_json::from_slice(&bytes).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid /posix/capabilities response: {e}"),
                    )
                })?;
                match cap.mode.as_str() {
                    "cluster" => Ok(true),
                    "solo" => Ok(false),
                    other => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown server mode '{other}'"),
                    )),
                }
            }
            Err(_) if self.remotes.len() > 1 => Err(io::Error::other(
                "multi-remote mount requires reachable /api/v1/meshfs/posix/capabilities (fail-closed)",
            )),
            Err(_) => Ok(false),
        }
    }

    fn cas_chunk_exists(&self, clean_hex: &str) -> bool {
        let path = format!("cas/exists/{clean_hex}");
        match self.send_url_with_retry(libc::ESTALE, |base, c| c.get(Self::api_url(base, &path))) {
            Ok(b) => serde_json::from_slice::<serde_json::Value>(&b)
                .ok()
                .and_then(|v| v.get("exists").and_then(|x| x.as_bool()))
                .unwrap_or(false),
            Err(_) => false,
        }
    }

    fn cas_upload_chunk(&self, rel_path: &str, offset: u64, data: &[u8]) -> Result<String, i32> {
        let clean = crate::chunk::blake3_digest(data);
        let full = format!("blake3:{clean}");
        if self.cas_chunk_exists(&clean) {
            return Ok(full);
        }
        let path = format!("cas/chunk/{clean}");
        let off_s = offset.to_string();
        let payload = data.to_vec();
        self.send_url_with_retry(libc::ESTALE, |base, c| {
            c.post(Self::api_url(base, &path))
                .query(&[
                    ("volume", self.volume.as_str()),
                    ("path", rel_path),
                    ("offset", off_s.as_str()),
                ])
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(payload.clone())
        })?;
        Ok(full)
    }

    fn cluster_commit_delta(
        &self,
        rel_path: &str,
        size: u64,
        digest: &str,
        chunks: &[crate::chunk::ChunkRef],
        expected_digest: Option<&str>,
    ) -> Result<(), i32> {
        let mut body = json!({
            "volume": self.volume,
            "path": rel_path,
            "size": size,
            "digest": digest,
            "chunks": chunks,
        });
        if let Some(exp) = expected_digest {
            body["expected_digest"] = json!(exp);
        }
        self.send_url_with_retry(libc::ESTALE, |base, c| {
            c.post(Self::api_url(base, "files/commit-delta")).json(&body)
        })?;
        Ok(())
    }

    fn cluster_delete_file(&self, rel_path: &str, expected_digest: Option<&str>) -> Result<(), i32> {
        let mut body = json!({
            "volume": self.volume,
            "path": rel_path,
        });
        if let Some(exp) = expected_digest {
            body["expected_digest"] = json!(exp);
        }
        self.send_url_with_retry(libc::ESTALE, |base, c| {
            c.post(Self::api_url(base, "files/delete")).json(&body)
        })?;
        Ok(())
    }

    fn read_remote_chunk(
        &self,
        rel_path: &str,
        chunk_idx: u64,
        len: usize,
        expected_digest: Option<&str>,
    ) -> Result<Vec<u8>, i32> {
        let off_s = (chunk_idx * crate::chunk::CHUNK_SIZE as u64).to_string();
        let len_s = len.to_string();
        let exp = expected_digest.map(str::trim).filter(|s| !s.is_empty());
        let deadline = Instant::now() + self.retry_timeout;
        let mut backoff = Duration::from_millis(100);
        let total_remotes = self.remotes.len().max(1);
        let mut conflict_rotations = 0usize;
        self.refresh_nearest_read_remote(false);
        loop {
            let idx = self
                .active_read_remote
                .load(std::sync::atomic::Ordering::Relaxed)
                % total_remotes;
            let (ref base, ref client) = self.remotes[idx];
            let mut req = client.get(Self::url_for(base, "read")).query(&[
                ("volume", self.volume.as_str()),
                ("path", rel_path),
                ("offset", off_s.as_str()),
                ("length", len_s.as_str()),
            ]);
            if let Some(d) = exp {
                req = req.query(&[("expected_digest", d)]);
            }
            match self.auth(req).send() {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if (200..300).contains(&status) {
                        if let Ok(bytes) = resp.bytes() {
                            if bytes.len() != len {
                                tracing::warn!(
                                    remote = %base,
                                    path = %rel_path,
                                    chunk_idx,
                                    expected_len = len,
                                    actual_len = bytes.len(),
                                    "MeshFS read_remote_chunk returned short/mismatched length; rejecting"
                                );
                                if total_remotes > 1 {
                                    self.active_read_remote.store(
                                        (idx + 1) % total_remotes,
                                        std::sync::atomic::Ordering::Relaxed,
                                    );
                                }
                                if Instant::now() >= deadline {
                                    return Err(libc::EIO);
                                }
                                std::thread::sleep(backoff.min(Duration::from_secs(2)));
                                backoff = (backoff * 2).min(Duration::from_secs(2));
                                continue;
                            }
                            return Ok(bytes.to_vec());
                        }
                    } else if status == 404 {
                        conflict_rotations += 1;
                        if total_remotes > 1 && conflict_rotations < total_remotes * 3 {
                            self.active_read_remote.store(
                                (idx + 1) % total_remotes,
                                std::sync::atomic::Ordering::Relaxed,
                            );
                        } else {
                            return Err(libc::ENOENT);
                        }
                    } else if status == 401 || status == 403 {
                        return Err(libc::EACCES);
                    } else if status == 409 {
                        conflict_rotations += 1;
                        if total_remotes > 1 && conflict_rotations < total_remotes * 3 {
                            self.active_read_remote.store(
                                (idx + 1) % total_remotes,
                                std::sync::atomic::Ordering::Relaxed,
                            );
                        } else {
                            return Err(libc::ESTALE);
                        }
                    } else if status == 503 && total_remotes > 1 {
                        self.active_read_remote.store(
                            (idx + 1) % total_remotes,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                }
                Err(_) => {
                    if total_remotes > 1 {
                        self.active_read_remote.store(
                            (idx + 1) % total_remotes,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(libc::EIO);
            }
            std::thread::sleep(backoff.min(Duration::from_secs(2)));
            backoff = (backoff * 2).min(Duration::from_secs(2));
        }
    }

    fn cluster_commit_file(&mut self, ino: u64) -> Result<(), i32> {
        let Some(cf) = self.cluster_files.get(&ino) else {
            return Ok(());
        };
        if !cf.dirty {
            return Ok(());
        }
        let rel_path = cf.rel_path.clone();
        let base_digest = cf.base_digest.clone();
        let size = cf.size;
        let surviving_base_size = cf.surviving_base_size;
        let dirty_chunks = cf.dirty_chunks.clone();

        let cs = crate::chunk::CHUNK_SIZE as u64;
        let chunk_count = if size == 0 { 0 } else { (size + cs - 1) / cs };
        let mut refs = Vec::with_capacity(chunk_count as usize);
        let mut hasher = blake3::Hasher::new();

        for idx in 0..chunk_count {
            let expected_len = ((size - idx * cs).min(cs)) as usize;
            let mut buf = if let Some(d) = dirty_chunks.get(&idx) {
                d.clone()
            } else if idx * cs < surviving_base_size {
                let avail = (surviving_base_size - idx * cs).min(cs) as usize;
                self.read_remote_chunk(&rel_path, idx, avail, Some(base_digest.as_str()))?
            } else {
                vec![0u8; expected_len]
            };
            buf.resize(expected_len, 0u8);
            hasher.update(&buf);
            let id = match self.cas_upload_chunk(&rel_path, idx * cs, &buf) {
                Ok(id) => id,
                Err(e) => {
                    self.sticky_errs.insert(ino, e);
                    return Err(e);
                }
            };
            refs.push(crate::chunk::ChunkRef {
                id,
                offset: idx * cs,
                size: expected_len,
            });
        }

        let file_digest = format!("blake3:{}", hasher.finalize().to_hex());
        match self.cluster_commit_delta(
            &rel_path,
            size,
            &file_digest,
            &refs,
            Some(base_digest.as_str()),
        ) {
            Ok(()) => {
                if let Some(cf) = self.cluster_files.get_mut(&ino) {
                    cf.base_digest = file_digest;
                    cf.base_size = size;
                    cf.surviving_base_size = size;
                    cf.dirty_chunks.clear();
                    cf.dirty = false;
                }
                self.dirty_inos.remove(&ino);
                self.sticky_errs.remove(&ino);
                self.invalidate_cache_for(&rel_path);
                Ok(())
            }
            Err(e) => {
                self.sticky_errs.insert(ino, e);
                Err(e)
            }
        }
    }

    fn attr_cache_put(&mut self, rel_path: &str, st: RemoteStat) {
        if self.attr_cache.len() >= ATTR_CACHE_MAX_ENTRIES {
            let now = Instant::now();
            self.attr_cache
                .retain(|_, (ts, _)| now.duration_since(*ts) < ATTR_TTL);
            if self.attr_cache.len() >= ATTR_CACHE_MAX_ENTRIES {
                self.attr_cache.clear();
            }
        }
        self.attr_cache
            .insert(rel_path.to_string(), (Instant::now(), st));
    }

    fn attr_cache_get(&self, rel_path: &str) -> Option<RemoteStat> {
        let (ts, st) = self.attr_cache.get(rel_path)?;
        if ts.elapsed() < ATTR_TTL {
            Some(st.clone())
        } else {
            None
        }
    }

    fn active_read_endpoint(&self) -> (&str, &Client) {
        let idx = self
            .active_read_remote
            .load(std::sync::atomic::Ordering::Relaxed)
            % self.remotes.len();
        let (u, c) = &self.remotes[idx];
        (u.as_str(), c)
    }

    fn refresh_nearest_read_remote(&self, force: bool) {
        if self.remotes.len() <= 1 {
            return;
        }
        if !force {
            let Ok(mut guard) = self.last_rtt_probe.try_lock() else {
                return;
            };
            if let Some(prev) = *guard {
                if prev.elapsed() < Duration::from_secs(30) {
                    return;
                }
            }
            *guard = Some(Instant::now());
        } else if let Ok(mut guard) = self.last_rtt_probe.lock() {
            *guard = Some(Instant::now());
        }
        let mut probes = Vec::with_capacity(self.remotes.len());
        for (idx, (base, client)) in self.remotes.iter().enumerate() {
            let t0 = Instant::now();
            let req = self.auth(
                client
                    .get(Self::url_for(base, "capabilities"))
                    .timeout(Duration::from_secs(2)),
            );
            if let Ok(resp) = req.send() {
                if resp.status().is_success() {
                    let rtt = t0.elapsed();
                    let applied = resp
                        .json::<RemoteCapabilities>()
                        .ok()
                        .and_then(|c| c.applied_index);
                    probes.push((idx, rtt, applied));
                }
            }
        }
        if let Some(best_idx) = select_best_peer_idx(&probes) {
            let prev = self
                .active_read_remote
                .swap(best_idx, std::sync::atomic::Ordering::Relaxed);
            if prev != best_idx || force {
                let rtt_ms = probes
                    .iter()
                    .find(|(i, _, _)| *i == best_idx)
                    .map(|(_, d, _)| d.as_secs_f64() * 1000.0)
                    .unwrap_or(0.0);
                tracing::info!(
                    read_remote = %self.remotes[best_idx].0,
                    rtt_ms = format!("{rtt_ms:.2}"),
                    "Smart routing selected nearest up-to-date read peer"
                );
            }
        }
    }

    fn send_read_with_retry<F>(&self, build: F) -> Result<Bytes, i32>
    where
        F: Fn(&str, &Client) -> reqwest::blocking::RequestBuilder,
    {
        self.refresh_nearest_read_remote(false);
        let deadline = Instant::now() + self.retry_timeout;
        let mut backoff = Duration::from_millis(100);
        let total_remotes = self.remotes.len().max(1);
        loop {
            let idx = self
                .active_read_remote
                .load(std::sync::atomic::Ordering::Relaxed)
                % total_remotes;
            let (ref base, ref client) = self.remotes[idx];
            let req = self.auth(build(base.as_str(), client));
            match req.send() {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if (200..300).contains(&status) {
                        if let Ok(bytes) = resp.bytes() {
                            return Ok(bytes);
                        }
                    } else if status == 404 {
                        return Err(libc::ENOENT);
                    } else if status == 401 || status == 403 {
                        return Err(libc::EACCES);
                    } else if status == 503 && total_remotes > 1 {
                        self.active_read_remote
                            .store((idx + 1) % total_remotes, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    if total_remotes > 1 {
                        self.active_read_remote
                            .store((idx + 1) % total_remotes, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(libc::EIO);
            }
            std::thread::sleep(backoff.min(Duration::from_secs(2)));
            backoff = (backoff * 2).min(Duration::from_secs(2));
        }
    }

    fn remote_stat(&self, rel_path: &str) -> Result<RemoteStat, i32> {
        let b = self.send_read_with_retry(|base, c| {
            c.get(Self::url_for(base, "stat"))
                .query(&[("volume", self.volume.as_str()), ("path", rel_path)])
        })?;
        serde_json::from_slice(&b).map_err(|_| libc::EIO)
    }

    fn remote_stat_linearizable(&self, rel_path: &str) -> Result<RemoteStat, i32> {
        let b = self.send_url_with_retry(libc::ESTALE, |base, c| {
            c.get(Self::url_for(base, "stat")).query(&[
                ("volume", self.volume.as_str()),
                ("path", rel_path),
                ("linearizable", "true"),
            ])
        })?;
        serde_json::from_slice(&b).map_err(|_| libc::EIO)
    }

    fn remote_readdir(&self, rel_path: &str) -> Result<Vec<RemoteDirEntry>, i32> {
        let b = self.send_read_with_retry(|base, c| {
            c.get(Self::url_for(base, "readdir"))
                .query(&[("volume", self.volume.as_str()), ("path", rel_path)])
        })?;
        let r: RemoteReaddirResp = serde_json::from_slice(&b).map_err(|_| libc::EIO)?;
        Ok(r.entries)
    }

    fn flush_write_buf(&mut self, ino: u64) -> Result<(), i32> {
        if self.cluster_mode {
            return Ok(());
        }
        let Some(wb) = self.write_bufs.get_mut(&ino) else {
            return Ok(());
        };
        if wb.data.is_empty() {
            self.write_bufs.remove(&ino);
            return Ok(());
        }
        // Zero-copy handoff: move Vec into Bytes without cloning 4 MiB; restore Vec on error!
        let rel = wb.rel_path.clone();
        let off = wb.offset.to_string();
        let raw = std::mem::take(&mut wb.data);
        let payload = Bytes::from(raw);
        let res = self.send_with_retry(|c| {
            c.put(self.url("write"))
                .query(&[
                    ("volume", self.volume.as_str()),
                    ("path", rel.as_str()),
                    ("offset", off.as_str()),
                ])
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(payload.clone())
        });
        match res {
            Ok(_) => {
                // Only remove buffered entry AFTER the server confirms 2xx!
                self.write_bufs.remove(&ino);
                self.dirty_inos.insert(ino);
                self.invalidate_cache_for(&rel);
                Ok(())
            }
            Err(e) => {
                // Retain buffer and record sticky error so flush()/fsync() never report false success.
                if let Some(wb_back) = self.write_bufs.get_mut(&ino) {
                    wb_back.data = payload.to_vec();
                }
                self.sticky_errs.insert(ino, e);
                Err(e)
            }
        }
    }

    fn fsync_file(&mut self, ino: u64) -> Result<(), i32> {
        if self.cluster_mode {
            return self.cluster_commit_file(ino);
        }
        self.flush_write_buf(ino)?;
        if !self.dirty_inos.contains(&ino) {
            return self.sticky_errs.remove(&ino).map_or(Ok(()), Err);
        }
        let Some(rel) = self.ino_to_path.get(&ino).cloned() else {
            return Ok(());
        };
        let body = json!({ "volume": self.volume, "path": rel });
        // Allow up to 300s for large multi-GB CAS commit on fsync.
        let res = self.send_with_retry(|c| {
            c.post(self.url("fsync"))
                .timeout(Duration::from_secs(300))
                .json(&body)
        });
        if let Err(e) = res {
            self.sticky_errs.insert(ino, e);
            return Err(e);
        }
        self.sticky_errs.remove(&ino);
        self.dirty_inos.remove(&ino);
        self.invalidate_cache_for(&rel);
        Ok(())
    }

    fn spawn_prefetch(&mut self, rel_path: &str, block_off: u64, len: usize) {
        if self.cache_ram_bytes == 0 || self.in_flight_reads.len() >= READ_PREFETCH_DEPTH {
            return;
        }
        let key = (rel_path.to_string(), block_off);
        if self.read_cache.contains_key(&key) || self.in_flight_reads.contains_key(&key) {
            return;
        }
        let (base, active_client) = self.active_read_endpoint();
        let client = active_client.clone();
        let url = Self::url_for(base, "read");
        let volume = self.volume.clone();
        let path = rel_path.to_string();
        let token = self.token.clone();
        let off_s = block_off.to_string();
        let len_s = len.to_string();
        let gen = self.cache_gen;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut req = client.get(&url).query(&[
                ("volume", volume.as_str()),
                ("path", path.as_str()),
                ("offset", off_s.as_str()),
                ("length", len_s.as_str()),
            ]);
            if let Some(ref tok) = token {
                req = req.bearer_auth(tok);
            }
            let res = match req.send() {
                Ok(resp) if resp.status().is_success() => {
                    resp.bytes().map_err(|_| libc::EIO)
                }
                Ok(resp) if resp.status().as_u16() == 404 => Err(libc::ENOENT),
                Ok(resp) if matches!(resp.status().as_u16(), 401 | 403) => Err(libc::EACCES),
                _ => Err(libc::EIO),
            };
            let _ = tx.send(res);
        });
        self.in_flight_reads.insert(key, (gen, rx));
    }

    fn remote_read_block(&mut self, rel_path: &str, block_off: u64, len: usize) -> Result<Bytes, i32> {
        let key = (rel_path.to_string(), block_off);
        let is_seq = self
            .last_read_pos
            .as_ref()
            .is_some_and(|(p, prev_off)| p == rel_path && block_off == prev_off + len as u64);
        self.last_read_pos = Some((rel_path.to_string(), block_off));

        let data = if let Some(hit) = self.read_cache.get(&key) {
            hit.clone()
        } else if let Some((gen, rx)) = self.in_flight_reads.remove(&key) {
            if gen == self.cache_gen {
                match rx.recv() {
                    Ok(Ok(bytes)) => {
                        if !bytes.is_empty() {
                            self.cache_put(rel_path, block_off, bytes.clone());
                        }
                        bytes
                    }
                    _ => self.fetch_read_block_sync(rel_path, block_off, len)?,
                }
            } else {
                self.fetch_read_block_sync(rel_path, block_off, len)?
            }
        } else {
            // Seeking away abandons stale prefetches — drain them so the prefetcher never wedges.
            self.in_flight_reads.retain(|(p, off), (gen, _)| {
                *gen == self.cache_gen && p == rel_path && *off > block_off
            });
            self.fetch_read_block_sync(rel_path, block_off, len)?
        };

        // Trigger bounded async read-ahead on sequential streaming if block was full.
        if (is_seq || block_off == 0) && data.len() == len {
            for k in 1..=READ_PREFETCH_DEPTH as u64 {
                self.spawn_prefetch(rel_path, block_off + k * len as u64, len);
            }
        }
        Ok(data)
    }

    fn fetch_read_block_sync(&mut self, rel_path: &str, block_off: u64, len: usize) -> Result<Bytes, i32> {
        let off_s = block_off.to_string();
        let len_s = len.to_string();
        let bytes = self.send_read_with_retry(|base, c| {
            c.get(Self::url_for(base, "read")).query(&[
                ("volume", self.volume.as_str()),
                ("path", rel_path),
                ("offset", off_s.as_str()),
                ("length", len_s.as_str()),
            ])
        })?;
        if !bytes.is_empty() {
            self.cache_put(rel_path, block_off, bytes.clone());
        }
        Ok(bytes)
    }
}

impl Filesystem for RemotePosixFs {
    fn init(&mut self, _req: &Request<'_>, config: &mut KernelConfig) -> Result<(), libc::c_int> {
        let _ = config.set_max_write(1024 * 1024);
        let _ = config.set_max_readahead(4 * 1024 * 1024);
        let _ = config.set_max_background(16);
        let _ = config.add_capabilities(
            fuser::consts::FUSE_ASYNC_READ
                | fuser::consts::FUSE_BIG_WRITES
                | fuser::consts::FUSE_MAX_PAGES,
        );
        Ok(())
    }
    fn lookup(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Some(parent_path) = self.ino_to_path.get(&parent).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let rel = Self::join_path(&parent_path, name_str);
        let cached = self.attr_cache_get(&rel);
        let res = match cached {
            Some(st) => Ok(st),
            None => self.remote_stat(&rel).map(|st| {
                self.observe_remote_stat(&rel, &st);
                if st.exists {
                    self.attr_cache_put(&rel, st.clone());
                }
                st
            }),
        };
        match res {
            Ok(st) if st.exists => {
                let ino = self.alloc_ino(&rel);
                let mut size = st.size;
                if let Some(wb) = self.write_bufs.get(&ino) {
                    size = size.max(wb.offset + wb.data.len() as u64);
                }
                if let Some(cf) = self.cluster_files.get(&ino) {
                    if cf.dirty {
                        size = cf.size;
                    }
                }
                let attr = self.make_attr(ino, st.kind == "dir", size, st.mtime);
                reply.entry(&ENTRY_TTL, &attr, 0);
            }
            Ok(_) => reply.error(libc::ENOENT),
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&mut self, _: &Request<'_>, ino: u64, _: Option<u64>, reply: ReplyAttr) {
        if ino == 1 {
            reply.attr(&ATTR_TTL, &self.make_attr(1, true, 0, 0));
            return;
        }
        let Some(rel) = self.ino_to_path.get(&ino).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let cached = self.attr_cache_get(&rel);
        let res = match cached {
            Some(st) => Ok(st),
            None => self.remote_stat(&rel).map(|st| {
                self.observe_remote_stat(&rel, &st);
                if st.exists {
                    self.attr_cache_put(&rel, st.clone());
                }
                st
            }),
        };
        match res {
            Ok(st) if st.exists => {
                let mut size = st.size;
                if let Some(wb) = self.write_bufs.get(&ino) {
                    size = size.max(wb.offset + wb.data.len() as u64);
                }
                if let Some(cf) = self.cluster_files.get(&ino) {
                    if cf.dirty {
                        size = cf.size;
                    }
                }
                reply.attr(&ATTR_TTL, &self.make_attr(ino, st.kind == "dir", size, st.mtime));
            }
            Ok(_) => {
                if let Some(cf) = self.cluster_files.get(&ino).filter(|c| c.dirty) {
                    reply.attr(&ATTR_TTL, &self.make_attr(ino, false, cf.size, 0));
                } else {
                    reply.error(libc::ENOENT);
                }
            }
            Err(libc::ENOENT) => {
                if let Some(cf) = self.cluster_files.get(&ino).filter(|c| c.dirty) {
                    reply.attr(&ATTR_TTL, &self.make_attr(ino, false, cf.size, 0));
                } else {
                    reply.error(libc::ENOENT);
                }
            }
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _: u32,
        _: u32,
        reply: ReplyEntry,
    ) {
        let Some(parent_path) = self.ino_to_path.get(&parent).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let rel = Self::join_path(&parent_path, name_str);
        if self.cluster_mode {
            let marker = format!("{rel}/{}", crate::offline::DIR_MARKER_FILENAME);
            let empty_digest = format!("blake3:{}", crate::chunk::blake3_digest(&[]));
            return match self.cluster_commit_delta(&marker, 0, &empty_digest, &[], Some("")) {
                Ok(()) => {
                    let ino = self.alloc_ino(&rel);
                    reply.entry(&ENTRY_TTL, &self.make_attr(ino, true, 0, 0), 0);
                }
                Err(libc::ESTALE) => reply.error(libc::EEXIST),
                Err(e) => reply.error(e),
            };
        }
        let body = json!({ "volume": self.volume, "path": rel });
        match self.send_with_retry(|c| c.post(self.url("mkdir")).json(&body)) {
            Ok(_) => {
                let ino = self.alloc_ino(&rel);
                reply.entry(&ENTRY_TTL, &self.make_attr(ino, true, 0, 0), 0);
            }
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent_path) = self.ino_to_path.get(&parent).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let rel = Self::join_path(&parent_path, name_str);
        if self.cluster_mode {
            match self.remote_readdir(&rel) {
                Ok(list) if !list.is_empty() => {
                    reply.error(libc::ENOTEMPTY);
                    return;
                }
                Ok(_) => {}
                Err(e) => {
                    reply.error(e);
                    return;
                }
            }
            let marker = format!("{rel}/{}", crate::offline::DIR_MARKER_FILENAME);
            return match self.cluster_delete_file(&marker, None) {
                Ok(()) => {
                    self.invalidate_cache_for(&rel);
                    if let Some(ino) = self.path_to_ino.remove(&rel) {
                        self.ino_to_path.remove(&ino);
                    }
                    reply.ok();
                }
                Err(e) => reply.error(e),
            };
        }
        let body = json!({ "volume": self.volume, "path": rel });
        match self.send_with_retry(|c| c.post(self.url("rmdir")).json(&body)) {
            Ok(_) => {
                self.invalidate_cache_for(&rel);
                if let Some(ino) = self.path_to_ino.remove(&rel) {
                    self.ino_to_path.remove(&ino);
                }
                reply.ok();
            }
            Err(e) => reply.error(e),
        }
    }

    fn opendir(&mut self, _: &Request<'_>, ino: u64, _: i32, reply: ReplyOpen) {
        if self.ino_to_path.contains_key(&ino) {
            reply.opened(ino, 0);
        } else {
            reply.error(libc::ENOENT);
        }
    }

    fn readdir(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Some(rel) = self.ino_to_path.get(&ino).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let list = match self.remote_readdir(&rel) {
            Ok(v) => v,
            Err(e) => {
                reply.error(e);
                return;
            }
        };
        let mut entries = vec![
            (ino, FileType::Directory, ".".to_string()),
            (1, FileType::Directory, "..".to_string()),
        ];
        for item in list {
            let child_rel = Self::join_path(&rel, &item.name);
            let child_ino = self.alloc_ino(&child_rel);
            self.attr_cache_put(
                &child_rel,
                RemoteStat {
                    exists: true,
                    kind: item.kind.clone(),
                    size: item.size,
                    mtime: item.mtime,
                    digest: String::new(),
                },
            );
            let kind = if item.kind == "dir" {
                FileType::Directory
            } else {
                FileType::RegularFile
            };
            entries.push((child_ino, kind, item.name));
        }
        for (idx, (e_ino, kind, name)) in entries.into_iter().enumerate().skip(offset.max(0) as usize) {
            if reply.add(e_ino, (idx + 1) as i64, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn open(&mut self, _: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if let Some(rel) = self.ino_to_path.get(&ino).cloned() {
            let acc = flags & libc::O_ACCMODE;
            let is_writer = acc == libc::O_WRONLY || acc == libc::O_RDWR;
            let fresh_stat = self.remote_stat(&rel).ok();
            if let Some(ref st) = fresh_stat {
                self.observe_remote_stat(&rel, st);
                if st.exists {
                    self.attr_cache_put(&rel, st.clone());
                }
            }
            if is_writer {
                *self.open_writers.entry(ino).or_insert(0) += 1;
                if self.cluster_mode {
                    if let Some(st) = fresh_stat {
                        let trunc = (flags & libc::O_TRUNC) != 0;
                        self.cluster_files.entry(ino).or_insert_with(|| ClusterFileState {
                            rel_path: rel.clone(),
                            base_digest: st.digest,
                            size: if trunc { 0 } else { st.size },
                            base_size: st.size,
                            surviving_base_size: if trunc { 0 } else { st.size },
                            dirty_chunks: BTreeMap::new(),
                            dirty: trunc,
                        });
                        if trunc {
                            if let Some(cf) = self.cluster_files.get_mut(&ino) {
                                cf.size = 0;
                                cf.surviving_base_size = 0;
                                cf.dirty_chunks.clear();
                                cf.dirty = true;
                            }
                            self.dirty_inos.insert(ino);
                            self.invalidate_cache_for(&rel);
                        }
                    }
                }
            }
            let fh = self.next_fh;
            self.next_fh += 1;
            self.open_handles.insert(fh, is_writer);
            reply.opened(fh, 0);
        } else {
            reply.error(libc::ENOENT);
        }
    }

    fn create(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _: u32,
        _: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(parent_path) = self.ino_to_path.get(&parent).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let rel = Self::join_path(&parent_path, name_str);
        if self.cluster_mode {
            let empty_digest = format!("blake3:{}", crate::chunk::blake3_digest(&[]));
            let expected = if (flags & libc::O_EXCL) != 0 {
                Some("")
            } else {
                None
            };
            return match self.cluster_commit_delta(&rel, 0, &empty_digest, &[], expected) {
                Ok(()) => {
                    let ino = self.alloc_ino(&rel);
                    let acc = flags & libc::O_ACCMODE;
                    let is_writer = acc == libc::O_WRONLY || acc == libc::O_RDWR;
                    if is_writer {
                        *self.open_writers.entry(ino).or_insert(0) += 1;
                    }
                    let fh = self.next_fh;
                    self.next_fh += 1;
                    self.open_handles.insert(fh, is_writer);
                    self.cluster_files.insert(
                        ino,
                        ClusterFileState {
                            rel_path: rel.clone(),
                            base_digest: empty_digest,
                            size: 0,
                            base_size: 0,
                            surviving_base_size: 0,
                            dirty_chunks: BTreeMap::new(),
                            dirty: false,
                        },
                    );
                    self.invalidate_cache_for(&rel);
                    reply.created(&ENTRY_TTL, &self.make_attr(ino, false, 0, 0), 0, fh, 0);
                }
                Err(libc::ESTALE) => reply.error(libc::EEXIST),
                Err(e) => reply.error(e),
            };
        }
        if (flags & libc::O_EXCL) != 0 {
            if let Ok(st) = self.remote_stat(&rel) {
                if st.exists {
                    reply.error(libc::EEXIST);
                    return;
                }
            }
        }
        let body = json!({ "volume": self.volume, "path": rel, "size": 0 });
        match self.send_with_retry(|c| c.post(self.url("truncate")).json(&body)) {
            Ok(_) => {
                let ino = self.alloc_ino(&rel);
                let acc = flags & libc::O_ACCMODE;
                let is_writer = acc == libc::O_WRONLY || acc == libc::O_RDWR;
                if is_writer {
                    *self.open_writers.entry(ino).or_insert(0) += 1;
                }
                let fh = self.next_fh;
                self.next_fh += 1;
                self.open_handles.insert(fh, is_writer);
                self.dirty_inos.insert(ino);
                self.invalidate_cache_for(&rel);
                reply.created(&ENTRY_TTL, &self.make_attr(ino, false, 0, 0), 0, fh, 0);
            }
            Err(e) => reply.error(e),
        }
    }

    fn read(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        size: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        if let Err(e) = self.flush_write_buf(ino) {
            reply.error(e);
            return;
        }
        let Some(rel) = self.ino_to_path.get(&ino).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        if self.cluster_mode {
            let meta_opt = self.cluster_files.get(&ino).filter(|c| c.dirty).map(|cf| {
                (cf.size, cf.surviving_base_size, cf.base_digest.clone())
            });
            if let Some((cf_size, surviving, base_digest)) = meta_opt {
                let start = offset as u64;
                if start >= cf_size || size == 0 {
                    reply.data(&[]);
                    return;
                }
                let end = start.saturating_add(size as u64).min(cf_size);
                let cs = crate::chunk::CHUNK_SIZE as u64;
                let mut out = Vec::with_capacity((end - start) as usize);
                let mut cur = start;
                while cur < end {
                    let idx = cur / cs;
                    let in_chunk = (cur % cs) as usize;
                    let chunk_end = ((idx + 1) * cs).min(end);
                    let need = (chunk_end - cur) as usize;
                    let dirty_slice_copied = self
                        .cluster_files
                        .get(&ino)
                        .and_then(|cf| cf.dirty_chunks.get(&idx))
                        .map(|d| {
                            for k in 0..need {
                                let pos = in_chunk + k;
                                out.push(if pos < d.len() { d[pos] } else { 0u8 });
                            }
                        })
                        .is_some();
                    if dirty_slice_copied {
                        // copied directly from borrowed dirty chunk (no full BTreeMap clone)
                    } else if idx * cs < surviving {
                        let avail = (surviving - idx * cs).min(cs) as usize;
                        match self.read_remote_chunk(
                            &rel,
                            idx,
                            avail,
                            Some(base_digest.as_str()),
                        ) {
                            Ok(buf) => {
                                for k in 0..need {
                                    let pos = in_chunk + k;
                                    out.push(if pos < buf.len() { buf[pos] } else { 0u8 });
                                }
                            }
                            Err(e) => {
                                reply.error(e);
                                return;
                            }
                        }
                    } else {
                        out.extend(std::iter::repeat(0u8).take(need));
                    }
                    cur = chunk_end;
                }
                reply.data(&out);
                return;
            }
        }
        let block_size = self.read_ahead_bytes.max(131072) as u64;
        let cur_start = offset as u64;
        let end = cur_start.saturating_add(size as u64);

        // Zero-copy fast path when the entire FUSE read sits inside a single cached 4 MiB block.
        let first_block_off = (cur_start / block_size) * block_size;
        if (end.saturating_sub(first_block_off)) <= block_size {
            let block = match self.remote_read_block(&rel, first_block_off, block_size as usize) {
                Ok(b) => b,
                Err(e) => {
                    reply.error(e);
                    return;
                }
            };
            let in_block = (cur_start - first_block_off) as usize;
            if block.is_empty() || in_block >= block.len() {
                reply.data(&[]);
                return;
            }
            let take = (block.len() - in_block).min(size as usize);
            reply.data(&block[in_block..in_block + take]);
            return;
        }

        let mut out = Vec::with_capacity(size as usize);
        let mut cur = cur_start;

        while cur < end {
            let block_off = (cur / block_size) * block_size;
            let block = match self.remote_read_block(&rel, block_off, block_size as usize) {
                Ok(b) => b,
                Err(e) => {
                    reply.error(e);
                    return;
                }
            };
            if block.is_empty() {
                break;
            }
            let in_block = (cur - block_off) as usize;
            if in_block >= block.len() {
                break;
            }
            let avail = block.len() - in_block;
            let take = avail.min((end - cur) as usize);
            out.extend_from_slice(&block[in_block..in_block + take]);
            cur += take as u64;
            if (block.len() as u64) < block_size {
                break;
            }
        }
        reply.data(&out);
    }

    fn write(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        data: &[u8],
        _: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyWrite,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let Some(rel) = self.ino_to_path.get(&ino).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let off = offset as u64;

        if self.cluster_mode {
            if !self.cluster_files.contains_key(&ino) {
                let Ok(st) = self.remote_stat(&rel) else {
                    reply.error(libc::EIO);
                    return;
                };
                self.cluster_files.insert(
                    ino,
                    ClusterFileState {
                        rel_path: rel.clone(),
                        base_digest: st.digest,
                        size: st.size,
                        base_size: st.size,
                        surviving_base_size: st.size,
                        dirty_chunks: BTreeMap::new(),
                        dirty: false,
                    },
                );
            }
            let cs = crate::chunk::CHUNK_SIZE as u64;
            let mut written = 0usize;
            while written < data.len() {
                let cur_off = off + written as u64;
                let idx = cur_off / cs;
                let in_chunk = (cur_off % cs) as usize;
                let take = (data.len() - written).min(crate::chunk::CHUNK_SIZE - in_chunk);

                let need_load = self
                    .cluster_files
                    .get(&ino)
                    .map(|cf| !cf.dirty_chunks.contains_key(&idx) && idx * cs < cf.surviving_base_size)
                    .unwrap_or(false);
                if need_load {
                    let (surviving, base_digest) = {
                        let cf = self.cluster_files.get(&ino).unwrap();
                        (cf.surviving_base_size, cf.base_digest.clone())
                    };
                    let avail = (surviving - idx * cs).min(cs) as usize;
                    match self.read_remote_chunk(&rel, idx, avail, Some(base_digest.as_str())) {
                        Ok(buf) => {
                            if let Some(cf) = self.cluster_files.get_mut(&ino) {
                                cf.dirty_chunks.insert(idx, buf);
                            }
                        }
                        Err(e) => {
                            reply.error(e);
                            return;
                        }
                    }
                }
                if let Some(cf) = self.cluster_files.get_mut(&ino) {
                    let buf = cf.dirty_chunks.entry(idx).or_default();
                    if buf.len() < in_chunk + take {
                        buf.resize(in_chunk + take, 0u8);
                    }
                    buf[in_chunk..in_chunk + take].copy_from_slice(&data[written..written + take]);
                    cf.size = cf.size.max(cur_off + take as u64);
                    cf.dirty = true;
                }
                written += take;
            }
            self.dirty_inos.insert(ino);
            self.invalidate_cache_for(&rel);
            reply.written(data.len() as u32);
            return;
        }

        if self.write_buffer_bytes == 0 {
            let off_s = off.to_string();
            let res = self.send_with_retry(|c| {
                c.put(self.url("write"))
                    .query(&[
                        ("volume", self.volume.as_str()),
                        ("path", rel.as_str()),
                        ("offset", off_s.as_str()),
                    ])
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(data.to_vec())
            });
            return match res {
                Ok(_) => {
                    self.dirty_inos.insert(ino);
                    self.invalidate_cache_for(&rel);
                    reply.written(data.len() as u32);
                }
                Err(e) => reply.error(e),
            };
        }

        // Coalesce contiguous writes in bounded RAM write buffer before issuing binary PUT.
        let can_append = self
            .write_bufs
            .get(&ino)
            .is_some_and(|wb| wb.offset + wb.data.len() as u64 == off);
        if !can_append {
            if let Err(e) = self.flush_write_buf(ino) {
                reply.error(e);
                return;
            }
        }
        let wb = self.write_bufs.entry(ino).or_insert_with(|| WriteBuf {
            rel_path: rel.clone(),
            offset: off,
            data: Vec::with_capacity(self.write_buffer_bytes.min(4 * 1024 * 1024)),
        });
        wb.data.extend_from_slice(data);
        let buf_len = wb.data.len();
        self.dirty_inos.insert(ino);
        self.invalidate_cache_for(&rel);
        if buf_len >= self.write_buffer_bytes {
            if let Err(e) = self.flush_write_buf(ino) {
                reply.error(e);
                return;
            }
        }
        reply.written(data.len() as u32);
    }

    fn setattr(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        if let Some(new_size) = size {
            if self.cluster_mode {
                let Some(rel) = self.ino_to_path.get(&ino).cloned() else {
                    reply.error(libc::ENOENT);
                    return;
                };
                if !self.cluster_files.contains_key(&ino) {
                    let st = match self.remote_stat(&rel) {
                        Ok(s) if s.exists => s,
                        Ok(_) => {
                            reply.error(libc::ENOENT);
                            return;
                        }
                        Err(e) => {
                            reply.error(e);
                            return;
                        }
                    };
                    self.cluster_files.insert(
                        ino,
                        ClusterFileState {
                            rel_path: rel.clone(),
                            base_digest: st.digest,
                            size: st.size,
                            base_size: st.size,
                            surviving_base_size: st.size,
                            dirty_chunks: BTreeMap::new(),
                            dirty: false,
                        },
                    );
                }
                if let Some(cf) = self.cluster_files.get_mut(&ino) {
                    apply_cluster_truncate(cf, new_size);
                }
                self.dirty_inos.insert(ino);
                self.invalidate_cache_for(&rel);
                reply.attr(&ATTR_TTL, &self.make_attr(ino, false, new_size, 0));
                return;
            }
            if let Err(e) = self.flush_write_buf(ino) {
                reply.error(e);
                return;
            }
            let Some(rel) = self.ino_to_path.get(&ino).cloned() else {
                reply.error(libc::ENOENT);
                return;
            };
            let body = json!({ "volume": self.volume, "path": rel, "size": new_size });
            if let Err(e) = self.send_with_retry(|c| c.post(self.url("truncate")).json(&body)) {
                reply.error(e);
                return;
            }
            self.dirty_inos.insert(ino);
            self.invalidate_cache_for(&rel);
        }
        let Some(rel) = self.ino_to_path.get(&ino).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        if ino == 1 {
            reply.attr(&ATTR_TTL, &self.make_attr(1, true, 0, 0));
            return;
        }
        match self.remote_stat(&rel) {
            Ok(st) if st.exists => {
                reply.attr(&ATTR_TTL, &self.make_attr(ino, st.kind == "dir", st.size, st.mtime));
            }
            Ok(_) => {
                if let Some(cf) = self.cluster_files.get(&ino).filter(|c| c.dirty) {
                    reply.attr(&ATTR_TTL, &self.make_attr(ino, false, cf.size, 0));
                } else {
                    reply.error(libc::ENOENT);
                }
            }
            Err(libc::ENOENT) => {
                if let Some(cf) = self.cluster_files.get(&ino).filter(|c| c.dirty) {
                    reply.attr(&ATTR_TTL, &self.make_attr(ino, false, cf.size, 0));
                } else {
                    reply.error(libc::ENOENT);
                }
            }
            Err(e) => reply.error(e),
        }
    }

    fn flush(&mut self, _: &Request<'_>, ino: u64, fh: u64, _: u64, reply: ReplyEmpty) {
        // Only commit on the closing WRITER handle when no other writer remains open.
        // Concurrent readers (ffprobe, thumbnailers) must never trigger a mid-write commit!
        let is_writer = self.open_handles.get(&fh).copied().unwrap_or(false);
        if !is_writer {
            reply.ok();
            return;
        }
        let writers = self.open_writers.get(&ino).copied().unwrap_or(0);
        let res = if writers <= 1 && self.dirty_inos.contains(&ino) {
            self.fsync_file(ino)
        } else {
            self.flush_write_buf(ino).and_then(|()| {
                if let Some(prev) = self.sticky_errs.get(&ino).copied() {
                    Err(prev)
                } else {
                    Ok(())
                }
            })
        };
        match res {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn fsync(&mut self, _: &Request<'_>, ino: u64, _: u64, _: bool, reply: ReplyEmpty) {
        match self.fsync_file(ino) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        _flags: i32,
        _: Option<u64>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        let is_writer = self.open_handles.remove(&fh).unwrap_or(false);
        let mut last_writer = false;
        if is_writer {
            if let Some(cnt) = self.open_writers.get_mut(&ino) {
                if *cnt > 1 {
                    *cnt -= 1;
                } else {
                    self.open_writers.remove(&ino);
                    last_writer = true;
                }
            }
        }
        if last_writer && self.dirty_inos.contains(&ino) {
            match self.fsync_file(ino) {
                Ok(()) => {
                    if self.cluster_files.get(&ino).is_some_and(|cf| !cf.dirty) {
                        self.cluster_files.remove(&ino);
                    }
                    reply.ok();
                }
                Err(e) => reply.error(e),
            }
        } else {
            if last_writer && self.cluster_files.get(&ino).is_some_and(|cf| !cf.dirty) {
                self.cluster_files.remove(&ino);
            }
            reply.ok();
        }
    }

    fn unlink(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent_path) = self.ino_to_path.get(&parent).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let rel = Self::join_path(&parent_path, name_str);
        if self.cluster_mode {
            return match self.cluster_delete_file(&rel, None) {
                Ok(()) => {
                    if let Some(ino) = self.path_to_ino.remove(&rel) {
                        self.write_bufs.remove(&ino);
                        self.cluster_files.remove(&ino);
                        self.dirty_inos.remove(&ino);
                        self.sticky_errs.remove(&ino);
                        self.open_writers.remove(&ino);
                        self.ino_to_path.remove(&ino);
                    }
                    self.invalidate_cache_for(&rel);
                    reply.ok();
                }
                Err(e) => reply.error(e),
            };
        }
        let body = json!({ "volume": self.volume, "path": rel });
        match self.send_with_retry(|c| c.post(self.url("unlink")).json(&body)) {
            Ok(_) => {
                // Only clear client buffers AFTER server confirms deletion!
                if let Some(ino) = self.path_to_ino.remove(&rel) {
                    self.write_bufs.remove(&ino);
                    self.dirty_inos.remove(&ino);
                    self.sticky_errs.remove(&ino);
                    self.open_writers.remove(&ino);
                    self.ino_to_path.remove(&ino);
                }
                self.invalidate_cache_for(&rel);
                reply.ok();
            }
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        let (Some(p1), Some(p2)) = (
            self.ino_to_path.get(&parent).cloned(),
            self.ino_to_path.get(&newparent).cloned(),
        ) else {
            reply.error(libc::ENOENT);
            return;
        };
        let (Some(n1), Some(n2)) = (name.to_str(), newname.to_str()) else {
            reply.error(libc::EINVAL);
            return;
        };
        let from = Self::join_path(&p1, n1);
        let to = Self::join_path(&p2, n2);
        if self.cluster_mode {
            // P0-A: commit any dirty local source state BEFORE reading linearizable leader size/digest,
            // so `rename()` never copies stale/empty metadata from a lagging follower over `dst`.
            let mut local_committed_digest: Option<String> = None;
            if let Some(&ino) = self.path_to_ino.get(&from) {
                let was_dirty = self.cluster_files.get(&ino).is_some_and(|cf| cf.dirty);
                if let Err(e) = self.cluster_commit_file(ino) {
                    reply.error(e);
                    return;
                }
                if was_dirty {
                    local_committed_digest = self
                        .cluster_files
                        .get(&ino)
                        .map(|cf| cf.base_digest.clone())
                        .filter(|d| !d.is_empty());
                }
            }
            let st = match self.remote_stat_linearizable(&from) {
                Ok(s) if s.exists => s,
                Ok(_) => {
                    reply.error(libc::ENOENT);
                    return;
                }
                Err(e) => {
                    reply.error(e);
                    return;
                }
            };
            if let Some(ref exp) = local_committed_digest {
                if !st.digest.is_empty() && st.digest != *exp {
                    reply.error(libc::ESTALE);
                    return;
                }
            }
            if st.kind == "dir" {
                // Full directory tree atomic rename requires the upcoming `RenameTree` Raft action.
                reply.error(libc::ENOTSUP);
                return;
            }
            let cs = crate::chunk::CHUNK_SIZE as u64;
            let count = if st.size == 0 { 0 } else { (st.size + cs - 1) / cs };
            let mut refs = Vec::with_capacity(count as usize);
            let mut hasher = blake3::Hasher::new();
            let src_expected = if !st.digest.is_empty() {
                Some(st.digest.as_str())
            } else {
                None
            };
            for idx in 0..count {
                let len = (st.size - idx * cs).min(cs) as usize;
                let buf = match self.read_remote_chunk(&from, idx, len, src_expected) {
                    Ok(b) => b,
                    Err(e) => {
                        reply.error(e);
                        return;
                    }
                };
                hasher.update(&buf);
                let id = match self.cas_upload_chunk(&to, idx * cs, &buf) {
                    Ok(i) => i,
                    Err(e) => {
                        reply.error(e);
                        return;
                    }
                };
                refs.push(crate::chunk::ChunkRef {
                    id,
                    offset: idx * cs,
                    size: len,
                });
            }
            let digest = format!("blake3:{}", hasher.finalize().to_hex());
            if let Err(e) = self.cluster_commit_delta(&to, st.size, &digest, &refs, None) {
                reply.error(e);
                return;
            }
            if from != to {
                // Guard deletion with expected source digest so concurrent overwrites are never lost.
                let expected_src = if !st.digest.is_empty() {
                    Some(st.digest.as_str())
                } else {
                    Some(digest.as_str())
                };
                if let Err(e) = self.cluster_delete_file(&from, expected_src) {
                    reply.error(e);
                    return;
                }
            }
            if let Some(old_ino) = self.path_to_ino.remove(&from) {
                self.ino_to_path.insert(old_ino, to.clone());
                self.path_to_ino.insert(to.clone(), old_ino);
                if let Some(cf) = self.cluster_files.get_mut(&old_ino) {
                    cf.rel_path = to.clone();
                    cf.base_digest = digest;
                }
            }
            self.invalidate_cache_for(&from);
            self.invalidate_cache_for(&to);
            reply.ok();
            return;
        }
        let prefix = format!("{from}/");
        // Flush any buffered writes on `from` AND any descendants under `from/`.
        let to_flush: Vec<u64> = self
            .path_to_ino
            .iter()
            .filter(|(k, _)| *k == &from || k.starts_with(&prefix))
            .map(|(_, &ino)| ino)
            .collect();
        for ino in &to_flush {
            if let Err(e) = self.flush_write_buf(*ino) {
                reply.error(e);
                return;
            }
        }
        let body = json!({ "volume": self.volume, "from": from, "to": to });
        match self.send_with_retry(|c| c.post(self.url("rename")).json(&body)) {
            Ok(_) => {
                for ino in &to_flush {
                    self.dirty_inos.remove(ino);
                }
                self.invalidate_cache_for(&from);
                self.invalidate_cache_for(&to);
                // Update in-memory inode mapping for renamed file or subtree
                let keys: Vec<(String, u64)> = self
                    .path_to_ino
                    .iter()
                    .filter(|(k, _)| *k == &from || k.starts_with(&prefix))
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                for (old_k, ino) in keys {
                    self.path_to_ino.remove(&old_k);
                    let new_k = if old_k == from {
                        to.clone()
                    } else {
                        format!("{to}/{}", old_k.strip_prefix(&prefix).unwrap())
                    };
                    // Detach any overwritten destination inode so an old FD cannot clobber the replacement!
                    if let Some(old_dst_ino) = self.path_to_ino.remove(&new_k) {
                        if old_dst_ino != ino {
                            self.ino_to_path.remove(&old_dst_ino);
                            self.write_bufs.remove(&old_dst_ino);
                            self.dirty_inos.remove(&old_dst_ino);
                            self.sticky_errs.remove(&old_dst_ino);
                            self.open_writers.remove(&old_dst_ino);
                        }
                    }
                    self.ino_to_path.insert(ino, new_k.clone());
                    self.path_to_ino.insert(new_k, ino);
                }
                reply.ok();
            }
            Err(e) => reply.error(e),
        }
    }

    fn statfs(&mut self, _: &Request<'_>, _: u64, reply: ReplyStatfs) {
        let bsize = 4096u32;
        match self.send_with_retry(|c| c.get(self.url("statfs"))) {
            Ok(raw) => match serde_json::from_slice::<RemoteStatfsResp>(&raw) {
                Ok(st) => {
                    let blocks = st.disk_total / bsize as u64;
                    let bfree = st.disk_free / bsize as u64;
                    reply.statfs(blocks, bfree, bfree, 1_000_000, 900_000, bsize, 255, bsize);
                }
                Err(_) => reply.error(libc::EIO),
            },
            Err(e) => reply.error(e),
        }
    }
}

pub fn parse_remotes_and_pins(
    raw_remote: &str,
    raw_pin: Option<&str>,
) -> Vec<(String, Option<String>)> {
    let urls: Vec<String> = raw_remote
        .split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let pins: Vec<String> = raw_pin
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    urls.into_iter()
        .enumerate()
        .map(|(i, u)| {
            let p = if pins.is_empty() {
                None
            } else if pins.len() == 1 {
                Some(pins[0].clone())
            } else {
                pins.get(i).cloned()
            };
            (u, p)
        })
        .collect()
}

pub fn mount_posix(opts: PosixMountOptions, mountpoint: &Path) -> io::Result<()> {
    let specs = parse_remotes_and_pins(&opts.remote, opts.tls_pin.as_deref());
    if specs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one --remote URL is required",
        ));
    }
    let mut remotes = Vec::with_capacity(specs.len());
    for (url, pin) in specs {
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(8)
            .pool_idle_timeout(Duration::from_secs(15))
            .tcp_nodelay(true)
            .tcp_keepalive(Duration::from_secs(15));
        if url.starts_with("https://") {
            let tls_cfg =
                crate::tls::build_pinned_client_config(pin.as_deref(), opts.tls_tofu, &url)?;
            builder = builder.use_preconfigured_tls(tls_cfg);
        }
        let c = builder.build().map_err(io::Error::other)?;
        remotes.push((url, c));
    }
    let mut ino_to_path = BTreeMap::new();
    let mut path_to_ino = HashMap::new();
    ino_to_path.insert(1, String::new());
    path_to_ino.insert(String::new(), 1);

    let mut fs = RemotePosixFs {
        remotes,
        active_remote: std::sync::atomic::AtomicUsize::new(0),
        active_read_remote: std::sync::atomic::AtomicUsize::new(0),
        last_rtt_probe: std::sync::Mutex::new(None),
        cluster_mode: false,
        volume: opts.volume.clone(),
        token: opts.token,
        cache_ram_bytes: opts.cache_ram_bytes,
        // Clamp client read-ahead <= 16 MiB and write buffer <= 32 MiB to match server limits.
        read_ahead_bytes: opts.read_ahead_bytes.min(16 * 1024 * 1024),
        write_buffer_bytes: opts.write_buffer_bytes.min(32 * 1024 * 1024),
        retry_timeout: opts.retry_timeout,
        uid: opts.uid,
        gid: opts.gid,
        ino_to_path,
        path_to_ino,
        next_ino: 2,
        read_cache: HashMap::new(),
        read_cache_order: VecDeque::new(),
        read_cache_used: 0,
        in_flight_reads: HashMap::new(),
        last_read_pos: None,
        cache_gen: 0,
        write_bufs: HashMap::new(),
        dirty_inos: std::collections::HashSet::new(),
        sticky_errs: HashMap::new(),
        open_writers: HashMap::new(),
        open_handles: HashMap::new(),
        next_fh: 1,
        cluster_files: HashMap::new(),
        attr_cache: HashMap::new(),
        cached_file_ver: HashMap::new(),
    };

    // Fail closed if the remote volume is unreachable before mounting.
    fs.remote_stat("")
        .map_err(|_| io::Error::other("remote MeshFS volume unreachable or unauthorized"))?;
    fs.cluster_mode = fs.detect_cluster_mode()?;
    fs.refresh_nearest_read_remote(true);
    if fs.cluster_mode {
        tracing::info!(volume = %opts.volume, "RemotePosixFs mounted in OpenRaft cluster CAS-delta mode");
    }

    let mut mount_opts = vec![
        MountOption::FSName(format!("meshfs-posix:{}", opts.volume)),
        MountOption::DefaultPermissions,
        MountOption::NoAtime,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::RW,
    ];
    if opts.allow_other {
        mount_opts.push(MountOption::AllowOther);
    }
    fuser::mount2(fs, mountpoint, &mount_opts)
}

fn remote_ver_changed(prev: &(String, u64, u64), next: &(String, u64, u64)) -> bool {
    if !prev.0.is_empty() && !next.0.is_empty() {
        prev.0 != next.0
    } else {
        prev.1 != next.1 || prev.2 != next.2
    }
}

fn apply_cluster_truncate(cf: &mut ClusterFileState, new_size: u64) {
    let cs = crate::chunk::CHUNK_SIZE as u64;
    let keep_chunks = if new_size == 0 {
        0
    } else {
        (new_size + cs - 1) / cs
    };
    cf.dirty_chunks.retain(|&idx, _| idx < keep_chunks);
    if new_size > 0 && new_size % cs != 0 {
        let tail_idx = keep_chunks - 1;
        let tail_len = (new_size % cs) as usize;
        if let Some(buf) = cf.dirty_chunks.get_mut(&tail_idx) {
            if buf.len() > tail_len {
                buf.truncate(tail_len);
            }
        }
    }
    if new_size < cf.surviving_base_size {
        cf.surviving_base_size = new_size;
    }
    cf.size = new_size;
    cf.dirty = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_truncate_shrink_then_extend_preserves_surviving_base_prefix() {
        let cs = crate::chunk::CHUNK_SIZE as u64;
        let mut cf = ClusterFileState {
            rel_path: "doc.bin".to_string(),
            base_digest: "blake3:abc".to_string(),
            size: cs + 1024,
            base_size: cs + 1024,
            surviving_base_size: cs + 1024,
            dirty_chunks: BTreeMap::new(),
            dirty: false,
        };
        cf.dirty_chunks.insert(0, vec![7u8; cs as usize]);
        cf.dirty_chunks.insert(1, vec![9u8; 1024]);

        // Shrink to 100 bytes: surviving_base_size shrinks to 100, chunk 1 dropped, chunk 0 truncated.
        apply_cluster_truncate(&mut cf, 100);
        assert_eq!(cf.size, 100);
        assert_eq!(cf.surviving_base_size, 100);
        assert!(!cf.dirty_chunks.contains_key(&1));
        assert_eq!(cf.dirty_chunks.get(&0).unwrap().len(), 100);
        assert!(cf.dirty);

        // Extend to 2048 bytes: surviving_base_size MUST stay 100 so bytes [100..2048) zero-fill.
        apply_cluster_truncate(&mut cf, 2048);
        assert_eq!(cf.size, 2048);
        assert_eq!(cf.surviving_base_size, 100);
    }

    #[test]
    fn select_best_peer_idx_prefers_lowest_rtt_among_up_to_date_peers() {
        let probes = vec![
            (0, Duration::from_millis(5), Some(100)),  // fastest but lagging
            (1, Duration::from_millis(45), Some(120)), // up to date, higher RTT
            (2, Duration::from_millis(12), Some(120)), // up to date, lowest RTT
        ];
        assert_eq!(select_best_peer_idx(&probes), Some(2));

        // Legacy peers without applied_index remain eligible when no peer reports applied_index.
        let legacy = vec![
            (0, Duration::from_millis(30), None),
            (1, Duration::from_millis(8), None),
        ];
        assert_eq!(select_best_peer_idx(&legacy), Some(1));
        assert_eq!(select_best_peer_idx(&[]), None);
    }

    #[test]
    fn remote_ver_changed_detects_digest_size_and_mtime_updates() {
        let v1 = ("blake3:aaa".to_string(), 100, 1000);
        let v1_same = ("blake3:aaa".to_string(), 100, 1000);
        let v2_digest = ("blake3:bbb".to_string(), 100, 1000);
        let v2_size = (String::new(), 105, 1000);
        let v2_mtime = (String::new(), 100, 1005);
        assert!(!remote_ver_changed(&v1, &v1_same));
        assert!(remote_ver_changed(&v1, &v2_digest));
        assert!(remote_ver_changed(&v1, &v2_size));
        assert!(remote_ver_changed(&v1, &v2_mtime));
    }
}
