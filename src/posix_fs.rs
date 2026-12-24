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

const ATTR_TTL: Duration = Duration::from_secs(1);
const ENTRY_TTL: Duration = Duration::from_secs(1);
const READ_PREFETCH_DEPTH: usize = 3;

#[derive(Debug, Clone, Deserialize)]
struct RemoteStat {
    exists: bool,
    kind: String,
    size: u64,
    #[serde(default)]
    mtime: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteDirEntry {
    name: String,
    kind: String,
    #[serde(default)]
    _size: u64,
    #[serde(default)]
    _mtime: u64,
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
    client: Client,
    remote: String,
    /// Optional multi-remote cluster endpoints with independent per-node TLS 1.3 clients.
    remotes: Vec<(String, Client)>,
    active_remote: std::sync::atomic::AtomicUsize,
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

    fn invalidate_cache_for(&mut self, rel_path: &str) {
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

    fn send_with_retry<F>(&self, build: F) -> Result<Bytes, i32>
    where
        F: Fn(&Client) -> reqwest::blocking::RequestBuilder,
    {
        let deadline = Instant::now() + self.retry_timeout;
        let mut backoff = Duration::from_millis(100);
        let total_remotes = self.remotes.len().max(1);
        loop {
            let idx = self
                .active_remote
                .load(std::sync::atomic::Ordering::Relaxed)
                % total_remotes;
            let (_, ref active_client) = self.remotes[idx];
            let req = self.auth(build(active_client));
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
                        return Err(libc::ENOTEMPTY);
                    } else if status == 400 {
                        return Err(libc::EINVAL);
                    } else if status == 413 {
                        return Err(libc::EFBIG);
                    } else if status == 507 {
                        return Err(libc::ENOSPC);
                    } else if status == 503 && total_remotes > 1 {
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

    fn remote_stat(&self, rel_path: &str) -> Result<RemoteStat, i32> {
        let b = self.send_with_retry(|c| {
            c.get(self.url("stat"))
                .query(&[("volume", self.volume.as_str()), ("path", rel_path)])
        })?;
        serde_json::from_slice(&b).map_err(|_| libc::EIO)
    }

    fn remote_readdir(&self, rel_path: &str) -> Result<Vec<RemoteDirEntry>, i32> {
        let b = self.send_with_retry(|c| {
            c.get(self.url("readdir"))
                .query(&[("volume", self.volume.as_str()), ("path", rel_path)])
        })?;
        let r: RemoteReaddirResp = serde_json::from_slice(&b).map_err(|_| libc::EIO)?;
        Ok(r.entries)
    }

    fn flush_write_buf(&mut self, ino: u64) -> Result<(), i32> {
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
        let (base, active_client) = self.active_endpoint();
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
        let bytes = self.send_with_retry(|c| {
            c.get(self.url("read"))
                .query(&[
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
        match self.remote_stat(&rel) {
            Ok(st) if st.exists => {
                let ino = self.alloc_ino(&rel);
                let mut size = st.size;
                if let Some(wb) = self.write_bufs.get(&ino) {
                    size = size.max(wb.offset + wb.data.len() as u64);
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
        match self.remote_stat(&rel) {
            Ok(st) if st.exists => {
                let mut size = st.size;
                if let Some(wb) = self.write_bufs.get(&ino) {
                    size = size.max(wb.offset + wb.data.len() as u64);
                }
                reply.attr(&ATTR_TTL, &self.make_attr(ino, st.kind == "dir", size, st.mtime));
            }
            Ok(_) => reply.error(libc::ENOENT),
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
        if self.ino_to_path.contains_key(&ino) {
            let acc = flags & libc::O_ACCMODE;
            let is_writer = acc == libc::O_WRONLY || acc == libc::O_RDWR;
            if is_writer {
                *self.open_writers.entry(ino).or_insert(0) += 1;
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
            Ok(_) => reply.error(libc::ENOENT),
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
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        } else {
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
    let (primary_remote, primary_client) = remotes[0].clone();

    let mut ino_to_path = BTreeMap::new();
    let mut path_to_ino = HashMap::new();
    ino_to_path.insert(1, String::new());
    path_to_ino.insert(String::new(), 1);

    let fs = RemotePosixFs {
        client: primary_client,
        remote: primary_remote,
        remotes,
        active_remote: std::sync::atomic::AtomicUsize::new(0),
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
    };

    // Fail closed if the remote volume is unreachable before mounting.
    fs.remote_stat("")
        .map_err(|_| io::Error::other("remote MeshFS volume unreachable or unauthorized"))?;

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
