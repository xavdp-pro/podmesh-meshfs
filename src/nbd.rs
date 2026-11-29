//! Crash-Consistent Block Engine (`meshfs-nbd`) for KVM/QEMU Volumes
//!
//! Implements the Council-mandated Lot 1.1 block engine architecture:
//! 1. Local Unix Domain Socket NBD server (`nbd+unix://`) speaking Fixed Newstyle protocol
//!    (`NBD_OPT_GO`, `NBD_OPT_INFO`, `NBD_OPT_EXPORT_NAME`, `NBD_CMD_READ`, `NBD_CMD_WRITE`,
//!    `NBD_CMD_FLUSH`, `NBD_CMD_FLAG_FUA`, `NBD_CMD_TRIM`, `NBD_CMD_WRITE_ZEROES`, `NBD_CMD_DISC`).
//!    `NBD_FLAG_CAN_MULTI_CONN` is strictly omitted (single active writer per volume).
//! 2. `FS_NOCOW_FL` (`chattr +C`) applied on 0-byte backing image creation before sparse sizing,
//!    avoiding pathological Btrfs CoW extent fragmentation under 4 KiB random guest writes while
//!    still allowing `ioctl(FICLONE)` snapshots strictly at `NBD_CMD_FLUSH` boundaries.
//! 3. Double-buffered, BLAKE3-checksummed binary metadata journal (`meta.journal`, two alternating
//!    slots synced via `fdatasync`) persisting a 4-state `64 KiB` sub-chunk extent map:
//!      - `00` = `Unhydrated` (backed by base CAS manifest if present, else zero)
//!      - `01` = `KnownZero`  (explicit `TRIM` / `WRITE_ZEROES`, never resurrects backing data)
//!      - `10` = `Clean`      (hydrated into `active.raw`, unmodified since hydration)
//!      - `11` = `Dirty`      (modified by guest write in `active.raw`)
//!    plus a `dirty_since_epoch` bitmap (1 bit per `64 KiB` sub-chunk) for WAN/LAN epoch deltas.
//! 4. Lease-gated local self-fencing (`lease.json` + in-memory guard): every mutating command and
//!    `NBD_CMD_FLUSH` validates `fencing_epoch`, `!fenced`, and `now_ms <= expires_at_ms` before
//!    acknowledging; on lease expiry or epoch supersession, `meshfs-nbd` returns `EIO` and severs
//!    the socket so QEMU (`werror=stop,rerror=stop`) pauses the guest cleanly (`io-error`).
//! 5. Flush-delimited `FICLONE` epoch snapshots and BLAKE3-authenticated sub-chunk delta bundles
//!    (`export-epoch` / `import-epoch`) with atomic staging promotion on WAN/LAN standbys.

use crate::chunk::{blake3_digest, ChunkStore, CHUNK_SIZE};
use crate::storage::StorageDriver;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::{info, warn};

/// Sub-chunk tracking granularity: 64 KiB (`64` sub-chunks per `4 MiB` CAS chunk).
pub const SUBCHUNK_SIZE: u64 = 64 * 1024;

// NBD protocol constants (Fixed Newstyle)
const NBD_MAGIC: u64 = 0x4e42444d41474943; // "NBDMAGIC"
const IHAVEOPT: u64 = 0x49484156454f5054; // "IHAVEOPT"
const NBD_OPT_REPLY_MAGIC: u64 = 0x0003e889045565a9;
const NBD_REQUEST_MAGIC: u32 = 0x25609513;
const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x67446698;

const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1 << 0;
const NBD_FLAG_NO_ZEROES: u16 = 1 << 1;
const NBD_FLAG_C_NO_ZEROES: u32 = 1 << 1;

// Transmission flags (single-writer: NBD_FLAG_CAN_MULTI_CONN intentionally NOT set)
const NBD_FLAG_HAS_FLAGS: u16 = 1 << 0;
const NBD_FLAG_SEND_FLUSH: u16 = 1 << 2;
const NBD_FLAG_SEND_FUA: u16 = 1 << 3;
const NBD_FLAG_SEND_TRIM: u16 = 1 << 5;
const NBD_FLAG_SEND_WRITE_ZEROES: u16 = 1 << 6;

// Option codes
const NBD_OPT_EXPORT_NAME: u32 = 1;
const NBD_OPT_ABORT: u32 = 2;
const NBD_OPT_LIST: u32 = 3;
const NBD_OPT_INFO: u32 = 6;
const NBD_OPT_GO: u32 = 7;

// Option replies
const NBD_REP_ACK: u32 = 1;
const NBD_REP_SERVER: u32 = 2;
const NBD_REP_INFO: u32 = 3;
const NBD_REP_ERR_UNSUP: u32 = (1 << 31) | 1;

// Info types
const NBD_INFO_EXPORT: u16 = 0;
const NBD_INFO_BLOCK_SIZE: u16 = 3;

// Command types & flags
const NBD_CMD_READ: u16 = 0;
const NBD_CMD_WRITE: u16 = 1;
const NBD_CMD_DISC: u16 = 2;
const NBD_CMD_FLUSH: u16 = 3;
const NBD_CMD_TRIM: u16 = 4;
const NBD_CMD_WRITE_ZEROES: u16 = 6;

const NBD_CMD_FLAG_FUA: u16 = 1 << 0;

// NBD wire errno values
const NBD_OK: u32 = 0;
const NBD_EIO: u32 = 5;
const NBD_EINVAL: u32 = 22;

// Journal binary layout
const JOURNAL_MAGIC: &[u8; 8] = b"MFNBDJ01";
const EPOCH_BUNDLE_MAGIC: &[u8; 8] = b"MFNBDE01";

// Linux ioctl / fallocate constants for NOCOW and hole punching
#[cfg(target_os = "linux")]
const FS_IOC_GETFLAGS: libc::Ioctl = 0x80086601u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const FS_IOC_SETFLAGS: libc::Ioctl = 0x40086602u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const FS_NOCOW_FL: libc::c_long = 0x00800000;

/// 4-state extent status for each `64 KiB` sub-chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SubChunkState {
    Unhydrated = 0,
    KnownZero = 1,
    Clean = 2,
    Dirty = 3,
}

impl SubChunkState {
    fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::Unhydrated,
            1 => Self::KnownZero,
            2 => Self::Clean,
            _ => Self::Dirty,
        }
    }
}

/// Lease file persisted at `<vol_dir>/lease.json` and checked before every write/flush ack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NbdLease {
    pub fencing_epoch: u64,
    pub holder_id: String,
    /// Unix epoch milliseconds (`0` means unbounded local lab lease until explicitly fenced/superseded).
    pub expires_at_ms: u64,
    pub fenced: bool,
}

/// Optional base CAS image manifest (`4 MiB` BLAKE3 chunk IDs) for lazy read hydration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BaseCasManifest {
    /// Logical size of the volume in bytes (must be a multiple of `SUBCHUNK_SIZE`).
    pub size_bytes: u64,
    /// Ordered `4 MiB` chunk digests (`""` denotes an all-zero sparse 4 MiB chunk).
    pub chunks: Vec<String>,
    /// Whether `FS_NOCOW_FL` succeeded on `active.raw`.
    pub nocow_applied: bool,
}

/// Summary status returned by `meshfs nbd status` or live control socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NbdVolumeStatus {
    pub volume: String,
    pub size_bytes: u64,
    pub subchunk_count: usize,
    pub unhydrated_subchunks: usize,
    pub known_zero_subchunks: usize,
    pub clean_subchunks: usize,
    pub dirty_subchunks: usize,
    pub dirty_since_epoch_subchunks: usize,
    pub meta_seq: u64,
    pub flush_seq: u64,
    pub committed_epoch_seq: u64,
    pub nocow_applied: bool,
    pub lease: NbdLease,
}

/// Metadata returned when creating a flush-delimited epoch snapshot (`btrfs subvolume snapshot -r` or `FICLONE`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochSnapshotReceipt {
    pub volume: String,
    pub epoch_seq: u64,
    pub flush_seq: u64,
    pub changed_subchunks: usize,
    pub snapshot_path: String,
    pub reflink_used: bool,
    #[serde(default)]
    pub snapshot_ms: u64,
}

/// Header embedded inside an exported WAN/LAN `.nbdepoch` delta bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochDeltaHeader {
    pub volume: String,
    pub base_epoch_seq: u64,
    pub target_epoch_seq: u64,
    pub size_bytes: u64,
    #[serde(default)]
    pub base_chunks: Vec<String>,
    pub entries: Vec<EpochDeltaEntry>,
    pub payload_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochDeltaEntry {
    pub subchunk_idx: u32,
    pub state: SubChunkState,
    /// Offset inside binary payload section (only meaningful when `state == Dirty`).
    pub payload_offset: u64,
    pub blake3: String,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Applies `FS_NOCOW_FL` (`chattr +C`) on an empty 0-byte file on Linux Btrfs.
/// Returns `true` if `FS_NOCOW_FL` is active on the file descriptor.
pub fn apply_nocow_flag(file: &File) -> bool {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut flags: libc::c_long = 0;
        if libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &mut flags) != 0 {
            return false;
        }
        flags |= FS_NOCOW_FL;
        if libc::ioctl(file.as_raw_fd(), FS_IOC_SETFLAGS, &flags) != 0 {
            return false;
        }
        let mut verify: libc::c_long = 0;
        if libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &mut verify) == 0 {
            return (verify & FS_NOCOW_FL) != 0;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        false
    }
}

/// Checks whether `FS_NOCOW_FL` is currently set on an existing file.
pub fn check_nocow_flag(file: &File) -> bool {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut flags: libc::c_long = 0;
        if libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &mut flags) == 0 {
            return (flags & FS_NOCOW_FL) != 0;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        false
    }
}

/// Punches a zero hole in `file` on Linux (`FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`),
/// falling back to explicit zero write if the backing filesystem rejects hole punching.
fn punch_hole_or_zero(file: &File, offset: u64, len: u64) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let ret = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset as libc::off_t,
                len as libc::off_t,
            )
        };
        if ret == 0 {
            return Ok(());
        }
    }
    let zeros = vec![0u8; 65536];
    let mut rem = len;
    let mut cur = offset;
    while rem > 0 {
        let step = rem.min(zeros.len() as u64) as usize;
        file.write_all_at(&zeros[..step], cur)?;
        cur += step as u64;
        rem -= step as u64;
    }
    Ok(())
}

/// Core state of a single-writer `meshfs-nbd` volume.
pub struct NbdVolume {
    pub volume: String,
    pub vol_dir: PathBuf,
    pub size_bytes: u64,
    pub subchunk_count: usize,
    active_file: File,
    journal_file: File,
    journal_slot_bytes: u64,
    /// Packed 2-bit state map (`4` sub-chunks per byte).
    extent_map: Vec<u8>,
    /// Packed 1-bit delta map (`8` sub-chunks per byte) tracking changes since `committed_epoch_seq`.
    dirty_epoch_map: Vec<u8>,
    meta_seq: u64,
    flush_seq: u64,
    committed_epoch_seq: u64,
    nocow_applied: bool,
    base_manifest: BaseCasManifest,
    chunk_store: Option<ChunkStore>,
    /// Session `fencing_epoch` bound when the NBD server opened this volume.
    session_epoch: u64,
}

impl NbdVolume {
    pub fn volume_dir(data_dir: &Path, volume: &str) -> PathBuf {
        data_dir.join("nbd").join(volume)
    }

    pub fn active_raw_path(vol_dir: &Path) -> PathBuf {
        let subvol_raw = vol_dir.join("subvol").join("active.raw");
        if subvol_raw.exists() || vol_dir.join("subvol").exists() {
            subvol_raw
        } else {
            vol_dir.join("active.raw")
        }
    }

    fn try_btrfs_subvol_create(path: &Path) -> bool {
        std::process::Command::new("btrfs")
            .arg("subvolume")
            .arg("create")
            .arg(path)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn try_btrfs_subvol_snapshot(src: &Path, dst: &Path, readonly: bool) -> bool {
        let mut cmd = std::process::Command::new("btrfs");
        cmd.arg("subvolume").arg("snapshot");
        if readonly {
            cmd.arg("-r");
        }
        cmd.arg(src).arg(dst);
        cmd.output().map(|o| o.status.success()).unwrap_or(false)
    }

    fn try_btrfs_subvol_delete(path: &Path) -> bool {
        std::process::Command::new("btrfs")
            .arg("subvolume")
            .arg("delete")
            .arg(path)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    fn atomic_exchange_paths(a: &Path, b: &Path) -> io::Result<()> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let ca = CString::new(a.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let cb = CString::new(b.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                ca.as_ptr(),
                libc::AT_FDCWD,
                cb.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn atomic_exchange_paths(a: &Path, b: &Path) -> io::Result<()> {
        let tmp = a.with_extension("swap.tmp");
        let _ = fs::remove_file(&tmp);
        fs::rename(a, &tmp)?;
        if let Err(e) = fs::rename(b, a) {
            let _ = fs::rename(&tmp, a);
            return Err(e);
        }
        fs::rename(&tmp, b)
    }

    /// Initializes a new crash-consistent NBD volume on disk (`NOCOW` active backing file inside a Btrfs subvolume + dual-slot journal).
    pub fn create(
        data_dir: &Path,
        volume: &str,
        size_bytes: u64,
        holder_id: &str,
        fencing_epoch: u64,
        lease_ttl_ms: u64,
        base_chunks: Option<Vec<String>>,
    ) -> io::Result<Self> {
        if size_bytes == 0 || size_bytes % SUBCHUNK_SIZE != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("volume size ({size_bytes}) must be a non-zero multiple of 64 KiB"),
            ));
        }
        let vol_dir = Self::volume_dir(data_dir, volume);
        if Self::active_raw_path(&vol_dir).exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("NBD volume '{volume}' already exists at {}", vol_dir.display()),
            ));
        }
        fs::create_dir_all(vol_dir.join("epochs"))?;

        // Place active.raw inside a dedicated Btrfs subvolume (`<vol_dir>/subvol`) when backed by Btrfs
        // so `FS_NOCOW_FL` (`+C`) coexists with O(1) (~6 ms) read-only Btrfs subvolume snapshots!
        let subvol_dir = vol_dir.join("subvol");
        if !subvol_dir.exists() && !Self::try_btrfs_subvol_create(&subvol_dir) {
            fs::create_dir_all(&subvol_dir)?;
        }

        // 1. Create empty 0-byte active.raw, apply FS_NOCOW_FL first, then set logical sparse size.
        let active_path = subvol_dir.join("active.raw");
        let active_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&active_path)?;
        let nocow_applied = apply_nocow_flag(&active_file);
        active_file.set_len(size_bytes)?;
        active_file.sync_all()?;

        let subchunk_count = (size_bytes / SUBCHUNK_SIZE) as usize;
        let extent_bytes = (subchunk_count + 3) / 4;
        let dirty_bytes = (subchunk_count + 7) / 8;

        // If there is no base CAS manifest, every sub-chunk starts as KnownZero (01);
        // if backed by base CAS chunks, non-empty chunks start as Unhydrated (00).
        let mut extent_map = vec![0u8; extent_bytes];
        let chunks = base_chunks.unwrap_or_default();
        for idx in 0..subchunk_count {
            let cas_idx = (idx as u64 * SUBCHUNK_SIZE / CHUNK_SIZE as u64) as usize;
            let has_backing = chunks
                .get(cas_idx)
                .map(|id| !id.is_empty())
                .unwrap_or(false);
            let st = if has_backing {
                SubChunkState::Unhydrated
            } else {
                SubChunkState::KnownZero
            };
            Self::set_state_in_buf(&mut extent_map, idx, st);
        }

        let base_manifest = BaseCasManifest {
            size_bytes,
            chunks,
            nocow_applied,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&base_manifest)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(vol_dir.join("base_manifest.json"), &manifest_bytes)?;

        let lease = NbdLease {
            fencing_epoch,
            holder_id: holder_id.to_string(),
            expires_at_ms: if lease_ttl_ms == 0 {
                0
            } else {
                now_ms().saturating_add(lease_ttl_ms)
            },
            fenced: false,
        };
        Self::write_lease_atomic(&vol_dir, &lease)?;

        // 2. Create dual-slot binary journal (`meta.journal`, NOCOW + preallocated).
        let slot_bytes = Self::compute_slot_bytes(extent_bytes, dirty_bytes);
        let journal_path = vol_dir.join("meta.journal");
        let journal_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&journal_path)?;
        let _ = apply_nocow_flag(&journal_file);
        journal_file.set_len(slot_bytes * 2)?;

        let chunk_store = ChunkStore::new(data_dir).ok();
        let mut vol = Self {
            volume: volume.to_string(),
            vol_dir: vol_dir.clone(),
            size_bytes,
            subchunk_count,
            active_file,
            journal_file,
            journal_slot_bytes: slot_bytes,
            extent_map,
            dirty_epoch_map: vec![0u8; dirty_bytes],
            meta_seq: 0,
            flush_seq: 0,
            committed_epoch_seq: 0,
            nocow_applied,
            base_manifest,
            chunk_store,
            session_epoch: fencing_epoch,
        };
        vol.persist_journal()?;
        File::open(&vol_dir)?.sync_all()?;
        Ok(vol)
    }

    /// Opens an existing NBD volume and recovers the highest valid BLAKE3-verified journal slot.
    pub fn open(data_dir: &Path, volume: &str) -> io::Result<Self> {
        let vol_dir = Self::volume_dir(data_dir, volume);
        let manifest_bytes = fs::read(vol_dir.join("base_manifest.json"))?;
        let base_manifest: BaseCasManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let size_bytes = base_manifest.size_bytes;
        let subchunk_count = (size_bytes / SUBCHUNK_SIZE) as usize;
        let extent_bytes = (subchunk_count + 3) / 4;
        let dirty_bytes = (subchunk_count + 7) / 8;
        let slot_bytes = Self::compute_slot_bytes(extent_bytes, dirty_bytes);

        let active_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(Self::active_raw_path(&vol_dir))?;
        let nocow_applied = check_nocow_flag(&active_file) || base_manifest.nocow_applied;

        let journal_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(vol_dir.join("meta.journal"))?;

        let slot0 = Self::read_journal_slot(&journal_file, 0, slot_bytes, extent_bytes, dirty_bytes);
        let slot1 = Self::read_journal_slot(
            &journal_file,
            slot_bytes,
            slot_bytes,
            extent_bytes,
            dirty_bytes,
        );

        let recovered = match (slot0, slot1) {
            (Some(a), Some(b)) => {
                if a.0 >= b.0 {
                    a
                } else {
                    b
                }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "both NBD metadata journal slots failed BLAKE3 integrity verification",
                ))
            }
        };

        let lease = Self::read_lease(&vol_dir)?;
        let chunk_store = ChunkStore::new(data_dir).ok();

        Ok(Self {
            volume: volume.to_string(),
            vol_dir,
            size_bytes,
            subchunk_count,
            active_file,
            journal_file,
            journal_slot_bytes: slot_bytes,
            meta_seq: recovered.0,
            flush_seq: recovered.1,
            committed_epoch_seq: recovered.2,
            extent_map: recovered.3,
            dirty_epoch_map: recovered.4,
            nocow_applied,
            base_manifest,
            chunk_store,
            session_epoch: lease.fencing_epoch,
        })
    }

    fn compute_slot_bytes(extent_bytes: usize, dirty_bytes: usize) -> u64 {
        // Header: 8B magic + 8B meta_seq + 8B flush_seq + 8B committed_epoch_seq + 32B raw blake3 = 64 bytes
        let raw = 64 + extent_bytes + dirty_bytes;
        // Align up to 4096 bytes for clean direct page/block writes
        ((raw as u64 + 4095) / 4096) * 4096
    }

    fn read_journal_slot(
        file: &File,
        offset: u64,
        slot_bytes: u64,
        extent_bytes: usize,
        dirty_bytes: usize,
    ) -> Option<(u64, u64, u64, Vec<u8>, Vec<u8>)> {
        let mut buf = vec![0u8; slot_bytes as usize];
        file.read_exact_at(&mut buf, offset).ok()?;
        if &buf[0..8] != JOURNAL_MAGIC {
            return None;
        }
        let meta_seq = u64::from_le_bytes(buf[8..16].try_into().ok()?);
        let flush_seq = u64::from_le_bytes(buf[16..24].try_into().ok()?);
        let committed_epoch_seq = u64::from_le_bytes(buf[24..32].try_into().ok()?);
        let expected_hash: [u8; 32] = buf[32..64].try_into().ok()?;

        let body_end = 64 + extent_bytes + dirty_bytes;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&buf[0..32]);
        hasher.update(&buf[64..body_end]);
        if hasher.finalize().as_bytes() != &expected_hash {
            return None;
        }
        let extent_map = buf[64..64 + extent_bytes].to_vec();
        let dirty_map = buf[64 + extent_bytes..body_end].to_vec();
        Some((meta_seq, flush_seq, committed_epoch_seq, extent_map, dirty_map))
    }

    fn persist_journal(&mut self) -> io::Result<()> {
        let next_seq = self.meta_seq.saturating_add(1);
        let slot_offset = if next_seq % 2 == 0 {
            0
        } else {
            self.journal_slot_bytes
        };
        let extent_bytes = self.extent_map.len();
        let dirty_bytes = self.dirty_epoch_map.len();
        let mut buf = vec![0u8; self.journal_slot_bytes as usize];
        buf[0..8].copy_from_slice(JOURNAL_MAGIC);
        buf[8..16].copy_from_slice(&next_seq.to_le_bytes());
        buf[16..24].copy_from_slice(&self.flush_seq.to_le_bytes());
        buf[24..32].copy_from_slice(&self.committed_epoch_seq.to_le_bytes());
        buf[64..64 + extent_bytes].copy_from_slice(&self.extent_map);
        buf[64 + extent_bytes..64 + extent_bytes + dirty_bytes]
            .copy_from_slice(&self.dirty_epoch_map);

        let body_end = 64 + extent_bytes + dirty_bytes;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&buf[0..32]);
        hasher.update(&buf[64..body_end]);
        buf[32..64].copy_from_slice(hasher.finalize().as_bytes());

        self.journal_file.write_all_at(&buf, slot_offset)?;
        self.journal_file.sync_data()?;
        self.meta_seq = next_seq;
        Ok(())
    }

    pub fn write_lease_atomic(vol_dir: &Path, lease: &NbdLease) -> io::Result<()> {
        let tmp = vol_dir.join(format!("lease.json.tmp.{}", std::process::id()));
        let bytes =
            serde_json::to_vec_pretty(lease).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_data()?;
        }
        fs::rename(tmp, vol_dir.join("lease.json"))?;
        Ok(())
    }

    pub fn read_lease(vol_dir: &Path) -> io::Result<NbdLease> {
        let bytes = fs::read(vol_dir.join("lease.json"))?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Enforces local lease & `fencing_epoch` gate before any write, trim, or flush ack.
    /// Any failure triggers immediate self-fencing (`Err(ErrorKind::PermissionDenied)` -> NBD `EIO` + socket close).
    pub fn verify_active_lease(&self) -> io::Result<NbdLease> {
        let lease = Self::read_lease(&self.vol_dir)?;
        if lease.fenced {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fenced: volume lease is explicitly fenced",
            ));
        }
        if lease.fencing_epoch != self.session_epoch {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "stale_epoch: session epoch {} superseded by {}",
                    self.session_epoch, lease.fencing_epoch
                ),
            ));
        }
        if lease.expires_at_ms > 0 && now_ms() > lease.expires_at_ms {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lease_expired: local writer lease TTL elapsed without renewal",
            ));
        }
        Ok(lease)
    }

    fn set_state_in_buf(buf: &mut [u8], idx: usize, state: SubChunkState) {
        let byte_idx = idx / 4;
        let shift = (idx % 4) * 2;
        buf[byte_idx] = (buf[byte_idx] & !(0b11 << shift)) | ((state as u8) << shift);
    }

    pub fn subchunk_state(&self, idx: usize) -> SubChunkState {
        let byte_idx = idx / 4;
        let shift = (idx % 4) * 2;
        SubChunkState::from_bits((self.extent_map[byte_idx] >> shift) & 0b11)
    }

    fn set_subchunk_state(&mut self, idx: usize, state: SubChunkState) {
        Self::set_state_in_buf(&mut self.extent_map, idx, state);
    }

    fn mark_dirty_since_epoch(&mut self, idx: usize) {
        self.dirty_epoch_map[idx / 8] |= 1 << (idx % 8);
    }

    fn is_dirty_since_epoch(&self, idx: usize) -> bool {
        (self.dirty_epoch_map[idx / 8] & (1 << (idx % 8))) != 0
    }

    /// Hydrates a single `64 KiB` `Unhydrated` sub-chunk from its `4 MiB` base CAS chunk.
    /// Never overwrites `KnownZero`, `Clean`, or `Dirty` sub-chunks (Council Finding #3).
    fn ensure_subchunk_hydrated(&mut self, idx: usize) -> io::Result<()> {
        if self.subchunk_state(idx) != SubChunkState::Unhydrated {
            return Ok(());
        }
        let sub_offset = idx as u64 * SUBCHUNK_SIZE;
        let cas_idx = (sub_offset / CHUNK_SIZE as u64) as usize;
        let chunk_id = self
            .base_manifest
            .chunks
            .get(cas_idx)
            .cloned()
            .unwrap_or_default();
        if chunk_id.is_empty() {
            punch_hole_or_zero(&self.active_file, sub_offset, SUBCHUNK_SIZE)?;
            self.set_subchunk_state(idx, SubChunkState::KnownZero);
            return Ok(());
        }
        let store = self.chunk_store.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "CAS ChunkStore unavailable for hydration")
        })?;
        let chunk_bytes = store.read_chunk(&chunk_id)?;
        let within_cas = (sub_offset % CHUNK_SIZE as u64) as usize;
        let slice_end = (within_cas + SUBCHUNK_SIZE as usize).min(chunk_bytes.len());
        let mut sub_buf = vec![0u8; SUBCHUNK_SIZE as usize];
        if within_cas < slice_end {
            let copy_len = slice_end - within_cas;
            sub_buf[..copy_len].copy_from_slice(&chunk_bytes[within_cas..slice_end]);
        }
        self.active_file.write_all_at(&sub_buf, sub_offset)?;
        self.set_subchunk_state(idx, SubChunkState::Clean);
        Ok(())
    }

    fn validate_bounds(&self, offset: u64, len: u64) -> io::Result<()> {
        if offset.checked_add(len).map_or(true, |end| end > self.size_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NBD request exceeds volume bounds",
            ));
        }
        Ok(())
    }

    /// Executes `NBD_CMD_READ` coherently across `Unhydrated`, `KnownZero`, `Clean`, and `Dirty` sub-chunks.
    pub fn read_at(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.validate_bounds(offset, len as u64)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; len];
        let mut pos = 0usize;
        while pos < len {
            let cur_off = offset + pos as u64;
            let sub_idx = (cur_off / SUBCHUNK_SIZE) as usize;
            let sub_off = (cur_off % SUBCHUNK_SIZE) as usize;
            let take = (SUBCHUNK_SIZE as usize - sub_off).min(len - pos);

            match self.subchunk_state(sub_idx) {
                SubChunkState::KnownZero => {
                    // `out` is already zero-initialized: O(1) sparse zero return!
                }
                SubChunkState::Unhydrated => {
                    self.ensure_subchunk_hydrated(sub_idx)?;
                    if self.subchunk_state(sub_idx) != SubChunkState::KnownZero {
                        self.active_file
                            .read_exact_at(&mut out[pos..pos + take], cur_off)?;
                    }
                }
                SubChunkState::Clean | SubChunkState::Dirty => {
                    self.active_file
                        .read_exact_at(&mut out[pos..pos + take], cur_off)?;
                }
            }
            pos += take;
        }
        Ok(out)
    }

    /// Executes `NBD_CMD_WRITE` (and `FUA` durability barrier when `fua == true`).
    pub fn write_at(&mut self, offset: u64, data: &[u8], fua: bool) -> io::Result<()> {
        self.verify_active_lease()?;
        self.validate_bounds(offset, data.len() as u64)?;
        if data.is_empty() {
            if fua {
                return self.flush();
            }
            return Ok(());
        }

        let mut pos = 0usize;
        while pos < data.len() {
            let cur_off = offset + pos as u64;
            let sub_idx = (cur_off / SUBCHUNK_SIZE) as usize;
            let sub_off = (cur_off % SUBCHUNK_SIZE) as usize;
            let take = (SUBCHUNK_SIZE as usize - sub_off).min(data.len() - pos);
            let full_subchunk = sub_off == 0 && take == SUBCHUNK_SIZE as usize;

            match self.subchunk_state(sub_idx) {
                SubChunkState::Unhydrated if !full_subchunk => {
                    // Partial overwrite of an unhydrated sub-chunk: hydrate backing bytes first.
                    self.ensure_subchunk_hydrated(sub_idx)?;
                }
                SubChunkState::KnownZero if !full_subchunk => {
                    // Ensure surrounding range in active.raw contains zeros before partial write.
                    punch_hole_or_zero(
                        &self.active_file,
                        sub_idx as u64 * SUBCHUNK_SIZE,
                        SUBCHUNK_SIZE,
                    )?;
                }
                _ => {}
            }

            self.active_file
                .write_all_at(&data[pos..pos + take], cur_off)?;
            self.set_subchunk_state(sub_idx, SubChunkState::Dirty);
            self.mark_dirty_since_epoch(sub_idx);
            pos += take;
        }

        if fua {
            self.flush()?;
        }
        Ok(())
    }

    /// Executes `NBD_CMD_TRIM` or `NBD_CMD_WRITE_ZEROES`, transitioning full `64 KiB` sub-chunks
    /// to `KnownZero` so neither base CAS hydration nor WAN delta sync ever resurrects trimmed data.
    pub fn write_zeroes_or_trim(&mut self, offset: u64, len: u64, fua: bool) -> io::Result<()> {
        self.verify_active_lease()?;
        self.validate_bounds(offset, len)?;
        if len == 0 {
            if fua {
                return self.flush();
            }
            return Ok(());
        }

        let mut rem = len;
        let mut cur_off = offset;
        let zero_buf = [0u8; 4096];

        while rem > 0 {
            let sub_idx = (cur_off / SUBCHUNK_SIZE) as usize;
            let sub_off = cur_off % SUBCHUNK_SIZE;
            let take = (SUBCHUNK_SIZE - sub_off).min(rem);
            let full_subchunk = sub_off == 0 && take == SUBCHUNK_SIZE;

            if full_subchunk {
                punch_hole_or_zero(&self.active_file, cur_off, SUBCHUNK_SIZE)?;
                self.set_subchunk_state(sub_idx, SubChunkState::KnownZero);
                self.mark_dirty_since_epoch(sub_idx);
            } else {
                if self.subchunk_state(sub_idx) == SubChunkState::Unhydrated {
                    self.ensure_subchunk_hydrated(sub_idx)?;
                }
                if self.subchunk_state(sub_idx) != SubChunkState::KnownZero {
                    let mut left = take as usize;
                    let mut p = cur_off;
                    while left > 0 {
                        let step = left.min(zero_buf.len());
                        self.active_file.write_all_at(&zero_buf[..step], p)?;
                        p += step as u64;
                        left -= step;
                    }
                    self.set_subchunk_state(sub_idx, SubChunkState::Dirty);
                    self.mark_dirty_since_epoch(sub_idx);
                }
            }
            cur_off += take;
            rem -= take;
        }

        if fua {
            self.flush()?;
        }
        Ok(())
    }

    /// Executes `NBD_CMD_FLUSH`: verifies active lease, `fdatasync`s `active.raw`, and
    /// commits the BLAKE3-protected extent state into the alternating `meta.journal` slot.
    pub fn flush(&mut self) -> io::Result<()> {
        self.verify_active_lease()?;
        self.active_file.sync_data()?;
        self.flush_seq = self.flush_seq.saturating_add(1);
        self.persist_journal()?;
        // Re-verify lease right before returning OK so an expiry racing with disk sync still fences!
        self.verify_active_lease()?;
        Ok(())
    }

    /// Captures a flush-delimited O(1) epoch snapshot (`btrfs subvolume snapshot -r` when on Btrfs,
    /// `FICLONE`/copy fallback otherwise) and exports a compact `.nbdepoch` delta bundle if requested.
    /// Strictly runs under the volume's exclusive lock right after `flush()`, never mid-flight!
    pub fn snapshot_epoch(
        &mut self,
        bundle_out: Option<&Path>,
    ) -> io::Result<EpochSnapshotReceipt> {
        self.flush()?;
        let prev_epoch = self.committed_epoch_seq;
        let next_epoch = prev_epoch.saturating_add(1);
        let t0 = std::time::Instant::now();

        let subvol_dir = self.vol_dir.join("subvol");
        let btrfs_snap_dir = self.vol_dir.join("epochs").join(format!("epoch-{next_epoch}"));
        if btrfs_snap_dir.exists() {
            let _ = Self::try_btrfs_subvol_delete(&btrfs_snap_dir);
            let _ = fs::remove_dir_all(&btrfs_snap_dir);
        }

        let (snap_path, reflink_used) =
            if subvol_dir.exists() && Self::try_btrfs_subvol_snapshot(&subvol_dir, &btrfs_snap_dir, true) {
                (btrfs_snap_dir.join("active.raw"), true)
            } else {
                let raw_snap = self
                    .vol_dir
                    .join("epochs")
                    .join(format!("epoch-{next_epoch}.raw"));
                let active_path = Self::active_raw_path(&self.vol_dir);
                let used = StorageDriver::clone_file_with_status(&active_path, &raw_snap)?;
                File::open(&raw_snap)?.sync_data()?;
                (raw_snap, used)
            };
        let snapshot_ms = t0.elapsed().as_millis() as u64;

        let mut changed = 0usize;
        for idx in 0..self.subchunk_count {
            if self.is_dirty_since_epoch(idx) {
                changed += 1;
            }
        }

        if let Some(out_path) = bundle_out {
            self.write_delta_bundle(prev_epoch, next_epoch, out_path)?;
        }

        // Clear dirty-since-epoch bitmap and persist the new committed_epoch_seq in meta.journal.
        let _ = fs::write(
            self.vol_dir
                .join("epochs")
                .join(format!("epoch-{next_epoch}.extents")),
            &self.extent_map,
        );
        self.dirty_epoch_map.fill(0);
        self.committed_epoch_seq = next_epoch;
        self.persist_journal()?;

        Ok(EpochSnapshotReceipt {
            volume: self.volume.clone(),
            epoch_seq: next_epoch,
            flush_seq: self.flush_seq,
            changed_subchunks: changed,
            snapshot_path: snap_path.to_string_lossy().to_string(),
            reflink_used,
            snapshot_ms,
        })
    }

    fn write_delta_bundle(
        &self,
        base_epoch_seq: u64,
        target_epoch_seq: u64,
        out_path: &Path,
    ) -> io::Result<()> {
        let mut entries = Vec::new();
        let mut payload = Vec::new();
        let mut buf = vec![0u8; SUBCHUNK_SIZE as usize];

        for idx in 0..self.subchunk_count {
            if base_epoch_seq > 0 && !self.is_dirty_since_epoch(idx) {
                continue;
            }
            let st = self.subchunk_state(idx);
            if base_epoch_seq == 0
                && !self.is_dirty_since_epoch(idx)
                && st != SubChunkState::Dirty
                && st != SubChunkState::KnownZero
            {
                continue;
            }
            match st {
                SubChunkState::KnownZero => {
                    entries.push(EpochDeltaEntry {
                        subchunk_idx: idx as u32,
                        state: SubChunkState::KnownZero,
                        payload_offset: 0,
                        blake3: String::new(),
                    });
                }
                SubChunkState::Dirty | SubChunkState::Clean => {
                    let off = idx as u64 * SUBCHUNK_SIZE;
                    self.active_file.read_exact_at(&mut buf, off)?;
                    let digest = blake3_digest(&buf);
                    let pay_off = payload.len() as u64;
                    payload.extend_from_slice(&buf);
                    entries.push(EpochDeltaEntry {
                        subchunk_idx: idx as u32,
                        state: SubChunkState::Dirty,
                        payload_offset: pay_off,
                        blake3: digest,
                    });
                }
                SubChunkState::Unhydrated => {}
            }
        }

        let header = EpochDeltaHeader {
            volume: self.volume.clone(),
            base_epoch_seq,
            target_epoch_seq,
            size_bytes: self.size_bytes,
            base_chunks: if base_epoch_seq == 0 {
                self.base_manifest.chunks.clone()
            } else {
                Vec::new()
            },
            entries,
            payload_blake3: blake3_digest(&payload),
        };
        let header_json =
            serde_json::to_vec(&header).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = out_path.with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(EPOCH_BUNDLE_MAGIC)?;
            f.write_all(&(header_json.len() as u64).to_le_bytes())?;
            f.write_all(&header_json)?;
            f.write_all(&payload)?;
            f.sync_data()?;
        }
        fs::rename(tmp, out_path)?;
        Ok(())
    }

    /// Exports a full standby bootstrap seed bundle (`base_epoch_seq = 0`,
    /// `target_epoch_seq = committed_epoch_seq.max(1)`) containing `base_manifest.chunks`
    /// plus every `Dirty` and `KnownZero` sub-chunk so a new or repaired replica can
    /// join cleanly via `import_epoch_bundle` while keeping untouched CAS blocks `Unhydrated`.
    pub fn export_seed_bundle(&self, out_path: &Path) -> io::Result<u64> {
        let target_seq = self.committed_epoch_seq.max(1);
        self.write_delta_bundle(0, target_seq, out_path)?;
        Ok(target_seq)
    }

    /// Atomically imports a flush-delimited `.nbdepoch` bundle onto a standby replica.
    /// Stages into an O(1) writable Btrfs subvolume snapshot (or `staging.raw` fallback),
    /// verifies every sub-chunk BLAKE3 digest, `fdatasync`s, and atomically swaps in `active.raw`.
    pub fn import_epoch_bundle(data_dir: &Path, volume: &str, bundle_path: &Path) -> io::Result<EpochDeltaHeader> {
        let mut raw = Vec::new();
        File::open(bundle_path)?.read_to_end(&mut raw)?;
        if raw.len() < 16 || &raw[0..8] != EPOCH_BUNDLE_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid .nbdepoch bundle magic",
            ));
        }
        let header_len = u64::from_le_bytes(raw[8..16].try_into().unwrap()) as usize;
        if raw.len() < 16 + header_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated .nbdepoch header",
            ));
        }
        let header: EpochDeltaHeader = serde_json::from_slice(&raw[16..16 + header_len])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let payload = &raw[16 + header_len..];
        if blake3_digest(payload) != header.payload_blake3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "epoch bundle payload BLAKE3 mismatch (torn WAN transfer refused)",
            ));
        }

        let vol_dir = Self::volume_dir(data_dir, volume);
        if !Self::active_raw_path(&vol_dir).exists() {
            // Auto-initialize standby volume with fenced=true and base CAS manifest if present!
            let seed_chunks = if header.base_chunks.is_empty() {
                None
            } else {
                Some(header.base_chunks.clone())
            };
            let mut v = Self::create(
                data_dir,
                volume,
                header.size_bytes,
                "standby-replica",
                0,
                0,
                seed_chunks,
            )?;
            let mut standby_lease = Self::read_lease(&vol_dir)?;
            standby_lease.fenced = true;
            Self::write_lease_atomic(&vol_dir, &standby_lease)?;
            let _ = &mut v;
        }

        let mut vol = Self::open(data_dir, volume)?;
        if vol.committed_epoch_seq != header.base_epoch_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "epoch sequence gap: replica at {}, bundle expects base {}",
                    vol.committed_epoch_seq, header.base_epoch_seq
                ),
            ));
        }

        // Stage into an O(1) Btrfs subvolume snapshot when on Btrfs, or cloned staging.raw fallback!
        // If this replica was a fenced primary with uncommitted post-epoch writes, roll back from
        // `epochs/epoch-<base>` so diverged pre-fence blocks are discarded cleanly!
        let has_uncommitted = vol.dirty_epoch_map.iter().any(|&b| b != 0);
        let base_seq = header.base_epoch_seq;
        let base_subvol = vol_dir.join("epochs").join(format!("epoch-{base_seq}"));
        let base_raw = vol_dir.join("epochs").join(format!("epoch-{base_seq}.raw"));
        let base_extents = vol_dir
            .join("epochs")
            .join(format!("epoch-{base_seq}.extents"));
        if has_uncommitted && base_seq > 0 && base_extents.exists() {
            if let Ok(ext_bytes) = fs::read(&base_extents) {
                if ext_bytes.len() == vol.extent_map.len() {
                    vol.extent_map = ext_bytes;
                }
            }
        }

        let subvol_dir = vol_dir.join("subvol");
        let staging_subvol = vol_dir.join("staging_subvol");
        if staging_subvol.exists() {
            let _ = Self::try_btrfs_subvol_delete(&staging_subvol);
            let _ = fs::remove_dir_all(&staging_subvol);
        }
        let btrfs_src = if has_uncommitted && base_seq > 0 && base_subvol.exists() {
            &base_subvol
        } else {
            &subvol_dir
        };
        let btrfs_staged =
            btrfs_src.exists() && Self::try_btrfs_subvol_snapshot(btrfs_src, &staging_subvol, false);

        let active_path = Self::active_raw_path(&vol_dir);
        let staging_path = if btrfs_staged {
            staging_subvol.join("active.raw")
        } else {
            let p = vol_dir.join("staging.raw");
            if p.exists() {
                let _ = fs::remove_file(&p);
            }
            let raw_src = if has_uncommitted && base_seq > 0 && base_raw.exists() {
                &base_raw
            } else {
                &active_path
            };
            StorageDriver::clone_file(raw_src, &p)?;
            p
        };

        let staging_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&staging_path)?;
        if !btrfs_staged {
            let _ = apply_nocow_flag(&staging_file);
        }

        for entry in &header.entries {
            let idx = entry.subchunk_idx as usize;
            if idx >= vol.subchunk_count {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "subchunk index out of bounds in epoch bundle",
                ));
            }
            let disk_off = idx as u64 * SUBCHUNK_SIZE;
            match entry.state {
                SubChunkState::KnownZero => {
                    punch_hole_or_zero(&staging_file, disk_off, SUBCHUNK_SIZE)?;
                    vol.set_subchunk_state(idx, SubChunkState::KnownZero);
                }
                SubChunkState::Dirty | SubChunkState::Clean => {
                    let start = entry.payload_offset as usize;
                    let end = start + SUBCHUNK_SIZE as usize;
                    if end > payload.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated subchunk payload in epoch bundle",
                        ));
                    }
                    let slice = &payload[start..end];
                    if blake3_digest(slice) != entry.blake3 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("subchunk {idx} BLAKE3 mismatch"),
                        ));
                    }
                    staging_file.write_all_at(slice, disk_off)?;
                    vol.set_subchunk_state(idx, SubChunkState::Dirty);
                }
                SubChunkState::Unhydrated => {}
            }
        }
        staging_file.sync_data()?;
        drop(staging_file);

        // Save immutable epoch snapshot and atomically promote staging -> active!
        if btrfs_staged {
            let snap_subvol = vol_dir
                .join("epochs")
                .join(format!("epoch-{}", header.target_epoch_seq));
            if snap_subvol.exists() {
                let _ = Self::try_btrfs_subvol_delete(&snap_subvol);
                let _ = fs::remove_dir_all(&snap_subvol);
            }
            let _ = Self::try_btrfs_subvol_snapshot(&staging_subvol, &snap_subvol, true);
            // Drop open file handle inside subvol before atomic exchange!
            #[cfg(target_os = "linux")]
            {
                if Self::atomic_exchange_paths(&staging_subvol, &subvol_dir).is_ok() {
                    let _ = Self::try_btrfs_subvol_delete(&staging_subvol);
                } else {
                    let prev = vol_dir.join("subvol.prev");
                    let _ = Self::try_btrfs_subvol_delete(&prev);
                    let _ = fs::remove_dir_all(&prev);
                    fs::rename(&subvol_dir, &prev)?;
                    fs::rename(&staging_subvol, &subvol_dir)?;
                    let _ = Self::try_btrfs_subvol_delete(&prev);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let prev = vol_dir.join("subvol.prev");
                let _ = fs::remove_dir_all(&prev);
                fs::rename(&subvol_dir, &prev)?;
                fs::rename(&staging_subvol, &subvol_dir)?;
                let _ = Self::try_btrfs_subvol_delete(&prev);
            }
        } else {
            let snap_path = vol_dir
                .join("epochs")
                .join(format!("epoch-{}.raw", header.target_epoch_seq));
            StorageDriver::clone_file(&staging_path, &snap_path)?;
            fs::rename(&staging_path, &active_path)?;
        }

        vol.active_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(Self::active_raw_path(&vol_dir))?;
        let _ = fs::write(
            vol_dir
                .join("epochs")
                .join(format!("epoch-{}.extents", header.target_epoch_seq)),
            &vol.extent_map,
        );
        vol.dirty_epoch_map.fill(0);
        vol.committed_epoch_seq = header.target_epoch_seq;
        vol.persist_journal()?;
        File::open(&vol_dir)?.sync_all()?;

        Ok(header)
    }

    pub fn status(&self) -> io::Result<NbdVolumeStatus> {
        let mut unhydrated = 0usize;
        let mut known_zero = 0usize;
        let mut clean = 0usize;
        let mut dirty = 0usize;
        let mut dirty_epoch = 0usize;

        for idx in 0..self.subchunk_count {
            match self.subchunk_state(idx) {
                SubChunkState::Unhydrated => unhydrated += 1,
                SubChunkState::KnownZero => known_zero += 1,
                SubChunkState::Clean => clean += 1,
                SubChunkState::Dirty => dirty += 1,
            }
            if self.is_dirty_since_epoch(idx) {
                dirty_epoch += 1;
            }
        }

        Ok(NbdVolumeStatus {
            volume: self.volume.clone(),
            size_bytes: self.size_bytes,
            subchunk_count: self.subchunk_count,
            unhydrated_subchunks: unhydrated,
            known_zero_subchunks: known_zero,
            clean_subchunks: clean,
            dirty_subchunks: dirty,
            dirty_since_epoch_subchunks: dirty_epoch,
            meta_seq: self.meta_seq,
            flush_seq: self.flush_seq,
            committed_epoch_seq: self.committed_epoch_seq,
            nocow_applied: self.nocow_applied,
            lease: Self::read_lease(&self.vol_dir)?,
        })
    }
}

/// Control request sent over `<vol_dir>/control.sock` while `meshfs nbd serve` is live.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum NbdControlCmd {
    Status,
    SnapshotEpoch { bundle_out: Option<String> },
}

/// Optional OpenRaft quorum-lease & QMP self-fence options for `meshfs nbd serve` (Lot 2.1).
#[derive(Debug, Clone, Default)]
pub struct NbdServeOptions {
    pub cluster_url: Option<String>,
    pub holder_id: Option<String>,
    pub lease_ttl_ms: u64,
    pub force_acquire: bool,
    pub qmp_fence_sock: Option<PathBuf>,
}

fn best_effort_qmp_stop(qmp_sock: &Path) {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::time::Duration;
    if !qmp_sock.exists() {
        return;
    }
    if let Ok(mut stream) = StdUnixStream::connect(qmp_sock) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
        if let Ok(cloned) = stream.try_clone() {
            let mut reader = BufReader::new(cloned);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = stream.write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n");
            let _ = stream.flush();
            line.clear();
            let _ = reader.read_line(&mut line);
            let _ = stream.write_all(b"{\"execute\":\"stop\"}\r\n");
            let _ = stream.flush();
            line.clear();
            let _ = reader.read_line(&mut line);
        }
    }
}

pub async fn quorum_acquire_lease(
    cluster_url: &str,
    token: &str,
    volume: &str,
    holder_id: &str,
    ttl_ms: u64,
    force: bool,
    vol_dir: Option<&Path>,
) -> io::Result<crate::cluster::NbdQuorumLease> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(2500))
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let url = format!(
        "{}/api/v1/meshfs/nbd/leases/acquire",
        cluster_url.trim_end_matches('/')
    );
    let resp = client
        .post(&url)
        .bearer_auth(token)
        .json(&serde_json::json!({
            "volume": volume,
            "holder_id": holder_id,
            "ttl_ms": ttl_ms,
            "force": force,
        }))
        .send()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("quorum acquire HTTP error: {e}")))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if !status.is_success() || body.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let kind = if status.as_u16() == 409 {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::Other
        };
        return Err(io::Error::new(
            kind,
            format!("quorum acquire failed ({status}): {body}"),
        ));
    }
    let qlease: crate::cluster::NbdQuorumLease = serde_json::from_value(body["lease"].clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if let Some(vdir) = vol_dir {
        let safety_ms = ((qlease.ttl_ms * 4) / 5).max(1000);
        let local = NbdLease {
            fencing_epoch: qlease.fencing_epoch,
            holder_id: qlease.holder_id.clone(),
            expires_at_ms: now_ms().saturating_add(safety_ms),
            fenced: false,
        };
        NbdVolume::write_lease_atomic(vdir, &local)?;
    }
    Ok(qlease)
}

pub async fn quorum_get_lease(
    cluster_url: &str,
    token: &str,
    volume: &str,
) -> io::Result<serde_json::Value> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(2500))
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let url = format!(
        "{}/api/v1/meshfs/nbd/leases/{volume}",
        cluster_url.trim_end_matches('/')
    );
    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if !status.is_success() {
        let kind = if status.as_u16() == 404 {
            io::ErrorKind::NotFound
        } else {
            io::ErrorKind::Other
        };
        return Err(io::Error::new(kind, format!("quorum get failed ({status}): {body}")));
    }
    Ok(body)
}

pub async fn push_epoch_and_commit(
    data_dir: &Path,
    volume: &str,
    holder_id: &str,
    fencing_epoch: u64,
    firmware_file: Option<&Path>,
    cluster_url: &str,
    peer_urls: &[String],
    token: &str,
) -> io::Result<serde_json::Value> {
    let bundles_dir = data_dir.join("nbd_bundles").join(volume);
    fs::create_dir_all(&bundles_dir)?;
    let vol_dir = NbdVolume::volume_dir(data_dir, volume);
    let tmp_bundle = bundles_dir.join(format!("staging-{}.nbdepoch", now_ms()));

    // 1. Capture live flush-delimited snapshot via control.sock if running, else offline open
    let receipt: EpochSnapshotReceipt = if vol_dir.join("control.sock").exists() {
        match query_nbd_control(
            &vol_dir,
            &NbdControlCmd::SnapshotEpoch {
                bundle_out: Some(tmp_bundle.to_string_lossy().to_string()),
            },
        )
        .await
        {
            Ok(live) => {
                if live.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!("live snapshot-epoch failed: {live}"),
                    ));
                }
                serde_json::from_value(live["receipt"].clone())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                let _ = fs::remove_file(vol_dir.join("control.sock"));
                let mut v = NbdVolume::open(data_dir, volume)?;
                v.snapshot_epoch(Some(&tmp_bundle))?
            }
            Err(e) => return Err(e),
        }
    } else {
        let mut v = NbdVolume::open(data_dir, volume)?;
        v.snapshot_epoch(Some(&tmp_bundle))?
    };

    let epoch_seq = receipt.epoch_seq;
    let final_bundle_name = format!("epoch-{epoch_seq}.nbdepoch");
    let final_bundle = bundles_dir.join(&final_bundle_name);
    fs::rename(&tmp_bundle, &final_bundle)?;

    let bundle_bytes = fs::read(&final_bundle)?;
    let bundle_blake3 = blake3_digest(&bundle_bytes);

    let mut fw_blake3 = String::new();
    let mut fw_bytes_opt: Option<(String, Vec<u8>)> = None;
    if let Some(fw_path) = firmware_file {
        let fb = fs::read(fw_path)?;
        fw_blake3 = blake3_digest(&fb);
        let fw_name = format!("firmware-{epoch_seq}.json");
        fs::write(bundles_dir.join(&fw_name), &fb)?;
        fw_bytes_opt = Some((fw_name, fb));
    }

    // 2. Push bundle (+ optional firmware) to configured peer URLs
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_millis(1200))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let mut replicated_peers = Vec::new();
    for peer in peer_urls {
        let p = peer.trim().trim_end_matches('/');
        if p.is_empty() {
            continue;
        }
        let up_url = format!("{p}/api/v1/meshfs/nbd/bundles/{volume}/{final_bundle_name}");
        let res = client
            .post(&up_url)
            .bearer_auth(token)
            .header("x-podmesh-blake3", &bundle_blake3)
            .body(bundle_bytes.clone())
            .send()
            .await;
        if let Ok(r) = res {
            if r.status().is_success() {
                if let Some((ref fw_name, ref fb)) = fw_bytes_opt {
                    let fw_url = format!("{p}/api/v1/meshfs/nbd/bundles/{volume}/{fw_name}");
                    let _ = client
                        .post(&fw_url)
                        .bearer_auth(token)
                        .header("x-podmesh-blake3", &fw_blake3)
                        .body(fb.clone())
                        .send()
                        .await;
                }
                replicated_peers.push(p.to_string());
            }
        }
    }

    // 3. Commit epoch metadata in OpenRaft quorum
    let commit_url = format!(
        "{}/api/v1/meshfs/nbd/leases/epoch",
        cluster_url.trim_end_matches('/')
    );
    let c_resp = client
        .post(&commit_url)
        .bearer_auth(token)
        .json(&serde_json::json!({
            "volume": volume,
            "holder_id": holder_id,
            "fencing_epoch": fencing_epoch,
            "epoch_seq": epoch_seq,
            "bundle_blake3": bundle_blake3,
            "firmware_blake3": fw_blake3,
        }))
        .send()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let c_status = c_resp.status();
    let c_body: serde_json::Value = c_resp
        .json()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if !c_status.is_success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("quorum epoch commit failed ({c_status}): {c_body}"),
        ));
    }

    Ok(serde_json::json!({
        "ok": true,
        "volume": volume,
        "epoch_seq": epoch_seq,
        "snapshot_ms": receipt.snapshot_ms,
        "changed_subchunks": receipt.changed_subchunks,
        "bundle_blake3": bundle_blake3,
        "firmware_blake3": fw_blake3,
        "replicated_peers": replicated_peers,
        "quorum_lease": c_body["lease"],
    }))
}

pub async fn pull_and_import_epoch(
    data_dir: &Path,
    volume: &str,
    epoch_seq: u64,
    expected_bundle_blake3: Option<&str>,
    firmware_out: Option<&Path>,
    peer_urls: &[String],
    token: &str,
) -> io::Result<serde_json::Value> {
    let bundles_dir = data_dir.join("nbd_bundles").join(volume);
    fs::create_dir_all(&bundles_dir)?;
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_millis(1200))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

    let local_seq = NbdVolume::open(data_dir, volume)
        .ok()
        .and_then(|v| v.status().ok())
        .map(|st| st.committed_epoch_seq)
        .unwrap_or(0);
    let already_applied = local_seq >= epoch_seq;

    let mut entries_applied = 0usize;
    if !already_applied {
        for seq in (local_seq + 1)..=epoch_seq {
            let bname = format!("epoch-{seq}.nbdepoch");
            let bpath = bundles_dir.join(&bname);
            if !bpath.exists() {
                let mut fetched = false;
                for peer in peer_urls {
                    let p = peer.trim().trim_end_matches('/');
                    if p.is_empty() {
                        continue;
                    }
                    let url = format!("{p}/api/v1/meshfs/nbd/bundles/{volume}/{bname}");
                    if let Ok(resp) = client.get(&url).bearer_auth(token).send().await {
                        if resp.status().is_success() {
                            if let Ok(bytes) = resp.bytes().await {
                                fs::write(&bpath, &bytes)?;
                                fetched = true;
                                break;
                            }
                        }
                    }
                }
                if !fetched {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("epoch bundle {bname} not found locally or on peers"),
                    ));
                }
            }
            if seq == epoch_seq {
                if let Some(exp) = expected_bundle_blake3.filter(|s| !s.is_empty()) {
                    let actual = blake3_digest(&fs::read(&bpath)?);
                    if actual != exp {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("epoch bundle BLAKE3 mismatch: expected {exp}, got {actual}"),
                        ));
                    }
                }
            }
            let hdr = NbdVolume::import_epoch_bundle(data_dir, volume, &bpath)?;
            entries_applied += hdr.entries.len();
        }
    }

    let mut fw_imported = false;
    if let Some(fw_dst) = firmware_out {
        let fw_name = format!("firmware-{epoch_seq}.json");
        let local_fw = bundles_dir.join(&fw_name);
        if !local_fw.exists() {
            for peer in peer_urls {
                let p = peer.trim().trim_end_matches('/');
                if p.is_empty() {
                    continue;
                }
                let url = format!("{p}/api/v1/meshfs/nbd/bundles/{volume}/{fw_name}");
                if let Ok(resp) = client.get(&url).bearer_auth(token).send().await {
                    if resp.status().is_success() {
                        if let Ok(bytes) = resp.bytes().await {
                            fs::write(&local_fw, &bytes)?;
                            break;
                        }
                    }
                }
            }
        }
        if local_fw.exists() {
            if let Some(parent) = fw_dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&local_fw, fw_dst)?;
            fw_imported = true;
        }
    }

    Ok(serde_json::json!({
        "ok": true,
        "volume": volume,
        "epoch_seq": epoch_seq,
        "already_applied": already_applied,
        "entries_applied": entries_applied,
        "firmware_staged": fw_imported,
    }))
}

/// Runs the single-writer Unix-Domain-Socket NBD server + companion `control.sock` (default local mode).
pub async fn serve_nbd_unix(
    data_dir: &Path,
    volume_name: &str,
    socket_path: &Path,
) -> io::Result<()> {
    serve_nbd_unix_with_options(data_dir, volume_name, socket_path, NbdServeOptions::default()).await
}

/// Runs `meshfs-nbd` with optional 3-voter OpenRaft quorum lease renewal and monotonic self-fencing.
pub async fn serve_nbd_unix_with_options(
    data_dir: &Path,
    volume_name: &str,
    socket_path: &Path,
    opts: NbdServeOptions,
) -> io::Result<()> {
    let pre_vol_dir = NbdVolume::volume_dir(data_dir, volume_name);
    let mut quorum_ctx: Option<(String, String, String, u64, u64)> = None;

    if let Some(ref cluster_url) = opts.cluster_url {
        let token = std::env::var("MESHFS_CLUSTER_TOKEN").map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "MESHFS_CLUSTER_TOKEN is required when --cluster-url is set",
            )
        })?;
        let holder = opts
            .holder_id
            .clone()
            .unwrap_or_else(|| "local-node".to_string());
        let ttl_ms = if opts.lease_ttl_ms == 0 {
            6_000
        } else {
            opts.lease_ttl_ms.max(2_000)
        };
        let qlease = quorum_acquire_lease(
            cluster_url,
            &token,
            volume_name,
            &holder,
            ttl_ms,
            opts.force_acquire,
            Some(&pre_vol_dir),
        )
        .await?;
        info!(
            volume = %volume_name,
            holder = %qlease.holder_id,
            fencing_epoch = qlease.fencing_epoch,
            ttl_ms = qlease.ttl_ms,
            "meshfs-nbd acquired OpenRaft quorum lease"
        );
        quorum_ctx = Some((
            cluster_url.clone(),
            token,
            qlease.holder_id,
            qlease.fencing_epoch,
            qlease.ttl_ms,
        ));
    }

    let vol = NbdVolume::open(data_dir, volume_name)?;
    vol.verify_active_lease()?;
    let vol_dir = vol.vol_dir.clone();
    let shared_vol = Arc::new(Mutex::new(vol));

    let (fence_tx, mut fence_rx) = tokio::sync::watch::channel(false);

    if let Some((cluster_url, token, holder_id, fencing_epoch, ttl_ms)) = quorum_ctx {
        let hb_vol_dir = vol_dir.clone();
        let hb_vol_name = volume_name.to_string();
        let hb_qmp = opts.qmp_fence_sock.clone();
        tokio::spawn(async move {
            let safety_ms = ((ttl_ms * 4) / 5).max(1_000);
            let safety_dur = std::time::Duration::from_millis(safety_ms);
            let interval_ms = (ttl_ms / 4).clamp(400, 2_000);
            let http_timeout = std::time::Duration::from_millis((safety_ms / 2).clamp(500, 2_000));
            let client = reqwest::Client::builder()
                .timeout(http_timeout)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new());
            let renew_url = format!(
                "{}/api/v1/meshfs/nbd/leases/renew",
                cluster_url.trim_end_matches('/')
            );
            let mut last_ack = std::time::Instant::now();
            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(interval_ms));
            ticker.tick().await; // skip immediate tick right after acquire

            loop {
                ticker.tick().await;
                let mut immediate_conflict = false;
                match client
                    .post(&renew_url)
                    .bearer_auth(&token)
                    .json(&serde_json::json!({
                        "volume": hb_vol_name,
                        "holder_id": holder_id,
                        "fencing_epoch": fencing_epoch,
                        "ttl_ms": ttl_ms,
                    }))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(v) = resp.json::<serde_json::Value>().await {
                            if v.get("ok").and_then(|b| b.as_bool()) == Some(true) {
                                last_ack = std::time::Instant::now();
                                let renewed = NbdLease {
                                    fencing_epoch,
                                    holder_id: holder_id.clone(),
                                    expires_at_ms: now_ms().saturating_add(safety_ms),
                                    fenced: false,
                                };
                                let _ = NbdVolume::write_lease_atomic(&hb_vol_dir, &renewed);
                                continue;
                            }
                        }
                    }
                    Ok(resp) if resp.status().as_u16() == 409 => {
                        immediate_conflict = true;
                    }
                    _ => {}
                }

                if immediate_conflict || last_ack.elapsed() >= safety_dur {
                    warn!(
                        volume = %hb_vol_name,
                        fencing_epoch,
                        immediate_conflict,
                        elapsed_ms = last_ack.elapsed().as_millis() as u64,
                        "OpenRaft quorum lease lost or superseded; executing autonomous self-fence"
                    );
                    let fenced_lease = NbdLease {
                        fencing_epoch,
                        holder_id: holder_id.clone(),
                        expires_at_ms: 1,
                        fenced: true,
                    };
                    let _ = NbdVolume::write_lease_atomic(&hb_vol_dir, &fenced_lease);
                    if let Some(ref qmp) = hb_qmp {
                        let qmp_path = qmp.clone();
                        let _ = tokio::task::spawn_blocking(move || best_effort_qmp_stop(&qmp_path)).await;
                    }
                    let _ = fence_tx.send(true);
                    break;
                }
            }
        });
    }

    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if socket_path.exists() {
        fs::remove_file(socket_path)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;

    // Companion control socket for flush-delimited live epoch snapshots while QEMU is attached!
    let ctl_sock = vol_dir.join("control.sock");
    if ctl_sock.exists() {
        let _ = fs::remove_file(&ctl_sock);
    }
    let ctl_listener = UnixListener::bind(&ctl_sock)?;
    fs::set_permissions(&ctl_sock, fs::Permissions::from_mode(0o600))?;
    let ctl_vol = shared_vol.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = ctl_listener.accept().await {
            let mut req_bytes = Vec::new();
            if stream.read_to_end(&mut req_bytes).await.is_ok() {
                let resp = match serde_json::from_slice::<NbdControlCmd>(&req_bytes) {
                    Ok(NbdControlCmd::Status) => {
                        let v = ctl_vol.lock().unwrap();
                        match v.status() {
                            Ok(st) => serde_json::json!({"ok": true, "status": st}),
                            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                        }
                    }
                    Ok(NbdControlCmd::SnapshotEpoch { bundle_out }) => {
                        let vol_clone = ctl_vol.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let mut v = vol_clone.lock().unwrap();
                            v.snapshot_epoch(bundle_out.as_deref().map(Path::new))
                        })
                        .await;
                        match res {
                            Ok(Ok(r)) => serde_json::json!({"ok": true, "receipt": r}),
                            Ok(Err(e)) => serde_json::json!({"ok": false, "error": e.to_string()}),
                            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                        }
                    }
                    Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                };
                let _ = stream
                    .write_all(serde_json::to_string(&resp).unwrap_or_default().as_bytes())
                    .await;
            }
        }
    });

    info!(
        volume = %volume_name,
        socket = %socket_path.display(),
        "meshfs-nbd Unix NBD server listening (single-writer, FUA+FLUSH enforced)"
    );

    // Enforce single active client connection at a time (no multi-conn!).
    loop {
        if *fence_rx.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "quorum lease self-fenced",
            ));
        }
        let accept_res = tokio::select! {
            res = listener.accept() => res,
            _ = fence_rx.changed() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "quorum lease self-fenced while idle",
                ));
            }
        };
        let (stream, _) = accept_res?;
        let conn_vol = shared_vol.clone();
        let export_expected = volume_name.to_string();
        let mut conn_fence = fence_rx.clone();
        if let Err(e) =
            handle_nbd_connection(stream, conn_vol, &export_expected, &mut conn_fence).await
        {
            if e.kind() == io::ErrorKind::PermissionDenied {
                warn!(
                    volume = %volume_name,
                    reason = %e,
                    "meshfs-nbd SELF-FENCED on stale epoch or expired lease; severing NBD server"
                );
                return Err(e);
            }
            warn!(volume = %volume_name, "NBD client disconnected with error: {}", e);
        }
    }
}

/// Sends a live control command over `<vol_dir>/control.sock`.
pub async fn query_nbd_control(vol_dir: &Path, cmd: &NbdControlCmd) -> io::Result<serde_json::Value> {
    let mut stream = UnixStream::connect(vol_dir.join("control.sock")).await?;
    let payload = serde_json::to_vec(cmd).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    stream.write_all(&payload).await?;
    stream.shutdown().await?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await?;
    serde_json::from_slice(&resp).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

async fn send_opt_reply(
    stream: &mut UnixStream,
    opt: u32,
    reply_type: u32,
    payload: &[u8],
) -> io::Result<()> {
    let mut hdr = [0u8; 20];
    hdr[0..8].copy_from_slice(&NBD_OPT_REPLY_MAGIC.to_be_bytes());
    hdr[8..12].copy_from_slice(&opt.to_be_bytes());
    hdr[12..16].copy_from_slice(&reply_type.to_be_bytes());
    hdr[16..20].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&hdr).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await
}

async fn handle_nbd_connection(
    mut stream: UnixStream,
    vol: Arc<Mutex<NbdVolume>>,
    export_name: &str,
    fence_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let size_bytes = {
        let v = vol.lock().unwrap();
        v.verify_active_lease()?;
        v.size_bytes
    };
    let tx_flags: u16 = NBD_FLAG_HAS_FLAGS
        | NBD_FLAG_SEND_FLUSH
        | NBD_FLAG_SEND_FUA
        | NBD_FLAG_SEND_TRIM
        | NBD_FLAG_SEND_WRITE_ZEROES;

    // 1. Fixed Newstyle initial greeting (18 bytes)
    let mut greeting = [0u8; 18];
    greeting[0..8].copy_from_slice(&NBD_MAGIC.to_be_bytes());
    greeting[8..16].copy_from_slice(&IHAVEOPT.to_be_bytes());
    greeting[16..18].copy_from_slice(&(NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES).to_be_bytes());
    stream.write_all(&greeting).await?;
    stream.flush().await?;

    let client_flags = stream.read_u32().await?;
    let no_zeroes = (client_flags & NBD_FLAG_C_NO_ZEROES) != 0;

    // 2. Option haggling phase
    loop {
        let magic = stream.read_u64().await?;
        if magic != IHAVEOPT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid client option magic",
            ));
        }
        let opt = stream.read_u32().await?;
        let opt_len = stream.read_u32().await? as usize;
        if opt_len > 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "option payload too large",
            ));
        }
        let mut opt_data = vec![0u8; opt_len];
        if opt_len > 0 {
            stream.read_exact(&mut opt_data).await?;
        }

        match opt {
            NBD_OPT_EXPORT_NAME => {
                let mut export_hdr = Vec::with_capacity(if no_zeroes { 10 } else { 134 });
                export_hdr.extend_from_slice(&size_bytes.to_be_bytes());
                export_hdr.extend_from_slice(&tx_flags.to_be_bytes());
                if !no_zeroes {
                    export_hdr.resize(134, 0);
                }
                stream.write_all(&export_hdr).await?;
                stream.flush().await?;
                break;
            }
            NBD_OPT_ABORT => {
                send_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await?;
                return Ok(());
            }
            NBD_OPT_LIST => {
                let name_bytes = export_name.as_bytes();
                let mut srv = Vec::with_capacity(4 + name_bytes.len());
                srv.extend_from_slice(&(name_bytes.len() as u32).to_be_bytes());
                srv.extend_from_slice(name_bytes);
                send_opt_reply(&mut stream, opt, NBD_REP_SERVER, &srv).await?;
                send_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await?;
            }
            NBD_OPT_INFO | NBD_OPT_GO => {
                // Send NBD_INFO_EXPORT (12 bytes) + NBD_INFO_BLOCK_SIZE (14 bytes) + NBD_REP_ACK
                let mut exp_info = [0u8; 12];
                exp_info[0..2].copy_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
                exp_info[2..10].copy_from_slice(&size_bytes.to_be_bytes());
                exp_info[10..12].copy_from_slice(&tx_flags.to_be_bytes());
                send_opt_reply(&mut stream, opt, NBD_REP_INFO, &exp_info).await?;

                let mut blk_info = [0u8; 14];
                blk_info[0..2].copy_from_slice(&NBD_INFO_BLOCK_SIZE.to_be_bytes());
                blk_info[2..6].copy_from_slice(&512u32.to_be_bytes()); // min block 512B
                blk_info[6..10].copy_from_slice(&(SUBCHUNK_SIZE as u32).to_be_bytes()); // preferred 64 KiB
                blk_info[10..14].copy_from_slice(&(32 * 1024 * 1024u32).to_be_bytes()); // max 32 MiB
                send_opt_reply(&mut stream, opt, NBD_REP_INFO, &blk_info).await?;

                send_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await?;
                if opt == NBD_OPT_GO {
                    break;
                }
            }
            _ => {
                // Cleanly reject structured replies / meta-context so QEMU uses simple mode.
                send_opt_reply(&mut stream, opt, NBD_REP_ERR_UNSUP, &[]).await?;
            }
        }
    }

    // 3. Transmission phase
    let mut req_hdr = [0u8; 28];
    loop {
        if *fence_rx.borrow() {
            let _ = stream.shutdown().await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "quorum lease self-fenced",
            ));
        }
        let read_res = tokio::select! {
            res = stream.read_exact(&mut req_hdr) => res,
            _ = fence_rx.changed() => {
                let _ = stream.shutdown().await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "quorum lease self-fenced during active NBD session",
                ));
            }
        };
        match read_res {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }

        let magic = u32::from_be_bytes(req_hdr[0..4].try_into().unwrap());
        if magic != NBD_REQUEST_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid NBD request magic: 0x{magic:08x}"),
            ));
        }
        let cmd_flags = u16::from_be_bytes(req_hdr[4..6].try_into().unwrap());
        let cmd_type = u16::from_be_bytes(req_hdr[6..8].try_into().unwrap());
        let cookie = u64::from_be_bytes(req_hdr[8..16].try_into().unwrap());
        let offset = u64::from_be_bytes(req_hdr[16..24].try_into().unwrap());
        let length = u32::from_be_bytes(req_hdr[24..28].try_into().unwrap());
        let fua = (cmd_flags & NBD_CMD_FLAG_FUA) != 0;

        if cmd_type == NBD_CMD_DISC {
            let v = vol.clone();
            let _ = tokio::task::spawn_blocking(move || v.lock().unwrap().flush()).await;
            return Ok(());
        }

        if length > 32 * 1024 * 1024 && cmd_type != NBD_CMD_TRIM && cmd_type != NBD_CMD_WRITE_ZEROES
        {
            send_simple_reply(&mut stream, NBD_EINVAL, cookie, None).await?;
            continue;
        }

        match cmd_type {
            NBD_CMD_READ => {
                let v = vol.clone();
                let res =
                    tokio::task::spawn_blocking(move || v.lock().unwrap().read_at(offset, length as usize))
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                match res {
                    Ok(bytes) => {
                        send_simple_reply(&mut stream, NBD_OK, cookie, Some(&bytes)).await?;
                    }
                    Err(e) => {
                        let code = map_nbd_err(&e);
                        send_simple_reply(&mut stream, code, cookie, None).await?;
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            return Err(e);
                        }
                    }
                }
            }
            NBD_CMD_WRITE => {
                let mut data = vec![0u8; length as usize];
                stream.read_exact(&mut data).await?;
                let v = vol.clone();
                let res =
                    tokio::task::spawn_blocking(move || v.lock().unwrap().write_at(offset, &data, fua))
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                match res {
                    Ok(()) => send_simple_reply(&mut stream, NBD_OK, cookie, None).await?,
                    Err(e) => {
                        let code = map_nbd_err(&e);
                        let _ = send_simple_reply(&mut stream, code, cookie, None).await;
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            // Self-fence: sever socket right after returning EIO!
                            let _ = stream.shutdown().await;
                            return Err(e);
                        }
                    }
                }
            }
            NBD_CMD_FLUSH => {
                let v = vol.clone();
                let res = tokio::task::spawn_blocking(move || v.lock().unwrap().flush())
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                match res {
                    Ok(()) => send_simple_reply(&mut stream, NBD_OK, cookie, None).await?,
                    Err(e) => {
                        let code = map_nbd_err(&e);
                        let _ = send_simple_reply(&mut stream, code, cookie, None).await;
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            let _ = stream.shutdown().await;
                            return Err(e);
                        }
                    }
                }
            }
            NBD_CMD_TRIM | NBD_CMD_WRITE_ZEROES => {
                let v = vol.clone();
                let res = tokio::task::spawn_blocking(move || {
                    v.lock()
                        .unwrap()
                        .write_zeroes_or_trim(offset, length as u64, fua)
                })
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                match res {
                    Ok(()) => send_simple_reply(&mut stream, NBD_OK, cookie, None).await?,
                    Err(e) => {
                        let code = map_nbd_err(&e);
                        let _ = send_simple_reply(&mut stream, code, cookie, None).await;
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            let _ = stream.shutdown().await;
                            return Err(e);
                        }
                    }
                }
            }
            _ => {
                send_simple_reply(&mut stream, NBD_EINVAL, cookie, None).await?;
            }
        }
    }
}

fn map_nbd_err(e: &io::Error) -> u32 {
    match e.kind() {
        io::ErrorKind::InvalidInput => NBD_EINVAL,
        _ => NBD_EIO,
    }
}

async fn send_simple_reply(
    stream: &mut UnixStream,
    error: u32,
    cookie: u64,
    data: Option<&[u8]>,
) -> io::Result<()> {
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
    hdr[4..8].copy_from_slice(&error.to_be_bytes());
    hdr[8..16].copy_from_slice(&cookie.to_be_bytes());
    stream.write_all(&hdr).await?;
    if let Some(bytes) = data {
        stream.write_all(bytes).await?;
    }
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "meshfs-nbd-test-{}-{}-{}",
            tag,
            std::process::id(),
            now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn four_state_extent_hydration_trim_and_crash_recovery() {
        let dir = temp_dir("hydration-trim");
        let store = ChunkStore::new(&dir).unwrap();

        // Write a 4 MiB base CAS chunk filled with 0xAB.
        let base_data = vec![0xABu8; CHUNK_SIZE];
        let cid = store.write_chunk(&base_data).unwrap();

        let mut vol = NbdVolume::create(
            &dir,
            "vm-disk0",
            CHUNK_SIZE as u64,
            "node-a",
            1,
            0,
            Some(vec![cid]),
        )
        .unwrap();

        // Initially all 64 sub-chunks (64 KiB each) are Unhydrated.
        assert_eq!(vol.status().unwrap().unhydrated_subchunks, 64);

        // Partial write into sub-chunk 0: hydrates 0xAB around our 8-byte write and marks Dirty.
        vol.write_at(16, b"SHAPEROS", false).unwrap();
        assert_eq!(vol.subchunk_state(0), SubChunkState::Dirty);
        assert_eq!(vol.subchunk_state(1), SubChunkState::Unhydrated);

        let r0 = vol.read_at(0, 32).unwrap();
        assert_eq!(&r0[0..16], &[0xAB; 16]);
        assert_eq!(&r0[16..24], b"SHAPEROS");
        assert_eq!(&r0[24..32], &[0xAB; 8]);

        // Trim full sub-chunk 2 (offset 128 KiB, len 64 KiB): must become KnownZero and NEVER resurrect 0xAB!
        vol.write_zeroes_or_trim(2 * SUBCHUNK_SIZE, SUBCHUNK_SIZE, true)
            .unwrap();
        assert_eq!(vol.subchunk_state(2), SubChunkState::KnownZero);
        assert_eq!(vol.read_at(2 * SUBCHUNK_SIZE, 4096).unwrap(), vec![0u8; 4096]);

        // Simulate abrupt crash & reopen: journal recovers Flush #1 state (Dirty sub-chunk 0 + KnownZero sub-chunk 2).
        drop(vol);
        let mut reopened = NbdVolume::open(&dir, "vm-disk0").unwrap();
        assert_eq!(reopened.flush_seq, 1);
        assert_eq!(reopened.subchunk_state(0), SubChunkState::Dirty);
        assert_eq!(reopened.subchunk_state(2), SubChunkState::KnownZero);
        // Trimmed sub-chunk 2 stays zero after crash recovery (never re-hydrates 0xAB from CAS!).
        assert_eq!(
            reopened.read_at(2 * SUBCHUNK_SIZE, 4096).unwrap(),
            vec![0u8; 4096]
        );
        assert_eq!(&reopened.read_at(16, 8).unwrap(), b"SHAPEROS");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_fencing_epoch_and_expired_lease_self_fence_immediately() {
        let dir = temp_dir("self-fence");
        let mut vol =
            NbdVolume::create(&dir, "vm-fence", 4 * SUBCHUNK_SIZE, "node-a", 7, 60_000, None)
                .unwrap();

        vol.write_at(0, b"epoch7-ok", true).unwrap();

        // Supersede epoch on disk to 8 -> writer bound to epoch 7 must self-fence on next write or flush!
        let mut superseded = NbdVolume::read_lease(&vol.vol_dir).unwrap();
        superseded.fencing_epoch = 8;
        superseded.holder_id = "node-b".into();
        NbdVolume::write_lease_atomic(&vol.vol_dir, &superseded).unwrap();

        let err = vol.write_at(4096, b"zombie-write", false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("stale_epoch"));

        let flush_err = vol.flush().unwrap_err();
        assert_eq!(flush_err.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn epoch_delta_bundle_replicates_writes_and_trims_and_rejects_corruption() {
        let dir_a = temp_dir("epoch-src");
        let dir_b = temp_dir("epoch-dst");
        let bundle1 = dir_a.join("e1.nbdepoch");
        let bundle2 = dir_a.join("e2.nbdepoch");

        let mut src =
            NbdVolume::create(&dir_a, "win11", 8 * SUBCHUNK_SIZE, "node-a", 1, 0, None).unwrap();
        src.write_at(0, &[0x5Au8; SUBCHUNK_SIZE as usize], false)
            .unwrap();
        src.write_at(3 * SUBCHUNK_SIZE + 512, b"NTFS-COMMIT", true)
            .unwrap();

        let r1 = src.snapshot_epoch(Some(&bundle1)).unwrap();
        assert_eq!(r1.epoch_seq, 1);
        assert_eq!(r1.changed_subchunks, 2);

        // Apply Epoch 1 on standby replica B
        let h1 = NbdVolume::import_epoch_bundle(&dir_b, "win11", &bundle1).unwrap();
        assert_eq!(h1.target_epoch_seq, 1);

        // Now TRIM sub-chunk 0 on source and export Epoch 2
        src.write_zeroes_or_trim(0, SUBCHUNK_SIZE, true).unwrap();
        let r2 = src.snapshot_epoch(Some(&bundle2)).unwrap();
        assert_eq!(r2.epoch_seq, 2);
        assert_eq!(r2.changed_subchunks, 1);

        // Corrupt a byte in bundle2 -> import must fail closed without touching Epoch 1 on B!
        let mut corrupted_bytes = fs::read(&bundle2).unwrap();
        let last = corrupted_bytes.len() - 1;
        corrupted_bytes[last] ^= 0xFF;
        let bad_bundle = dir_a.join("e2-corrupt.nbdepoch");
        fs::write(&bad_bundle, &corrupted_bytes).unwrap();
        assert!(NbdVolume::import_epoch_bundle(&dir_b, "win11", &bad_bundle).is_err());

        // Valid bundle2 applies cleanly and punches KnownZero on sub-chunk 0 without resurrecting 0x5A!
        NbdVolume::import_epoch_bundle(&dir_b, "win11", &bundle2).unwrap();
        let mut dst = NbdVolume::open(&dir_b, "win11").unwrap();
        assert_eq!(dst.committed_epoch_seq, 2);
        assert_eq!(dst.subchunk_state(0), SubChunkState::KnownZero);
        assert_eq!(dst.read_at(0, 4096).unwrap(), vec![0u8; 4096]);
        assert_eq!(
            &dst.read_at(3 * SUBCHUNK_SIZE + 512, 11).unwrap(),
            b"NTFS-COMMIT"
        );

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn nbd_unix_wire_handshake_write_fua_flush_trim_and_fence() {
        let dir = temp_dir("wire");
        let sock = dir.join("disk0.sock");
        NbdVolume::create(&dir, "disk0", 4 * SUBCHUNK_SIZE, "node-a", 3, 0, None).unwrap();

        let srv_dir = dir.clone();
        let srv_sock = sock.clone();
        let srv = tokio::spawn(async move { serve_nbd_unix(&srv_dir, "disk0", &srv_sock).await });

        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let mut client = UnixStream::connect(&sock).await.unwrap();
        let mut greeting = [0u8; 18];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting[0..8], b"NBDMAGIC");
        client.write_u32(NBD_FLAG_C_NO_ZEROES).await.unwrap();

        // Send NBD_OPT_GO
        let mut go_payload = Vec::new();
        go_payload.extend_from_slice(&5u32.to_be_bytes());
        go_payload.extend_from_slice(b"disk0");
        go_payload.extend_from_slice(&0u16.to_be_bytes());
        client.write_u64(IHAVEOPT).await.unwrap();
        client.write_u32(NBD_OPT_GO).await.unwrap();
        client.write_u32(go_payload.len() as u32).await.unwrap();
        client.write_all(&go_payload).await.unwrap();

        // Read 2 NBD_REP_INFO + 1 NBD_REP_ACK
        for expected in [NBD_REP_INFO, NBD_REP_INFO, NBD_REP_ACK] {
            let r_magic = client.read_u64().await.unwrap();
            assert_eq!(r_magic, NBD_OPT_REPLY_MAGIC);
            let _opt = client.read_u32().await.unwrap();
            let r_type = client.read_u32().await.unwrap();
            assert_eq!(r_type, expected);
            let r_len = client.read_u32().await.unwrap() as usize;
            let mut body = vec![0u8; r_len];
            client.read_exact(&mut body).await.unwrap();
        }

        // Send NBD_CMD_WRITE with FUA at offset 4096
        let payload = b"HELLO-NBD-FUA!!";
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        req[4..6].copy_from_slice(&NBD_CMD_FLAG_FUA.to_be_bytes());
        req[6..8].copy_from_slice(&NBD_CMD_WRITE.to_be_bytes());
        req[8..16].copy_from_slice(&42u64.to_be_bytes());
        req[16..24].copy_from_slice(&4096u64.to_be_bytes());
        req[24..28].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        client.write_all(&req).await.unwrap();
        client.write_all(payload).await.unwrap();

        let mut rep = [0u8; 16];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(u32::from_be_bytes(rep[4..8].try_into().unwrap()), NBD_OK);
        assert_eq!(u64::from_be_bytes(rep[8..16].try_into().unwrap()), 42);

        // Fence lease on disk -> next NBD_CMD_FLUSH must return NBD_EIO (5) and sever server!
        let vol_dir = NbdVolume::volume_dir(&dir, "disk0");
        let mut lease = NbdVolume::read_lease(&vol_dir).unwrap();
        lease.fenced = true;
        NbdVolume::write_lease_atomic(&vol_dir, &lease).unwrap();

        req[4..6].copy_from_slice(&0u16.to_be_bytes());
        req[6..8].copy_from_slice(&NBD_CMD_FLUSH.to_be_bytes());
        req[8..16].copy_from_slice(&99u64.to_be_bytes());
        req[16..24].copy_from_slice(&0u64.to_be_bytes());
        req[24..28].copy_from_slice(&0u32.to_be_bytes());
        client.write_all(&req).await.unwrap();

        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(u32::from_be_bytes(rep[4..8].try_into().unwrap()), NBD_EIO);

        let srv_exit = srv.await.unwrap();
        assert!(srv_exit.is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
