//! MeshFS — Distributed CAS Filesystem and Engine for PodMesh and Proxmox VE
//!
//! Provides:
//! - Content-Addressable Storage (CAS) with fixed 4 MiB BLAKE3 chunks
//! - Multi-backend storage driver (ZFS, Btrfs, LVM Thin, POSIX) with kernel `ioctl(FICLONE)` zero-copy reflink
//! - Merkle Tree deterministic diffing and validation
//! - Instant Copy-on-Write snapshots capturing DAG states
//! - REST API compatible with Proxmox VE Storage Plugin (`MeshFSPlugin.pm`)

pub mod chunk;
pub mod cli;
pub mod cluster;
pub mod control;
pub mod engine;
pub mod merkle;
pub mod sentinel;
pub mod server;
pub mod storage;
pub mod volume;

pub use chunk::{blake3_digest, verify_cas_digest, ChunkRef, ChunkStore, CHUNK_SIZE};
pub use control::{query_control_socket, start_control_socket, ControlRequest, IntegrityReport};
pub use engine::{MeshFSEngine, NodeInfo, StatusReport};
pub use merkle::{compute_merkle_root, diff_trees, Inode, MerkleDiff};
pub use sentinel::{
    classify_format, derive_internal_hmac_key, evaluate_mutation, header_and_window_entropy,
    next_worm_snapshot_name, shannon_entropy, sign_principal_context_hmac,
    verify_principal_context_hmac, FileFormatClass, FileProfile, MutationSignal, PrincipalContext,
    PrincipalSentinelState, SentinelEngine, SentinelTrigger, SentinelVerdict, VolumeClass,
};
pub use storage::{BackendFeatures, BackendInfo, StorageDriver, StorageMetrics};
pub use volume::{Snapshot, Volume};

pub mod live;
pub mod iam;
pub mod offline;
pub mod posix_server;
pub mod tls;
#[cfg(target_os = "linux")]
pub mod fuse;
#[cfg(target_os = "linux")]
pub mod posix_fs;
#[cfg(unix)]
pub mod docker_plugin;
#[cfg(unix)]
pub mod nbd;
