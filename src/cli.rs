//! MeshFS Command Line Interface Definitions
//! Powered by Clap 4.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

pub const DEFAULT_PORT: u16 = 7443;
pub const DEFAULT_DATA_DIR: &str = "/var/lib/meshfs";
pub const DEFAULT_CLUSTER: &str = "meshfs-cluster";
pub const DEFAULT_SOCKET: &str = "/var/lib/meshfs/meshfs.sock";

#[derive(Parser, Debug)]
#[command(
    name = "meshfs",
    author = "Xavier DP <xavier@xavdp.pro>",
    version = env!("CARGO_PKG_VERSION"),
    about = "MeshFS — Ultra-lightweight Sovereign Distributed Filesystem for PodMesh & Proxmox VE",
    long_about = "MeshFS operates autonomously from 1 node to N nodes with zero Ceph dependencies.\nSplits files into immutable 4 MiB BLAKE3 CAS chunks, manages Merkle trees and provides instant CoW snapshots."
)]
pub struct Cli {
    /// Enable verbose debug logging (or set RUST_LOG=debug)
    #[arg(long, global = true)]
    pub debug: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start the MeshFS storage daemon and REST API
    Daemon(DaemonArgs),

    /// Display local node or cluster status
    Status(StatusArgs),

    /// Join an existing MeshFS cluster node
    Join(JoinArgs),

    /// Quick ping health check via Unix Socket or HTTP
    Ping(PingArgs),

    /// Deep cryptographic integrity audit & health check (detect bit-rot)
    Inspect(InspectArgs),

    /// Volume management commands
    Volume(VolumeCommand),

    /// Create or manage instant Merkle CoW snapshots
    Snapshot(SnapshotArgs),

    /// Store a file into MeshFS (4 MiB CAS chunked)
    Put(PutArgs),

    /// Retrieve a file from MeshFS
    Get(GetArgs),
    /// Mount an experimental flat-file volume (one writer per file).
    Mount(MountArgs),
    /// Mount a remote hierarchical POSIX volume via native FUSE (RemotePosixFs, Solo mode only)
    MountPosix(MountPosixArgs),
    /// Universal CAS Mark-and-Sweep Garbage Collector across MeshFS, MeshFS-S3, and PMBS
    Gc(GcArgs),
    /// Manage logical volume quotas
    Quota(QuotaCommand),
    /// Kerckhoffs Anti-Ransomware Sentinel & Fork-on-Alert Quarantine operations
    Sentinel(SentinelCommand),
    /// Crash-Consistent NBD Block Engine for KVM/QEMU volumes (nbd+unix://)
    Nbd(NbdCommand),
    /// Sovereign Quorum-Replicated Users & Groups Directory (MeshIAM)
    Iam(IamCommand),
    /// Volume, Folder & File ACL Management (ACL-free by default!)
    Acl(AclCommand),
    /// 15-Day Disconnected Workspace Pinning & 3-Way Merkle Reconciliation
    Offline(OfflineCommand),
}

#[derive(Args, Debug)]
pub struct NbdCommand {
    #[command(subcommand)]
    pub action: NbdSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum NbdSubcommand {
    /// Create a crash-consistent NOCOW block volume for KVM/QEMU
    Create {
        volume: String,
        /// Volume logical size in bytes (must be a multiple of 65536)
        #[arg(long)]
        size_bytes: u64,
        /// Initial lease holder node ID
        #[arg(long, default_value = "local-node")]
        holder: String,
        /// Initial fencing epoch
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        /// Lease TTL in milliseconds (0 = until explicitly fenced/superseded)
        #[arg(long, default_value_t = 0)]
        lease_ttl_ms: u64,
        /// Optional comma-separated 4 MiB base CAS chunk digests for lazy hydration
        #[arg(long)]
        base_chunks: Option<String>,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Serve a single-writer Unix Domain Socket NBD export (nbd+unix://)
    Serve {
        volume: String,
        /// Unix socket path (e.g. /run/podmesh/nbd/vm0.sock)
        #[arg(short, long)]
        socket: PathBuf,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
        /// Optional local/cluster MeshFS OpenRaft endpoint (e.g. http://127.0.0.1:7443) for quorum lease heartbeat
        #[arg(long)]
        cluster_url: Option<String>,
        /// Holder node identity registered in OpenRaft quorum lease
        #[arg(long)]
        holder_id: Option<String>,
        /// Quorum lease TTL in milliseconds when --cluster-url is enabled
        #[arg(long, default_value_t = 6000)]
        lease_ttl_ms: u64,
        /// Force quorum lease takeover even if prior holder's TTL has not elapsed
        #[arg(long, default_value_t = false)]
        force_acquire: bool,
        /// Optional QEMU QMP Unix socket to send immediate 'stop' when quorum lease self-fences
        #[arg(long)]
        qmp_sock: Option<PathBuf>,
    },
    /// Inspect NBD volume 4-state extent map, NOCOW status, and fencing lease
    Status {
        volume: String,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Renew or rotate the volume fencing lease
    LeaseSet {
        volume: String,
        #[arg(long)]
        holder: String,
        #[arg(long)]
        epoch: u64,
        #[arg(long, default_value_t = 0)]
        lease_ttl_ms: u64,
        #[arg(long, default_value_t = false)]
        fenced: bool,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Immediately fence the local volume lease (triggers NBD EIO + QEMU io-error pause)
    Fence {
        volume: String,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Capture a flush-delimited FICLONE epoch snapshot and optional WAN/LAN .nbdepoch delta bundle
    SnapshotEpoch {
        volume: String,
        #[arg(long)]
        bundle_out: Option<PathBuf>,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Atomically import and verify a .nbdepoch delta bundle onto a standby replica
    ImportEpoch {
        volume: String,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Export a full standby bootstrap seed bundle (base_epoch_seq = 0 -> committed_epoch_seq)
    ExportSeed {
        volume: String,
        #[arg(long)]
        bundle_out: PathBuf,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Convert a local raw image file into 4 MiB CAS chunks and initialize an NBD volume from it
    ImportRaw {
        volume: String,
        #[arg(long)]
        raw_file: PathBuf,
        #[arg(long, default_value = "local-node")]
        holder: String,
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Query linearizable OpenRaft NBD lease status for a volume
    QuorumStatus {
        volume: String,
        #[arg(long, default_value = "http://127.0.0.1:7443")]
        cluster_url: String,
    },
    /// Acquire or take over an OpenRaft NBD volume lease and sync local lease.json
    QuorumAcquire {
        volume: String,
        #[arg(long)]
        holder: String,
        #[arg(long, default_value_t = 6000)]
        lease_ttl_ms: u64,
        #[arg(long, default_value_t = false)]
        force: bool,
        #[arg(long, default_value = "http://127.0.0.1:7443")]
        cluster_url: String,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Snapshot a live/offline NBD volume, push .nbdepoch (+ optional firmware) to standby peers, and commit in OpenRaft
    PushEpoch {
        volume: String,
        #[arg(long)]
        holder: String,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        firmware_file: Option<PathBuf>,
        #[arg(long, default_value = "http://127.0.0.1:7443")]
        cluster_url: String,
        /// Comma-separated standby MeshFS HTTP URLs (e.g. http://198.51.100.10:7443,http://203.0.113.10:7443)
        #[arg(long, default_value = "")]
        peer_urls: String,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Pull and atomically stage a committed .nbdepoch (+ optional firmware) from local cache or peers
    PullEpoch {
        volume: String,
        #[arg(long)]
        epoch_seq: u64,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        firmware_out: Option<PathBuf>,
        #[arg(long, default_value = "")]
        peer_urls: String,
        #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
}

#[derive(Args, Debug)]
pub struct SentinelCommand {
    #[command(subcommand)]
    pub action: SentinelSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum SentinelSubcommand {
    /// Get Sentinel status and Fork-on-Alert quarantine state for a volume
    Status {
        #[arg(short, long, default_value = "default")]
        volume: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Seed deterministic keyed canary tripwire files into a directory
    SeedCanaries {
        #[arg(short, long, default_value = "default")]
        volume: String,
        #[arg(short, long, default_value = "")]
        dir: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Merge quarantined writes back into the canonical volume (false-positive recovery)
    MergeQuarantine {
        #[arg(short, long, default_value = "default")]
        volume: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Discard the quarantine branch in O(1) while preserving canonical volume (confirmed attack)
    DiscardQuarantine {
        #[arg(short, long, default_value = "default")]
        volume: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
}

#[derive(Args, Debug)]
pub struct GcArgs {
    /// Grace window in seconds (chunks modified more recently than this are never deleted)
    #[arg(long, default_value_t = 3600)]
    pub grace_seconds: u64,
    /// Only report unreferenced chunks without deleting them
    #[arg(long)]
    pub dry_run: bool,
    /// Unix Domain Socket path to query directly
    #[arg(short, long)]
    pub socket: Option<PathBuf>,
    /// MeshFS HTTP daemon address
    #[arg(short, long, default_value = "http://127.0.0.1:7443")]
    pub remote: String,
}

#[derive(Args, Debug)]
pub struct QuotaCommand {
    #[command(subcommand)]
    pub action: QuotaSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum QuotaSubcommand {
    /// Set maximum logical bytes allowed for a volume (0 = unlimited)
    Set {
        volume: String,
        #[arg(long)]
        max_bytes: u64,
        #[arg(short, long)]
        socket: Option<PathBuf>,
    },
    /// Get current logical usage and quota for a volume
    Get {
        volume: String,
        #[arg(short, long)]
        socket: Option<PathBuf>,
    },
}

#[derive(Args, Debug)]
pub struct DaemonArgs {
    /// Explicit fixed membership JSON; omission keeps standalone operation.
    #[arg(long)]
    pub cluster_config: Option<PathBuf>,
    /// Initialize a new cluster on this node only. Never use for disk replacement.
    #[arg(long, requires = "cluster_config")]
    pub bootstrap: bool,
    /// Port to listen on for HTTP REST API
    #[arg(short, long, default_value_t = DEFAULT_PORT)]
    pub port: u16,

    /// Root directory for MeshFS metadata and CAS chunks
    #[arg(short, long, default_value = DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,

    /// Cluster identifier
    #[arg(short, long, default_value = DEFAULT_CLUSTER)]
    pub cluster: String,

    /// Path to Unix Domain Socket for low-latency local IPC control
    #[arg(short, long, default_value = DEFAULT_SOCKET)]
    pub socket: PathBuf,

    /// Path to Podman/Docker Volume Plugin Unix Domain Socket
    #[arg(long, default_value = "/run/docker/plugins/meshfs.sock")]
    pub plugin_socket: PathBuf,

    /// Disable Podman/Docker Volume Plugin socket & /etc/docker/plugins/meshfs.spec registration
    /// (mandatory for secondary/multi-instance daemons co-hosted on the same machine)
    #[arg(long, env = "MESHFS_DISABLE_DOCKER_PLUGIN", default_value_t = false)]
    pub disable_docker_plugin: bool,

    /// Built-in TLS 1.3 mode: `off` (default, v2.5.9 compatible), `self-signed` (auto ECDSA P-256), or `pem`
    #[arg(long, env = "MESHFS_TLS_MODE", default_value = "off")]
    pub tls_mode: String,

    /// Optional PEM certificate path (used with --tls-mode pem or to override self-signed cert path)
    #[arg(long, env = "MESHFS_TLS_CERT")]
    pub tls_cert: Option<PathBuf>,

    /// Optional PEM private key path (used with --tls-mode pem or to override self-signed key path)
    #[arg(long, env = "MESHFS_TLS_KEY")]
    pub tls_key: Option<PathBuf>,

    /// Optional dedicated TLS 1.3 port (keeps --port plain HTTP for localhost/WireGuard/v2.5.9 clients)
    #[arg(long, env = "MESHFS_TLS_PORT")]
    pub tls_port: Option<u16>,
}

#[derive(Args, Debug)]
pub struct StatusArgs {
    /// MeshFS HTTP daemon address to query
    #[arg(short, long, default_value = "http://127.0.0.1:7443")]
    pub remote: String,

    /// Unix Domain Socket path to query directly (bypasses HTTP)
    #[arg(short, long)]
    pub socket: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct PingArgs {
    /// MeshFS HTTP daemon address to query
    #[arg(short, long, default_value = "http://127.0.0.1:7443")]
    pub remote: String,

    /// Unix Domain Socket path to query directly (bypasses HTTP)
    #[arg(short, long)]
    pub socket: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct InspectArgs {
    /// Optional volume name to inspect (all volumes if omitted)
    #[arg(short, long)]
    pub volume: Option<String>,

    /// Perform full BLAKE3 byte re-hash of every CAS chunk on disk
    #[arg(short = 's', long, default_value_t = true)]
    pub deep: bool,

    /// MeshFS HTTP daemon address to query
    #[arg(short, long, default_value = "http://127.0.0.1:7443")]
    pub remote: String,

    /// Unix Domain Socket path to query directly (bypasses HTTP)
    #[arg(short, long)]
    pub socket: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct JoinArgs {
    /// Target node address (e.g. 192.0.2.10:7443)
    pub target: String,

    /// Security token (optional)
    #[arg(short, long, default_value = "")]
    pub token: String,

    /// Local MeshFS HTTP daemon address
    #[arg(short, long, default_value = "http://127.0.0.1:7443")]
    pub remote: String,
}

#[derive(Args, Debug)]
pub struct VolumeCommand {
    #[command(subcommand)]
    pub action: VolumeSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum VolumeSubcommand {
    /// List all volumes
    List {
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Create a new volume
    Create {
        /// Name of the volume
        name: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
}

#[derive(Args, Debug)]
pub struct SnapshotArgs {
    /// Volume name to snapshot
    #[arg(short, long, default_value = "default")]
    pub volume: String,

    /// Custom name for the snapshot (defaults to auto-generated ID)
    #[arg(short, long)]
    pub name: Option<String>,

    /// MeshFS HTTP daemon address
    #[arg(short, long, default_value = "http://127.0.0.1:7443")]
    pub remote: String,
}

#[derive(Args, Debug)]
pub struct PutArgs {
    /// Volume name
    #[arg(short, long, default_value = "default")]
    pub volume: String,

    /// Destination path within the volume
    pub path: String,

    /// Local file to upload
    pub file: PathBuf,

    /// MeshFS HTTP daemon address
    #[arg(short, long, default_value = "http://127.0.0.1:7443")]
    pub remote: String,
}

#[derive(Args, Debug)]
pub struct GetArgs {
    /// Volume name
    #[arg(short, long, default_value = "default")]
    pub volume: String,

    /// File path within the volume
    pub path: String,

    /// Local destination file path (prints to stdout if omitted)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// MeshFS HTTP daemon address
    #[arg(short, long, default_value = "http://127.0.0.1:7443")]
    pub remote: String,
}

#[derive(Args, Debug)]
pub struct MountArgs {
    #[arg(long, required = true)]
    pub peer: Vec<String>,
    #[arg(long)]
    pub volume: String,
    pub mountpoint: PathBuf,
}

#[derive(Args, Debug)]
pub struct IamCommand {
    #[command(subcommand)]
    pub action: IamSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum IamSubcommand {
    /// Create or update a group (with optional AD LDAP DN / OIDC group mapping)
    GroupAdd {
        group_id: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        external_mapping: Option<String>,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Delete a group
    GroupDel {
        group_id: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Add or update a user and assign comma-separated groups
    UserAdd {
        user_id: String,
        #[arg(long, default_value = "")]
        groups: String,
        #[arg(long)]
        access_key: Option<String>,
        #[arg(long)]
        secret: Option<String>,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Delete a user
    UserDel {
        user_id: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Show current MeshIAM directory & volume ACL policies
    List {
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
}

#[derive(Args, Debug)]
pub struct AclCommand {
    #[command(subcommand)]
    pub action: AclSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum AclSubcommand {
    /// Enable ACL enforcement on a volume (off by default!)
    Enable {
        volume: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Disable ACL enforcement on a volume (returns share to default open mode)
    Disable {
        volume: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Set a folder or file ACL rule (e.g. `meshfs acl set entreprise /Compta group:compta rw`)
    Set {
        volume: String,
        path: String,
        subject: String,
        /// Permission: deny, r, append, rw, admin
        permission: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Remove an ACL rule
    Remove {
        volume: String,
        path: String,
        subject: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
    /// Simulate/verify effective permission for a user on a path
    Check {
        volume: String,
        path: String,
        principal: String,
        /// Operation: read, create_new, overwrite, delete, manage_acl
        #[arg(default_value = "read")]
        op: String,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
    },
}

#[derive(Args, Debug)]
pub struct MountPosixArgs {
    /// Remote MeshFS HTTP endpoint (e.g. http://192.168.2.100:7443)
    #[arg(long)]
    pub remote: String,
    /// Target logical volume name on the remote MeshFS server
    #[arg(long)]
    pub volume: String,
    /// Path to a file containing the Bearer token (0600 recommended)
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Optional Bearer token via environment variable
    #[arg(long, env = "MESHFS_AUTH_TOKEN")]
    pub token: Option<String>,
    /// Bounded RAM-only read cache size in MiB (0 disables read cache; zero client SSD cache)
    #[arg(long, default_value_t = 64)]
    pub cache_ram_mb: usize,
    /// Read-ahead block size in KiB for sequential streaming
    #[arg(long, default_value_t = 4096)]
    pub read_ahead_kb: usize,
    /// Coalescing RAM write buffer size in MiB
    #[arg(long, default_value_t = 4)]
    pub write_buffer_mb: usize,
    /// Automatic retry/reconnect timeout in seconds across network handoffs
    #[arg(long, default_value_t = 30)]
    pub retry_timeout_secs: u64,
    /// Presented POSIX UID inside the mount (defaults to current UID)
    #[arg(long)]
    pub uid: Option<u32>,
    /// Presented POSIX GID inside the mount (defaults to current GID)
    #[arg(long)]
    pub gid: Option<u32>,
    /// Pass allow_other to FUSE (requires user_allow_other in /etc/fuse.conf)
    #[arg(long)]
    pub allow_other: bool,
    /// Pinned TLS 1.3 server certificate SHA-256 fingerprint (`sha256:<64 hex chars>`) for https:// remotes
    #[arg(long, env = "MESHFS_TLS_PIN")]
    pub tls_pin: Option<String>,
    /// Optional SSH-style Trust-On-First-Use for https:// remotes (fails closed on changed pin)
    #[arg(long, default_value_t = false)]
    pub tls_tofu: bool,
    /// Local mountpoint directory
    pub mountpoint: PathBuf,
}

#[derive(Args, Debug)]
pub struct OfflineCommand {
    #[command(subcommand)]
    pub action: OfflineSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum OfflineSubcommand {
    /// Selectively pin a volume folder into a local disconnected workspace
    Pin {
        volume: String,
        #[arg(default_value = "/")]
        prefix: String,
        #[arg(short, long)]
        workspace: PathBuf,
        #[arg(short, long, default_value = "http://127.0.0.1:7443")]
        remote: String,
        #[arg(long, default_value = "nomad-node")]
        node_label: String,
        #[arg(long, env = "MESHFS_AUTH_TOKEN")]
        auth_token: Option<String>,
    },
    /// Inspect offline modifications with zero network connectivity
    Status {
        #[arg(short, long)]
        workspace: PathBuf,
    },
    /// Reconcile disconnected workspace with cluster via 3-way Merkle digests & delta 4 MiB chunks
    Sync {
        #[arg(short, long)]
        workspace: PathBuf,
        #[arg(short, long)]
        remote: Option<String>,
        /// Optional `<access_key>:<secret>` Bearer credential when syncing to an ACL-enabled share
        #[arg(long, env = "MESHFS_AUTH_TOKEN")]
        auth_token: Option<String>,
    },
}
