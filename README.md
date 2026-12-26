# podmesh-meshfs (v2.16.0)

> *"Look at what the modern Linux kernel already offers natively and harness it without intermediaries."* — Shaper OS Law  
> **Universal Multi-Platform (Linux + Windows + macOS + Proxmox VE + Kubernetes CSI + iSCSI + TrueNAS + Synology + Podman) 4 MiB Content-Addressable & Distributed Storage Engine.**  
> *Sovereign alternative to CephFS: atomic chunk reception, fixed 4 MiB / BLAKE3, 64 KiB NBD & RFC 3720 iSCSI block disks, Merkle Copy-on-Write snapshots, ACL-free default MeshIAM, 15-day offline Merkle catch-up, and WireGuard Dual-Hub P2P replication without Single Point of Failure (SPOF).*

---

## Technical Documentation & Guides

- **[🤖 AI-First Installation & Configuration (`AI_INSTALL_AND_CONFIG.md`)](AI_INSTALL_AND_CONFIG.md)**: Deterministic headless installation, cluster bootstrap, Unix socket IPC, and 4 MiB CAS operations for AI agents (zero web UI required).
- **[Genesis Story](GENESIS.md)**: How solving immutable container backup in PMBS birthed MeshFS.
- **[Use Cases & Benchmarks](USE_CASES.md)**: FUSE Workstation mount, Rootless Podman, LXC containers, and live NVMe/WireGuard benchmarks.
- **[Proxmox VE Integration](PROXMOX.md)**: Complete guide to using MeshFS as a shared storage plugin for KVM virtual machines and LXC on Proxmox VE 8.x/9.x.

---

## Signed Debian 13 (Trixie) APT Installation (`deb.xavdp.pro`)

Install `podmesh-meshfs` directly from our OpenPGP-signed APT repository (`870B 1386 5A81 810E 1910 9668 A7DE 52F6 2814 551B`):

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.xavdp.pro/keys/xavdp-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/xavdp.gpg > /dev/null
sudo chmod 0644 /etc/apt/keyrings/xavdp.gpg
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/xavdp.gpg] https://deb.xavdp.pro/podmesh trixie-stable main' \
  | sudo tee /etc/apt/sources.list.d/podmesh.list
sudo apt update && sudo apt install -y podmesh-meshfs
```

---

## Overview

`podmesh-meshfs` is the dedicated distributed storage and CAS filesystem engine of the PodMesh and SHAPER PHOENIX ecosystem. Built on the original v2.5.3 demonstrator and now at **v2.16.0 universal multi-storage architecture** (adding Gigabit-pipelined `RemotePosixFs` with pinned TLS 1.3, OpenRaft `cluster_cas_delta`, Phase 2 binary chunk replication, `attr_cache` fast listings, and RTT-based P2P Smart Routing), it operates across heterogeneous storage fabrics including Proxmox VE, TrueNAS, Synology, Windows, and Linux/Podman container hosts.

### Key Capabilities

- **Universal Multi-Platform Support**: Seamless integration across Proxmox VE hypervisors, TrueNAS CORE/SCALE, Synology DSM, Windows Server / Hyper-V, and bare-metal Linux Podman nodes.
- **Atomic Chunk Ingestion & Fixed 4 MiB / BLAKE3**: Fixed-size 4 MiB chunking with BLAKE3 cryptographic verification and atomic staging, eliminating write tearing and achieving wire-speed throughput.
- **4 MiB Content-Addressable Storage (CAS)**: Automatic chunk-level deduplication across volumes, virtual machine disks, container rootfs trees, and backups.
- **Cryptographic Merkle Tree Snapshots**: Instantaneous Copy-on-Write (CoW) snapshots sealed by a cryptographic Merkle root guaranteeing bit-exact integrity.
- **Dual Execution Modes**:
  1. **Native Rust Daemon (`meshfs`)**: High-performance Rust binary (< 8 MB RAM) providing a FUSE POSIX filesystem (`fuser`), OpenRaft consensus (`openraft` + `rusqlite`), kernel `FICLONE` zero-copy reflinks, Unix Domain Socket IPC, and an HTTP REST API on port `7443`.
  2. **Legacy Standalone P2P Script (`bin/meshfs-p2p`, v2.4.0)**: Zero-central-server P2P chunk replication helper with its own legacy SHA-256 CAS format (not format-compatible with the Rust BLAKE3 CAS). Canonical P2P replication is served by the Rust daemon's cluster engine.
- **Native Ecosystem Integrations**: Pairs seamlessly with [`podmesh-meshsql`](https://github.com/xavdp-pro/podmesh-meshsql) (`v2.6.0` 1-to-N P2P Distributed SQL Engine backed by 64 KiB BLAKE3 CAS differential snapshots) and [`podmesh-meshsql-node`](https://github.com/xavdp-pro/podmesh-meshsql-node) (`v2.6.0` zero-dependency `@podmesh/meshsql` Node.js ESM SDK), [`podmesh-meshfs-s3`](https://github.com/xavdp-pro/podmesh-meshfs-s3) (`v2.5.6` Thin-Provisioned & Shared Account Quotas), [`podmesh-pve-plugin`](https://github.com/xavdp-pro/podmesh-pve-plugin) (Proxmox VE 8/9), [`podmesh-csi`](https://github.com/xavdp-pro/podmesh-csi) (Kubernetes/Nomad CSI v1.9), [`podmesh-iscsi`](https://github.com/xavdp-pro/podmesh-iscsi) (VMware ESXi / Hyper-V iSCSI target), [`podmesh-windows-mount`](https://github.com/xavdp-pro/podmesh-windows-mount), [`podmesh-macos-mount`](https://github.com/xavdp-pro/podmesh-macos-mount), and [`podmesh-pmbs`](https://github.com/xavdp-pro/podmesh-pmbs).

---

## Architecture

```text
+-----------------------------------------------------------------------+
|                       podmesh-meshfs (v2.16.0)                        |
+-----------------------------------+-----------------------------------+
|     Pure Rust Daemon (meshfs)     |    Standalone P2P (meshfs-p2p)    |
|                                   |                                   |
|  - RemotePosixFs (posix_fs.rs)    |  - Legacy v2.4.0 Helper           |
|  - REST API :7443 (server.rs)     |  - Fixed 4 MiB / SHA-256 (Legacy) |
|  - OpenRaft Log (cluster.rs)      |  - Peer Manifest Pull             |
|  - Merkle CoW (merkle.rs)         |  - Multi-Platform Storage Fabrics |
|  - FICLONE Reflink (engine.rs)    |  - Podman Volume Export           |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|             Canonical 4 MiB BLAKE3 CAS Pool & Merkle Store          |
|          /var/lib/meshfs/chunks/<prefix>/<blake3> & meta/<root>.json  |
+-----------------------------------------------------------------------+
```

### Source Layout

| Path | Description |
| :--- | :--- |
| `Cargo.toml` | Rust package manifest (`meshfs` v2.16.0) |
| `src/main.rs` | Binary entrypoint and runtime dispatcher |
| `src/cli.rs` | Command-line interface parser (`clap`) |
| `src/engine.rs` | Core storage engine, atomic writes, and `FICLONE` reflink execution |
| `src/chunk.rs` | 4 MiB content-addressable chunking and BLAKE3 verification |
| `src/merkle.rs` | Cryptographic Merkle tree construction and snapshot verification |
| `src/fuse.rs` | Experimental flat-file FUSE POSIX filesystem (`fuser` ABI 7.31, Raft-backed) |
| `src/posix_server.rs` | Hierarchical zero-hex binary POSIX REST API (`/api/v1/meshfs/posix/*`, Solo mode, per-file locking, CAS 4 MiB BLAKE3 commit) |
| `src/posix_fs.rs` | Native Linux hierarchical FUSE client (`RemotePosixFs`, `meshfs mount-posix`, bounded RAM cache, `readdir`-populated `attr_cache`, cluster CAS-delta mode, and RTT-based P2P Smart Routing) |
| `src/cluster.rs` | OpenRaft distributed consensus and peer replication |
| `src/server.rs` | Axum HTTP REST API server (`:7443`) |
| `src/control.rs` | Unix Domain Socket (`meshfs.sock`) control plane |
| `src/live.rs` | Live migration and streaming volume synchronization |
| `src/storage.rs` | Local disk layout and SQLite metadata persistence |
| `src/volume.rs` | Logical volume lifecycle and quota management |
| `bin/meshfs-p2p` | Legacy v2.4.0 Peer-to-Peer script (SHA-256 CAS format, separate from Rust BLAKE3 CAS) |
| `src/tls.rs` | Built-in TLS 1.3 (`rustls` + `AES-128-GCM`), auto ECDSA P-256 identity, and SPKI/cert pinning (`--tls-pin`, `--tls-tofu`) |
| `packaging/build-deb-meshfs.sh` | Debian package builder (`podmesh-meshfs_2.16.0_amd64.deb`) |

---

## Building & Installation

### 1. Compile the Rust Engine

```bash
cargo build --release
```

The compiled binary is generated at `target/release/meshfs`.

### 2. Build the Debian Package (`.deb`)

```bash
./packaging/build-deb-meshfs.sh
sudo dpkg -i dist/podmesh-meshfs_2.12.0_amd64.deb
```

> **Artifact note:** `dist/` ships the freshly built `podmesh-meshfs_2.12.0_amd64.deb` matching `Cargo.toml`, `Cargo.lock`, and `meshfs --version`.

This installs `/usr/bin/meshfs`, `/etc/meshfs/config.json`, the default `meshfs.service` unit (port `7443`), and the multi-instance systemd template `meshfs@.service`.

### 3. Multi-Instance Systemd (`meshfs@.service`) & Safe Package Upgrades

- **Single clustered node**: keep the standard `meshfs.service` and attach cluster parameters via a systemd drop-in (`/etc/systemd/system/meshfs.service.d/cluster.conf`) — drop-ins are never overwritten by package upgrades.
- **Multiple MeshFS clusters on one host** (e.g., co-hosting a primary cluster on `:7443` and a Raft arbiter on `:7445`): use the official template `meshfs@<name>.service` with `/etc/meshfs/instances/<name>.env`:

```bash
cat << 'EOF' | sudo tee /etc/meshfs/instances/arbiter.env >/dev/null
MESHFS_PORT=7445
MESHFS_DATA_DIR=/var/lib/meshfs-arbiter
MESHFS_SOCKET=/var/lib/meshfs-arbiter/meshfs.sock
MESHFS_CLUSTER_TOKEN=<32+ char cluster token>
MESHFS_EXTRA_ARGS=--cluster-config /etc/meshfs/instances/arbiter.json
EOF
sudo chmod 0600 /etc/meshfs/instances/arbiter.env
sudo systemctl enable --now meshfs@arbiter.service
```

- **Upgrade-safe `postinst` behavior**: on `apt upgrade` / `dpkg -i` upgrades, the package never enables or starts stopped/disabled units (preventing port conflicts on S3-only or custom-unit hosts); it restarts only currently active `meshfs.service`, active `meshfs@*.service` instances, and any active custom units listed in `/etc/meshfs/managed-units.list`.

---

## CLI Usage

### Native Daemon (`meshfs`)

```bash
# Start the MeshFS daemon
meshfs daemon --port 7443 --data-dir /var/lib/meshfs --socket /var/lib/meshfs/meshfs.sock

# Mount a remote hierarchical volume via RemotePosixFs (Solo mode only)
meshfs mount-posix --remote http://<host-or-mdns.local>:7443 --volume <volume> --token-file /etc/meshfs/client.token /mnt/meshfs-work

# Mount an experimental flat-file OpenRaft volume (LiveFs)
meshfs mount --peer http://127.0.0.1:7443 --volume <volume> /mnt/pve/meshfs

# Inspect cluster & storage status
meshfs status --socket /var/lib/meshfs/meshfs.sock
```

### Legacy Standalone Peer-to-Peer Script (`bin/meshfs-p2p`, v2.4.0)

> **Legacy format notice**: this Python helper predates the Rust BLAKE3 CAS. It uses a separate SHA-256 layout (`cas_chunks/<sha256>.chunk`) and cannot share chunks or manifests with the Rust daemon. For production P2P replication, use the Rust `meshfs` cluster engine.

```bash
# Install on each peer node
sudo install -m 0755 bin/meshfs-p2p /usr/local/bin/meshfs-p2p

# Ingest a file into legacy 4 MiB SHA-256 chunks and replicate in parallel to peers
meshfs-p2p write /path/to/payload.raw volumes/vm-100-disk-0.raw

# Reassemble a file on any peer from its legacy SHA-256 root (pulling missing chunks via P2P)
meshfs-p2p read <legacy_sha256_merkle_root> /path/to/restored.raw
```

---

## HTTP REST API (`:7443`)

The MeshFS daemon exposes a JSON REST API consumed by `podmesh`, [`podmesh-pve-plugin`](https://github.com/xavdp-pro/podmesh-pve-plugin), and `podmesh-pmbs`:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/meshfs/status` | Returns node health, cluster state, total/free/used bytes, and chunk statistics. |
| `GET` | `/api/v1/meshfs/volumes` | Lists registered logical volumes and their active Merkle roots. |
| `POST` | `/api/v1/meshfs/volumes` | Declares or updates a logical volume in the MeshFS store. |
| `GET` | `/api/v1/meshfs/snapshots` | Lists immutable Merkle CoW snapshots across volumes. |
| `POST` | `/api/v1/meshfs/snapshots` | Creates an instantaneous Merkle tree snapshot for a volume. |
| `POST` | `/api/v1/meshfs/snapshots/delete` | Deletes a snapshot and garbage-collects unreferenced chunks. |
| `GET` | `/api/v1/meshfs/cas/chunk/:hash` | Retrieves and verifies a 4 MiB CAS chunk by its BLAKE3 digest. |
| `POST` | `/api/v1/meshfs/cas/chunk/:hash` | Uploads a 4 MiB CAS chunk with mandatory BLAKE3 verification. |
| `GET/POST/PUT` | `/api/v1/meshfs/posix/*` | Hierarchical zero-hex binary POSIX API (Solo mode) powering `meshfs mount-posix` (`stat`, `readdir`, `mkdir`, `rmdir`, `read`, `write`, `truncate`, `fsync`, `unlink`, `rename`, `statfs`). |

---

## Governance & Companion Repositories

- **Intent & Mandate**: See [`INTENT.md`](INTENT.md)
- **Architectural Invariants**: See [`LAW.md`](LAW.md)
- **Extraction Lineage**: See [`LINEAGE.md`](LINEAGE.md)
- **Human–AI Tandem Instructions**: See [`AGENTS.md`](AGENTS.md)
- **Dedication**: See [`DEDICATION.md`](DEDICATION.md)
- **Qualification Lab**: [`xavdp-pro/podmesh-meshfs-lab`](https://github.com/xavdp-pro/podmesh-meshfs-lab) (private)

## License

Licensed under the GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). See [`LICENSE`](LICENSE) for details.

## Work with Xavier de Poorter

I design and build infrastructure, custom applications and SaaS products. If you’re starting a project or need help with an existing system, email me directly at [xavier@xavdp.pro](mailto:xavier@xavdp.pro). A few lines about what you want to build or improve are enough. [Explore my work](https://xavdp.pro/).

---

## Support

If you find this project useful and would like to support its development, you can buy me a coffee:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/xavdp)
