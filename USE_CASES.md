# MeshFS Architecture & Operational Use Cases (v2.15.1)

> **Document Classification**: Public Engineering Specification  
> **Status**: Verified & Qualified on Physical Iron (Shaper OS Rule 38 & Rule 0G)  
> **Topology Principle**: Agnostic, Zero-Trust, Decentralized (No Single Point of Failure)

---

## Executive Overview

MeshFS is a sovereign, peer-to-peer, Content-Addressable Storage (CAS) distributed filesystem written in pure Rust. Operating with a memory footprint under 25 MB RAM per node, MeshFS replaces heavy legacy storage fabrics (such as Ceph, GlusterFS, or MooseFS) with a symmetrical, self-healing mesh designed for bare-metal Linux, Proxmox VE hypervisors, and rootless Podman container workloads.

MeshFS slices all datasets into fixed **4 MiB CAS chunks** verified via **BLAKE3 Merkle trees**, replicates them over peer-to-peer gossip links (local LAN or encrypted WireGuard overlays under GEM-001 with zero exposed public TCP ports), and surfaces standard POSIX filesystems via FUSE (`Filesystem in Userspace`).

```mermaid
graph TD
    subgraph OVERLAY["Sovereign WireGuard Mesh Overlay (Zero Public Open Ports)"]
        NODE_A["Storage Node Alpha<br/>4 MiB CAS Engine + Btrfs CoW"]
        NODE_B["Storage Node Beta<br/>4 MiB CAS Engine + Btrfs CoW"]
        NODE_C["Storage Node Gamma<br/>4 MiB CAS Engine + Btrfs CoW"]
        
        NODE_A <-->|Direct P2P Chunk Stream| NODE_B
        NODE_B <-->|Direct P2P Chunk Stream| NODE_C
        NODE_C <-->|Direct P2P Chunk Stream| NODE_A
    end

    subgraph CLIENTS["Native POSIX & Container Consumers"]
        WORKSTATION["Operator Workstation<br/>(Live FUSE Mount ~/meshfs-live)"]
        CONTAINER["Rootless Podman Container<br/>(OCI Volume /var/lib/meshfs-pool/data)"]
        HYPERVISOR["Proxmox VE 8 Hypervisor<br/>(PVE::Storage::Custom::MeshFSPlugin)"]
    end

    OVERLAY --> WORKSTATION
    OVERLAY --> CONTAINER
    OVERLAY --> HYPERVISOR
```

---

## Primary Use Cases

### 1. Workstation & Container Live Userland Mount (FUSE)

#### Objective
Mount the distributed cluster storage directly inside an operator's home directory (`~/meshfs-live`) or within an unprivileged Linux container without requiring in-kernel filesystem drivers, root privileges, or proprietary cluster agents.

#### How It Works
1. The client node connects over an encrypted peer-to-peer overlay (WireGuard) to any active cluster peer.
2. A userland FUSE driver mounts the clean data view (`data/`) to `~/meshfs-live`.
3. Read operations pull missing 4 MiB CAS chunks dynamically from the closest peer at network saturation speeds (>100 MB/s).
4. Written files are chunked into 4 MiB blocks, Merkle-hashed, and immediately gossiped across all cluster nodes.

```bash
# Verify mount status on workstation or container
mountpoint ~/meshfs-live
# Output: /home/operator/meshfs-live is a mountpoint

findmnt ~/meshfs-live
# Output: TARGET             SOURCE           FSTYPE     OPTIONS
#         ~/meshfs-live      peer-node:data   fuse.sshfs rw,nosuid,nodev,relatime
```

#### Multi-Platform Roadmap
- **Linux** (Debian 12/13, Ubuntu 24.04, Fedora, Alpine): Operational today via `fuse3`.
- **macOS** (Apple Silicon / Intel): Compatible via `macFUSE` and userland `FUSE-T`.
- **Windows** (x86_64 / ARM64): Compatible via `WinFsp` userland driver.

---

### 2. Proxmox VE Distributed Virtualization Storage

#### Objective
Provide Proxmox VE (PVE 8.x) clusters with shared, thin-provisioned storage for Virtual Machine raw disk images (`.raw`), container volumes, and templates without deploying Ceph or maintaining external SAN/NAS hardware.

#### Architecture & Driver
MeshFS provides a native Perl storage plugin: `PVE::Storage::Custom::MeshFSPlugin`.

```perl
# Storage configuration in /etc/pve/storage.cfg
meshfs: sovereign-mesh
    path /var/lib/meshfs-pool/volumes
    nodes node-alpha,node-beta,node-gamma
    content images,rootdir,snippets
    shared 1
    chunksize 4096k
    redundancy 3
```

#### Key Capabilities
- **Instant CoW Snapshots**: Taking a snapshot of a 100 GB virtual machine disk takes **0 milliseconds** and consumes zero additional storage until writes diverge.
- **Bit-Rot Immunity**: Every read verifies 4 MiB block hashes; corrupted underlying disk sectors are detected instantly and auto-healed from healthy peers.
- **Zero Cluster Heartbeat Tax**: Unlike Ceph monitors that consume CPU cycles with continuous consensus elections, MeshFS operates on monotonic epoch leases with zero split-brain risk.

---

### 3. Rootless Podman Multi-Node Shared State

#### Objective
Enable independent microservices and stateful databases running in rootless Podman containers to share persistent state, configuration files, and transactional logs across multiple physical machines without centralized NFS servers.

#### Execution Pattern
Containers mount the shared MeshFS pool directory as a read-only or read-write volume:

```bash
# Deploy an edge service mounting cluster state
podman run -d \
  --name edge-worker-01 \
  --storage-opt size=2G \
  -v /var/lib/meshfs-pool/data/config:/etc/app-config:ro \
  -v /var/lib/meshfs-pool/data/shared-state:/var/lib/state:rw \
  alpine /bin/sh -c "app-daemon --state-dir=/var/lib/state"
```

#### Hierarchical Quota Isolation (Russian Doll Model)
MeshFS enforces 3 independent, concurrent quota layers:
1. **Global Pool Quota** (e.g., 50 GB declared capacity across the entire mesh).
2. **Directory/Volume Quota** (e.g., 5 GB cap on `/shared-state`, shared by all nodes).
3. **Container Storage Quota** (e.g., `--storage-opt size=2G` preventing container rootfs ballooning).

---

## Benchmark & Qualification Metrics (Observed on Iron)

All benchmarks recorded on real hardware (Debian 13, NVMe PCIe Gen4 storage, WireGuard LAN overlay). The table is a dated v2.4.x qualification record captured during the SHA-256 engine era; the current v2.9.1 engine enforces the same bit-exact invariance using BLAKE3 digests.

| Metric | Measured Value | Standard SLA Target | Status |
| :--- | :---: | :---: | :---: |
| **Local FUSE Write Throughput** | **106 MB/s** | > 80 MB/s | **PASS (Wire-Speed)** |
| **Local FUSE Read Throughput** | **97.5 MB/s** | > 80 MB/s | **PASS (Wire-Speed)** |
| **Raw Underlying NVMe Storage** | **895 MB/s** | > 500 MB/s | **PASS** |
| **P2P Ingestion + 3x Gossip Diffusion** | **20.4 MB/s** | > 15 MB/s | **PASS** |
| **4 MiB Chunk Reconstruction Latency** | **36 ms** | < 3 000 ms | **PASS (100x faster than SLA)** |
| **Dynamic Chunk Loss Self-Healing** | **0.64 s** (16 MB / 4 chunks) | < 5.0 s | **PASS** |
| **Data Integrity Verification** | **100% Bit-Exact (v2.4.x SHA-256 era)** | 100% | **PASS (Zero Bit Drift)** |
| **Exposed Public WAN Ports** | **0 (Strict GEM-001)** | 0 | **PASS** |

---

### 4. Thin-SSD Workstation Remote Storage (`RemotePosixFs` Solo + Pinned TLS 1.3, `v2.12.0+`)

#### Objective
Give a workstation with a nearly full local SSD transparent, encrypted access to a remote LAN/VPN server storage volume with **zero local video duplication** and native POSIX compatibility (`FFmpeg`, editors, AI agents).

#### How It Works
1. The server runs `meshfs daemon` in Solo mode with `--tls-mode self-signed --tls-port 7444` (TLS 1.3 only, `TLS13_AES_128_GCM_SHA256` prioritized for AES-NI, auto-generated ECDSA P-256 identity).
2. The Linux client mounts via `meshfs mount-posix --remote https://<host>:7444 --tls-pin sha256:<hex> --volume <vol> --cache-ram-mb 64 --read-ahead-kb 4096 --write-buffer-mb 4 /path/to/mount`.
3. The underlying empty mountpoint directory is locked (`root:root 0555`, `chattr +i`) so writes fail explicitly if the mount drops rather than silently filling the local SSD.
4. Optional mDNS hostname (`<host>.local`) handles DHCP IP transitions seamlessly across Ethernet/Wi-Fi.

#### Measured Gigabit LAN Performance (`256 MiB` sequential, `v2.12.0` TLS 1.3 AES-128-GCM)

| Transport | Write (durable) | Cold Read | Client SSD Delta |
| :--- | :---: | :---: | :---: |
| `SSHFS` (baseline) | `25.04 MB/s` | `26.01 MB/s` | — |
| `NFSv4 (sync)` (baseline) | `13.62 MB/s` | `107.70 MB/s` | — |
| **MeshFS `RemotePosixFs` (HTTP, `v2.10.1`)** | **`40.06–41.65 MB/s`** | **`99.38 MB/s`** (`119.35 MB/s` warm) | `4–12 KiB` |
| **MeshFS `RemotePosixFs` (TLS 1.3, `v2.12.0`)** | **`38.34 MB/s`** | **`96.35 MB/s`** | `4–12 KiB` (`~8.7 MiB` RSS) |

---

### 5. Multi-Node OpenRaft HA POSIX Share (`cluster_cas_delta` + Binary Replication, `v2.15.1`)

#### Objective
Expose a hierarchical POSIX share backed by an odd-node OpenRaft quorum (`3+` nodes) with automatic leader failover, optimistic concurrency (`HTTP 409 → ESTALE`), and **out-of-band raw binary chunk replication** that keeps Raft logs metadata-only.

#### How It Works
1. **Opt-in binary replication (`MESHFS_CLUSTER_BINARY_CHUNKS=true`, default `false` for `v2.5.9` rolling upgrades)**:
   - Clients push missing `4 MiB` chunks directly via `POST /api/v1/meshfs/cas/chunk/:hash` (deduped via `GET /cas/exists/:hash`).
   - The receiving node replicates raw binary bytes in parallel via `PUT /internal/chunk-bin/:hash` (authenticated with cluster Bearer token + `x-meshfs-topology` fingerprint) and records only `(id, size)` via `Action::StageChunkRef` (~120 bytes in Raft instead of `8 MiB` hex JSON).
2. **Client-side dirty chunks & conflict safety**: Dirty `4 MiB` chunks stay strictly on the client until `fsync()` / last-writer `flush()`, then commit via `POST /api/v1/meshfs/files/commit-delta` with `expected_digest`. Two concurrent writers yield one winner and one `HTTP 409 Conflict` (`ESTALE`).
3. **Empty directories**: Reuse `.meshfs-dir` markers (`src/offline.rs`), hidden from `readdir`, with zero `MachineData` schema change.
4. **Multi-remote client failover (`v2.13.0+`)**: Pass comma-separated `--remote url1,url2,url3` (and matching `--tls-pin` entries). Place low-latency datacenter nodes first when clients sit behind lossy home/WAN links.
5. **Bounded snapshot memory (`v2.15.1`)**: Incoming and outgoing `install_snapshot` RPCs are serialized (`Semaphore(1)` with `30s` timeout and `5s` failure backoff) so lagging followers on lossy WAN links cannot trigger multi-GiB retry storms.

#### Verified Operational Baseline (`v2.16.0`)
- **Steady-state RAM per node**: **`~33–53 MiB` RSS** across an `8.42 GiB` / `1,265`-object 3-node cluster (down from `5.7 GiB` prior to `v2.15.1` + binary-only Raft logs).
- **8 MiB (`2 × 4 MiB` binary chunks) cross-client write → read**: bit-exact SHA-256 match (`PASS`).
- **Real-world 1,232-file (`8.42 GiB`) media transfer & read-back verification**: `not identical 0` (`100%` bit-exact).
- **Directory listing (`v2.15.4` `attr_cache`)**: `ls -l` on `875` entries dropped from `> 16 s` (N+1 `stat` storm) to **`0.511 s` cold / `0.159 s` warm**.

#### P2P Smart Routing — Proximity for Velocity (`v2.16.0`)
In multi-site clusters combining **local LAN nodes** and **remote datacenter nodes**, clients should never detour reads across a WAN link when an up-to-date local peer sits on the same LAN — and datacenter clients should stay inside datacenter latency.
- **Automatic RTT election**: At mount time and every `30 s`, `RemotePosixFs` probes `GET /api/v1/meshfs/posix/capabilities` on every configured peer and measures actual RTT alongside `applied_index`.
- **Anti-stale read safety**: Only peers with `applied_index >= max_applied` are eligible; among them, the **lowest-RTT peer** is selected for all reads (`read`, `stat`, `readdir`, `prefetch`, `read_remote_chunk`). If that peer drops or lags, reads automatically fall back to the next up-to-date peer.
- **Separated write path**: Mutations (`cas/chunk`, `commit-delta`, `delete`) continue targeting the **Leader / quorum** (RPO = `0`).
- **Measured live switch**: When a local LAN node came online and caught up, a workstation client automatically switched from the remote datacenter peer (`48.06 ms` RTT) to the local LAN peer (`12.19 ms` RTT — **`4×` lower latency**) with zero restart or manual reconfiguration.
- **Single portable client config**: Moving a laptop between home LAN, office, and cellular VPN requires zero config edits — pass all peer URLs once via `--remote url1,url2,url3`.

---

### 6. Hybrid Laptop + Server HA Document Vault (5-Node Odd Quorum + Sparse Loopbacks)

#### Objective
Protect small, high-value administrative documents/invoices across both **always-on datacenter/home servers** and **occasionally offline laptops** without requiring repartitioning or losing write quorum when laptops sleep.

#### Reference Pattern
- **3 always-on nodes** (dedicated LVM/ext4 backends, e.g. `10 GiB` each) + **2 laptops** (each backed by a sparse `10 GiB` ext4 loopback image `/var/lib/meshfs-<instance>.img` with `loop,defaults,noatime,nofail` in `/etc/fstab` — consuming only actual written bytes, e.g. `~70 MiB` initially).
- **Quorum (`3/5`)**: Even when **both** laptops are powered off simultaneously, the 3 always-on servers retain quorum and continue serving reads and writes over the encrypted WireGuard overlay.
- **Offline laptop workflow**: For pure disconnected editing, pair with `meshfs offline` (3-way Merkle reconciliation and `.meshfs-dir` preservation) rather than forcing Raft writes from an offline node.

---

### Use Case Selection Matrix

| Scenario | Recommended Mode | Transport | Typical Client Disk |
| :--- | :--- | :--- | :--- |
| Thin-SSD workstation media/video editing | **Solo `RemotePosixFs`** (`v2.12.0+`) | Pinned TLS 1.3 (`:7444`) | Zero spill (RAM-only cache) |
| Offline-first travel laptop | **Hybrid / `offline.rs`** | WireGuard / HTTP(S) | Selected pinned dirs |
| Small critical documents (invoices/admin) | **5-node OpenRaft HA** + sparse loopbacks | WireGuard (`wg-*`) | Minimal sparse image (`10 GiB` max) |
| Shared HA media/team POSIX volume | **3-node OpenRaft HA + `binary_chunk_repl`** (`v2.15.1`) | WireGuard + multi-remote failover | Zero spill (RAM-only cache) |
| Existing `v2.5.9` production fleet | Keep default `MESHFS_CLUSTER_BINARY_CHUNKS=false` | WireGuard | Unchanged (`cluster::fingerprint()` preserved) |
