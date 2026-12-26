# AI-First Installation, Cluster Join & 4 MiB CAS Configuration Protocol — `podmesh-meshfs` (v2.17.0)

> **Core Directive for Autonomous AI Agents**:
> `podmesh-meshfs` is a **100% headless, AI-First distributed 4 MiB BLAKE3 Content-Addressable Storage (CAS) engine**.
> It requires **zero web UI** and zero Ceph/Java/Erlang dependencies.
> AI agents deploy, configure, cluster, mount, snapshot, and audit `meshfs` exclusively via CLI subcommands, JSON membership manifests, Unix Domain Sockets (`/var/lib/meshfs/meshfs.sock`), and HTTP JSON endpoints (`0.0.0.0:7443` by default — always enable `MESHFS_ADMIN_TOKEN` or MeshIAM before exposing on a LAN/WAN).

---

## 1. Operational Invariants for AI Agents

1. **Rule 0G (Zero Mocks)**: Every volume, chunk, and snapshot operation must execute against the real `meshfs` binary and `/var/lib/meshfs` datastore.
2. **Rule 38 (Bounded Retry $k \le 2$)**: At most 2 automated retry attempts on transient network/mount errors; halt fail-closed with JSON diagnostics on the second failure.
3. **4 MiB CAS Law (`LAW.md`)**: Every ingested file is split into up to 4 MiB chunks (`4,194,304` bytes), hashed with 256-bit BLAKE3, and written atomically via temp-file + `fsync` + `rename` under `/var/lib/meshfs/chunks/<prefix>/<blake3>`.
4. **Shared CAS Pool with PMBS**: When deployed alongside `podmesh-pmbs`, both engines share the identical 4 MiB BLAKE3 chunk format, enabling Zero-Transit backups.

---

## 2. Step-by-Step AI Installation

### 2.0 Option A (Recommended on Debian 13 / Proxmox VE 9) — Signed APT Repository (`deb.xavdp.pro`)

OpenPGP key fingerprint: `870B 1386 5A81 810E 1910 9668 A7DE 52F6 2814 551B`.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.xavdp.pro/keys/xavdp-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/xavdp.gpg > /dev/null
sudo chmod 0644 /etc/apt/keyrings/xavdp.gpg
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/xavdp.gpg] https://deb.xavdp.pro/podmesh trixie-stable main' \
  | sudo tee /etc/apt/sources.list.d/podmesh.list
sudo apt update && sudo apt install -y podmesh-meshfs
```

### 2.1 System Prerequisites (Source Build on Debian 13 / Proxmox VE 9.x)

```bash
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq fuse3 curl jq ca-certificates b3sum
```

### 2.2 Build & Install Binary

From the `podmesh-meshfs` repository root:

```bash
cargo build --release
install -m 0755 target/release/meshfs /usr/local/bin/meshfs
install -m 0755 bin/meshfs-p2p /usr/local/bin/meshfs-p2p
meshfs --version
```

*(Alternatively, build and install the Debian package via `./packaging/build-deb-meshfs.sh` and `dpkg -i`.)*

---

## 3. Declarative Daemon & Cluster Configuration

### 3.1 Directory Layout

```bash
install -d -m 0700 /var/lib/meshfs
install -d -m 0700 /var/lib/meshfs/chunks
install -d -m 0700 /var/lib/meshfs/volumes
install -d -m 0750 /etc/meshfs
```

### 3.2 Standalone Mode vs. Fixed Cluster Membership

#### Mode A — Standalone Single-Node Operation
No external config file is needed. The daemon starts with defaults:
- Data directory: `/var/lib/meshfs`
- Control Unix Socket: `/var/lib/meshfs/meshfs.sock`
- HTTP REST API: `0.0.0.0:7443` *(set `MESHFS_ADMIN_TOKEN` or MeshIAM users on any network-reachable host)*

#### Mode B — Multi-Node Cluster Membership (`/etc/meshfs/cluster.json`)
For multi-node replication (e.g., across Proxmox VE or PodMesh nodes over LAN/WireGuard), write `/etc/meshfs/cluster.json` (`chmod 0600`):

```json
{
  "cluster_name": "meshfs-cluster",
  "self_node_id": "node-a",
  "self_address": "198.51.100.210:7443",
  "shared_token": "REPLACE_WITH_32BYTE_HEX_SECRET",
  "nodes": [
    { "id": "node-a", "address": "198.51.100.210:7443" },
    { "id": "node-b", "address": "198.51.100.211:7443" }
  ]
}
```

### 3.3 Systemd Service (`/etc/systemd/system/meshfs.service`)

```ini
[Unit]
Description=PodMesh MeshFS 4 MiB CAS Distributed Storage Daemon (v2.9.1)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/meshfs daemon \
  --port 7443 \
  --data-dir /var/lib/meshfs \
  --cluster meshfs-cluster \
  --socket /var/lib/meshfs/meshfs.sock
Restart=on-failure
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
systemctl daemon-reload
systemctl enable --now meshfs.service
```

### 3.4 Multi-Instance Template (`meshfs@.service`) & Upgrade Interoperability

Never invent ad-hoc custom unit names when co-hosting multiple MeshFS clusters or Raft arbiters on the same machine. Use the packaged `meshfs@.service` template (`/usr/lib/systemd/system/meshfs@.service`) configured via `/etc/meshfs/instances/<instance>.env`:

```bash
install -d -m 0700 /etc/meshfs/instances
cat << 'EOF' > /etc/meshfs/instances/arbiter.env
MESHFS_PORT=7445
MESHFS_DATA_DIR=/var/lib/meshfs-arbiter
MESHFS_SOCKET=/var/lib/meshfs-arbiter/meshfs.sock
MESHFS_CLUSTER_TOKEN=<32+ char cluster token>
MESHFS_EXTRA_ARGS=--cluster-config /etc/meshfs/instances/arbiter.json
EOF
chmod 0600 /etc/meshfs/instances/arbiter.env
systemctl enable --now meshfs@arbiter.service
```

During package upgrades (`dpkg -i` / `apt upgrade`), `DEBIAN/postinst` restarts only currently active `meshfs.service`, active `meshfs@*.service` instances, and any active legacy custom units explicitly listed (one unit per line) in `/etc/meshfs/managed-units.list`. Stopped or masked units are never re-enabled on upgrade.

---

## 4. AI-Driven CLI & Socket Operations (JSON Output)

All `meshfs` CLI commands return structured JSON to `stdout` and use exit code `0` on success.

### 4.1 Health & Status Probes

```bash
# Fast IPC ping via Unix Domain Socket (/var/lib/meshfs/meshfs.sock)
meshfs ping

# Full node & cluster status (chunk count, physical CAS bytes, logical bytes, dedup ratio)
meshfs status
```

### 4.2 Volume Provisioning

```bash
# Create a logical volume (e.g. for Proxmox VE or Podman workloads)
meshfs volume create pve-shared

# List all volumes
meshfs volume list
```

### 4.3 Storing, Retrieving & Snapshotting Data

```bash
# Ingest a file into 4 MiB BLAKE3 CAS chunks
meshfs put --volume pve-shared vm-9501-disk-0.raw /path/to/local/file.raw

# Create an O(1) immutable Merkle CoW snapshot
meshfs snapshot --volume pve-shared --name snap-pre-upgrade

# Retrieve and verify a file from CAS chunks
meshfs get --volume pve-shared vm-9501-disk-0.raw --output /tmp/restored.raw
```

### 4.4 Deep Cryptographic Bit-Rot Audit (`inspect`)

AI agents should run `meshfs inspect --deep` periodically or prior to critical migrations to re-hash every 4 MiB chunk on disk against its BLAKE3 filename and Merkle manifest:

```bash
meshfs inspect --deep
```

Expected healthy JSON output:

```json
{
  "status": "HEALTHY",
  "corrupted_chunks": 0,
  "missing_chunks": 0,
  "integrity_verified": true
}
```

### 4.5 Joining a Peer Node Dynamically

```bash
meshfs join 198.51.100.210:7443 --token "$MESHFS_CLUSTER_TOKEN"
```

---

## 5. Legacy Standalone P2P Helper (`meshfs-p2p`, v2.4.0)

> **Legacy format notice**: `bin/meshfs-p2p` is a Python v2.4.0 helper with its own SHA-256 CAS layout (`cas_chunks/<sha256>.chunk`). It is not compatible with the Rust BLAKE3 CAS and is not the recommended production replication path. Use the Rust daemon's cluster engine (`/etc/meshfs/cluster.json` or `meshfs join`) for P2P replication.

Legacy helper commands:

```bash
# Replicate local pool state from peers (legacy SHA-256 pool)
/usr/local/bin/meshfs-p2p sync

# Ingest a file into large object chunks with legacy SHA-256 manifests
/usr/local/bin/meshfs-p2p write /path/to/payload.raw volumes/payload.raw

# Materialize all known legacy manifests into a target directory
/usr/local/bin/meshfs-p2p export /mnt/pve/shared-meshfs
```

---

## 6. Remote Workstation Mounting (`meshfs mount-posix`, Solo & Cluster `v2.16.0`) & AI Coding Agent Guardrails

### Mode Selection Matrix

| Capability | **Solo `mount-posix`** | **Cluster `mount-posix` (`cluster_cas_delta`)** | **`meshfs offline pin/sync`** |
| :--- | :--- | :--- | :--- |
| Authoritative storage | Single server | Replicated cluster quorum (`3+` nodes) | Local + remote 3-way Merkle |
| Network required during work | Yes | Yes | No (after `pin`) |
| Local persistent data cache | None (bounded in-memory cache) | None (bounded in-memory cache) | Yes (pinned folder on local disk) |
| Automatic POSIX failover | N/A | **Yes (`v2.13.0+` multi-remote)** | Not applicable |
| P2P Smart Routing (RTT locality) | N/A | **Yes (`v2.16.0+`, probes every `30 s`)** | N/A |
| Fast directory listing (`attr_cache`) | **Yes (`v2.15.4+`, `5 s` TTL)** | **Yes (`v2.15.4+`, `5 s` TTL)** | Local |
| Best fit | Constrained-SSD Linux workstation | HA multi-node storage / team media | Disconnected laptops |

> **Important**: `meshfs mount-posix` runs in the **foreground**. Always run it under `systemd` (not as a blocking command inside an AI agent shell tool).
>
> **Cluster P2P Smart Routing (`v2.17.0`)**: Over an encrypted overlay (WireGuard) or pinned TLS 1.3 (`https://`), pass all peer URLs comma-separated (`--remote http://dc-node-1:7463,http://dc-node-2:7463,http://lan-node:7463`). At mount time and every `30 s`, the client probes `GET /api/v1/meshfs/posix/capabilities` on every peer and routes **reads** (`read`, `stat`, `readdir`, `prefetch`) to the lowest-RTT peer whose sampled `applied_index >= max_applied` (best-effort locality, not a linearizable barrier), while **writes** (`cas/chunk`, `commit-delta`, `delete`) target the **Leader / quorum**.
>
> **Large media imports (`v2.17.0`)**: Set `MESHFS_SENTINEL_MAX_DAILY_GB=<N>` on server instances when importing more than the default `5 GiB / 24 h` budget. Sentinel enforces quarantine, canary tripwires, and daily mutation budgets on **every** chunk, skipping only byte-0 magic-header checks on continuation chunks (`offset > 0`).

```bash
# 1. Server (explicitly provision volume + strong 0600 admin token)
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | sudo tee /etc/meshfs/client.token >/dev/null
sudo chmod 0600 /etc/meshfs/client.token
# Set MESHFS_ADMIN_TOKEN in the daemon environment (e.g. /etc/meshfs/instances/<name>.env)
# Create the target volume before mounting:
curl -sf -X POST -H "Authorization: Bearer $(cat /etc/meshfs/client.token)" \
  -H "Content-Type: application/json" -d '{"name":"<volume-name>"}' \
  http://127.0.0.1:7443/api/v1/meshfs/volumes

# 2. Client prerequisite for --allow-other (if needed)
sudo sed -i 's/^#user_allow_other/user_allow_other/' /etc/fuse.conf

# 3. Client: lock EMPTY underlying directory so unmounted writes NEVER hit the local SSD
# (chattr +i requires ext4/xfs/btrfs; not supported on tmpfs/overlayfs)
sudo install -d -o root -g root -m 0555 /mnt/meshfs-work
sudo chattr +i /mnt/meshfs-work

# 4. Run under systemd (/etc/systemd/system/meshfs-work.service)
# Use --read-ahead-kb <= 16384 and --write-buffer-mb <= 32 (enforced/clamped by client)
# ExecStart=/usr/bin/meshfs mount-posix \
#   --remote http://<host-or-mdns.local>:7443 \
#   --volume <volume-name> \
#   --token-file /etc/meshfs/client.token \
#   --cache-ram-mb 64 --read-ahead-kb 4096 --write-buffer-mb 4 \
#   --retry-timeout-secs 30 --uid <user-uid> --gid <user-gid> \
#   /mnt/meshfs-work
# ExecStop=/bin/fusermount3 -u /mnt/meshfs-work
# (If a mount becomes stale: sudo fusermount3 -uz /mnt/meshfs-work)
```

### Mandatory Rules for AI Agents Working Inside a `mount-posix` Workspace

1. **Verify mount type, volume & health before heavy I/O**: Check `findmnt -n -o FSTYPE,SOURCE /mnt/meshfs-work` (must match `fuse.meshfs` / `meshfs-posix:<volume-name>`), not just `mountpoint -q`. If unmounted or unreachable, **stop and report** — never fall back to `/tmp` or `$HOME`.
2. **Watch local disk usage honestly**: `RemotePosixFs` uses an in-memory client cache only, but applications (`/tmp`, `$HOME`, swap, package caches, Git, FFmpeg temp files) can still consume local SSD. Set `TMPDIR=/mnt/meshfs-work/.tmp` for heavy media/archive commands, and never commit `*.mp4`, `*.mov`, `*.mkv`, `*.wav`, `*.avi`, `*.webm`, `*.raw` into Git.
3. **Avoid unsupported POSIX workloads on `mount-posix` v2.9.1**: Do **not** place `node_modules/`, `target/`, `.venv/`, or live SQLite databases on the mount (executable `chmod +x`, symlinks, `mtime` updates, `flock`, and multi-client cache coherence are not yet implemented). Use it for media, archives, renders, and project trees.
4. **Protect credentials**: Store `--token-file` outside the repository and workspace with mode `0600`. Never pass secrets via `--token` on the CLI, chat, logs, or screenshots.
5. **Dynamic DHCP & transport**: On a trusted LAN without static leases, use mDNS (`<hostname>.local` via `avahi-daemon`). Over untrusted networks or off-LAN, wrap HTTP inside TLS or WireGuard.
6. **Reclaiming deleted space**: `unlink` removes the directory entry immediately; run **`meshfs gc`** periodically on the server to reclaim unreferenced 4 MiB BLAKE3 CAS chunks.

---

## 7. HTTP REST API Contract (For Local Adapters & Plugins)

| Method & Endpoint | Purpose |
| :--- | :--- |
| `GET /api/v1/meshfs/status` | Full storage metrics, CAS chunk count, dedup ratio, peer list |
| `GET /api/v1/meshfs/diagnostics?deep=true` | Deep BLAKE3 chunk and Merkle tree integrity audit |
| `GET /api/v1/meshfs/volumes` | List volumes and byte usage |
| `POST /api/v1/meshfs/volumes` | Create volume (`{"name": "..."}`) |
| `POST /api/v1/meshfs/snapshots` | Create instant Merkle CoW snapshot (`{"volume": "...", "name": "..."}`) |
| `POST /api/v1/meshfs/snapshots/delete` | Delete snapshot (`{"volume": "...", "name": "..."}`) |
| `GET /api/v1/meshfs/posix/stat` | Stat file/dir inside a volume (`?volume=...&path=...`) |
| `GET /api/v1/meshfs/posix/readdir` | List directory entries with ABE filtering |
| `POST /api/v1/meshfs/posix/mkdir` | Create directory inside an existing volume |
| `POST /api/v1/meshfs/posix/rmdir` | Remove empty directory |
| `GET /api/v1/meshfs/posix/read` | Zero-hex binary byte-range read (`application/octet-stream`) |
| `PUT /api/v1/meshfs/posix/write` | Zero-hex binary offset write (max `32 MiB` body, server staging) |
| `POST /api/v1/meshfs/posix/truncate` | Truncate/create staged file |
| `POST /api/v1/meshfs/posix/fsync` | Commit staged file to immutable 4 MiB BLAKE3 CAS chunks |
| `POST /api/v1/meshfs/posix/unlink` | Delete staged/committed file |
| `POST /api/v1/meshfs/posix/rename` | Safe atomic rename (validates source & blocks self-nesting) |
| `GET /api/v1/meshfs/posix/statfs` | Authenticated server disk capacity report |
