# Lineage — podmesh-meshfs

## Sovereign CAS, Sentinel Anti-Ransomware & NBD Block Quorum Engine — v2.5.3 (2026-11-08)

- **Current Version**: `2.5.3`
- **Release Date**: `2026-11-08`
- **Extraction Origin (v2.4.1)**: Extracted from [`xavdp-pro/podmesh`](https://github.com/xavdp-pro/podmesh) (`crates/meshfs/` and `packaging/meshfs/`) together with the qualified standalone P2P engine (`bin/meshfs-p2p`) following the **SHAPER PHOENIX** modular separation architecture.
- **Companion Lab Repository**: [`xavdp-pro/podmesh-meshfs-lab`](https://github.com/xavdp-pro/podmesh-meshfs-lab) (private)
- **Related Ecosystem Components**:
  - [`xavdp-pro/podmesh`](https://github.com/xavdp-pro/podmesh) — Sovereign container and VM orchestration platform.
  - [`xavdp-pro/podmesh-pve-plugin`](https://github.com/xavdp-pro/podmesh-pve-plugin) — Native Proxmox VE storage plugin (`PVE::Storage::Custom::MeshFSPlugin`) backed by `podmesh-meshfs`.
  - [`xavdp-pro/podmesh-pmbs`](https://github.com/xavdp-pro/podmesh-pmbs) — PodMesh Backup Server sharing the 4 MB CAS chunk invariance contract.

## Historical Milestones

1. **v1.x — Initial CAS & Merkle Store**: Prototype content-addressable chunk store and snapshot engine inside the monolithic PodMesh tree.
2. **v2.1.0 — Pure Rust Daemon, OpenRaft & FUSE**: Full Rust implementation (`crates/meshfs`) combining `axum` HTTP API (`:7443`), `fuser` POSIX mount, `rusqlite` + `openraft` crash-durable state, and zero-copy `FICLONE` reflinks.
3. **v2.3.0 — SHAPER PHOENIX Autonomous Extraction & P2P Engine**:
   - Extracted into dedicated repository `xavdp-pro/podmesh-meshfs` (`v2.4.1`).
   - Integrated `bin/meshfs-p2p` for zero-central-server Peer-to-Peer 4 MB CAS replication and direct Podman volume consumption.
   - Separated Proxmox VE Perl storage integration into `xavdp-pro/podmesh-pve-plugin`.
4. **v2.4.0 / v2.4.1 — Universal Multi-Storage Architecture & FastCDC / BLAKE3**:
   - Graduated from experimental demonstrator to production-ready multi-storage engine.
   - Added multi-environment support and qualification across Proxmox VE, TrueNAS, Synology, Windows, and Podman.
   - Upgraded chunk addressing and Merkle verification to pure BLAKE3 with atomic chunk ingestion and FastCDC chunking.
   - Established SPOF-free WireGuard Dual-Hub P2P replication topology.
5. **v2.5.0–v2.5.2 — Sentinel Anti-Ransomware & Cryptographic Principal Isolation**:
   - Kerckhoffs-compliant Fork-on-Alert quarantine, delta-entropy baseline tracking (`copy_source_inode` and `notify_rename`), and millisecond WORM snapshots.
   - Per-principal quarantine isolation, constant-time HMAC `PrincipalContext` verification, server-side `VolumeClass::BlockImage`, and fail-closed merge authorization.
6. **v2.5.3 — Crash-Consistent NBD Block Engine & OpenRaft Quorum Lease HA (Lots 1 & 2)**:
   - Crash-consistent `FS_NOCOW_FL` + Btrfs-subvolume NBD block engine (`src/nbd.rs`) with monotonic `.nbdepoch` binary delta journals (`NBD_CMD_READ`, `WRITE`, `FLUSH`, `TRIM`, `WRITE_ZEROES`).
   - OpenRaft quorum lease authority (`acquire_or_renew_lease`, `verify_lease_barrier`), lease self-fencing before every mutable block I/O, HTTP bundle replication (`export-bundle` / `import-bundle`), and cold-target seed bootstrap.
