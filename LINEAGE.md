# Lineage — podmesh-meshfs

## Sovereign CAS, MeshIAM, RemotePosixFs & Universal Multi-Storage Engine — v2.9.1 (2026-12-24)

- **Current Version**: `2.9.1`
- **Release Date**: `2026-12-24`
- **Extraction Origin (v2.4.1)**: Extracted from [`xavdp-pro/podmesh`](https://github.com/xavdp-pro/podmesh) (`crates/meshfs/` and `packaging/meshfs/`) together with the qualified standalone P2P engine (`bin/meshfs-p2p`) following the **SHAPER PHOENIX** modular separation architecture.
- **Companion Lab Repository**: [`xavdp-pro/podmesh-meshfs-lab`](https://github.com/xavdp-pro/podmesh-meshfs-lab) (private)
- **Related Ecosystem Components**:
  - [`xavdp-pro/podmesh`](https://github.com/xavdp-pro/podmesh) — Sovereign container and VM orchestration platform.
  - [`xavdp-pro/podmesh-pve-plugin`](https://github.com/xavdp-pro/podmesh-pve-plugin) — Native Proxmox VE storage plugin (`PVE::Storage::Custom::MeshFSPlugin`) backed by `podmesh-meshfs`.
  - [`xavdp-pro/podmesh-pmbs`](https://github.com/xavdp-pro/podmesh-pmbs) — PodMesh Backup Server sharing the 4 MiB CAS chunk invariance contract.

## Historical Milestones

1. **v1.x — Initial CAS & Merkle Store**: Prototype content-addressable chunk store and snapshot engine inside the monolithic PodMesh tree.
2. **v2.1.0 — Pure Rust Daemon, OpenRaft & FUSE**: Full Rust implementation (`crates/meshfs`) combining `axum` HTTP API (`:7443`), `fuser` POSIX mount, `rusqlite` + `openraft` crash-durable state, and zero-copy `FICLONE` reflinks.
3. **v2.3.0 — SHAPER PHOENIX Autonomous Extraction & P2P Engine**:
   - Extracted into dedicated repository `xavdp-pro/podmesh-meshfs` (`v2.4.1`).
   - Integrated `bin/meshfs-p2p` for zero-central-server Peer-to-Peer 4 MiB CAS replication and direct Podman volume consumption (legacy v2.4.0 SHA-256 format).
   - Separated Proxmox VE Perl storage integration into `xavdp-pro/podmesh-pve-plugin`.
4. **v2.4.0 / v2.4.1 — Universal Multi-Storage Architecture & BLAKE3 CAS**:
   - Graduated from experimental demonstrator to production-ready multi-storage engine.
   - Added multi-environment support and qualification across Proxmox VE, TrueNAS, Synology, Windows, and Podman.
   - Upgraded chunk addressing and Merkle verification to pure BLAKE3 with atomic chunk ingestion and fixed 4 MiB chunks.
   - Established SPOF-free WireGuard Dual-Hub P2P replication topology.
5. **v2.5.0–v2.5.2 — Sentinel Anti-Ransomware & Cryptographic Principal Isolation**:
   - Kerckhoffs-compliant Fork-on-Alert quarantine, delta-entropy baseline tracking (`copy_source_inode` and `notify_rename`), and millisecond WORM snapshots.
   - Per-principal quarantine isolation, constant-time HMAC `PrincipalContext` verification, server-side `VolumeClass::BlockImage`, and fail-closed merge authorization.
6. **v2.5.3 — Crash-Consistent NBD Block Engine & OpenRaft Quorum Lease HA (Lots 1 & 2)**:
   - Crash-consistent `FS_NOCOW_FL` + Btrfs-subvolume NBD block engine (`src/nbd.rs`) with monotonic `.nbdepoch` binary delta journals (`NBD_CMD_READ`, `WRITE`, `FLUSH`, `TRIM`, `WRITE_ZEROES`).
   - OpenRaft quorum lease authority (`acquire_or_renew_lease`, `verify_lease_barrier`), lease self-fencing before every mutable block I/O, HTTP bundle replication (`export-bundle` / `import-bundle`), and cold-target seed bootstrap.
7. **v2.5.4 — ACL-Free Default MeshIAM, Offline Merkle Catch-Up & Windows/macOS Nodes**:
   - Added ACL-free default MeshIAM, 15-day offline Merkle sync, native Windows/macOS mount nodes, thin-provisioned S3 quotas, and NBD/iSCSI block targets.
8. **v2.5.6 — Universal Multi-Storage Architecture**:
   - Native 3-way offline empty-folder sync, RFC-3986 path encoding, and standardized US English diagnostics.
9. **v2.5.7 — Bounded Streaming Replay & Local Delta Compaction**:
   - Replaced accumulating `machine_deltas` replay with sequential streaming reconstruction and added bounded local delta checkpoint compaction, closing the multi-GB cold-restart OOM path.
10. **v2.5.8 — Multi-Instance Systemd Template & Upgrade-Safe Packaging**:
    - Shipped `meshfs@.service` with `/etc/meshfs/instances/%i.env` and hardened `DEBIAN/postinst` to restart only active units and preserve administrator-managed units.
11. **v2.5.9 — GPT-6.3 Astra & Meta Muse Council Hardening**:
    - Protected Raft-staged CAS blobs from GC, made local compaction failures non-fatal with backoff, isolated the Docker plugin for secondary instances, and aligned CLI version reporting with `Cargo.toml`.
    - Completed BLAKE3 / fixed 4 MiB documentation, packaging, and legacy P2P marker remediation.
12. **v2.8.9 — Declared Version Correction**:
    - Corrected the declared package version from `2.5.9` to `2.8.9` across `Cargo.toml`, `Cargo.lock`, documentation, examples, and packaging.
    - No engine behavior or CAS format change; the 2.5.9 binary and Debian artifact remain historical until a 2.8.9 build is produced.
13. **v2.9.0 — Native Hierarchical `RemotePosixFs` (Solo Mode, Council P0 Hardened)**:
    - Added `/api/v1/meshfs/posix/*` (`src/posix_server.rs`) and `meshfs mount-posix` (`src/posix_fs.rs`) for thin-workstation Linux editing over Gigabit LAN (media rendering, AI coding agents, full directory trees).
    - Hardened under `GPT-6.3 Astra` and `Gemini Neon High` Council review with per-file locks, `flush()` commit semantics, write-buffer retention, `ENOSPC -> HTTP 507`, `32 MiB` write cap, ABE `readdir` filtering, and zero-copy `Arc` read cache.
    - Real mini-PC ↔ laptop Gigabit LAN benchmark (`256 MiB`): `31.58 MB/s` durable write (2.3× faster than `NFSv4 sync`, +26% vs `SSHFS`) and `51.85 MB/s` cold read (2.0× faster than `SSHFS`).
14. **v2.9.1 — Heavy Council Closing Hardening & Public Hygiene**:
    - Enforced server-side Solo-mode `HTTP 409` guard when OpenRaft cluster mode is active, volume-serialized atomic `rename` with descendant ACL checks and `EISDIR`/`ENOTDIR`/`ENOTEMPTY` validation, `persist_dirs()` parent directory `fsync`, per-FD `open_handles` tracking with `O_EXCL`, overwritten destination inode detachment, client buffer/read-ahead clamping, and full `AI_INSTALL_AND_CONFIG.md` + `Cargo.lock` alignment.
