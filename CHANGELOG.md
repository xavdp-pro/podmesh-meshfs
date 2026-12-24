# Changelog — `podmesh-meshfs`

All notable changes to `podmesh-meshfs` are documented in this file.

## [2.9.1] — 2026-12-24

### Fixed (Heavy Council Closing Counter-Review — `GPT-6.3 Astra` + `Gemini Neon High`)
- **Hard Solo-mode cluster guard (`src/posix_server.rs`, `src/cli.rs`, `src/server.rs`)**: All mutating `/api/v1/meshfs/posix/*` handlers now reject requests with `HTTP 409 Conflict` when OpenRaft cluster mode (`engine.cluster.get().is_some()`) is active; removed stale `Solo & Cluster-safe` claims.
- **Volume-serialized atomic `rename` & descendant ACL enforcement (`src/posix_server.rs`)**: Serialized `posix_rename_handler` under a per-volume async mutex, enforced `Delete` ACL checks across all descendants under `from/`, validated POSIX type compatibility (`EISDIR`/`ENOTDIR`/`ENOTEMPTY`), and added parent directory `fsync` in `persist_dirs()`.
- **Pre-mutation volume checks (`src/posix_server.rs`)**: `posix_write_handler` and `posix_truncate_handler` verify volume existence before calling `ensure_parent_dirs()`.
- **Per-FD open-handle tracking & `O_EXCL` (`src/posix_fs.rs`)**: Replaced `fh = ino` with unique per-open `fh` handles storing write mode so concurrent reader closes (`ffprobe`, thumbnailers) never trigger mid-write CAS commits and `create(O_CREAT|O_RDONLY)` never leaks `open_writers`; enforced `O_EXCL` on `create()`; detached overwritten destination inodes during `rename()`; fixed `sticky_errs` clearing after successful retry; clamped `read_ahead_bytes <= 16 MiB` and `write_buffer_bytes <= 32 MiB`.
- **Public repository hygiene & docs alignment**: Scrubbed personal volume/hardware identifiers from `src/posix_server.rs` tests and `LINEAGE.md`; corrected `AI_INSTALL_AND_CONFIG.md` bind address (`0.0.0.0:7443`), REST endpoints (`/status`, `/diagnostics?deep=true`, `/snapshots/delete` `name` field), AI coding agent guardrails, Solo/Offline/Cluster decision matrix, `README.md` CLI/diagram drift, `USE_CASES.md`, `packaging/windows/install-meshfs-node.ps1`, and `Cargo.lock`.

## [2.9.0] — 2026-12-23

### Added (Native Hierarchical `RemotePosixFs` — Solo Mode)
- **Server backend (`src/posix_server.rs`)**: Added zero-hex binary streaming endpoints under `/api/v1/meshfs/posix/*` (`stat`, `readdir`, `mkdir`, `rmdir`, `read`, `write`, `truncate`, `fsync`, `unlink`, `rename`, `statfs`) backed by server-side staging and 4 MiB BLAKE3 CAS commit on `fsync`.
- **Linux FUSE client (`src/posix_fs.rs`, `meshfs mount-posix`)**: Native hierarchical POSIX mount with full directory trees, empty directories, bounded RAM-only read cache (`Arc<Vec<u8>>`, zero client SSD spill), coalescing RAM write buffer, `FUSE_BIG_WRITES`, `tcp_nodelay`, and automatic retry/reconnect.
- **Council P0 hardening (`GPT-6.3 Astra` + `Gemini Neon High`)**: Per-file async mutex locking, unique temp suffixes, `spawn_blocking` materialization, full-loop staging `read()`, `NotFound` TOCTOU fallback to CAS, `ENOSPC -> HTTP 507`, `32 MiB` body cap on `/posix/write`, rejection of nonexistent volume auto-creation, ABE filtering in `readdir`, safe `rename` validation (self-nesting, missing source, staged descendants), client write-buffer retention until server `2xx`, sticky errors, writer refcounting with last-writer commit in `flush()`, and `connect_timeout(3s)`/`timeout(15s)`/`fsync(300s)`.
- **Packaging fix (`packaging/build-deb-meshfs.sh`)**: Fixed `MESHFS_DISABLE_DOCKER_PLUGIN=1` → `true` in `meshfs@.service` for Clap boolean parsing.
- **Scope note**: `RemotePosixFs` is explicitly **Solo-mode** (OpenRaft cluster replication is deferred to a future milestone).

## [2.8.9] — 2026-12-17

### Changed (Declared Version Correction)
- **Package version corrected to `2.8.9`**: Updated `Cargo.toml`, `Cargo.lock`, README, AI installation guide, use cases, lineage, examples, Windows installer, and Debian packaging from the previous `2.5.9` declaration to `2.8.9`.
- **No engine behavior or CAS format change**: The BLAKE3 fixed 4 MiB CAS contract, HTTP routes, and Raft state machine are unchanged. Existing `2.5.9` binaries and `dist/podmesh-meshfs_2.5.9_amd64.deb` remain historical artifacts until a `2.8.9` build is produced and qualified.

## [2.5.9] — 2026-12-16

### Fixed (GPT-6.3 Astra & Meta Muse Council Counter-Review Hardening)
- **CAS GC protection for Raft-staged chunks (`src/engine.rs`, `src/cluster.rs`)**: `run_universal_cas_gc()` now protects all chunk digests referenced in `MachineData.blobs` and `recent_staging` (both during initial scan and final pre-unlink re-verification) so local delta compaction + GC can never delete a staged chunk prior to `CommitFile`.
- **Non-fatal local compaction with backoff & WAL truncation (`src/cluster.rs`)**: Optional `machine_deltas` compaction inside `Machine::apply()` and `Cluster::start()` never propagates storage errors to OpenRaft after a durable `persist_apply()` commit; failures log a warning and apply a `60 s` retry backoff, while successful checkpoints run best-effort `PRAGMA wal_checkpoint(TRUNCATE)`.
- **Read-only startup replay transaction (`src/cluster.rs`)**: `Machine::restored_state_with_stats()` drops its `DEFERRED` read snapshot without calling `tx.commit()`.
- **Multi-instance Docker plugin isolation (`src/cli.rs`, `src/main.rs`, `packaging/build-deb-meshfs.sh`)**: Added `--disable-docker-plugin` / `MESHFS_DISABLE_DOCKER_PLUGIN=1` (enabled by default in `meshfs@.service`) so secondary instances never overwrite `/run/docker/plugins/meshfs.sock` or `/etc/docker/plugins/meshfs.spec`.
- **Accurate CLI version reporting (`src/cli.rs`)**: Replaced hardcoded `"2.5.4"` with `env!("CARGO_PKG_VERSION")` so `meshfs --version` always matches the package release.
- **Hardened `DEBIAN/postinst` & `meshfs@.service` (`packaging/build-deb-meshfs.sh`)**: Removed legacy `rm -f /etc/systemd/system/meshfs.service` to preserve administrator-owned units; switched upgrade restarts to validated, deduplicated Bash arrays with `systemctl try-restart` and `ConditionPathExists=/etc/meshfs/instances/%i.env`.
- **Documentation and contract drift remediation (`LAW.md`, `INTENT.md`, `AGENTS.md`, `README.md`, `AI_INSTALL_AND_CONFIG.md`, `PROXMOX.md`, `USE_CASES.md`, `GENESIS.md`, `LINEAGE.md`, `src/*`, `packaging/build-deb-meshfs.sh`, `examples/`)**: Aligned normative and product documentation with the actual BLAKE3 fixed 4 MiB CAS contract, real `/api/v1/meshfs/cas/chunk/:hash` routes, and canonical `2.5.9` version; explicitly marked `bin/meshfs-p2p` (v2.4.0) and `examples/meshfs_crypto_proof.py` as legacy SHA-256 formats rather than current engine behavior.

## [2.5.8] — 2026-12-16

### Added & Improved (Systemd Multi-Instance & Upgrade Safety)
- **Multi-instance systemd template (`meshfs@.service`) & upgrade-safe `DEBIAN/postinst` (`packaging/build-deb-meshfs.sh`)**:
  - Ships `/usr/lib/systemd/system/meshfs@.service` reading `/etc/meshfs/instances/%i.env` for standardized co-hosting of multiple MeshFS clusters or Raft arbiters on one host without ad-hoc unit names.
  - Hardens `DEBIAN/postinst` so upgrades (`$2` non-empty) never start or re-enable stopped/disabled/masked `meshfs.service` units, and instead restart only currently active `meshfs.service`, active `meshfs@*.service` instances, and active legacy units registered in `/etc/meshfs/managed-units.list`.
  - Documented multi-instance template configuration and upgrade behavior in `README.md` and `AI_INSTALL_AND_CONFIG.md`.

## [2.5.7] — 2026-12-16

### Fixed (Priority P1 — Critical OOM Prevention on Restart)
- **Streaming SQLite journal replay in `Machine::restored_state_with_stats()` (`src/cluster.rs`)**: Replaced `rows.collect::<Result<Vec<_>, _>>()` with a single `DEFERRED` SQLite read transaction iterating sequentially via `rows.next()` and zero-copy `row.get_ref(1)?.as_str()?`, deserializing and applying one batch at a time. Peak replay memory now scales strictly with `O(current_batch + reconstructed_state)` rather than cumulative `machine_deltas` journal volume (preventing OOM kills on multi-gigabyte journals such as the 10.1 GB / 2,558-batch production incident).
- **Eliminated duplicate startup `MachineData` load in `Cluster::start()` (`src/cluster.rs`)**: Removed the redundant pre-replay `db.get::<MachineData>("machine")` load so only a single reconstructed state instance is held during startup.
- **Zero-copy streaming row deserialization in `Db::try_get_log_entries()` (`src/cluster.rs`)**: Switched log entry reads from per-row `String` allocation (`r.get::<_, String>(0)`) to borrowed `row.get_ref(0)?.as_str()?`.

### Added
- **Proactive local `machine_deltas` compaction policy (`Db::should_checkpoint_deltas()`)**: Added bounded local state-machine checkpointing triggered automatically when uncompacted `machine_deltas` exceed `64 MiB` (`MESHFS_DELTA_CHECKPOINT_BYTES`) or `256` batches (`MESHFS_DELTA_CHECKPOINT_BATCHES`), both after `Machine::apply()` and after cold startup replay. Local compaction advances `meta['machine']` / `meta['machine_base']` and prunes `machine_deltas` without touching or purging the Raft `logs` table.
- **Non-regression and multi-GB cold-restart qualification tests (`src/cluster.rs`)**:
  - `streaming_replay_handles_inline_chunks_and_iam_without_deadlock`
  - `streaming_replay_rejects_gap_overlap_and_marker_mismatch_after_crash`
  - `local_delta_checkpoint_compacts_tail_without_purging_raft_logs`
  - `multi_gb_cold_restart_replay_stays_bounded_under_4gib` (qualified at 10.11 GB / 1,206 batches under a 4 GiB RAM / 2 GiB swap cgroup cap with 106.7 MiB peak `VmHWM` and 0.11 ms subsequent cold restart).

## [2.5.6] — 2026-11-29

### Added
- Universal multi-storage architecture, native 3-way offline empty-folder sync, RFC-3986 path encoding, and standardized US English diagnostics.
