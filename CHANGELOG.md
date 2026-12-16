# Changelog — `podmesh-meshfs`

All notable changes to `podmesh-meshfs` are documented in this file.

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
