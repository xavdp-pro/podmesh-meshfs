# Changelog — `podmesh-meshfs`

All notable changes to `podmesh-meshfs` are documented in this file.

## [2.17.1] — 2026-12-31

### Fixed (Multi-Client Close-to-Open Read Cache Coherence + Opus 5.6 Residual #1)
- **Close-to-open `read_cache` invalidation (`src/posix_fs.rs`)**: Tracked last observed remote `(digest, size, mtime)` per file path (`cached_file_ver` + `observe_remote_stat()`) and refreshed `remote_stat()` on `open()`, automatically invalidating stale userspace `read_cache` blocks whenever another workstation modifies a shared file.
- **Evict clean `ClusterFileState` on last writer `release()` & guard `rename()` cross-check (`src/posix_fs.rs`)**: Closes Opus 5.6 residual #1 (false `ESTALE` on `rename()` after another mount updated a previously-written clean file, plus stale base state in `open()`).
- **Tests**: Added `remote_ver_changed_detects_digest_size_and_mtime_updates` unit test.

## [2.17.0] — 2026-12-26

### Fixed (`GPT-6.3 Astra` Counter-Review Remediation)
- **P0-1 — Nonzero `truncate()` preserves surviving prefix (`src/posix_fs.rs`)**: Replaced `truncated: bool` with `surviving_base_size: u64` in `ClusterFileState` so shrinking a file never zero-fills retained chunks and subsequent extends never resurrect discarded tail bytes.
- **P0-2 — Conditional source delete on cluster `rename()` (`src/posix_fs.rs`)**: Passes `expected_digest` to `cluster_delete_file()` so a concurrent write on the source file cannot be silently deleted.
- **P0-3 — Binary chunk pull endpoint (`src/server.rs`)**: Added authenticated `GET /internal/chunk-bin/:hash` to complement `PUT /internal/chunk-bin/:hash` for out-of-band follower recovery.
- **P0-4 — Closed Sentinel continuation-chunk bypass (`src/sentinel.rs`, `src/server.rs`)**: Added `SentinelEngine::inspect_write_at_offset()`; chunks with `offset > 0` now **always** enforce active quarantine, keyed canary tripwires, and rolling 24h mutation budget, skipping only byte-0 magic-header / delta-entropy checks.
- **P1 — Fail-closed capability negotiation & `ENOENT` fallback (`src/posix_fs.rs`)**: `detect_cluster_mode()` now fails closed on multi-remote mounts if `/posix/capabilities` is unreachable or malformed; `getattr()` falls back only for uncommitted `cf.dirty` files on both `Ok(!exists)` and `Err(ENOENT)`.
- **P2 — Docs alignment (`USE_CASES.md`, `AI_INSTALL_AND_CONFIG.md`, `README.md`)**: Aligned version headers to `v2.17.0`, qualified Smart Routing / replication guarantees honestly, and noted encrypted overlay requirement for HTTP multi-remote configs.

### Fixed (`Claude Opus 5.6` Closing Counter-Review Remediation)
- **P0-A — Linearizable source stat on cluster `rename()` (`src/posix_server.rs`, `src/posix_fs.rs`)**: Added `?linearizable=true` on `GET /api/v1/meshfs/posix/stat` backed by `raft.ensure_linearizable()`; `rename()` commits dirty local state *first*, queries `remote_stat_linearizable(&from)` (rotating to the leader on `503`), and pins reads to `st.digest` so lagging followers can never overwrite `dst` with stale/empty content.
- **P0-B / P1-1 / P1-2 — Digest-pinned reads with capability advertisement (`src/posix_server.rs`, `src/posix_fs.rs`)**: Added `expected_digest` pinning on `GET /api/v1/meshfs/posix/read` (returning `409 Conflict` on mismatch and bypassing staging), exact length validation in `read_remote_chunk()` (never zero-padding short reads), bounded retry/rotation on `409`/`404` for replication lag, and advertised `"expected_digest_pin"` and `"linearizable_stat"` in `/posix/capabilities`. **Upgrade servers before clients.**
- **P0-3 — Follower chunk pull recovery in `apply()` (`src/cluster.rs`)**: Added `PeerChunkFetcher` (3 retry passes, `spawn_blocking` write) pulling missing `Action::StageChunkRef` chunks via `GET /internal/chunk-bin/:hash` with size + BLAKE3 verification before taking the state mutex.
- **P1-4 — Zero-clone dirty read overlay (`src/posix_fs.rs`)**: `read()` overlays uncommitted `dirty_chunks` / `surviving_base_size` directly without cloning the entire `BTreeMap`.
- **P1-5 — Principal-aware Sentinel metadata gates (`src/sentinel.rs`, `src/server.rs`)**: Added `inspect_metadata_op_for_principal()` so `commit_delta_handler` and `delete_file_handler` enforce canary/ransomware/quarantine checks without breaking per-principal isolation. Note: continuation chunks (`offset > 0`) now count toward the rolling 24h mutation budget (`MESHFS_SENTINEL_MAX_DAILY_GB`, default `5 GiB`).
- **P2 — Non-blocking `raft_chunk_bin_get` (`src/server.rs`)**: Moved synchronous `chunk_store.read_chunk()` to `tokio::task::spawn_blocking`.
- **Tests**: Added unit tests for `inspect_write_at_offset`, `inspect_metadata_op_for_principal`, `apply_cluster_truncate`, and `select_best_peer_idx`.

## [2.16.0] — 2026-12-26

### Added (P2P Smart Routing — Automatic RTT-Based Read Locality)
- **Applied-index advertisement (`src/posix_server.rs`)**: `GET /api/v1/meshfs/posix/capabilities` now includes optional `applied_index` (`Option<u64>`) and `"smart_routing"` in `features` (100% additive, `v2.5.9` compatible).
- **Lowest-RTT up-to-date read peer selection (`src/posix_fs.rs`)**: `select_best_peer_idx()` and `refresh_nearest_read_remote()` probe all configured remotes at mount time and every `30s`, routing `read`, `stat`, `readdir`, `prefetch`, and `read_remote_chunk` to the lowest-RTT peer whose `applied_index == max_applied` (e.g., local LAN node `< 1 ms` at home, datacenter peer in datacenter infra, automatic fallback if lagging or unreachable) while writes continue targeting the Leader/quorum.

## [2.15.4] — 2026-12-26

### Performance (`RemotePosixFs` Directory Listing — Eliminate N+1 `stat` Storm)
- **Bounded `attr_cache` populated by `readdir` (`src/posix_fs.rs`)**: `RemoteDirEntry` previously ignored `size` and `mtime` (`_size`/`_mtime`), causing `ls -l` and desktop file managers to issue one HTTP `GET /posix/stat` per entry. `readdir()` now populates a bounded 5s TTL `attr_cache` (max `8 192` entries) served directly by `lookup()` and `getattr()`, turning `1 000+` round-trips into a single `readdir` call.
- **Increased `ATTR_TTL` / `ENTRY_TTL`** from `1s` → `5s` (explicitly invalidated on `write`, `create`, `unlink`, `rename`, `mkdir`, `rmdir`, and `invalidate_cache_for()`).

## [2.15.3] — 2026-12-26

### Fixed
- **Avoid spurious `ENOENT` on open cluster-mode files during follower replication lag (`src/posix_fs.rs`)**: `getattr()` and `setattr()` now fall back to the active in-memory `ClusterFileState` size if `remote_stat()` briefly reports `ENOENT` right after `create()`/`write()` during parallel copies.

## [2.15.2] — 2026-12-26

### Fixed (Sentinel False Positive on Real > 4 MiB Media Files + Configurable Daily Budget)
- **Skip magic-header check on continuation chunks (`offset > 0`) (`src/server.rs`, `src/posix_fs.rs`)**: `cas_upload_chunk()` now passes `offset=<byte_offset>` to `POST /api/v1/meshfs/cas/chunk/:hash`; `cas_put_chunk_handler()` runs Sentinel magic-header inspection strictly at `offset == 0`. Fixes `ExtensionMagicMismatch` false positives on real `> 4 MiB` JPEGs/MP4s whose tail chunks naturally lack a file header and have high compressed entropy.
- **Configurable daily mutation budget (`src/sentinel.rs`)**: Added optional `MESHFS_SENTINEL_MAX_DAILY_GB` env var (defaults to unchanged `5 GiB / 24h`) so large legitimate media imports do not stall mid-transfer.

## [2.15.1] — 2026-12-25

### Fixed (Snapshot Retry Amplification / Multi-GiB RAM Leak on Lossy WAN Links)
- **Serialized incoming snapshot installs (`src/server.rs:raft_snapshot`)**: Added a single-permit `tokio::sync::Semaphore` (`try_acquire`, immediate `503` on overlap) and a `30s` timeout so concurrent retries from a leader cannot pile up gigabytes of JSON snapshot buffers on lagging followers.
- **Serialized outgoing snapshot transfers + backoff (`src/cluster.rs:Peer::install_snapshot`)**: Added a single-permit semaphore and a `5s` failure backoff before retrying, halting tight `install_snapshot` retry storms over lossy WAN links (`nuc` ↔ `gbs-p4` had ballooned to `5.7 GiB` / `5.3 GiB` RSS).

## [2.15.0] — 2026-12-25

### Added (Phase 2 — Raw Binary Out-of-Band Quorum Chunk Replication)
- **Binary inter-node endpoint (`PUT /internal/chunk-bin/:hash`) (`src/server.rs`)**: Authenticated with the cluster Bearer token and `x-meshfs-topology` fingerprint, capped at `CHUNK_SIZE` (`4 MiB`), validates 64-hex BLAKE3 digest against raw payload bytes, and writes directly to `ChunkStore` without hex encoding or Raft log bloat.
- **Metadata-only Raft registration (`Action::StageChunkRef { id, size }`) (`src/cluster.rs`)**: Opt-in via `MESHFS_CLUSTER_BINARY_CHUNKS=true` (default `false` for 100% `v2.5.9` rolling-upgrade compatibility). `Cluster::replicate_chunk_bin()` replicates raw `4 MiB` chunks in parallel to quorum peers (`30s` timeout) before committing only `(id, size)` (~120 bytes) through OpenRaft.
- **Capabilities (`src/posix_server.rs`)**: Advertises `"binary_chunk_repl"` when `MESHFS_CLUSTER_BINARY_CHUNKS=true`.
- **Live verified (`nucxav` 3-node HA)**: `8 MiB` (`2 × 4 MiB` binary chunks) written on `acer` and read back on `studio` with matching SHA-256 (`BINARY_HA_8M=PASS`), whereas hex-JSON `Action::StageChunk` timed out over the lossy WAN link.

## [2.14.2] — 2026-12-25

### Fixed
- **Prefixed `blake3:` digests in `RemotePosixFs` cluster CAS-delta mode (`src/posix_fs.rs`)**: `crate::chunk::blake3_digest()` returns bare hex; `cas_upload_chunk`, `mkdir`, and `create` now emit `blake3:<64-hex>` as required by `cluster::validate_layout()`.

## [2.14.1] — 2026-12-25

### Fixed
- **Proper `HTTP 409 Conflict` mapping for `conflict_expected_digest_mismatch` (`src/cluster.rs`)**: `Cluster::dispatch()` now returns `io::ErrorKind::AlreadyExists` instead of `io::Error::other()` (`HTTP 503`), enabling instant `ESTALE` / `EEXIST` detection instead of 30s retry loops.
- **Failover URL rotation (`src/posix_fs.rs`)**: `remote_stat()` and `remote_readdir()` now use `send_url_with_retry()` so both base URL and TLS 1.3 client rotate together on `503`/connect errors, with warning logs on `503` responses.

## [2.14.0] — 2026-12-25

### Added (Multi-Node OpenRaft `RemotePosixFs` — Phase 1b CAS-Delta Client Mode)
- **Client-side CAS-delta commits (`src/posix_fs.rs`)**: Automatically detects `mode == "cluster"` via `GET /api/v1/meshfs/posix/capabilities`. Holds dirty `4 MiB` chunks strictly on the client until `fsync()` / last-writer `flush()`, uploads missing chunks via `POST /api/v1/meshfs/cas/chunk/:hash` (with `GET /cas/exists/:hash` dedup), and commits manifests via `POST /api/v1/meshfs/files/commit-delta` with `expected_digest` (eliminating leader-kill staging data loss).
- **Offline `.meshfs-dir` directory operations**: `mkdir` and `rmdir` reuse `.meshfs-dir` markers with zero `MachineData` schema changes (`v2.5.9` compatible). `unlink` routes through `POST /api/v1/meshfs/files/delete`; single-file `rename` copies manifest references and deletes source (`dir` tree rename returns `ENOTSUP` until `RenameTree` Raft action).
- **Capabilities (`src/posix_server.rs`)**: Advertises `"cluster_cas_delta"` in `/api/v1/meshfs/posix/capabilities`.
- **Zero warnings, zero `v2.5.9` break**: Removed unused legacy fields on `RemotePosixFs`; `cluster::fingerprint()` and OpenRaft wire/snapshot formats remain untouched.

## [2.13.0] — 2026-12-24

### Added (Multi-Node RemotePosixFs Phase 1 — Unanimous 3-Family Heavy Council)
- **Multi-remote TLS 1.3 client failover (`src/posix_fs.rs`)**: `--remote` and `--tls-pin` now accept comma-separated lists (`parse_remotes_and_pins()`). Each remote receives its own pre-configured pinned TLS 1.3 client; on connection errors or `HTTP 503` responses, requests transparently fail over across endpoints without discarding dirty `write_bufs`.
- **Capability negotiation endpoint (`src/server.rs`, `src/posix_server.rs`)**: Added `GET /api/v1/meshfs/posix/capabilities` returning `mode` (`solo` or `cluster`), `version`, and `features` (`posix_v1`, `tls13_pinned`, `multi_remote_client`, `offline_dir_marker`) to enable safe mixed-version rollouts across existing `v2.5.9` fleets.
- **Offline `.meshfs-dir` marker interop (`src/posix_server.rs`)**: `readdir` hides the `.meshfs-dir` empty-directory marker used by `src/offline.rs` so synced offline trees render cleanly over POSIX mounts.
- **Zero break to `v2.5.9` clusters**: 100% additive; `cluster::fingerprint()` and OpenRaft wire/snapshot formats remain completely untouched.

## [2.12.0] — 2026-12-24

### Added (Built-in TLS 1.3 Transport Encryption — Unanimous 3-Family Heavy Council)
- **Native TLS 1.3 (`src/tls.rs`, zero new external crates)**: Uses already-cached `rustls 0.23`, `tokio-rustls 0.26`, `ring 0.17`, `hyper 1`, and `hyper-util 0.1`. Enforces TLS 1.3 only, prioritizes **`TLS13_AES_128_GCM_SHA256`** for hardware AES-NI speed, pins ALPN to `http/1.1` for parallel prefetch throughput, and applies a `5s` handshake timeout per connection (spawned before handshake to prevent slowloris stalls).
- **Turnkey pinned certificate model**: Auto-generates a persistent self-signed **ECDSA P-256** identity under `<data_dir>/tls/` (`key.pem` mode `0600`) when `--tls-mode self-signed` is enabled; clients connect via `--tls-pin sha256:<hex>` (full cryptographic `verify_tls13_signature` verification via `ring`) or opt-in SSH-style `--tls-tofu`.
- **100% `v2.5.9` backward compatibility**: `--tls-mode off|self-signed|pem` defaults to `off`; optional `--tls-port` exposes TLS 1.3 alongside plain HTTP without altering `cluster::fingerprint()` peer URLs.
- **Measured encrypted Gigabit LAN (`256 MiB` sequential, AES-128-GCM)**: Cold read **`96.35 MB/s`** (`3.70×` `SSHFS`, `89.5%` of plaintext `NFSv4`), durable write **`38.34 MB/s`** (`2.81×` `NFSv4 sync`, `+53%` vs `SSHFS`), wrong pin rejected fail-closed (`PASS`).

## [2.11.1] — 2026-12-24

### Fixed & Changed (`Claude Opus 5.6` Closing Counter-Review)
- **Gated experimental direct-to-CAS streaming (`MESHFS_POSIX_DIRECT_CAS=true`, default `false`) (`src/posix_server.rs`)**: Per `claude-opus-5-6` closing review, `PendingCasStream` is opt-in only until spill-to-staging, GC pinning, restart persistence, and stream-aware `stat`/`read`/`readdir`/`rename`/`truncate` are implemented. Also bounded continuation writes to `1 <= written <= CHUNK_SIZE` on `4 MiB` boundaries.
- **Detached lock-owning materialization (`src/posix_server.rs`)**: `materialize_with_owned_lock()` keeps `file_lock` owned inside a detached Tokio task so client disconnect/timeout cannot release the lock while an older copy is running (closes Opus 5.6 P0-2 on the write path).
- **Mode-driven CORS (Shaper OS Three-Layers profile) (`src/server.rs`)**: Open dev mode (`MESHFS_ADMIN_TOKEN` unset) or `MESHFS_CORS_ALLOW_ANY=true` enables permissive CORS with explicit `Authorization`, `Content-Type`, and `Accept` headers; secured mode (`MESHFS_ADMIN_TOKEN` set) keeps CORS restrictive by default.
- **Backward compatibility preserved**: Zero breaking changes to the `4 MiB` BLAKE3 CAS layout, OpenRaft protocol, `offline.rs`, `MeshIAM`, `nbd.rs`, `sentinel.rs`, or existing `v2.5.9` production deployments.

## [2.10.1] — 2026-12-24

### Security (3-Family Security Council: `Claude Opus 5.6` + `Gemini Neon High` + `GPT-6.3 Astra` criteria)
- **Global Bearer auth middleware (`src/server.rs`)**: Whenever `MESHFS_ADMIN_TOKEN` is set, ALL non-`/internal/*` routes (`/volumes`, `/files/*`, `/snapshots/*`, `/cas/*`, `/diagnostics`, `/nodes/join`, `/posix/*`) now require valid Bearer authentication (`HTTP 401` otherwise), closing the anonymous bypass on legacy routes.
- **Removed permissive wildcard CORS (`src/server.rs`)**: Replaced `CorsLayer::allow_origin(Any)` with restrictive default `CorsLayer::new()`.
- **Strict body cap on CAS upload (`src/server.rs`)**: Replaced `DefaultBodyLimit::disable()` on `POST /api/v1/meshfs/cas/chunk/:hash` with `DefaultBodyLimit::max(CHUNK_SIZE)` (`4 MiB`).
- **Strict 64-hex digest validation (`src/chunk.rs`, `src/server.rs`, `src/posix_server.rs`)**: Added `ChunkStore::is_valid_hex_id()` and enforced it in `cas_exists_handler`, `chunk_path()`, and prior to `posix_fadvise`.
- **Crash-safe deferred shard dir sync (`src/chunk.rs`)**: `write_chunk_deferred_dir_sync()` verifies `symlink_metadata().is_file()` and always returns `Some(parent)` so concurrent dedup hits cannot skip shard directory `sync_all()`.
- **POSIX hardening (`src/posix_server.rs`, `src/posix_fs.rs`)**: Rejected `\` in `normalize_posix_path()`, added `ensure_solo_mode()` to `posix_rmdir_handler`, enforced `MAX_POSIX_FILE_SIZE` (`256 GiB`) on `write`/`truncate`, added `truncate(0)` fast path without full-file materialization, drained abandoned `in_flight_reads` on seek, stopped caching 0-byte EOF blocks, and disabled HTTP redirects (`Policy::none()`).

## [2.10.0] — 2026-12-24

### Performance (Gigabit Pipelining — `GPT-6.3 Astra` + `Gemini Neon High` Blueprint)
- **`src/chunk.rs`**: Pre-created 256 hex shard directories at startup, switched per-chunk write barrier to `sync_data()` with batched `sync_shard_dirs()`, dropped redundant `.exists()` and pre-allocated `Vec::with_capacity` in `read_chunk()`.
- **`src/posix_server.rs`**: Binary-search `partition_point` lookup, single-chunk zero-copy read path, and `posix_fadvise(POSIX_FADV_WILLNEED)` hint on next chunk in `read_cas_range()`.
- **`src/posix_fs.rs`**: Zero-copy `bytes::Bytes` read cache and `flush_write_buf` handoff, bounded async read-ahead prefetcher (`READ_PREFETCH_DEPTH = 3`, generation-tagged), zero-copy single-block FUSE `read()` reply, O(1) `invalidate_cache_for` fast path, `blksize = 1 MiB`, `FUSE_MAX_PAGES`, and `set_max_background(16)`.
- **Measured Gigabit LAN (`256 MiB` sequential)**: Cold read `51.85 → 99.38–119.35 MB/s` (up to `4.6×` `SSHFS`, `92–110%` of `NFSv4`), durable write `31.58 → 40.06–41.65 MB/s` (`3.0×` `NFSv4 sync`, `+66%` vs `SSHFS`), client local SSD delta `4 KiB`.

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
