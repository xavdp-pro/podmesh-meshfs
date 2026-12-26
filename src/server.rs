//! MeshFS REST API Server (Axum)
//! Provides 100% compatibility with Proxmox VE Storage Plugin (MeshFSPlugin.pm)
//! and PodMesh Distributed Orchestrator.

use crate::engine::MeshFSEngine;
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tower_http::cors::{Any, CorsLayer};

/// Query parameters for downloading files.
#[derive(Debug, Deserialize)]
pub struct DownloadQuery {
    #[serde(default = "default_volume")]
    pub volume: String,
    pub path: String,
}

fn default_volume() -> String {
    "default".to_string()
}

async fn file_exists_any_slash(engine: &MeshFSEngine, volume: &str, path: &str) -> bool {
    let clean = path.trim_start_matches('/');
    let slashed = format!("/{}", clean);
    engine.file_inode(volume, path).await.is_ok()
        || engine.file_inode(volume, clean).await.is_ok()
        || engine.file_inode(volume, &slashed).await.is_ok()
}

fn server_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Request body for joining a cluster node.
#[derive(Debug, Deserialize)]
pub struct JoinRequest {
    #[serde(rename = "targetAddress", alias = "address")]
    pub target_address: String,
    #[serde(default)]
    pub token: String,
}

/// Request body for creating a volume.
#[derive(Debug, Deserialize)]
pub struct CreateVolumeRequest {
    pub name: String,
}

/// Request body for snapshot operations.
#[derive(Debug, Deserialize)]
pub struct SnapshotRequest {
    #[serde(default = "default_volume")]
    pub volume: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// Request body for snapshot deletion.
#[derive(Debug, Deserialize)]
pub struct DeleteSnapshotRequest {
    #[serde(default = "default_volume")]
    pub volume: String,
    pub name: String,
}

/// Request body for file uploads (Base64 payload).
#[derive(Debug, Deserialize)]
pub struct UploadRequest {
    #[serde(default = "default_volume")]
    pub volume: String,
    pub path: String,
    #[serde(rename = "contentBase64")]
    pub content_base64: String,
}

/// Global authentication middleware: whenever `MESHFS_ADMIN_TOKEN` is configured,
/// reject unauthenticated requests across ALL non-`/internal/*` routes (closing bypasses
/// on legacy `/files/*`, `/volumes`, `/snapshots`, `/cas/*`, `/diagnostics`, `/nodes/join`).
async fn enforce_global_token_auth(
    State(engine): State<MeshFSEngine>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path();
    // Internal Raft peer routes perform their own cluster-token authentication.
    if path.starts_with("/internal/") {
        return next.run(req).await;
    }
    let token_required = std::env::var("MESHFS_ADMIN_TOKEN")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    if token_required {
        match resolve_iam_caller(&engine, req.headers()) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "missing Authorization Bearer token"})),
                )
                    .into_response();
            }
            Err((code, msg)) => {
                return (code, Json(serde_json::json!({"error": msg}))).into_response();
            }
        }
    }
    next.run(req).await
}

/// Builds the Axum Router with all compatible endpoints.
/// Shaper OS Three-Layers profile:
/// - Open dev mode (`MESHFS_ADMIN_TOKEN` unset) or `MESHFS_CORS_ALLOW_ANY=true`: permissive CORS.
/// - Secured mode (`MESHFS_ADMIN_TOKEN` set): restrictive CORS by default.
pub fn create_router(engine: MeshFSEngine) -> Router {
    let token_configured = std::env::var("MESHFS_ADMIN_TOKEN")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    let force_cors_any = std::env::var("MESHFS_CORS_ALLOW_ANY")
        .ok()
        .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let cors = if !token_configured || force_cors_any {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::ACCEPT,
            ])
    } else {
        CorsLayer::new()
    };

    Router::new()
        .route("/internal/append", post(raft_append))
        .route("/internal/vote", post(raft_vote))
        .route("/internal/snapshot", post(raft_snapshot))
        .route("/internal/write", post(raft_write))
        .route("/internal/read", post(raft_read))
        .route("/internal/namespace", post(raft_namespace))
        .route("/internal/health", post(raft_health))
        .route("/internal/inode", post(raft_inode))
        .route("/internal/chunk", post(raft_chunk))
        .route(
            "/internal/chunk-bin/:hash",
            axum::routing::get(raft_chunk_bin_get)
                .put(raft_chunk_bin_put)
                .layer(DefaultBodyLimit::max(crate::chunk::CHUNK_SIZE)),
        )
        .route("/internal/nbd_leases", post(raft_nbd_leases))
        // Quorum-backed NBD lease & epoch bundle endpoints (Lot 2.1)
        .route("/api/v1/meshfs/nbd/leases", get(nbd_leases_list_handler))
        .route(
            "/api/v1/meshfs/nbd/leases/:volume",
            get(nbd_lease_get_handler),
        )
        .route(
            "/api/v1/meshfs/nbd/leases/acquire",
            post(nbd_lease_acquire_handler),
        )
        .route(
            "/api/v1/meshfs/nbd/leases/renew",
            post(nbd_lease_renew_handler),
        )
        .route(
            "/api/v1/meshfs/nbd/leases/fence",
            post(nbd_lease_fence_handler),
        )
        .route(
            "/api/v1/meshfs/nbd/leases/epoch",
            post(nbd_lease_epoch_handler),
        )
        .route(
            "/api/v1/meshfs/nbd/bundles/:volume/:name",
            get(nbd_bundle_download_handler)
                .post(nbd_bundle_upload_handler)
                .layer(DefaultBodyLimit::disable()),
        )
        // Status routes
        .route("/", get(status_handler))
        .route("/status", get(status_handler))
        .route("/api/v1/meshfs/status", get(status_handler))
        // Nodes routes
        .route("/nodes", get(nodes_handler))
        .route("/api/v1/meshfs/nodes", get(nodes_handler))
        .route("/nodes/join", post(join_handler))
        .route("/api/v1/meshfs/nodes/join", post(join_handler))
        // Volumes routes
        .route("/volumes", get(volumes_handler).post(create_volume_handler))
        .route(
            "/api/v1/meshfs/volumes",
            get(volumes_handler).post(create_volume_handler),
        )
        .route("/volumes/delete", post(delete_volume_handler))
        .route("/api/v1/meshfs/volumes/delete", post(delete_volume_handler))
        // Snapshots routes
        .route(
            "/snapshots",
            get(snapshots_handler).post(create_snapshot_handler),
        )
        .route(
            "/api/v1/meshfs/snapshots",
            get(snapshots_handler).post(create_snapshot_handler),
        )
        .route("/snapshots/delete", post(delete_snapshot_handler))
        .route(
            "/api/v1/meshfs/snapshots/delete",
            post(delete_snapshot_handler),
        )
        // Bounded experimental live file access.
        .route("/api/v1/meshfs/files/inode", get(live_inode_handler))
        .route("/api/v1/meshfs/files/range", get(live_range_handler))
        .route("/api/v1/meshfs/files/replay-epoch", get(live_replay_epoch_handler))
        .route("/api/v1/meshfs/files/live", post(live_mutation_handler))
        // Files download / upload routes
        .route("/files/download", get(download_file_handler))
        .route("/api/v1/meshfs/files/download", get(download_file_handler))
        .route(
            "/files/stream",
            post(stream_upload_handler).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/v1/meshfs/files/stream",
            post(stream_upload_handler).layer(DefaultBodyLimit::disable()),
        )
        .route("/files/upload", post(upload_file_handler))
        .route("/api/v1/meshfs/files/upload", post(upload_file_handler))
        // Diagnostics & Integrity audit routes
        .route("/diagnostics", get(diagnostics_handler))
        .route("/api/v1/meshfs/diagnostics", get(diagnostics_handler))
        .route("/metrics", get(metrics_handler))
        .route("/cas/chunk/:hash", get(cas_chunk_handler))
        .route(
            "/api/v1/meshfs/cas/chunk/:hash",
            get(cas_chunk_handler)
                .post(cas_put_chunk_handler)
                .layer(DefaultBodyLimit::max(crate::chunk::CHUNK_SIZE)),
        )
        .route("/api/v1/meshfs/cas/exists/:hash", get(cas_exists_handler))
        .route(
            "/api/v1/meshfs/files/commit-delta",
            post(commit_delta_handler),
        )
        .route("/api/v1/meshfs/files/delete", post(delete_file_handler))
        // Hierarchical zero-hex binary POSIX API (Solo mode only, RemotePosixFs)
        .route(
            "/api/v1/meshfs/posix/stat",
            get(crate::posix_server::posix_stat_handler),
        )
        .route(
            "/api/v1/meshfs/posix/readdir",
            get(crate::posix_server::posix_readdir_handler),
        )
        .route(
            "/api/v1/meshfs/posix/mkdir",
            post(crate::posix_server::posix_mkdir_handler),
        )
        .route(
            "/api/v1/meshfs/posix/rmdir",
            post(crate::posix_server::posix_rmdir_handler),
        )
        .route(
            "/api/v1/meshfs/posix/read",
            get(crate::posix_server::posix_read_handler),
        )
        .route(
            "/api/v1/meshfs/posix/write",
            put(crate::posix_server::posix_write_handler)
                .layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route(
            "/api/v1/meshfs/posix/truncate",
            post(crate::posix_server::posix_truncate_handler),
        )
        .route(
            "/api/v1/meshfs/posix/fsync",
            post(crate::posix_server::posix_fsync_handler),
        )
        .route(
            "/api/v1/meshfs/posix/unlink",
            post(crate::posix_server::posix_unlink_handler),
        )
        .route(
            "/api/v1/meshfs/posix/rename",
            post(crate::posix_server::posix_rename_handler),
        )
        .route(
            "/api/v1/meshfs/posix/statfs",
            get(crate::posix_server::posix_statfs_handler),
        )
        .route(
            "/api/v1/meshfs/posix/capabilities",
            get(crate::posix_server::posix_capabilities_handler),
        )
        // MeshIAM (Users, Groups, Folder/File ACLs — ACL-free by default!)
        .route("/api/v1/meshfs/iam/state", get(iam_state_handler))
        .route("/api/v1/meshfs/iam/mutate", post(iam_mutate_handler))
        .route("/api/v1/meshfs/iam/check", post(iam_check_handler))
        .route("/api/v1/meshfs/gc", post(gc_handler))
        .route("/api/v1/meshfs/volumes/quota", post(volume_quota_handler))
        // Sentinel Anti-Ransomware & Fork-on-Alert routes
        .route(
            "/api/v1/meshfs/sentinel/status",
            get(sentinel_status_handler),
        )
        .route(
            "/api/v1/meshfs/sentinel/canaries/seed",
            post(sentinel_seed_canaries_handler),
        )
        .route(
            "/api/v1/meshfs/sentinel/quarantine/merge",
            post(sentinel_merge_quarantine_handler),
        )
        .route(
            "/api/v1/meshfs/sentinel/quarantine/discard",
            post(sentinel_discard_quarantine_handler),
        )
        .layer(DefaultBodyLimit::max(128 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            engine.clone(),
            enforce_global_token_auth,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .layer(cors)
        .with_state(engine)
}

// Handler implementations

async fn status_handler(State(engine): State<MeshFSEngine>) -> impl IntoResponse {
    let report = engine.get_status().await;
    Json(report)
}

async fn metrics_handler(State(engine): State<MeshFSEngine>) -> impl IntoResponse {
    let st = engine.get_status().await;
    let body = format!(
        "# HELP meshfs_volumes_total Number of logical MeshFS volumes\n\
         # TYPE meshfs_volumes_total gauge\n\
         meshfs_volumes_total {}\n\
         # HELP meshfs_snapshots_total Number of CoW Merkle snapshots\n\
         # TYPE meshfs_snapshots_total gauge\n\
         meshfs_snapshots_total {}\n\
         # HELP meshfs_files_total Total files across all volumes\n\
         # TYPE meshfs_files_total gauge\n\
         meshfs_files_total {}\n\
         # HELP meshfs_logical_bytes_total Total logical bytes stored across volumes\n\
         # TYPE meshfs_logical_bytes_total gauge\n\
         meshfs_logical_bytes_total {}\n\
         # HELP meshfs_physical_cas_chunks_total Total physical 4 MiB CAS chunks on disk\n\
         # TYPE meshfs_physical_cas_chunks_total gauge\n\
         meshfs_physical_cas_chunks_total {}\n\
         # HELP meshfs_physical_cas_bytes_total Total physical CAS bytes on disk\n\
         # TYPE meshfs_physical_cas_bytes_total gauge\n\
         meshfs_physical_cas_bytes_total {}\n\
         # HELP meshfs_dedup_saved_bytes_total Bytes saved by CAS deduplication\n\
         # TYPE meshfs_dedup_saved_bytes_total gauge\n\
         meshfs_dedup_saved_bytes_total {}\n\
         # HELP meshfs_dedup_ratio Deduplication ratio (logical / physical)\n\
         # TYPE meshfs_dedup_ratio gauge\n\
         meshfs_dedup_ratio {:.4}\n\
         # HELP meshfs_self_healed_chunks_total Total CAS chunks automatically repaired via P2P self-healing\n\
         # TYPE meshfs_self_healed_chunks_total counter\n\
         meshfs_self_healed_chunks_total {}\n",
        st.volumes_count,
        st.snapshots_count,
        st.total_files,
        st.total_logical_bytes,
        st.physical_cas_chunks,
        st.physical_cas_bytes,
        st.dedup_saved_bytes,
        st.dedup_ratio,
        st.self_healed_chunks,
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

async fn cas_chunk_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    axum::extract::Path(hash): axum::extract::Path<String>,
) -> Response {
    let clean = crate::chunk::ChunkStore::normalize_id(&hash).to_string();
    if clean.len() != 64
        || !clean
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return (StatusCode::BAD_REQUEST, "Invalid chunk hash").into_response();
    }

    // Confidentiality gate when ACLs are active: if a chunk is referenced by any ACL-enabled
    // volume/snapshot and NOT referenced by any open (ACL-disabled) volume, require Read access
    // on at least one referencing file (or internal/admin credentials).
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    if caller.as_deref() != Some("system:internal") {
        let mut ref_in_open_vol = false;
        let mut restricted_refs: Vec<(String, String)> = Vec::new();
        {
            let st = engine.state.read().await;
            let iam_g = engine.iam.state.read().unwrap();
            for (vname, vol) in &st.volumes {
                let acl_on = iam_g
                    .volume_policies
                    .get(vname)
                    .map(|p| p.acl_enabled)
                    .unwrap_or(false);
                for (fpath, inode) in &vol.files {
                    if inode
                        .chunks
                        .iter()
                        .any(|c| crate::chunk::ChunkStore::normalize_id(&c.id) == clean)
                    {
                        if acl_on {
                            restricted_refs.push((vname.clone(), fpath.clone()));
                        } else {
                            ref_in_open_vol = true;
                        }
                    }
                }
            }
            for snap in &st.snapshots {
                let acl_on = iam_g
                    .volume_policies
                    .get(&snap.volume)
                    .map(|p| p.acl_enabled)
                    .unwrap_or(false);
                if acl_on {
                    for (fpath, inode) in &snap.files_tree {
                        if inode
                            .chunks
                            .iter()
                            .any(|c| crate::chunk::ChunkStore::normalize_id(&c.id) == clean)
                        {
                            restricted_refs.push((snap.volume.clone(), fpath.clone()));
                        }
                    }
                }
            }
        }
        if !ref_in_open_vol && !restricted_refs.is_empty() {
            let pid = caller.as_deref().unwrap_or("anonymous");
            let allowed = restricted_refs.iter().any(|(v, p)| {
                engine
                    .iam
                    .evaluate_access(v, p, pid, crate::iam::AccessOp::Read)
                    .allowed
            });
            if !allowed {
                return (StatusCode::FORBIDDEN, "AccessDenied").into_response();
            }
        } else if !ref_in_open_vol && restricted_refs.is_empty() {
            // Unreferenced/staged chunk while IAM is active requires authenticated/admin caller
            let iam_active = {
                let g = engine.iam.state.read().unwrap();
                !g.users.is_empty() || g.volume_policies.values().any(|p| p.acl_enabled)
            };
            if iam_active && caller.is_none() {
                return (StatusCode::FORBIDDEN, "AccessDenied").into_response();
            }
        }
    }

    let target = engine.chunk_store.chunk_path(&clean);
    match std::fs::read(&target) {
        Ok(bytes)
            if bytes.len() <= crate::chunk::CHUNK_SIZE
                && crate::chunk::verify_cas_digest(&bytes, &clean) =>
        {
            (
                StatusCode::OK,
                [
                    ("content-type", "application/octet-stream"),
                    ("x-podmesh-cas-blake3", clean.as_str()),
                ],
                bytes,
            )
                .into_response()
        }
        _ => (StatusCode::NOT_FOUND, "Chunk not found or corrupted").into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct GcHttpRequest {
    #[serde(default)]
    grace_seconds: u64,
    #[serde(default)]
    dry_run: bool,
}

async fn gc_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<GcHttpRequest>,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    let rep = engine
        .run_universal_cas_gc(req.grace_seconds, req.dry_run)
        .await;
    Json(rep).into_response()
}

#[derive(Debug, Deserialize)]
struct QuotaHttpRequest {
    volume: String,
    max_bytes: Option<u64>,
}

async fn volume_quota_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<QuotaHttpRequest>,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    match engine.set_volume_quota(&req.volume, req.max_bytes).await {
        Ok(v) => Json(serde_json::json!({
            "status": "ok",
            "volume": v.name,
            "logical_used_bytes": v.total_bytes(),
            "max_bytes": v.max_bytes.unwrap_or(0),
        }))
        .into_response(),
        Err(e) => unavailable(e),
    }
}

async fn nodes_handler(State(engine): State<MeshFSEngine>) -> impl IntoResponse {
    let nodes = if let Some(c) = engine.cluster.get() {
        c.nodes().await
    } else {
        engine.state.read().await.nodes.clone()
    };
    #[derive(Serialize)]
    struct NodesResp {
        ok: bool,
        nodes: Vec<crate::engine::NodeInfo>,
    }
    Json(NodesResp { ok: true, nodes })
}

async fn join_handler(
    State(engine): State<MeshFSEngine>,
    Json(req): Json<JoinRequest>,
) -> Response {
    if req.target_address.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "targetAddress requis" })),
        )
            .into_response();
    }

    match engine.join_cluster(&req.target_address, &req.token).await {
        Ok(nodes) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "connectedTo": req.target_address,
                "nodes": nodes
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn volumes_handler(State(engine): State<MeshFSEngine>, headers: HeaderMap) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    match engine.list_volumes().await {
        Ok(mut volumes) => {
            let effective_pid = caller.as_deref().unwrap_or("anonymous");
            let iam_guard = engine.iam.state.read().unwrap();
            for (vname, vol) in volumes.iter_mut() {
                if iam_guard
                    .volume_policies
                    .get(vname)
                    .map(|p| p.acl_enabled)
                    .unwrap_or(false)
                {
                    vol.files.retain(|fpath, _| {
                        iam_guard.is_path_visible(vname, fpath, effective_pid, &[])
                    });
                }
            }
            Json(serde_json::json!({"ok":true,"volumes":volumes})).into_response()
        }
        Err(e) => unavailable(e),
    }
}

async fn create_volume_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<CreateVolumeRequest>,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    let name = req.name.trim();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "name requis" })),
        )
            .into_response();
    }

    match engine.create_volume(name).await {
        Ok(vol) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "volume": vol })),
        )
            .into_response(),
        Err(e) => (
            if e.to_string().contains("live file requires precondition") {
                StatusCode::CONFLICT
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_volume_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<CreateVolumeRequest>,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    let name = req.name.trim();
    if name.is_empty() || name == "default" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "invalid or protected volume name" })),
        )
            .into_response();
    }
    match engine.delete_volume(name).await {
        Ok(true) => Json(serde_json::json!({ "ok": true, "deleted": name })).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "volume not found" })),
        )
            .into_response(),
        Err(e) => unavailable(e),
    }
}

async fn snapshots_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let effective_pid = caller.as_deref().unwrap_or("anonymous");
    let vol_filter = params.get("volume").map(|s| s.as_str());
    match engine.list_snapshots(vol_filter).await {
        Ok(mut snapshots) => {
            let iam_g = engine.iam.state.read().unwrap();
            snapshots.retain_mut(|snap| {
                let acl_on = iam_g
                    .volume_policies
                    .get(&snap.volume)
                    .map(|p| p.acl_enabled)
                    .unwrap_or(false);
                if !acl_on {
                    return true;
                }
                snap.files_tree.retain(|fpath, _| {
                    iam_g.is_path_visible(&snap.volume, fpath, effective_pid, &[])
                });
                snap.files_count = snap.files_tree.len();
                snap.total_bytes = snap.files_tree.values().map(|f| f.size).sum();
                !snap.files_tree.is_empty()
                    || iam_g
                        .evaluate_access(
                            &snap.volume,
                            "/",
                            effective_pid,
                            &[],
                            crate::iam::AccessOp::Read,
                        )
                        .allowed
            });
            Json(serde_json::json!({"ok":true,"snapshots":snapshots})).into_response()
        }
        Err(e) => unavailable(e),
    }
}

async fn create_snapshot_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<SnapshotRequest>,
) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let vol_name = if req.volume.trim().is_empty() {
        "default"
    } else {
        req.volume.trim()
    };
    let pid = caller.as_deref().unwrap_or("anonymous");
    let dec = engine
        .iam
        .evaluate_access(vol_name, "/", pid, crate::iam::AccessOp::Overwrite);
    if !dec.allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "AccessDenied", "reason": dec.reason })),
        )
            .into_response();
    }

    match engine.create_snapshot(vol_name, req.name.as_deref()).await {
        Ok(mut snap) => {
            {
                let iam_g = engine.iam.state.read().unwrap();
                if iam_g
                    .volume_policies
                    .get(&snap.volume)
                    .map(|p| p.acl_enabled)
                    .unwrap_or(false)
                {
                    snap.files_tree
                        .retain(|fpath, _| iam_g.is_path_visible(&snap.volume, fpath, pid, &[]));
                    snap.files_count = snap.files_tree.len();
                    snap.total_bytes = snap.files_tree.values().map(|f| f.size).sum();
                }
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "ok": true, "snapshot": snap })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_snapshot_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<DeleteSnapshotRequest>,
) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let vol_name = if req.volume.trim().is_empty() {
        "default"
    } else {
        req.volume.trim()
    };
    let pid = caller.as_deref().unwrap_or("anonymous");
    let dec = engine
        .iam
        .evaluate_access(vol_name, "/", pid, crate::iam::AccessOp::Delete);
    if !dec.allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "AccessDenied", "reason": dec.reason })),
        )
            .into_response();
    }
    let snap_name = req.name.trim();
    if snap_name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "name requis" })),
        )
            .into_response();
    }

    match engine.delete_snapshot(vol_name, snap_name).await {
        Ok(true) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "deleted": snap_name })),
        )
            .into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Snapshot not found" })),
        )
            .into_response(),
        Err(e) => (
            if e.to_string().contains("live file requires precondition") {
                StatusCode::CONFLICT
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn download_file_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(query): Query<DownloadQuery>,
) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let effective_pid = caller.as_deref().unwrap_or("anonymous");
    let acl_dec = engine.iam.evaluate_access(
        &query.volume,
        &query.path,
        effective_pid,
        crate::iam::AccessOp::Read,
    );
    if !acl_dec.allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"ok": false, "error": "AccessDenied", "reason": acl_dec.reason})),
        )
            .into_response();
    }
    let inode = match engine.file_inode(&query.volume, &query.path).await {
        Ok(i) => i,
        Err(e) => {
            return (
                if e.kind() == std::io::ErrorKind::NotFound {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                },
                Json(serde_json::json!({"error":e.to_string()})),
            )
                .into_response()
        }
    };
    if inode.digest.starts_with("merkle-blake3:") {
        return (
            StatusCode::CONFLICT,
            "live files require the range interface or mount; digest is a manifest hash",
        )
            .into_response();
    }
    let size = inode.size;
    let digest = inode.digest.clone();
    let stream = futures_util::stream::try_unfold(
        (engine, inode, 0usize, 0u64, blake3::Hasher::new()),
        |(engine, inode, index, offset, mut hash)| async move {
            if index == inode.chunks.len() {
                if offset != inode.size
                    || format!("blake3:{}", hash.finalize().to_hex()) != inode.digest
                {
                    return Err(std::io::Error::other("file digest mismatch"));
                }
                return Ok(None);
            }
            let c = &inode.chunks[index];
            let bytes = engine.file_chunk(&c.id).await?;
            if c.offset != offset || bytes.len() != c.size {
                return Err(std::io::Error::other("chunk layout mismatch"));
            }
            hash.update(&bytes);
            let offset = offset + bytes.len() as u64;
            if index + 1 == inode.chunks.len()
                && (offset != inode.size
                    || format!("blake3:{}", hash.clone().finalize().to_hex()) != inode.digest)
            {
                return Err(std::io::Error::other("file digest mismatch"));
            }
            Ok(Some((
                bytes::Bytes::from(bytes),
                (engine, inode, index + 1, offset, hash),
            )))
        },
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
            (header::ETAG, format!("\"{}\"", digest)),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}
pub fn extract_verified_principal_context_with_secret(
    headers: &HeaderMap,
    secret: Option<&str>,
    now_secs: i64,
) -> Result<crate::sentinel::PrincipalContext, (StatusCode, &'static str)> {
    // Note: Any client-supplied `x-meshfs-volume-class` header is explicitly ignored;
    // VolumeClass is strictly a server-side volume configuration property.
    let has_principal_headers = headers.contains_key("x-meshfs-principal-id")
        || headers.contains_key("x-podmesh-principal-id")
        || headers.contains_key("x-meshfs-device-id")
        || headers.contains_key("x-podmesh-device-id")
        || headers.contains_key("x-meshfs-session-id")
        || headers.contains_key("x-meshfs-source-ip")
        || headers.contains_key("x-meshfs-copy-source-inode")
        || headers.contains_key("x-amz-copy-source")
        || headers.contains_key("x-meshfs-context-hmac")
        || headers.contains_key("x-meshfs-context-ts");

    if !has_principal_headers {
        return Ok(crate::sentinel::PrincipalContext::local_fuse());
    }

    let sig_hex = headers
        .get("x-meshfs-context-hmac")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or((
            StatusCode::FORBIDDEN,
            "unsigned principal header rejected: missing X-MeshFS-Context-Hmac",
        ))?;

    let ts_str = headers
        .get("x-meshfs-context-ts")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or((
            StatusCode::FORBIDDEN,
            "unsigned principal header rejected: missing X-MeshFS-Context-Ts",
        ))?;

    let timestamp_secs: i64 = ts_str.parse().map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "invalid X-MeshFS-Context-Ts timestamp",
        )
    })?;

    let hmac_secret = secret
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or((
            StatusCode::FORBIDDEN,
            "fail-closed: MESHFS_INTERNAL_HMAC_KEY is not configured",
        ))?;

    let hdr_str = |name: &str, fallback: &str| -> String {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    };
    let copy_source_inode = headers
        .get("x-meshfs-copy-source-inode")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_start_matches('/').to_string())
        .filter(|s| !s.is_empty());

    let ctx = crate::sentinel::PrincipalContext {
        principal_id: hdr_str("x-meshfs-principal-id", "local-fuse"),
        device_id: hdr_str("x-meshfs-device-id", "local-host"),
        session_id: hdr_str("x-meshfs-session-id", "http-session"),
        source_ip: hdr_str("x-meshfs-source-ip", "127.0.0.1"),
        copy_source_inode,
    };

    if !crate::sentinel::verify_principal_context_hmac(
        &ctx,
        timestamp_secs,
        sig_hex,
        hmac_secret,
        now_secs,
    ) {
        return Err((
            StatusCode::FORBIDDEN,
            "invalid or expired X-MeshFS-Context-Hmac signature",
        ));
    }

    Ok(ctx)
}

fn extract_verified_principal_context(
    headers: &HeaderMap,
) -> Result<crate::sentinel::PrincipalContext, (StatusCode, &'static str)> {
    let secret = std::env::var("MESHFS_INTERNAL_HMAC_KEY").ok();
    let now_secs = chrono::Utc::now().timestamp();
    extract_verified_principal_context_with_secret(headers, secret.as_deref(), now_secs)
}

async fn stream_upload_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(query): Query<DownloadQuery>,
    body: Body,
) -> Response {
    use futures_util::TryStreamExt;
    if query.path.trim().is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut principal = match extract_verified_principal_context(&headers) {
        Ok(p) => p,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    if let Some(bearer_pid) = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    } {
        principal.principal_id = bearer_pid;
    }
    let write_op = if file_exists_any_slash(&engine, &query.volume, &query.path).await {
        crate::iam::AccessOp::Overwrite
    } else {
        crate::iam::AccessOp::CreateNew
    };
    let acl_dec = engine.iam.evaluate_access(
        &query.volume,
        &query.path,
        &principal.principal_id,
        write_op,
    );
    if !acl_dec.allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"ok": false, "error": "AccessDenied", "reason": acl_dec.reason})),
        )
            .into_response();
    }
    let stream = body.into_data_stream().map_err(std::io::Error::other);
    let reader = tokio_util::io::StreamReader::new(stream);
    match engine
        .put_stream_with_principal(&query.volume, &query.path, reader, &principal)
        .await
    {
        Ok(inode) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"ok":true,"file":inode})),
        )
            .into_response(),
        Err(e) => unavailable(e),
    }
}

async fn upload_file_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<UploadRequest>,
) -> Response {
    if req.path.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "path requis" })),
        )
            .into_response();
    }

    let decoded =
        match hex_or_base64_decode(&req.content_base64) {
            Ok(data) => data,
            Err(e) => return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::json!({ "ok": false, "error": format!("Base64 invalide: {}", e) }),
                ),
            )
                .into_response(),
        };

    if engine.cluster.get().is_some() && decoded.len() > crate::cluster::MAX_INLINE_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "clustered file limit is 16 MiB",
        )
            .into_response();
    }
    let mut principal = match extract_verified_principal_context(&headers) {
        Ok(p) => p,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    if let Some(bearer_pid) = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    } {
        principal.principal_id = bearer_pid;
    }
    let write_op = if file_exists_any_slash(&engine, &req.volume, &req.path).await {
        crate::iam::AccessOp::Overwrite
    } else {
        crate::iam::AccessOp::CreateNew
    };
    let acl_dec = engine.iam.evaluate_access(
        &req.volume,
        &req.path,
        &principal.principal_id,
        write_op,
    );
    if !acl_dec.allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"ok": false, "error": "AccessDenied", "reason": acl_dec.reason})),
        )
            .into_response();
    }
    match engine
        .put_file_with_principal(&req.volume, &req.path, &decoded, &principal)
        .await
    {
        Ok(meta) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "file": meta })),
        )
            .into_response(),
        Err(e) => unavailable(e),
    }
}

async fn diagnostics_handler(
    State(engine): State<MeshFSEngine>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let vol_filter = params.get("volume").map(|s| s.as_str());
    let deep = params
        .get("deep")
        .map(|s| s == "true" || s == "1")
        .unwrap_or(true);
    let report = engine.audit_integrity(vol_filter, deep).await;
    Json(report)
}

fn hex_or_base64_decode(input: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|e| e.to_string())
}

fn unavailable(e: impl std::fmt::Display) -> Response {
    let msg = e.to_string();
    (
        if msg.contains("live compare conflict")
            || msg.contains("live file requires precondition")
            || msg.contains("live replay epoch expired")
        {
            StatusCode::CONFLICT
        } else if msg.contains("ENOSPC") || msg.contains("QuotaExceeded") {
            StatusCode::INSUFFICIENT_STORAGE
        } else if msg.contains("approval_token") || msg.contains("WORM pre-alert") {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(serde_json::json!({"ok":false,"error":msg})),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct SentinelStatusQuery {
    #[serde(default = "default_volume")]
    volume: String,
}

async fn sentinel_status_handler(
    State(engine): State<MeshFSEngine>,
    Query(q): Query<SentinelStatusQuery>,
) -> impl IntoResponse {
    let vol = if q.volume.trim().is_empty() {
        "default"
    } else {
        q.volume.trim()
    };
    Json(engine.sentinel_status(vol).await)
}

#[derive(Debug, Deserialize)]
struct SeedCanariesRequest {
    #[serde(default = "default_volume")]
    volume: String,
    #[serde(default)]
    dir: String,
}

async fn sentinel_seed_canaries_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<SeedCanariesRequest>,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    let vol = if req.volume.trim().is_empty() {
        "default"
    } else {
        req.volume.trim()
    };
    match engine.seed_canaries(vol, req.dir.trim()).await {
        Ok(seeded) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "ok": true,
                "volume": vol,
                "dir": req.dir.trim(),
                "seeded_canaries": seeded,
            })),
        )
            .into_response(),
        Err(e) => unavailable(e),
    }
}

#[derive(Debug, Deserialize)]
struct QuarantineActionRequest {
    #[serde(default = "default_volume")]
    volume: String,
    #[serde(default)]
    approval_token: Option<String>,
}

async fn sentinel_merge_quarantine_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<QuarantineActionRequest>,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    let vol = if req.volume.trim().is_empty() {
        "default"
    } else {
        req.volume.trim()
    };
    match engine
        .merge_quarantine_authorized(vol, req.approval_token.as_deref())
        .await
    {
        Ok(merged) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "action": "quarantine.merge",
                "volume": vol,
                "merged_files": merged,
            })),
        )
            .into_response(),
        Err(e) => unavailable(e),
    }
}

async fn sentinel_discard_quarantine_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<QuarantineActionRequest>,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    let vol = if req.volume.trim().is_empty() {
        "default"
    } else {
        req.volume.trim()
    };
    match engine
        .discard_quarantine_authorized(vol, req.approval_token.as_deref())
        .await
    {
        Ok(discarded) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "action": "quarantine.discard",
                "volume": vol,
                "discarded_files": discarded,
            })),
        )
            .into_response(),
        Err(e) => unavailable(e),
    }
}
fn internal_cluster(
    engine: &MeshFSEngine,
    headers: &HeaderMap,
) -> Result<std::sync::Arc<crate::cluster::Cluster>, Response> {
    match engine.cluster.get() {
        Some(c) if c.authorized(headers) => Ok(c.clone()),
        _ => Err(StatusCode::UNAUTHORIZED.into_response()),
    }
}
async fn raft_append(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(r): Json<openraft::raft::AppendEntriesRequest<crate::cluster::Types>>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(c.raft.append_entries(r).await).into_response()
}
async fn raft_vote(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(r): Json<openraft::raft::VoteRequest<u64>>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(c.raft.vote(r).await).into_response()
}
async fn raft_snapshot(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(r): Json<openraft::raft::InstallSnapshotRequest<crate::cluster::Types>>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    // Serialize snapshot installs to prevent concurrent retry storms from piling up
    // multi-GiB JSON/buffer allocations on lossy WAN links.
    static SNAP_INSTALL_SEM: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let Ok(_permit) = SNAP_INSTALL_SEM.try_acquire() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"ok": false, "error": "snapshot install already in progress"})),
        )
            .into_response();
    };
    match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        c.raft.install_snapshot(r),
    )
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(serde_json::json!({"ok": false, "error": "snapshot install timed out"})),
        )
            .into_response(),
    }
}
async fn raft_write(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(r): Json<crate::cluster::Command>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(c.local_write(r).await).into_response()
}
async fn raft_read(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(r): Json<crate::cluster::ReadRequest>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(c.local_read(r).await).into_response()
}
async fn raft_namespace(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(_): Json<()>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(c.local_namespace().await).into_response()
}
async fn raft_health(State(e): State<MeshFSEngine>, h: HeaderMap, Json(_): Json<()>) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(Ok::<_, String>(c.metrics())).into_response()
}

async fn raft_inode(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(r): Json<crate::cluster::ReadRequest>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(c.local_inode(r).await).into_response()
}
async fn raft_chunk(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(id): Json<String>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(c.local_chunk(&id)).into_response()
}

async fn raft_chunk_bin_get(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    axum::extract::Path(hash): axum::extract::Path<String>,
) -> Response {
    let _c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let clean = crate::chunk::ChunkStore::normalize_id(&hash);
    if !crate::chunk::ChunkStore::is_valid_hex_id(clean) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "invalid chunk digest"})),
        )
            .into_response();
    }
    let store = e.chunk_store.clone();
    let hash_owned = clean.to_string();
    let res = tokio::task::spawn_blocking(move || store.read_chunk(&hash_owned)).await;
    match res {
        Ok(Ok(bytes)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            StatusCode::NOT_FOUND.into_response()
        }
        Ok(Err(err)) => unavailable(err),
        Err(err) => unavailable(std::io::Error::other(err.to_string())),
    }
}

async fn raft_chunk_bin_put(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    axum::extract::Path(hash): axum::extract::Path<String>,
    bytes: axum::body::Bytes,
) -> Response {
    let _c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let clean_expected = crate::chunk::ChunkStore::normalize_id(&hash);
    if !crate::chunk::ChunkStore::is_valid_hex_id(clean_expected) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "invalid chunk digest"})),
        )
            .into_response();
    }
    if bytes.len() > crate::chunk::CHUNK_SIZE {
        return (StatusCode::PAYLOAD_TOO_LARGE, "chunk exceeds 4 MiB").into_response();
    }
    let actual_clean = crate::chunk::blake3_digest(&bytes);
    if actual_clean != clean_expected {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "chunk_blake3_mismatch",
                "expected": clean_expected,
                "actual": actual_clean,
            })),
        )
            .into_response();
    }
    if let Err(err) = e.chunk_store.write_chunk(&bytes) {
        return unavailable(err);
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({"ok": true, "id": format!("blake3:{actual_clean}")})),
    )
        .into_response()
}

async fn live_inode_handler(
    State(e): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(q): Query<DownloadQuery>,
) -> Response {
    let caller = match resolve_iam_caller(&e, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let dec = e.iam.evaluate_access(
        &q.volume,
        &q.path,
        caller.as_deref().unwrap_or("anonymous"),
        crate::iam::AccessOp::Read,
    );
    if !dec.allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    match e.file_inode(&q.volume, &q.path).await {
        Ok(i) => Json(i).into_response(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND.into_response(),
        Err(e) => unavailable(e),
    }
}
#[derive(Deserialize)]
struct RangeQuery {
    volume: String,
    path: String,
    offset: u64,
    length: usize,
}
async fn live_range_handler(
    State(e): State<MeshFSEngine>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    let caller = match resolve_iam_caller(&e, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let dec = e.iam.evaluate_access(
        &q.volume,
        &q.path,
        caller.as_deref().unwrap_or("anonymous"),
        crate::iam::AccessOp::Read,
    );
    if !dec.allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    if q.length > crate::live::MAX_IO {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match e.live_read(&q.volume, &q.path, q.offset, q.length).await {
        Ok(b) => b.into_response(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND.into_response(),
        Err(e) => unavailable(e),
    }
}
async fn live_replay_epoch_handler(State(e): State<MeshFSEngine>) -> Response {
    match e.live_replay_epoch().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => unavailable(e),
    }
}
async fn live_mutation_handler(
    State(e): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(r): Json<crate::live::Request>,
) -> Response {
    let caller = match resolve_iam_caller(&e, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let pid = caller.as_deref().unwrap_or("anonymous");
    let op = match &r.operation {
        crate::live::Operation::Remove | crate::live::Operation::Rename { .. } => {
            crate::iam::AccessOp::Delete
        }
        crate::live::Operation::Create => crate::iam::AccessOp::CreateNew,
        _ => crate::iam::AccessOp::Overwrite,
    };
    let dec = e.iam.evaluate_access(&r.volume, &r.path, pid, op);
    if !dec.allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let crate::live::Operation::Rename { ref to } = r.operation {
        let dst_op = if file_exists_any_slash(&e, &r.volume, to).await {
            crate::iam::AccessOp::Overwrite
        } else {
            crate::iam::AccessOp::CreateNew
        };
        let dst_dec = e.iam.evaluate_access(&r.volume, to, pid, dst_op);
        if !dst_dec.allowed {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    if r.epoch.is_none() || r.base.is_none()
        || (matches!(r.operation, crate::live::Operation::Rename { .. }) && r.destination.is_none())
    {
        return (
            StatusCode::PRECONDITION_REQUIRED,
            "explicit live preconditions required",
        )
            .into_response();
    }
    match e.live_apply(r).await {
        Ok(v) => Json(v).into_response(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND.into_response(),
        Err(e) => unavailable(e),
    }
}

async fn raft_nbd_leases(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(_): Json<()>,
) -> Response {
    let c = match internal_cluster(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    Json(c.local_nbd_leases().await).into_response()
}

fn require_cluster_bearer(
    engine: &MeshFSEngine,
    headers: &HeaderMap,
) -> Result<std::sync::Arc<crate::cluster::Cluster>, Response> {
    match engine.cluster.get() {
        Some(c) if c.authorized_bearer(headers) => Ok(c.clone()),
        Some(_) => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok": false, "error": "unauthorized_cluster_token"})),
        )
            .into_response()),
        None => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"ok": false, "error": "cluster_not_configured"})),
        )
            .into_response()),
    }
}

fn map_nbd_quorum_err(e: std::io::Error) -> Response {
    let msg = e.to_string();
    let code = if msg.contains("nbd_lease_held_active")
        || msg.contains("stale_or_fenced_nbd_lease")
        || msg.contains("epoch_seq_regression")
        || msg.contains("nbd_lease_not_found")
    {
        StatusCode::CONFLICT
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
}

async fn nbd_leases_list_handler(State(e): State<MeshFSEngine>, h: HeaderMap) -> Response {
    let c = match require_cluster_bearer(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match c.nbd_leases().await {
        Ok(leases) => Json(serde_json::json!({
            "ok": true,
            "now_ms": server_now_ms(),
            "leases": leases,
        }))
        .into_response(),
        Err(err) => map_nbd_quorum_err(err),
    }
}

async fn nbd_lease_get_handler(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    axum::extract::Path(volume): axum::extract::Path<String>,
) -> Response {
    let c = match require_cluster_bearer(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match c.nbd_leases().await {
        Ok(leases) => match leases.get(&volume) {
            Some(l) => Json(serde_json::json!({
                "ok": true,
                "now_ms": server_now_ms(),
                "lease": l,
            }))
            .into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"ok": false, "error": "nbd_lease_not_found"})),
            )
                .into_response(),
        },
        Err(err) => map_nbd_quorum_err(err),
    }
}

#[derive(Debug, Deserialize)]
struct NbdAcquireReq {
    volume: String,
    holder_id: String,
    #[serde(default = "default_nbd_ttl")]
    ttl_ms: u64,
    #[serde(default)]
    force: bool,
}

fn default_nbd_ttl() -> u64 {
    6_000
}

async fn nbd_lease_acquire_handler(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(req): Json<NbdAcquireReq>,
) -> Response {
    let c = match require_cluster_bearer(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match c
        .write(crate::cluster::Action::NbdLeaseAcquire {
            volume: req.volume,
            holder_id: req.holder_id,
            ttl_ms: req.ttl_ms,
            now_ms: server_now_ms(),
            force: req.force,
        })
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(err) => map_nbd_quorum_err(err),
    }
}

#[derive(Debug, Deserialize)]
struct NbdRenewReq {
    volume: String,
    holder_id: String,
    fencing_epoch: u64,
    #[serde(default = "default_nbd_ttl")]
    ttl_ms: u64,
}

async fn nbd_lease_renew_handler(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(req): Json<NbdRenewReq>,
) -> Response {
    let c = match require_cluster_bearer(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match c
        .write(crate::cluster::Action::NbdLeaseRenew {
            volume: req.volume,
            holder_id: req.holder_id,
            fencing_epoch: req.fencing_epoch,
            ttl_ms: req.ttl_ms,
            now_ms: server_now_ms(),
        })
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(err) => map_nbd_quorum_err(err),
    }
}

#[derive(Debug, Deserialize)]
struct NbdFenceReq {
    volume: String,
    #[serde(default)]
    min_epoch: u64,
}

async fn nbd_lease_fence_handler(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(req): Json<NbdFenceReq>,
) -> Response {
    let c = match require_cluster_bearer(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match c
        .write(crate::cluster::Action::NbdLeaseFence {
            volume: req.volume,
            min_epoch: req.min_epoch,
        })
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(err) => map_nbd_quorum_err(err),
    }
}

#[derive(Debug, Deserialize)]
struct NbdEpochCommitReq {
    volume: String,
    holder_id: String,
    fencing_epoch: u64,
    epoch_seq: u64,
    bundle_blake3: String,
    #[serde(default)]
    firmware_blake3: String,
}

async fn nbd_lease_epoch_handler(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    Json(req): Json<NbdEpochCommitReq>,
) -> Response {
    let c = match require_cluster_bearer(&e, &h) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match c
        .write(crate::cluster::Action::NbdEpochCommit {
            volume: req.volume,
            holder_id: req.holder_id,
            fencing_epoch: req.fencing_epoch,
            epoch_seq: req.epoch_seq,
            bundle_blake3: req.bundle_blake3,
            firmware_blake3: req.firmware_blake3,
        })
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(err) => map_nbd_quorum_err(err),
    }
}

fn sanitize_bundle_seg(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'
        })
        && !s.contains("..")
}

async fn nbd_bundle_upload_handler(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    axum::extract::Path((volume, name)): axum::extract::Path<(String, String)>,
    body: Body,
) -> Response {
    if let Err(r) = require_cluster_bearer(&e, &h) {
        return r;
    }
    if !sanitize_bundle_seg(&volume) || !sanitize_bundle_seg(&name) {
        return (StatusCode::BAD_REQUEST, "invalid volume or bundle name").into_response();
    }
    let dir = e.data_dir.join("nbd_bundles").join(&volume);
    if let Err(err) = tokio::fs::create_dir_all(&dir).await {
        return unavailable(err);
    }
    let tmp_path = dir.join(format!(".{}.tmp.{}", name, server_now_ms()));
    let final_path = dir.join(&name);

    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    let mut file = match tokio::fs::File::create(&tmp_path).await {
        Ok(f) => f,
        Err(err) => return unavailable(err),
    };
    let mut hasher = blake3::Hasher::new();
    let mut total: u64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = match chunk {
            Ok(b) => b,
            Err(err) => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
            }
        };
        hasher.update(&bytes);
        total += bytes.len() as u64;
        if let Err(err) = file.write_all(&bytes).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return unavailable(err);
        }
    }
    if let Err(err) = file.sync_data().await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return unavailable(err);
    }
    drop(file);
    let digest = hasher.finalize().to_hex().to_string();
    if let Some(expected) = h.get("x-podmesh-blake3").and_then(|v| v.to_str().ok()) {
        if expected != digest {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "bundle_blake3_mismatch",
                    "expected": expected,
                    "actual": digest,
                })),
            )
                .into_response();
        }
    }
    if let Err(err) = tokio::fs::rename(&tmp_path, &final_path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return unavailable(err);
    }
    Json(serde_json::json!({
        "ok": true,
        "volume": volume,
        "name": name,
        "path": final_path.to_string_lossy(),
        "size_bytes": total,
        "blake3": digest,
    }))
    .into_response()
}

async fn nbd_bundle_download_handler(
    State(e): State<MeshFSEngine>,
    h: HeaderMap,
    axum::extract::Path((volume, name)): axum::extract::Path<(String, String)>,
) -> Response {
    if let Err(r) = require_cluster_bearer(&e, &h) {
        return r;
    }
    if !sanitize_bundle_seg(&volume) || !sanitize_bundle_seg(&name) {
        return (StatusCode::BAD_REQUEST, "invalid volume or bundle name").into_response();
    }
    let path = e.data_dir.join("nbd_bundles").join(&volume).join(&name);
    let file = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(file));
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        body,
    )
        .into_response()
}

/// Resolves an authenticated caller identity from either:
/// 1. `Authorization: Bearer <access_key>:<secret>` (verified against `MeshIAM` `secret_blake3`), or
/// 2. HMAC-signed `X-MeshFS-Principal-Id` (from `meshfs-s3` gateway).
/// Returns `Ok(None)` when no external principal credentials are sent (open/local call).
pub(crate) fn resolve_iam_caller_pub(
    engine: &MeshFSEngine,
    headers: &HeaderMap,
) -> Result<Option<String>, (StatusCode, &'static str)> {
    resolve_iam_caller(engine, headers)
}

fn resolve_iam_caller(
    engine: &MeshFSEngine,
    headers: &HeaderMap,
) -> Result<Option<String>, (StatusCode, &'static str)> {
    if let Some(auth_val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let Some(tok) = auth_val.trim().strip_prefix("Bearer ") else {
            return Err((StatusCode::FORBIDDEN, "unsupported Authorization scheme"));
        };
        let tok = tok.trim();
        if let Ok(admin_tok) = std::env::var("MESHFS_ADMIN_TOKEN") {
            let admin_tok = admin_tok.trim();
            if !admin_tok.is_empty()
                && crate::sentinel::constant_time_bytes_eq(tok.as_bytes(), admin_tok.as_bytes())
            {
                return Ok(Some("system:internal".to_string()));
            }
        }
        let Some((ak, sk)) = tok.split_once(':') else {
            return Err((StatusCode::FORBIDDEN, "malformed Bearer token (expected access_key:secret)"));
        };
        let iam_guard = engine.iam.state.read().unwrap();
        let mut matched_uid: Option<String> = None;
        for u in iam_guard.users.values() {
            let expected = crate::iam::hash_user_secret(&u.user_id, sk);
            let key_ok = crate::sentinel::constant_time_bytes_eq(u.access_key.as_bytes(), ak.as_bytes())
                || crate::sentinel::constant_time_bytes_eq(u.user_id.as_bytes(), ak.as_bytes());
            let sec_ok = crate::sentinel::constant_time_bytes_eq(
                u.secret_blake3.as_bytes(),
                expected.as_bytes(),
            );
            if key_ok && sec_ok {
                matched_uid = Some(format!("user:{}", u.user_id));
            }
        }
        return matched_uid.map(Some).ok_or((
            StatusCode::FORBIDDEN,
            "invalid MeshIAM Bearer credentials",
        ));
    }
    if headers.contains_key("x-meshfs-principal-id") || headers.contains_key("x-meshfs-context-hmac")
    {
        let ctx = extract_verified_principal_context(headers)?;
        return Ok(Some(ctx.principal_id));
    }
    Ok(None)
}

fn is_iam_admin_in_state(g: &crate::iam::IamStoreState, pid: &str) -> bool {
    g.is_admin_principal(pid)
}

fn state_has_usable_admin(g: &crate::iam::IamStoreState) -> bool {
    g.has_usable_admin()
}

fn verify_iam_admin_access(
    engine: &MeshFSEngine,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, &'static str)> {
    let caller = resolve_iam_caller(engine, headers)?;
    if caller.as_deref() == Some("system:internal") {
        return Ok(());
    }
    if let Ok(admin_tok) = std::env::var("MESHFS_ADMIN_TOKEN") {
        if !admin_tok.trim().is_empty() {
            return Err((StatusCode::FORBIDDEN, "MESHFS_ADMIN_TOKEN required for IAM administration"));
        }
    }
    let g = engine.iam.state.read().unwrap();
    let any_acl_enabled = g.volume_policies.values().any(|p| p.acl_enabled);
    let has_users = !g.users.is_empty();
    if !any_acl_enabled && !has_users {
        // Pure ACL-free bootstrap mode: no users or ACLs configured yet.
        return Ok(());
    }
    // Once any user or ACL is configured, anonymous callers are NEVER permitted!
    let Some(ref pid) = caller else {
        return Err((StatusCode::FORBIDDEN, "authentication required for MeshIAM administration"));
    };
    if is_iam_admin_in_state(&g, pid) {
        return Ok(());
    }
    Err((StatusCode::FORBIDDEN, "MeshIAM admin privilege required"))
}

async fn iam_state_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    Json(serde_json::json!({
        "ok": true,
        "iam": engine.iam.redacted_snapshot(),
    }))
    .into_response()
}

async fn iam_mutate_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(mutation): Json<crate::iam::IamMutation>,
) -> Response {
    if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
        return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
    }
    // Prospective anti-lockout guard: simulate `mutation` before persisting and verify that
    // if IAM/ACLs remain active and `MESHFS_ADMIN_TOKEN` is unset, at least one usable admin
    // user survives in the post-mutation state!
    let has_env_tok = std::env::var("MESHFS_ADMIN_TOKEN")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_env_tok {
        let mut simulated = engine.iam.state.read().unwrap().clone();
        simulated.apply_mutation(mutation.clone(), "2026-11-28T00:00:00Z");
        let sim_active =
            !simulated.users.is_empty() || simulated.volume_policies.values().any(|p| p.acl_enabled);
        if sim_active && !state_has_usable_admin(&simulated) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "Refusing IAM mutation that would leave zero usable administrators; keep at least one admin user or set MESHFS_ADMIN_TOKEN"
                })),
            )
                .into_response();
        }
    }
    match engine.apply_iam_mutation(mutation).await {
        Ok(_) => Json(serde_json::json!({"ok": true, "iam": engine.iam.redacted_snapshot()})).into_response(),
        Err(e) => unavailable(e),
    }
}

#[derive(Debug, Deserialize)]
struct IamCheckRequest {
    volume: String,
    path: String,
    principal_id: String,
    #[serde(default)]
    external_claims: Vec<String>,
    op: crate::iam::AccessOp,
}

async fn iam_check_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<IamCheckRequest>,
) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let self_check_ok = caller.as_deref().is_some_and(|c| {
        let cuid = c.strip_prefix("user:").unwrap_or(c);
        let ruid = req.principal_id.strip_prefix("user:").unwrap_or(&req.principal_id);
        cuid == ruid && req.external_claims.is_empty()
    });
    if !self_check_ok {
        if let Err((code, msg)) = verify_iam_admin_access(&engine, &headers) {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response();
        }
    }
    let dec = engine.iam.state.read().unwrap().evaluate_access(
        &req.volume,
        &req.path,
        &req.principal_id,
        &req.external_claims,
        req.op,
    );
    Json(dec).into_response()
}

async fn cas_exists_handler(
    State(engine): State<MeshFSEngine>,
    axum::extract::Path(hash): axum::extract::Path<String>,
) -> Response {
    let clean = crate::chunk::ChunkStore::normalize_id(&hash);
    if !crate::chunk::ChunkStore::is_valid_hex_id(clean) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid chunk digest"})),
        )
            .into_response();
    }
    let on_disk = engine.chunk_store.chunk_path(clean).exists();
    let exists = if let Some(c) = engine.cluster.get() {
        on_disk && c.has_blob(clean).await
    } else {
        on_disk
    };
    Json(serde_json::json!({"ok": true, "hash": clean, "exists": exists})).into_response()
}

#[derive(Debug, Default, Deserialize)]
struct CasPutQuery {
    #[serde(default = "default_volume")]
    volume: String,
    #[serde(default)]
    path: String,
    /// Byte offset of this chunk within the logical file. Continuation chunks
    /// (`offset > 0`) are mid-stream data and must not be checked for file magic
    /// headers (fixes Sentinel `ExtensionMagicMismatch` false positives on >4 MiB JPEGs/MP4s).
    #[serde(default)]
    offset: Option<u64>,
}

async fn cas_put_chunk_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    axum::extract::Path(hash): axum::extract::Path<String>,
    Query(q): Query<CasPutQuery>,
    bytes: axum::body::Bytes,
) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    if q.path.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "path query parameter required for CAS chunk upload"})),
        )
            .into_response();
    }
    {
        let pid = caller.as_deref().unwrap_or("anonymous");
        let write_op = if file_exists_any_slash(&engine, &q.volume, &q.path).await {
            crate::iam::AccessOp::Overwrite
        } else {
            crate::iam::AccessOp::CreateNew
        };
        let dec = engine.iam.evaluate_access(&q.volume, &q.path, pid, write_op);
        if !dec.allowed {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"ok": false, "error": "AccessDenied", "reason": dec.reason})),
            )
                .into_response();
        }
        // Sentinel inspection on every incoming chunk. Continuation chunks (`offset > 0`)
        // still enforce active quarantine, canary tripwires, and rolling 24h mutation budget,
        // skipping only byte-0 magic-header / delta-entropy checks.
        let pctx = crate::sentinel::PrincipalContext {
            principal_id: pid.to_string(),
            device_id: "offline-sync".to_string(),
            session_id: "offline-delta".to_string(),
            source_ip: "127.0.0.1".to_string(),
            copy_source_inode: None,
        };
        let verdict = engine.sentinel.inspect_write_at_offset(
            &q.volume,
            &q.path,
            &bytes,
            &pctx,
            q.offset.unwrap_or(0),
        );
        if let crate::sentinel::SentinelVerdict::QuarantineFork {
            branch_volume,
            reason,
            ..
        } = verdict
        {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "QuarantinedBySentinel",
                    "quarantine_volume": branch_volume,
                    "reason": reason,
                })),
            )
                .into_response();
        }
    }
    if bytes.len() > crate::chunk::CHUNK_SIZE {
        return (StatusCode::PAYLOAD_TOO_LARGE, "chunk exceeds 4 MiB").into_response();
    }
    let clean_expected = crate::chunk::ChunkStore::normalize_id(&hash);
    let actual_full = crate::chunk::blake3_digest(&bytes);
    let actual_clean = crate::chunk::ChunkStore::normalize_id(&actual_full);
    if actual_clean != clean_expected {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "chunk_blake3_mismatch",
                "expected": clean_expected,
                "actual": actual_clean,
            })),
        )
            .into_response();
    }
    if let Some(c) = engine.cluster.get() {
        let use_binary = std::env::var("MESHFS_CLUSTER_BINARY_CHUNKS")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);
        if use_binary {
            if let Err(e) = c.replicate_chunk_bin(&bytes).await {
                return unavailable(e);
            }
        } else {
            let hex_payload = hex::encode(&bytes);
            if let Err(e) = c
                .write(crate::cluster::Action::StageChunk { hex: hex_payload })
                .await
            {
                return unavailable(e);
            }
        }
    } else if let Err(e) = engine.chunk_store.write_chunk(&bytes) {
        return unavailable(e);
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({"ok": true, "id": actual_full})),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct CommitDeltaRequest {
    volume: String,
    path: String,
    size: u64,
    digest: String,
    chunks: Vec<crate::chunk::ChunkRef>,
    #[serde(default)]
    expected_digest: Option<String>,
}

async fn commit_delta_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<CommitDeltaRequest>,
) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let pid = caller.as_deref().unwrap_or("anonymous");
    let write_op = if file_exists_any_slash(&engine, &req.volume, &req.path).await {
        crate::iam::AccessOp::Overwrite
    } else {
        crate::iam::AccessOp::CreateNew
    };
    let dec = engine
        .iam
        .evaluate_access(&req.volume, &req.path, pid, write_op);
    if !dec.allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"ok": false, "error": "AccessDenied", "reason": dec.reason})),
        )
            .into_response();
    }
    let meta_pctx = crate::sentinel::PrincipalContext {
        principal_id: pid.to_string(),
        device_id: "offline-sync".to_string(),
        session_id: "offline-delta".to_string(),
        source_ip: "127.0.0.1".to_string(),
        copy_source_inode: None,
    };
    let sentinel_meta = engine.sentinel.inspect_metadata_op_for_principal(
        &req.volume,
        &req.path,
        if req.size == 0 && matches!(write_op, crate::iam::AccessOp::Overwrite) {
            crate::sentinel::MetadataOp::ZeroTruncate
        } else {
            // Check quarantine and canary tripwires without triggering ZeroTruncate storm on new empty files.
            crate::sentinel::MetadataOp::Unlink
        },
        &meta_pctx,
    );
    if let crate::sentinel::SentinelVerdict::QuarantineFork {
        branch_volume,
        reason,
        ..
    } = sentinel_meta
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "QuarantinedBySentinel",
                "quarantine_volume": branch_volume,
                "reason": reason,
            })),
        )
            .into_response();
    }
    if crate::sentinel::has_ransomware_extension(&req.path) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "QuarantinedBySentinel",
                "reason": format!("ransomware extension detected on '{}'", req.path),
            })),
        )
            .into_response();
    }
    match engine
        .commit_delta_file(
            &req.volume,
            &req.path,
            req.size,
            &req.digest,
            req.chunks,
            req.expected_digest.as_deref(),
        )
        .await
    {
        Ok(inode) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"ok": true, "file": inode})),
        )
            .into_response(),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
        Err(e) => unavailable(e),
    }
}

#[derive(Debug, Deserialize)]
struct DeleteFileRequest {
    volume: String,
    path: String,
    #[serde(default)]
    expected_digest: Option<String>,
}

async fn delete_file_handler(
    State(engine): State<MeshFSEngine>,
    headers: HeaderMap,
    Json(req): Json<DeleteFileRequest>,
) -> Response {
    let caller = match resolve_iam_caller(&engine, &headers) {
        Ok(c) => c,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
    let pid = caller.as_deref().unwrap_or("anonymous");
    let dec = engine.iam.evaluate_access(
        &req.volume,
        &req.path,
        pid,
        crate::iam::AccessOp::Delete,
    );
    if !dec.allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"ok": false, "error": "AccessDenied", "reason": dec.reason})),
        )
            .into_response();
    }
    let meta_pctx = crate::sentinel::PrincipalContext {
        principal_id: pid.to_string(),
        device_id: "offline-sync".to_string(),
        session_id: "offline-delta".to_string(),
        source_ip: "127.0.0.1".to_string(),
        copy_source_inode: None,
    };
    if let crate::sentinel::SentinelVerdict::QuarantineFork {
        branch_volume,
        reason,
        ..
    } = engine.sentinel.inspect_metadata_op_for_principal(
        &req.volume,
        &req.path,
        crate::sentinel::MetadataOp::Unlink,
        &meta_pctx,
    ) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "QuarantinedBySentinel",
                "quarantine_volume": branch_volume,
                "reason": reason,
            })),
        )
            .into_response();
    }
    match engine
        .delete_file_cas(&req.volume, &req.path, req.expected_digest.as_deref())
        .await
    {
        Ok(deleted) => Json(serde_json::json!({"ok": true, "deleted": deleted})).into_response(),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
        Err(e) => unavailable(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sentinel::{sign_principal_context_hmac, PrincipalContext, VolumeClass};

    #[test]
    fn unsigned_or_forged_principal_headers_are_rejected_with_403_forbidden() {
        let secret = "meshfs-v252-internal-secret";
        let now = 1_793_825_100_i64;

        // 1. Unsigned request carrying X-MeshFS-Principal-Id MUST be rejected with 403 Forbidden
        let mut unsigned_hdrs = HeaderMap::new();
        unsigned_hdrs.insert("x-meshfs-principal-id", "alice-clean".parse().unwrap());
        let res_unsigned =
            extract_verified_principal_context_with_secret(&unsigned_hdrs, Some(secret), now);
        assert_eq!(res_unsigned.unwrap_err().0, StatusCode::FORBIDDEN);

        // 2. Properly signed request with X-MeshFS-Context-Hmac + X-MeshFS-Context-Ts succeeds
        let attacker_ctx = PrincipalContext {
            principal_id: "attacker-01".to_string(),
            device_id: "compromised-ws-09".to_string(),
            session_id: "s3-session-9".to_string(),
            source_ip: "198.51.100.99".to_string(),
            copy_source_inode: None,
        };
        let sig = sign_principal_context_hmac(&attacker_ctx, now, secret).unwrap();
        let mut signed_hdrs = HeaderMap::new();
        signed_hdrs.insert("x-meshfs-principal-id", "attacker-01".parse().unwrap());
        signed_hdrs.insert("x-meshfs-device-id", "compromised-ws-09".parse().unwrap());
        signed_hdrs.insert("x-meshfs-session-id", "s3-session-9".parse().unwrap());
        signed_hdrs.insert("x-meshfs-source-ip", "198.51.100.99".parse().unwrap());
        signed_hdrs.insert("x-meshfs-context-ts", now.to_string().parse().unwrap());
        signed_hdrs.insert("x-meshfs-context-hmac", sig.parse().unwrap());

        let verified =
            extract_verified_principal_context_with_secret(&signed_hdrs, Some(secret), now + 2)
                .unwrap();
        assert_eq!(verified, attacker_ctx);

        // 3. Tampering with X-MeshFS-Principal-Id to frame "alice-clean" fails with 403 Forbidden
        signed_hdrs.insert("x-meshfs-principal-id", "alice-clean".parse().unwrap());
        let res_tampered =
            extract_verified_principal_context_with_secret(&signed_hdrs, Some(secret), now + 2);
        assert_eq!(res_tampered.unwrap_err().0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn client_volume_class_header_is_ignored_while_server_side_block_image_works() {
        let dir = std::env::temp_dir().join(format!("meshfs-srv-v252-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = MeshFSEngine::new(&dir, "test", 0).await.unwrap();

        // Seed a PDF on canonical "default" (VolumeClass::General)
        let pdf = b"%PDF-1.7\nClean corporate financial statement\n".repeat(400);
        engine.put_file("default", "/doc.pdf", &pdf).await.unwrap();

        // Even if a client sends X-MeshFS-Volume-Class: block-image, VolumeClass remains General
        // on the server and high-entropy overwrite of /doc.pdf is quarantined!
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-meshfs-volume-class", "block-image".parse().unwrap());
        let p = extract_verified_principal_context_with_secret(&hdrs, None, 0).unwrap();
        assert_eq!(engine.sentinel.get_volume_class("default"), VolumeClass::General);

        let mut cipher = vec![0u8; 65_536];
        blake3::Hasher::new()
            .update(b"ransom-cipher")
            .finalize_xof()
            .fill(&mut cipher);
        engine
            .put_file_with_principal("default", "/doc.pdf", &cipher, &p)
            .await
            .unwrap();
        assert_eq!(
            engine.sentinel_status("default").await["quarantine_active"],
            true
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
