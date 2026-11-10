//! MeshFS REST API Server (Axum)
//! Provides 100% compatibility with Proxmox VE Storage Plugin (MeshFSPlugin.pm)
//! and PodMesh Distributed Orchestrator.

use crate::engine::MeshFSEngine;
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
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

/// Builds the Axum Router with all compatible endpoints.
pub fn create_router(engine: MeshFSEngine) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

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
        .route("/api/v1/meshfs/cas/chunk/:hash", get(cas_chunk_handler))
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
    Json(req): Json<GcHttpRequest>,
) -> impl IntoResponse {
    let rep = engine
        .run_universal_cas_gc(req.grace_seconds, req.dry_run)
        .await;
    Json(rep)
}

#[derive(Debug, Deserialize)]
struct QuotaHttpRequest {
    volume: String,
    max_bytes: Option<u64>,
}

async fn volume_quota_handler(
    State(engine): State<MeshFSEngine>,
    Json(req): Json<QuotaHttpRequest>,
) -> Response {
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

async fn volumes_handler(State(engine): State<MeshFSEngine>) -> Response {
    match engine.list_volumes().await {
        Ok(volumes) => Json(serde_json::json!({"ok":true,"volumes":volumes})).into_response(),
        Err(e) => unavailable(e),
    }
}

async fn create_volume_handler(
    State(engine): State<MeshFSEngine>,
    Json(req): Json<CreateVolumeRequest>,
) -> Response {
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

async fn snapshots_handler(
    State(engine): State<MeshFSEngine>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let vol_filter = params.get("volume").map(|s| s.as_str());
    match engine.list_snapshots(vol_filter).await {
        Ok(snapshots) => Json(serde_json::json!({"ok":true,"snapshots":snapshots})).into_response(),
        Err(e) => unavailable(e),
    }
}

async fn create_snapshot_handler(
    State(engine): State<MeshFSEngine>,
    Json(req): Json<SnapshotRequest>,
) -> Response {
    let vol_name = if req.volume.trim().is_empty() {
        "default"
    } else {
        req.volume.trim()
    };

    match engine.create_snapshot(vol_name, req.name.as_deref()).await {
        Ok(snap) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "snapshot": snap })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_snapshot_handler(
    State(engine): State<MeshFSEngine>,
    Json(req): Json<DeleteSnapshotRequest>,
) -> Response {
    let vol_name = if req.volume.trim().is_empty() {
        "default"
    } else {
        req.volume.trim()
    };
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
            Json(serde_json::json!({ "ok": false, "error": "Snapshot introuvable" })),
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
    Query(query): Query<DownloadQuery>,
) -> Response {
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
    let principal = match extract_verified_principal_context(&headers) {
        Ok(p) => p,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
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
    let principal = match extract_verified_principal_context(&headers) {
        Ok(p) => p,
        Err((code, msg)) => {
            return (code, Json(serde_json::json!({"ok": false, "error": msg}))).into_response()
        }
    };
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
    Json(req): Json<SeedCanariesRequest>,
) -> Response {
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
    Json(req): Json<QuarantineActionRequest>,
) -> Response {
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
    Json(req): Json<QuarantineActionRequest>,
) -> Response {
    let vol = if req.volume.trim().is_empty() {
        "default"
    } else {
        req.volume.trim()
    };
    match engine.discard_quarantine(vol).await {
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
    Json(c.raft.install_snapshot(r).await).into_response()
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

async fn live_inode_handler(
    State(e): State<MeshFSEngine>,
    Query(q): Query<DownloadQuery>,
) -> Response {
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
    Query(q): Query<RangeQuery>,
) -> Response {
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
    Json(r): Json<crate::live::Request>,
) -> Response {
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
            "now_ms": crate::nbd::now_ms(),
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
                "now_ms": crate::nbd::now_ms(),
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
            now_ms: crate::nbd::now_ms(),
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
            now_ms: crate::nbd::now_ms(),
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
    let tmp_path = dir.join(format!(".{}.tmp.{}", name, crate::nbd::now_ms()));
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
