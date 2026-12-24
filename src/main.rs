//! MeshFS — Pure Rust Sovereign Distributed Storage Engine and CLI
//! With high-speed Unix Domain Socket control, deep integrity inspection,
//! and 100% Proxmox VE Plugin compatibility.

use clap::Parser;
use meshfs::cli::{
    AclSubcommand, Cli, Commands, IamSubcommand, OfflineSubcommand, QuotaSubcommand,
    SentinelSubcommand, VolumeSubcommand,
};
#[cfg(unix)]
use meshfs::cli::NbdSubcommand;
use meshfs::control::{query_control_socket, start_control_socket, ControlRequest};
#[cfg(unix)]
use meshfs::docker_plugin::start_docker_volume_plugin;
use meshfs::engine::MeshFSEngine;
use meshfs::server::create_router;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let args = Cli::parse();

    // Configure logging filter based on --debug flag or RUST_LOG environment
    let default_level = if args.debug { "debug" } else { "info" };
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("meshfs={},tower_http=info", default_level)));

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .with_thread_ids(false)
        .init();

    match args.command {
        #[cfg(target_os = "linux")]
        Commands::Mount(m) => {
            return match std::thread::spawn(move || meshfs::fuse::mount(m.peer, m.volume, &m.mountpoint))
                .join()
            {
                Ok(Ok(())) => ExitCode::SUCCESS,
                other => {
                    error!("mount failed: {:?}", other);
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        Commands::Mount(_m) => {
            error!("Kernel FUSE mount is Linux-specific; use podmesh-mount.exe (WinFsp Z:\\) on Windows or podmesh-macos-mount on macOS");
            return ExitCode::FAILURE;
        }
        #[cfg(target_os = "linux")]
        Commands::MountPosix(m) => {
            let token = if let Some(path) = m.token_file {
                match std::fs::read_to_string(&path) {
                    Ok(s) => {
                        let t = s.trim().to_string();
                        if t.is_empty() { None } else { Some(t) }
                    }
                    Err(e) => {
                        error!("failed to read --token-file {}: {}", path.display(), e);
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                m.token.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
            };
            let uid = m.uid.unwrap_or_else(|| unsafe { libc::geteuid() });
            let gid = m.gid.unwrap_or_else(|| unsafe { libc::getegid() });
            let opts = meshfs::posix_fs::PosixMountOptions {
                remote: m.remote,
                volume: m.volume,
                token,
                cache_ram_bytes: m.cache_ram_mb.saturating_mul(1024 * 1024),
                read_ahead_bytes: m.read_ahead_kb.saturating_mul(1024),
                write_buffer_bytes: m.write_buffer_mb.saturating_mul(1024 * 1024),
                retry_timeout: std::time::Duration::from_secs(m.retry_timeout_secs),
                uid,
                gid,
                allow_other: m.allow_other,
                tls_pin: m.tls_pin,
                tls_tofu: m.tls_tofu,
            };
            return match std::thread::spawn(move || meshfs::posix_fs::mount_posix(opts, &m.mountpoint)).join() {
                Ok(Ok(())) => ExitCode::SUCCESS,
                other => {
                    error!("mount-posix failed: {:?}", other);
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(not(target_os = "linux"))]
        Commands::MountPosix(_m) => {
            error!("mount-posix requires Linux FUSE (fuse3)");
            return ExitCode::FAILURE;
        }
        Commands::Daemon(d) => {
            info!(
                cluster = %d.cluster,
                data_dir = %d.data_dir.display(),
                socket = %d.socket.display(),
                port = d.port,
                concat!("Starting MeshFS Pure Rust daemon v", env!("CARGO_PKG_VERSION"))
            );

            let engine = match MeshFSEngine::new(&d.data_dir, &d.cluster, d.port).await {
                Ok(eng) => eng,
                Err(e) => {
                    error!("Engine initialization error: {}", e);
                    return ExitCode::FAILURE;
                }
            };

            if let Some(path) = &d.cluster_config {
                let config = match meshfs::cluster::ClusterConfig::load(path) {
                    Ok(c) => c,
                    Err(e) => {
                        error!("Cluster configuration: {}", e);
                        return ExitCode::FAILURE;
                    }
                };
                match meshfs::cluster::Cluster::start(engine.clone(), config, d.bootstrap).await {
                    Ok(c) => {
                        let _ = engine.cluster.set(c);
                    }
                    Err(e) => {
                        error!("Cluster startup: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            } else if d.data_dir.join("raft").exists() {
                error!("Existing clustered data requires --cluster-config; refusing standalone startup");
                return ExitCode::FAILURE;
            }

            // Start local Unix Domain Socket listener for zero-latency control
            if let Err(e) = start_control_socket(engine.clone(), d.socket.clone()).await {
                error!(path = %d.socket.display(), "Failed to initialize Unix control socket: {}", e);
            } else {
                info!(socket = %d.socket.display(), "Local IPC control socket active");
            }

            // Start native Podman/Docker Volume Plugin listener (`/run/docker/plugins/meshfs.sock`)
            // unless disabled for secondary/multi-instance daemons.
            #[cfg(unix)]
            if d.disable_docker_plugin {
                info!("Podman/Docker volume plugin disabled (--disable-docker-plugin / MESHFS_DISABLE_DOCKER_PLUGIN)");
            } else if let Err(e) =
                start_docker_volume_plugin(engine.clone(), d.plugin_socket.clone()).await
            {
                error!(path = %d.plugin_socket.display(), "Failed to initialize Podman/Docker volume plugin: {}", e);
            } else {
                info!(socket = %d.plugin_socket.display(), "Podman/Docker volume plugin (`--driver meshfs`) active");
            }

            let app = create_router(engine);
            let tls_mode = d.tls_mode.trim().to_ascii_lowercase();

            if tls_mode == "off" {
                let addr = format!("0.0.0.0:{}", d.port);
                let listener = match tokio::net::TcpListener::bind(&addr).await {
                    Ok(l) => l,
                    Err(e) => {
                        error!("Failed to bind on {}: {}", addr, e);
                        return ExitCode::FAILURE;
                    }
                };
                info!(address = %addr, "Listening on HTTP (Proxmox VE Plugin compatible at /api/v1/meshfs/*)");
                if let Err(e) = axum::serve(listener, app).await {
                    error!("HTTP server error: {}", e);
                    return ExitCode::FAILURE;
                }
            } else {
                let identity = match meshfs::tls::load_or_generate_identity(
                    &d.data_dir,
                    &tls_mode,
                    d.tls_cert.as_deref(),
                    d.tls_key.as_deref(),
                ) {
                    Ok(id) => id,
                    Err(e) => {
                        error!("Failed to initialize TLS 1.3 identity: {}", e);
                        return ExitCode::FAILURE;
                    }
                };
                let pin_str = format!("sha256:{}", identity.fingerprint_sha256);
                if let Some(tls_port) = d.tls_port {
                    let http_addr = format!("0.0.0.0:{}", d.port);
                    let tls_addr = format!("0.0.0.0:{}", tls_port);
                    let http_listener = match tokio::net::TcpListener::bind(&http_addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            error!("Failed to bind HTTP on {}: {}", http_addr, e);
                            return ExitCode::FAILURE;
                        }
                    };
                    let tls_listener = match tokio::net::TcpListener::bind(&tls_addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            error!("Failed to bind TLS 1.3 on {}: {}", tls_addr, e);
                            return ExitCode::FAILURE;
                        }
                    };
                    info!(address = %http_addr, "Listening on plain HTTP (legacy/local compat)");
                    info!(address = %tls_addr, tls_pin = %pin_str, "Listening on TLS 1.3 (AES-128-GCM, HTTP/1.1 keep-alive)");
                    let http_app = app.clone();
                    let http_task = tokio::spawn(async move { axum::serve(http_listener, http_app).await });
                    let tls_res = meshfs::tls::serve_tls(tls_listener, app, identity.acceptor).await;
                    http_task.abort();
                    if let Err(e) = tls_res {
                        error!("TLS 1.3 server error: {}", e);
                        return ExitCode::FAILURE;
                    }
                } else {
                    let tls_addr = format!("0.0.0.0:{}", d.port);
                    let tls_listener = match tokio::net::TcpListener::bind(&tls_addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            error!("Failed to bind TLS 1.3 on {}: {}", tls_addr, e);
                            return ExitCode::FAILURE;
                        }
                    };
                    info!(address = %tls_addr, tls_pin = %pin_str, "Listening on TLS 1.3 ONLY (AES-128-GCM, HTTP/1.1 keep-alive)");
                    if let Err(e) = meshfs::tls::serve_tls(tls_listener, app, identity.acceptor).await {
                        error!("TLS 1.3 server error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
        }

        Commands::Ping(p) => {
            if let Some(sock) = resolve_socket(p.socket.as_deref()) {
                match query_control_socket(&sock, &ControlRequest::Ping).await {
                    Ok(resp) => {
                        println!("{}", resp);
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        error!("Unix socket error ({}): {}", sock.display(), e);
                    }
                }
            }

            // Fallback to HTTP
            let client = build_cli_http_client();
            let url = format!("{}/api/v1/meshfs/status", p.remote.trim_end_matches('/'));
            match client.get(&url).send().await {
                Ok(resp) => {
                    if resp.status().is_success() {
                        println!("{{\"status\":\"pong\",\"remote\":\"{}\"}}", url);
                        return ExitCode::SUCCESS;
                    }
                    eprintln!("Remote status error: {}", resp.status());
                    return ExitCode::FAILURE;
                }
                Err(e) => {
                    eprintln!("HTTP connection error: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Inspect(ins) => {
            if let Some(sock) = resolve_socket(ins.socket.as_deref()) {
                let req = ControlRequest::Inspect {
                    volume: ins.volume.clone(),
                    deep_sha_verify: ins.deep,
                };
                match query_control_socket(&sock, &req).await {
                    Ok(resp) => {
                        println!("{}", resp);
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        error!("Unix socket error ({}): {}", sock.display(), e);
                    }
                }
            }

            // Fallback to HTTP
            let client = build_cli_http_client();
            let mut url = format!(
                "{}/api/v1/meshfs/diagnostics?deep={}",
                ins.remote.trim_end_matches('/'),
                ins.deep
            );
            if let Some(ref v) = ins.volume {
                url.push_str(&format!("&volume={}", urlencoding(v)));
            }

            match client.get(&url).send().await {
                Ok(resp) => match resp.text().await {
                    Ok(body) => println!("{}", body),
                    Err(e) => {
                        eprintln!("Response read error: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("HTTP inspection error: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Status(s) => {
            if let Some(sock) = resolve_socket(s.socket.as_deref()) {
                match query_control_socket(&sock, &ControlRequest::Status).await {
                    Ok(resp) => {
                        println!("{}", resp);
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        error!("Unix socket error ({}): {}", sock.display(), e);
                    }
                }
            }

            // Fallback to HTTP
            let client = build_cli_http_client();
            let url = format!("{}/api/v1/meshfs/status", s.remote.trim_end_matches('/'));
            match client.get(&url).send().await {
                Ok(resp) => match resp.text().await {
                    Ok(body) => println!("{}", body),
                    Err(e) => {
                        eprintln!("Response read error: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("MeshFS connection error ({}): {}", url, e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Join(j) => {
            let client = build_cli_http_client();
            let url = format!(
                "{}/api/v1/meshfs/nodes/join",
                j.remote.trim_end_matches('/')
            );
            let payload = serde_json::json!({
                "targetAddress": j.target,
                "token": j.token
            });

            match client.post(&url).json(&payload).send().await {
                Ok(resp) => match resp.text().await {
                    Ok(body) => println!("{}", body),
                    Err(e) => {
                        eprintln!("Response read error: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Join communication error ({}): {}", url, e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Snapshot(sn) => {
            let client = build_cli_http_client();
            let url = format!(
                "{}/api/v1/meshfs/snapshots",
                sn.remote.trim_end_matches('/')
            );
            let payload = serde_json::json!({
                "volume": sn.volume,
                "name": sn.name
            });

            match client.post(&url).json(&payload).send().await {
                Ok(resp) => match resp.text().await {
                    Ok(body) => println!("{}", body),
                    Err(e) => {
                        eprintln!("Response read error: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Snapshot creation error ({}): {}", url, e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Volume(v) => match v.action {
            VolumeSubcommand::List { remote } => {
                let client = build_cli_http_client();
                let url = format!("{}/api/v1/meshfs/volumes", remote.trim_end_matches('/'));
                match client.get(&url).send().await {
                    Ok(resp) => match resp.text().await {
                        Ok(body) => println!("{}", body),
                        Err(e) => {
                            eprintln!("Read error: {}", e);
                            return ExitCode::FAILURE;
                        }
                    },
                    Err(e) => {
                        eprintln!("Volumes query error ({}): {}", url, e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            VolumeSubcommand::Create { name, remote } => {
                let client = build_cli_http_client();
                let url = format!("{}/api/v1/meshfs/volumes", remote.trim_end_matches('/'));
                let payload = serde_json::json!({ "name": name });
                match client.post(&url).json(&payload).send().await {
                    Ok(resp) => match resp.text().await {
                        Ok(body) => println!("{}", body),
                        Err(e) => {
                            eprintln!("Error: {}", e);
                            return ExitCode::FAILURE;
                        }
                    },
                    Err(e) => {
                        eprintln!("Volume creation error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
        },

        Commands::Put(p) => {
            let file = match tokio::fs::File::open(&p.file).await {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Cannot read source: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            let client = build_cli_http_client();
            let response = client
                .post(format!(
                    "{}/api/v1/meshfs/files/stream",
                    p.remote.trim_end_matches('/')
                ))
                .query(&[("volume", &p.volume), ("path", &p.path)])
                .body(reqwest::Body::wrap_stream(
                    tokio_util::io::ReaderStream::new(file),
                ))
                .send()
                .await;
            match response {
                Ok(r) => {
                    let status = r.status();
                    println!("{}", r.text().await.unwrap_or_default());
                    if !status.is_success() {
                        return ExitCode::FAILURE;
                    }
                }
                Err(e) => {
                    eprintln!("Upload failed: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Get(g) => {
            let client = build_cli_http_client();
            let url = format!(
                "{}/api/v1/meshfs/files/download?volume={}&path={}",
                g.remote.trim_end_matches('/'),
                urlencoding(&g.volume),
                urlencoding(&g.path)
            );

            let mut response = match client.get(&url).send().await {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    eprintln!("Download failed: {}", r.status());
                    return ExitCode::FAILURE;
                }
                Err(e) => {
                    eprintln!("Download failed: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            let expected = response
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim_matches('"').to_string());
            let temporary = g
                .output
                .as_ref()
                .map(|p| p.with_extension(format!("meshfs-download-{}", std::process::id())));
            let mut output: Box<dyn Write> = if let Some(path) = &temporary {
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                {
                    Ok(f) => Box::new(f),
                    Err(e) => {
                        eprintln!("Output: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                Box::new(io::stdout())
            };
            let mut hash = blake3::Hasher::new();
            loop {
                match response.chunk().await {
                    Ok(Some(bytes)) => {
                        hash.update(&bytes);
                        if let Err(e) = output.write_all(&bytes) {
                            eprintln!("Output: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("Incomplete download: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            if expected
                .as_ref()
                .is_some_and(|e| e != &format!("blake3:{}", hash.finalize().to_hex()))
            {
                eprintln!("Download digest mismatch");
                return ExitCode::FAILURE;
            }
            if let Err(e) = output.flush() {
                eprintln!("Output: {}", e);
                return ExitCode::FAILURE;
            }
            drop(output);
            if let (Some(tmp), Some(path)) = (temporary, g.output) {
                if let Err(e) = fs::OpenOptions::new()
                    .write(true)
                    .open(&tmp)
                    .and_then(|f| f.sync_all())
                    .and_then(|_| fs::rename(&tmp, &path))
                {
                    eprintln!("Output commit: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Gc(gc) => {
            if let Some(sock) = resolve_socket(gc.socket.as_deref()) {
                let req = ControlRequest::Gc {
                    grace_seconds: gc.grace_seconds,
                    dry_run: gc.dry_run,
                };
                match query_control_socket(&sock, &req).await {
                    Ok(resp) => {
                        println!("{}", resp);
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        error!("Unix socket error ({}): {}", sock.display(), e);
                    }
                }
            }
            let client = build_cli_http_client();
            let url = format!("{}/api/v1/meshfs/gc", gc.remote.trim_end_matches('/'));
            match client
                .post(&url)
                .json(&serde_json::json!({
                    "grace_seconds": gc.grace_seconds,
                    "dry_run": gc.dry_run,
                }))
                .send()
                .await
            {
                Ok(resp) => match resp.text().await {
                    Ok(body) => {
                        println!("{}", body);
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("GC response read error: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("GC HTTP request error: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Quota(q) => match q.action {
            QuotaSubcommand::Set {
                volume,
                max_bytes,
                socket,
            } => {
                if let Some(sock) = resolve_socket(socket.as_deref()) {
                    let req = ControlRequest::Quota {
                        volume,
                        max_bytes: Some(max_bytes),
                    };
                    match query_control_socket(&sock, &req).await {
                        Ok(resp) => {
                            println!("{}", resp);
                            return ExitCode::SUCCESS;
                        }
                        Err(e) => {
                            eprintln!("Unix socket error: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    eprintln!("Unix socket not found (/var/lib/meshfs/meshfs.sock)");
                    return ExitCode::FAILURE;
                }
            }
            QuotaSubcommand::Get { volume, socket } => {
                if let Some(sock) = resolve_socket(socket.as_deref()) {
                    let req = ControlRequest::Quota {
                        volume,
                        max_bytes: None,
                    };
                    match query_control_socket(&sock, &req).await {
                        Ok(resp) => {
                            println!("{}", resp);
                            return ExitCode::SUCCESS;
                        }
                        Err(e) => {
                            eprintln!("Unix socket error: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    eprintln!("Unix socket not found (/var/lib/meshfs/meshfs.sock)");
                    return ExitCode::FAILURE;
                }
            }
        },

        Commands::Sentinel(s) => {
            let client = build_cli_http_client();
            match s.action {
                SentinelSubcommand::Status { volume, remote } => {
                    let url = format!(
                        "{}/api/v1/meshfs/sentinel/status?volume={}",
                        remote.trim_end_matches('/'),
                        urlencoding(&volume)
                    );
                    match client.get(&url).send().await {
                        Ok(resp) => match resp.text().await {
                            Ok(body) => {
                                println!("{}", body);
                                return ExitCode::SUCCESS;
                            }
                            Err(e) => {
                                eprintln!("Failed to read Sentinel status response: {}", e);
                                return ExitCode::FAILURE;
                            }
                        },
                        Err(e) => {
                            eprintln!("Sentinel status request failed: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                }
                SentinelSubcommand::SeedCanaries {
                    volume,
                    dir,
                    remote,
                } => {
                    let url = format!(
                        "{}/api/v1/meshfs/sentinel/canaries/seed",
                        remote.trim_end_matches('/')
                    );
                    match client
                        .post(&url)
                        .json(&serde_json::json!({ "volume": volume, "dir": dir }))
                        .send()
                        .await
                    {
                        Ok(resp) => match resp.text().await {
                            Ok(body) => {
                                println!("{}", body);
                                return ExitCode::SUCCESS;
                            }
                            Err(e) => {
                                eprintln!("Failed to read seed-canaries response: {}", e);
                                return ExitCode::FAILURE;
                            }
                        },
                        Err(e) => {
                            eprintln!("Sentinel seed-canaries request failed: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                }
                SentinelSubcommand::MergeQuarantine { volume, remote } => {
                    let url = format!(
                        "{}/api/v1/meshfs/sentinel/quarantine/merge",
                        remote.trim_end_matches('/')
                    );
                    match client
                        .post(&url)
                        .json(&serde_json::json!({ "volume": volume }))
                        .send()
                        .await
                    {
                        Ok(resp) => match resp.text().await {
                            Ok(body) => {
                                println!("{}", body);
                                return ExitCode::SUCCESS;
                            }
                            Err(e) => {
                                eprintln!("Failed to read merge-quarantine response: {}", e);
                                return ExitCode::FAILURE;
                            }
                        },
                        Err(e) => {
                            eprintln!("Sentinel merge-quarantine request failed: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                }
                SentinelSubcommand::DiscardQuarantine { volume, remote } => {
                    let url = format!(
                        "{}/api/v1/meshfs/sentinel/quarantine/discard",
                        remote.trim_end_matches('/')
                    );
                    match client
                        .post(&url)
                        .json(&serde_json::json!({ "volume": volume }))
                        .send()
                        .await
                    {
                        Ok(resp) => match resp.text().await {
                            Ok(body) => {
                                println!("{}", body);
                                return ExitCode::SUCCESS;
                            }
                            Err(e) => {
                                eprintln!("Failed to read discard-quarantine response: {}", e);
                                return ExitCode::FAILURE;
                            }
                        },
                        Err(e) => {
                            eprintln!("Sentinel discard-quarantine request failed: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
        }

        #[cfg(not(unix))]
        Commands::Nbd(_nbd_cmd) => {
            eprintln!("nbd+unix:// is Unix-specific; on Windows use podmesh-iscsi.exe --backing-file <path>");
            return ExitCode::FAILURE;
        }

        #[cfg(unix)]
        Commands::Nbd(nbd_cmd) => match nbd_cmd.action {
            NbdSubcommand::Create {
                volume,
                size_bytes,
                holder,
                epoch,
                lease_ttl_ms,
                base_chunks,
                data_dir,
            } => {
                let chunks = base_chunks.map(|s| {
                    s.split(',')
                        .map(|c| c.trim().to_string())
                        .collect::<Vec<_>>()
                });
                match meshfs::nbd::NbdVolume::create(
                    &data_dir,
                    &volume,
                    size_bytes,
                    &holder,
                    epoch,
                    lease_ttl_ms,
                    chunks,
                ) {
                    Ok(v) => match v.status() {
                        Ok(st) => {
                            println!("{}", serde_json::to_string_pretty(&st).unwrap());
                            return ExitCode::SUCCESS;
                        }
                        Err(e) => {
                            eprintln!("NBD status error: {}", e);
                            return ExitCode::FAILURE;
                        }
                    },
                    Err(e) => {
                        eprintln!("NBD create error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::Serve {
                volume,
                socket,
                data_dir,
                cluster_url,
                holder_id,
                lease_ttl_ms,
                force_acquire,
                qmp_sock,
            } => {
                let opts = meshfs::nbd::NbdServeOptions {
                    cluster_url,
                    holder_id,
                    lease_ttl_ms,
                    force_acquire,
                    qmp_fence_sock: qmp_sock,
                };
                if let Err(e) =
                    meshfs::nbd::serve_nbd_unix_with_options(&data_dir, &volume, &socket, opts)
                        .await
                {
                    eprintln!("meshfs-nbd terminated: {}", e);
                    return ExitCode::FAILURE;
                }
                return ExitCode::SUCCESS;
            }
            NbdSubcommand::Status { volume, data_dir } => {
                let vol_dir = meshfs::nbd::NbdVolume::volume_dir(&data_dir, &volume);
                if vol_dir.join("control.sock").exists() {
                    if let Ok(live) = meshfs::nbd::query_nbd_control(
                        &vol_dir,
                        &meshfs::nbd::NbdControlCmd::Status,
                    )
                    .await
                    {
                        println!("{}", serde_json::to_string_pretty(&live).unwrap());
                        return ExitCode::SUCCESS;
                    }
                }
                match meshfs::nbd::NbdVolume::open(&data_dir, &volume).and_then(|v| v.status()) {
                    Ok(st) => {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("NBD status error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::LeaseSet {
                volume,
                holder,
                epoch,
                lease_ttl_ms,
                fenced,
                data_dir,
            } => {
                let vol_dir = meshfs::nbd::NbdVolume::volume_dir(&data_dir, &volume);
                let lease = meshfs::nbd::NbdLease {
                    fencing_epoch: epoch,
                    holder_id: holder,
                    expires_at_ms: if lease_ttl_ms == 0 {
                        0
                    } else {
                        meshfs::nbd::now_ms().saturating_add(lease_ttl_ms)
                    },
                    fenced,
                };
                match meshfs::nbd::NbdVolume::write_lease_atomic(&vol_dir, &lease) {
                    Ok(()) => {
                        println!("{}", serde_json::to_string_pretty(&lease).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("NBD lease-set error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::Fence { volume, data_dir } => {
                let vol_dir = meshfs::nbd::NbdVolume::volume_dir(&data_dir, &volume);
                match meshfs::nbd::NbdVolume::read_lease(&vol_dir).and_then(|mut l| {
                    l.fenced = true;
                    meshfs::nbd::NbdVolume::write_lease_atomic(&vol_dir, &l)?;
                    Ok(l)
                }) {
                    Ok(l) => {
                        println!("{}", serde_json::to_string_pretty(&l).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("NBD fence error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::SnapshotEpoch {
                volume,
                bundle_out,
                data_dir,
            } => {
                let vol_dir = meshfs::nbd::NbdVolume::volume_dir(&data_dir, &volume);
                let bundle_str = bundle_out.as_ref().map(|p| p.to_string_lossy().to_string());
                if vol_dir.join("control.sock").exists() {
                    if let Ok(live) = meshfs::nbd::query_nbd_control(
                        &vol_dir,
                        &meshfs::nbd::NbdControlCmd::SnapshotEpoch {
                            bundle_out: bundle_str,
                        },
                    )
                    .await
                    {
                        println!("{}", serde_json::to_string_pretty(&live).unwrap());
                        return if live.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::FAILURE
                        };
                    }
                }
                match meshfs::nbd::NbdVolume::open(&data_dir, &volume)
                    .and_then(|mut v| v.snapshot_epoch(bundle_out.as_deref()))
                {
                    Ok(r) => {
                        println!("{}", serde_json::to_string_pretty(&r).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("NBD snapshot-epoch error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::ImportEpoch {
                volume,
                bundle,
                data_dir,
            } => match meshfs::nbd::NbdVolume::import_epoch_bundle(&data_dir, &volume, &bundle) {
                Ok(hdr) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "volume": hdr.volume,
                            "base_epoch_seq": hdr.base_epoch_seq,
                            "target_epoch_seq": hdr.target_epoch_seq,
                            "entries_applied": hdr.entries.len(),
                        }))
                        .unwrap()
                    );
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("NBD import-epoch error: {}", e);
                    return ExitCode::FAILURE;
                }
            },
            NbdSubcommand::ExportSeed {
                volume,
                bundle_out,
                data_dir,
            } => match meshfs::nbd::NbdVolume::open(&data_dir, &volume)
                .and_then(|v| v.export_seed_bundle(&bundle_out))
            {
                Ok(target_seq) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "volume": volume,
                            "target_epoch_seq": target_seq,
                            "bundle": bundle_out.to_string_lossy(),
                        }))
                        .unwrap()
                    );
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("NBD export-seed error: {}", e);
                    return ExitCode::FAILURE;
                }
            },
            NbdSubcommand::ImportRaw {
                volume,
                raw_file,
                holder,
                epoch,
                data_dir,
            } => {
                let store = match meshfs::chunk::ChunkStore::new(&data_dir) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ChunkStore init error: {}", e);
                        return ExitCode::FAILURE;
                    }
                };
                let mut f = match fs::File::open(&raw_file) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("Cannot open raw image: {}", e);
                        return ExitCode::FAILURE;
                    }
                };
                let raw_len = match f.metadata() {
                    Ok(m) => m.len(),
                    Err(e) => {
                        eprintln!("Cannot stat raw image: {}", e);
                        return ExitCode::FAILURE;
                    }
                };
                let aligned_size = ((raw_len + meshfs::nbd::SUBCHUNK_SIZE - 1)
                    / meshfs::nbd::SUBCHUNK_SIZE)
                    * meshfs::nbd::SUBCHUNK_SIZE;
                let mut chunks = Vec::new();
                let mut buf = vec![0u8; meshfs::chunk::CHUNK_SIZE];
                loop {
                    use std::io::Read;
                    let mut filled = 0usize;
                    while filled < buf.len() {
                        match f.read(&mut buf[filled..]) {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(e) => {
                                eprintln!("Read error: {}", e);
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    if filled == 0 {
                        break;
                    }
                    let slice = &buf[..filled];
                    if slice.iter().all(|&b| b == 0) {
                        chunks.push(String::new());
                    } else {
                        match store.write_chunk(slice) {
                            Ok(cid) => chunks.push(cid),
                            Err(e) => {
                                eprintln!("Chunk write error: {}", e);
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                }
                match meshfs::nbd::NbdVolume::create(
                    &data_dir,
                    &volume,
                    aligned_size,
                    &holder,
                    epoch,
                    0,
                    Some(chunks),
                ) {
                    Ok(v) => match v.status() {
                        Ok(st) => {
                            println!("{}", serde_json::to_string_pretty(&st).unwrap());
                            return ExitCode::SUCCESS;
                        }
                        Err(e) => {
                            eprintln!("Status error: {}", e);
                            return ExitCode::FAILURE;
                        }
                    },
                    Err(e) => {
                        eprintln!("NBD volume create error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::QuorumStatus {
                volume,
                cluster_url,
            } => {
                let token = match std::env::var("MESHFS_CLUSTER_TOKEN") {
                    Ok(t) => t,
                    Err(_) => {
                        eprintln!("MESHFS_CLUSTER_TOKEN is required");
                        return ExitCode::FAILURE;
                    }
                };
                match meshfs::nbd::quorum_get_lease(&cluster_url, &token, &volume).await {
                    Ok(v) => {
                        println!("{}", serde_json::to_string_pretty(&v).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("quorum-status error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::QuorumAcquire {
                volume,
                holder,
                lease_ttl_ms,
                force,
                cluster_url,
                data_dir,
            } => {
                let token = match std::env::var("MESHFS_CLUSTER_TOKEN") {
                    Ok(t) => t,
                    Err(_) => {
                        eprintln!("MESHFS_CLUSTER_TOKEN is required");
                        return ExitCode::FAILURE;
                    }
                };
                let vol_dir = meshfs::nbd::NbdVolume::volume_dir(&data_dir, &volume);
                let vdir_opt = vol_dir.exists().then_some(vol_dir.as_path());
                match meshfs::nbd::quorum_acquire_lease(
                    &cluster_url,
                    &token,
                    &volume,
                    &holder,
                    lease_ttl_ms,
                    force,
                    vdir_opt,
                )
                .await
                {
                    Ok(ql) => {
                        println!("{}", serde_json::to_string_pretty(&ql).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("quorum-acquire error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::PushEpoch {
                volume,
                holder,
                epoch,
                firmware_file,
                cluster_url,
                peer_urls,
                data_dir,
            } => {
                let token = match std::env::var("MESHFS_CLUSTER_TOKEN") {
                    Ok(t) => t,
                    Err(_) => {
                        eprintln!("MESHFS_CLUSTER_TOKEN is required");
                        return ExitCode::FAILURE;
                    }
                };
                let peers: Vec<String> = peer_urls
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                match meshfs::nbd::push_epoch_and_commit(
                    &data_dir,
                    &volume,
                    &holder,
                    epoch,
                    firmware_file.as_deref(),
                    &cluster_url,
                    &peers,
                    &token,
                )
                .await
                {
                    Ok(v) => {
                        println!("{}", serde_json::to_string_pretty(&v).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("push-epoch error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            NbdSubcommand::PullEpoch {
                volume,
                epoch_seq,
                expected_blake3,
                firmware_out,
                peer_urls,
                data_dir,
            } => {
                let token = match std::env::var("MESHFS_CLUSTER_TOKEN") {
                    Ok(t) => t,
                    Err(_) => {
                        eprintln!("MESHFS_CLUSTER_TOKEN is required");
                        return ExitCode::FAILURE;
                    }
                };
                let peers: Vec<String> = peer_urls
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                match meshfs::nbd::pull_and_import_epoch(
                    &data_dir,
                    &volume,
                    epoch_seq,
                    expected_blake3.as_deref(),
                    firmware_out.as_deref(),
                    &peers,
                    &token,
                )
                .await
                {
                    Ok(v) => {
                        println!("{}", serde_json::to_string_pretty(&v).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("pull-epoch error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
        },

        Commands::Iam(iam_cmd) => {
            let client = build_cli_http_client();
            match iam_cmd.action {
                IamSubcommand::List { remote } => {
                    let url = format!("{}/api/v1/meshfs/iam/state", remote.trim_end_matches('/'));
                    match client.get(&url).send().await {
                        Ok(r) => {
                            println!("{}", r.text().await.unwrap_or_default());
                            return ExitCode::SUCCESS;
                        }
                        Err(e) => {
                            eprintln!("IAM list failed: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                }
                IamSubcommand::GroupAdd {
                    group_id,
                    description,
                    external_mapping,
                    remote,
                } => {
                    let m = meshfs::iam::IamMutation::UpsertGroup {
                        group_id,
                        description,
                        external_mapping,
                    };
                    return post_iam_mutation(&client, &remote, &m).await;
                }
                IamSubcommand::GroupDel { group_id, remote } => {
                    let m = meshfs::iam::IamMutation::DeleteGroup { group_id };
                    return post_iam_mutation(&client, &remote, &m).await;
                }
                IamSubcommand::UserAdd {
                    user_id,
                    groups,
                    access_key,
                    secret,
                    remote,
                } => {
                    let ak = access_key.unwrap_or_else(|| format!("AKIA{}", user_id.to_uppercase()));
                    let raw_secret = secret.unwrap_or_else(|| {
                        let seed = format!(
                            "meshfs-iam-user:{}:{}",
                            user_id,
                            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
                        );
                        blake3::hash(seed.as_bytes()).to_hex()[0..32].to_string()
                    });
                    let secret_blake3 = meshfs::iam::hash_user_secret(&user_id, &raw_secret);
                    let grp_vec: Vec<String> = groups
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let m = meshfs::iam::IamMutation::UpsertUser {
                        user_id: user_id.clone(),
                        display_name: user_id.clone(),
                        access_key: ak.clone(),
                        secret_blake3,
                        groups: grp_vec.clone(),
                        external_subject: None,
                    };
                    let url = format!("{}/api/v1/meshfs/iam/mutate", remote.trim_end_matches('/'));
                    match client.post(&url).json(&m).send().await {
                        Ok(r) if r.status().is_success() => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "ok": true,
                                    "user_id": user_id,
                                    "groups": grp_vec,
                                    "access_key": ak,
                                    "secret_key": raw_secret,
                                    "bearer_token": format!("{}:{}", ak, raw_secret),
                                }))
                                .unwrap()
                            );
                            return ExitCode::SUCCESS;
                        }
                        Ok(r) => {
                            eprintln!("IAM user-add error: {}", r.text().await.unwrap_or_default());
                            return ExitCode::FAILURE;
                        }
                        Err(e) => {
                            eprintln!("IAM user-add failed: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                }
                IamSubcommand::UserDel { user_id, remote } => {
                    let m = meshfs::iam::IamMutation::DeleteUser { user_id };
                    return post_iam_mutation(&client, &remote, &m).await;
                }
            }
        }

        Commands::Acl(acl_cmd) => {
            let client = build_cli_http_client();
            match acl_cmd.action {
                AclSubcommand::Enable { volume, remote } => {
                    let m = meshfs::iam::IamMutation::SetAclEnabled {
                        volume,
                        enabled: true,
                    };
                    return post_iam_mutation(&client, &remote, &m).await;
                }
                AclSubcommand::Disable { volume, remote } => {
                    let m = meshfs::iam::IamMutation::SetAclEnabled {
                        volume,
                        enabled: false,
                    };
                    return post_iam_mutation(&client, &remote, &m).await;
                }
                AclSubcommand::Set {
                    volume,
                    path,
                    subject,
                    permission,
                    remote,
                } => {
                    let perm = match meshfs::iam::AclPermission::parse_str(&permission) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("ERROR: {}", e);
                            return ExitCode::FAILURE;
                        }
                    };
                    let m = meshfs::iam::IamMutation::SetAclRule {
                        volume,
                        path,
                        subject,
                        permission: perm,
                    };
                    return post_iam_mutation(&client, &remote, &m).await;
                }
                AclSubcommand::Remove {
                    volume,
                    path,
                    subject,
                    remote,
                } => {
                    let m = meshfs::iam::IamMutation::RemoveAclRule {
                        volume,
                        path,
                        subject,
                    };
                    return post_iam_mutation(&client, &remote, &m).await;
                }
                AclSubcommand::Check {
                    volume,
                    path,
                    principal,
                    op,
                    remote,
                } => {
                    let access_op = match op.trim().to_ascii_lowercase().as_str() {
                        "read" | "r" => meshfs::iam::AccessOp::Read,
                        "create" | "create_new" | "append" => meshfs::iam::AccessOp::CreateNew,
                        "write" | "overwrite" | "rw" => meshfs::iam::AccessOp::Overwrite,
                        "delete" | "del" => meshfs::iam::AccessOp::Delete,
                        "admin" | "manage_acl" => meshfs::iam::AccessOp::ManageAcl,
                        other => {
                            eprintln!("Unknown op '{}' (expected: read, create_new, overwrite, delete)", other);
                            return ExitCode::FAILURE;
                        }
                    };
                    let url = format!("{}/api/v1/meshfs/iam/check", remote.trim_end_matches('/'));
                    match client
                        .post(&url)
                        .json(&serde_json::json!({
                            "volume": volume,
                            "path": path,
                            "principal_id": principal,
                            "op": access_op,
                        }))
                        .send()
                        .await
                    {
                        Ok(r) => {
                            println!("{}", r.text().await.unwrap_or_default());
                            return ExitCode::SUCCESS;
                        }
                        Err(e) => {
                            eprintln!("ACL check failed: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
        }

        Commands::Offline(off_cmd) => match off_cmd.action {
            OfflineSubcommand::Pin {
                volume,
                prefix,
                workspace,
                remote,
                node_label,
                auth_token,
            } => match meshfs::offline::pin_folder_offline(
                &workspace,
                &remote,
                &volume,
                &prefix,
                &node_label,
                auth_token.as_deref(),
            )
            .await
            {
                Ok(m) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "volume": m.volume,
                            "prefix": m.prefix,
                            "workspace": workspace.display().to_string(),
                            "pinned_files_count": m.base_files.len(),
                            "node_label": m.node_label,
                        }))
                        .unwrap()
                    );
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("offline pin error: {}", e);
                    return ExitCode::FAILURE;
                }
            },
            OfflineSubcommand::Status { workspace } => {
                match meshfs::offline::offline_workspace_status(&workspace) {
                    Ok(rep) => {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("offline status error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            OfflineSubcommand::Sync {
                workspace,
                remote,
                auth_token,
            } => match meshfs::offline::sync_offline_workspace(
                &workspace,
                remote.as_deref(),
                auth_token.as_deref(),
            )
            .await
            {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("offline sync error: {}", e);
                    return ExitCode::FAILURE;
                }
            },
        },
    }

    ExitCode::SUCCESS
}

fn build_cli_http_client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Ok(tok) = std::env::var("MESHFS_AUTH_TOKEN").or_else(|_| std::env::var("MESHFS_ADMIN_TOKEN")) {
        let tok = tok.trim();
        if !tok.is_empty() {
            if let Ok(hv) = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", tok)) {
                headers.insert(reqwest::header::AUTHORIZATION, hv);
            }
        }
    }
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap_or_else(|_| reqwest::Client::default())
}

async fn post_iam_mutation(
    client: &reqwest::Client,
    remote: &str,
    m: &meshfs::iam::IamMutation,
) -> ExitCode {
    let url = format!("{}/api/v1/meshfs/iam/mutate", remote.trim_end_matches('/'));
    match client.post(&url).json(m).send().await {
        Ok(r) if r.status().is_success() => {
            println!("{}", r.text().await.unwrap_or_default());
            ExitCode::SUCCESS
        }
        Ok(r) => {
            eprintln!("IAM mutation error: {}", r.text().await.unwrap_or_default());
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("IAM mutation failed: {}", e);
            ExitCode::FAILURE
        }
    }
}

/// Automatically detects existing Unix control socket if not explicitly specified.
fn resolve_socket(custom: Option<&Path>) -> Option<std::path::PathBuf> {
    #[cfg(not(unix))]
    {
        let _ = custom;
        return None;
    }
    #[cfg(unix)]
    {
        if let Some(p) = custom {
            return Some(p.to_path_buf());
        }
        for candidate in ["/run/shaper/meshfs.sock", "/var/lib/meshfs/meshfs.sock"] {
            let p = Path::new(candidate);
            if p.exists() {
                return Some(p.to_path_buf());
            }
        }
        None
    }
}

fn urlencoding(s: &str) -> String {
    let mut encoded = String::new();
    for byte in s.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                encoded.push_str(&format!("%{:02X}", byte));
            }
        }
    }
    encoded
}
