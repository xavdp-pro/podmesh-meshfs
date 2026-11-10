//! MeshFS — Pure Rust Sovereign Distributed Storage Engine and CLI
//! With high-speed Unix Domain Socket control, deep integrity inspection,
//! and 100% Proxmox VE Plugin compatibility.

use clap::Parser;
use meshfs::cli::{
    Cli, Commands, NbdSubcommand, QuotaSubcommand, SentinelSubcommand, VolumeSubcommand,
};
use meshfs::control::{query_control_socket, start_control_socket, ControlRequest};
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
        Commands::Daemon(d) => {
            info!(
                cluster = %d.cluster,
                data_dir = %d.data_dir.display(),
                socket = %d.socket.display(),
                port = d.port,
                concat!("Démarrage du démon MeshFS Pure Rust v", env!("CARGO_PKG_VERSION"))
            );

            let engine = match MeshFSEngine::new(&d.data_dir, &d.cluster, d.port).await {
                Ok(eng) => eng,
                Err(e) => {
                    error!("Erreur initialisation moteur: {}", e);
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
                error!(path = %d.socket.display(), "Impossible d'initialiser le socket Unix de contrôle: {}", e);
            } else {
                info!(socket = %d.socket.display(), "Socket de contrôle local IPC actif");
            }

            // Start native Podman/Docker Volume Plugin listener (`/run/docker/plugins/meshfs.sock`)
            if let Err(e) = start_docker_volume_plugin(engine.clone(), d.plugin_socket.clone()).await {
                error!(path = %d.plugin_socket.display(), "Impossible d'initialiser le plugin volume Podman/Docker: {}", e);
            } else {
                info!(socket = %d.plugin_socket.display(), "Plugin volume Podman/Docker (`--driver meshfs`) actif");
            }

            let app = create_router(engine);
            let addr = format!("0.0.0.0:{}", d.port);
            let listener = match tokio::net::TcpListener::bind(&addr).await {
                Ok(l) => l,
                Err(e) => {
                    error!("Impossible d'écouter sur {}: {}", addr, e);
                    return ExitCode::FAILURE;
                }
            };

            info!(address = %addr, "Écoute active sur HTTP (Compatible Proxmox VE Plugin sur /api/v1/meshfs/*)");

            if let Err(e) = axum::serve(listener, app).await {
                error!("Erreur serveur HTTP: {}", e);
                return ExitCode::FAILURE;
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
                        error!("Erreur socket Unix ({}): {}", sock.display(), e);
                    }
                }
            }

            // Fallback to HTTP
            let client = reqwest::Client::new();
            let url = format!("{}/api/v1/meshfs/status", p.remote.trim_end_matches('/'));
            match client.get(&url).send().await {
                Ok(resp) => {
                    if resp.status().is_success() {
                        println!("{{\"status\":\"pong\",\"remote\":\"{}\"}}", url);
                        return ExitCode::SUCCESS;
                    }
                    eprintln!("Erreur statut distant: {}", resp.status());
                    return ExitCode::FAILURE;
                }
                Err(e) => {
                    eprintln!("Erreur connexion HTTP: {}", e);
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
                        error!("Erreur socket Unix ({}): {}", sock.display(), e);
                    }
                }
            }

            // Fallback to HTTP
            let client = reqwest::Client::new();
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
                        eprintln!("Erreur lecture réponse: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Erreur inspection HTTP: {}", e);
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
                        error!("Erreur socket Unix ({}): {}", sock.display(), e);
                    }
                }
            }

            // Fallback to HTTP
            let client = reqwest::Client::new();
            let url = format!("{}/api/v1/meshfs/status", s.remote.trim_end_matches('/'));
            match client.get(&url).send().await {
                Ok(resp) => match resp.text().await {
                    Ok(body) => println!("{}", body),
                    Err(e) => {
                        eprintln!("Erreur lecture réponse: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Erreur connexion MeshFS ({}): {}", url, e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Join(j) => {
            let client = reqwest::Client::new();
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
                        eprintln!("Erreur lecture réponse: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Erreur communication join ({}): {}", url, e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Snapshot(sn) => {
            let client = reqwest::Client::new();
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
                        eprintln!("Erreur lecture réponse: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Erreur création snapshot ({}): {}", url, e);
                    return ExitCode::FAILURE;
                }
            }
        }

        Commands::Volume(v) => match v.action {
            VolumeSubcommand::List { remote } => {
                let client = reqwest::Client::new();
                let url = format!("{}/api/v1/meshfs/volumes", remote.trim_end_matches('/'));
                match client.get(&url).send().await {
                    Ok(resp) => match resp.text().await {
                        Ok(body) => println!("{}", body),
                        Err(e) => {
                            eprintln!("Erreur lecture: {}", e);
                            return ExitCode::FAILURE;
                        }
                    },
                    Err(e) => {
                        eprintln!("Erreur volumes ({}): {}", url, e);
                        return ExitCode::FAILURE;
                    }
                }
            }
            VolumeSubcommand::Create { name, remote } => {
                let client = reqwest::Client::new();
                let url = format!("{}/api/v1/meshfs/volumes", remote.trim_end_matches('/'));
                let payload = serde_json::json!({ "name": name });
                match client.post(&url).json(&payload).send().await {
                    Ok(resp) => match resp.text().await {
                        Ok(body) => println!("{}", body),
                        Err(e) => {
                            eprintln!("Erreur: {}", e);
                            return ExitCode::FAILURE;
                        }
                    },
                    Err(e) => {
                        eprintln!("Erreur création volume: {}", e);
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
            let client = reqwest::Client::new();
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
            let client = reqwest::Client::new();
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
                if let Err(e) = fs::File::open(&tmp)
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
                        error!("Erreur socket Unix ({}): {}", sock.display(), e);
                    }
                }
            }
            let client = reqwest::Client::new();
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
                        eprintln!("Erreur lecture réponse GC: {}", e);
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Erreur appel GC HTTP: {}", e);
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
                            eprintln!("Erreur socket Unix: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    eprintln!("Socket Unix introuvable (/var/lib/meshfs/meshfs.sock)");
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
                            eprintln!("Erreur socket Unix: {}", e);
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    eprintln!("Socket Unix introuvable (/var/lib/meshfs/meshfs.sock)");
                    return ExitCode::FAILURE;
                }
            }
        },

        Commands::Sentinel(s) => {
            let client = reqwest::Client::new();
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
    }

    ExitCode::SUCCESS
}

/// Automatically detects existing Unix control socket if not explicitly specified.
fn resolve_socket(custom: Option<&Path>) -> Option<std::path::PathBuf> {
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
