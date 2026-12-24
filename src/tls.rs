//! Built-in TLS 1.3 transport encryption for MeshFS (`rustls` + `AES-128-GCM` + SPKI/cert pinning).
//!
//! Designed for turnkey encrypted remote links (LAN, Wi-Fi, WAN) with zero external VPN or CA setup:
//! - TLS 1.3 only, prioritizing `TLS13_AES_128_GCM_SHA256` for hardware AES-NI speed (~0-3% GbE impact).
//! - ALPN pinned to `http/1.1` so `RemotePosixFs` parallel prefetch streams stay spread across cores.
//! - Self-signed ECDSA P-256 identity auto-generated under `<data_dir>/tls/` (key mode `0600`).
//! - Explicit certificate pinning (`--tls-pin sha256:<hex>`) with full cryptographic TLS 1.3
//!   handshake signature verification via `ring` (prevents public-cert replay).
//! - Optional SSH-style TOFU (`--tls-tofu`) that fails closed on fingerprint changes.
//! - 100% backward compatible with `v2.5.9` plain HTTP clusters (`--tls-mode off` default).

use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use ring::digest::{digest, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

/// Builds the `ring` crypto provider prioritizing `TLS13_AES_128_GCM_SHA256` for peak AES-NI throughput.
pub fn meshfs_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    let aes128 = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let aes256 = rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384;
    let chacha = rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
    provider.cipher_suites = vec![aes128, aes256, chacha];
    Arc::new(provider)
}

/// Computes canonical lowercase hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
pub fn cert_sha256_hex(cert_der: &[u8]) -> String {
    hex::encode(digest(&SHA256, cert_der).as_ref())
}

/// Normalizes a user-provided pin (`sha256:<hex>` or `<hex>`) into 64 lowercase hex chars.
pub fn normalize_pin(raw: &str) -> Result<String, io::Error> {
    let clean = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim())
        .replace(':', "")
        .to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TLS pin (expected sha256:<64 hex chars>)",
        ));
    }
    Ok(clean)
}

pub struct TlsServerIdentity {
    pub acceptor: TlsAcceptor,
    pub fingerprint_sha256: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Loads an existing PEM identity or generates a persistent self-signed ECDSA P-256 identity.
pub fn load_or_generate_identity(
    data_dir: &Path,
    mode: &str,
    cert_opt: Option<&Path>,
    key_opt: Option<&Path>,
) -> io::Result<TlsServerIdentity> {
    let (cert_path, key_path) = match mode {
        "self-signed" => {
            let tls_dir = data_dir.join("tls");
            fs::create_dir_all(&tls_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tls_dir, fs::Permissions::from_mode(0o700));
            }
            let cp = cert_opt
                .map(PathBuf::from)
                .unwrap_or_else(|| tls_dir.join("cert.pem"));
            let kp = key_opt
                .map(PathBuf::from)
                .unwrap_or_else(|| tls_dir.join("key.pem"));
            if !cp.exists() || !kp.exists() {
                let status = Command::new("openssl")
                    .args([
                        "req",
                        "-x509",
                        "-newkey",
                        "ec",
                        "-pkeyopt",
                        "ec_paramgen_curve:P-256",
                        "-nodes",
                        "-days",
                        "3650",
                        "-subj",
                        "/CN=meshfs-node",
                        "-keyout",
                    ])
                    .arg(&kp)
                    .arg("-out")
                    .arg(&cp)
                    .output()
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("openssl required for --tls-mode self-signed: {e}"),
                        )
                    })?;
                if !status.status.success() {
                    return Err(io::Error::other(format!(
                        "openssl cert generation failed: {}",
                        String::from_utf8_lossy(&status.stderr)
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&kp, fs::Permissions::from_mode(0o600));
                    let _ = fs::set_permissions(&cp, fs::Permissions::from_mode(0o644));
                }
            }
            (cp, kp)
        }
        "pem" => {
            let cp = cert_opt
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--tls-cert required for --tls-mode pem"))?
                .to_path_buf();
            let kp = key_opt
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--tls-key required for --tls-mode pem"))?
                .to_path_buf();
            (cp, kp)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported --tls-mode '{other}' (expected off, self-signed, or pem)"),
            ));
        }
    };

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_path)
        .map_err(|e| io::Error::other(format!("failed reading cert {}: {e}", cert_path.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::other(format!("invalid cert PEM {}: {e}", cert_path.display())))?;
    if certs.is_empty() {
        return Err(io::Error::other("TLS certificate file contains no certificates"));
    }
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .map_err(|e| io::Error::other(format!("failed reading key {}: {e}", key_path.display())))?;

    let fingerprint_sha256 = cert_sha256_hex(certs[0].as_ref());
    let mut cfg = ServerConfig::builder_with_provider(meshfs_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(io::Error::other)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(TlsServerIdentity {
        acceptor: TlsAcceptor::from(Arc::new(cfg)),
        fingerprint_sha256,
        cert_path,
        key_path,
    })
}

/// Async TLS 1.3 accept loop using `hyper_util` HTTP/1.1 keep-alive.
/// Spawns per-connection tasks *before* the TLS handshake with a 5s timeout to prevent slowloris stalls.
pub async fn serve_tls(
    listener: TcpListener,
    app: axum::Router,
    acceptor: TlsAcceptor,
) -> io::Result<()> {
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls_res =
                tokio::time::timeout(Duration::from_secs(5), acceptor.accept(stream)).await;
            let tls_stream = match tls_res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    warn!(peer = %peer_addr, "TLS 1.3 handshake failed: {}", e);
                    return;
                }
                Err(_) => {
                    warn!(peer = %peer_addr, "TLS 1.3 handshake timed out (5s)");
                    return;
                }
            };
            let io = TokioIo::new(tls_stream);
            let svc = TowerToHyperService::new(app);
            if let Err(e) = hyper_util::server::conn::auto::Builder::new(
                hyper_util::rt::TokioExecutor::new(),
            )
            .http1()
            .keep_alive(true)
            .serve_connection(io, svc)
            .await
            {
                let msg = e.to_string();
                if !msg.contains("connection closed") && !msg.contains("reset by peer") {
                    warn!(peer = %peer_addr, "TLS HTTP connection error: {}", msg);
                }
            }
        });
    }
}

fn known_hosts_path() -> PathBuf {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"));
    base.join(".config").join("meshfs").join("known_hosts")
}

fn load_known_hosts() -> BTreeMap<String, String> {
    let p = known_hosts_path();
    let mut map = BTreeMap::new();
    if let Ok(s) = fs::read_to_string(&p) {
        for line in s.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((host, pin)) = line.split_once(' ') {
                map.insert(host.trim().to_string(), pin.trim().to_string());
            }
        }
    }
    map
}

fn save_known_host(host_key: &str, pin_hex: &str) -> io::Result<()> {
    let p = known_hosts_path();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut map = load_known_hosts();
    map.insert(host_key.to_string(), pin_hex.to_string());
    let mut out = String::new();
    for (k, v) in map {
        out.push_str(&format!("{k} {v}\n"));
    }
    let mut f = fs::File::create(&p)?;
    f.write_all(out.as_bytes())?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_pin_hex: Option<String>,
    tofu_host_key: Option<String>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual_hex = cert_sha256_hex(end_entity.as_ref());
        if let Some(ref expected) = self.expected_pin_hex {
            if !crate::sentinel::constant_time_bytes_eq(actual_hex.as_bytes(), expected.as_bytes())
            {
                return Err(TlsError::General(format!(
                    "TLS pin mismatch: expected sha256:{expected}, got sha256:{actual_hex}"
                )));
            }
            return Ok(ServerCertVerified::assertion());
        }
        if let Some(ref host_key) = self.tofu_host_key {
            let map = load_known_hosts();
            if let Some(existing) = map.get(host_key) {
                let norm = normalize_pin(existing).unwrap_or_default();
                if !crate::sentinel::constant_time_bytes_eq(actual_hex.as_bytes(), norm.as_bytes())
                {
                    return Err(TlsError::General(format!(
                        "TLS TOFU mismatch for {host_key}: stored sha256:{norm}, got sha256:{actual_hex}"
                    )));
                }
            } else {
                save_known_host(host_key, &actual_hex)
                    .map_err(|e| TlsError::General(format!("failed saving TOFU pin: {e}")))?;
                info!(host = %host_key, pin = %format!("sha256:{actual_hex}"), "Recorded new TLS TOFU pin");
            }
            return Ok(ServerCertVerified::assertion());
        }
        Err(TlsError::General(
            "no TLS pin or TOFU mode configured".to_string(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is disabled for MeshFS pinned transport; TLS 1.3 required".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        // Mandatory cryptographic proof of private key possession (prevents public-cert replay).
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a `rustls::ClientConfig` pinned to a SHA-256 certificate fingerprint or SSH-style TOFU.
pub fn build_pinned_client_config(
    tls_pin: Option<&str>,
    tls_tofu: bool,
    remote_url: &str,
) -> io::Result<ClientConfig> {
    let expected_pin_hex = match tls_pin {
        Some(raw) if !raw.trim().is_empty() => Some(normalize_pin(raw)?),
        _ => None,
    };
    let tofu_host_key = if expected_pin_hex.is_none() && tls_tofu {
        let stripped = remote_url
            .trim()
            .strip_prefix("https://")
            .unwrap_or(remote_url.trim());
        let host_port = stripped.split('/').next().unwrap_or(stripped).to_string();
        Some(host_port)
    } else {
        None
    };
    if expected_pin_hex.is_none() && tofu_host_key.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "https:// requires --tls-pin sha256:<hex> or --tls-tofu",
        ));
    }
    let provider = meshfs_crypto_provider();
    let verifier = Arc::new(PinnedCertVerifier {
        expected_pin_hex,
        tofu_host_key,
        provider: Arc::clone(&provider),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_pin_accepts_prefixed_and_colons() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(normalize_pin(&format!("sha256:{hex}")).unwrap(), hex);
        assert_eq!(normalize_pin(&hex.to_ascii_uppercase()).unwrap(), hex);
        assert!(normalize_pin("sha256:short").is_err());
        assert!(normalize_pin("sha256:zzzz").is_err());
    }
}
