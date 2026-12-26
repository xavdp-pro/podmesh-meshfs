//! MeshFS Sentinel — Kerckhoffs-Compliant Anti-Ransomware & "Fork-on-Alert" Engine
//!
//! Implements the Council of 4 ("Huge" Tier) storage defense architecture:
//! 1. Exact 256-bin Shannon entropy and 64 KiB windowed header inspection (anti-header-sniping).
//! 2. Format Magic & Structural Header Verification (`PK\x03\x04`, `%PDF-`, `SQLite format 3\0`,
//!    `\x7fELF`, PNG/JPEG/MP4/ZSTD, UTF-8 text/code) to eliminate false positives on legitimate
//!    compressed office, media, and archive assets even when $H(X) > 7.95$.
//! 3. Delta-Entropy and Format Invariant correlation when existing inodes are mutated.
//! 4. Dynamic Keyed Canary Registry using `blake3::keyed_hash` with a Space/Node secret seed
//!    to generate and verify realistic business files (`bilan_comptable_2025.xlsx`,
//!    `contrat_cadre_signe.pdf`, `export_tresorerie_q4.csv`) immune to static name filtering.
//! 5. Rolling 24h CoW mutation budget & VFS velocity storm tracker (mass overwrites, zero-byte
//!    truncations, `.locked` extension rename storms).
//! 6. Storage-Native "Fork-on-Alert" (`SentinelVerdict::QuarantineFork`): never discards client
//!    writes to `/dev/null`; freezes a canonical WORM snapshot (`snap_worm_pre_alert_<epoch>`)
//!    and routes suspicious writes into an isolated, quota-capped `<volume>__quarantine` CoW
//!    volume with bounded tarpit delay (`<= 1500 ms`).

#![forbid(unsafe_code)]

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    RwLock,
};

static WORM_SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a globally unique, monotonic pre-alert WORM snapshot identifier
/// `snap_worm_pre_alert_<epoch_ms>_<seq>` using millisecond epoch and an atomic sequence
/// counter so concurrent alerts within the same millisecond or second never collide.
pub fn next_worm_snapshot_name() -> String {
    let epoch_ms = Utc::now().timestamp_millis().max(0);
    let seq = WORM_SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("snap_worm_pre_alert_{}_{}", epoch_ms, seq)
}

/// Server-side volume classification governing Sentinel inspection behavior.
/// Configured exclusively on the server (`SentinelEngine::set_volume_class`); never switchable
/// by any client-supplied HTTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VolumeClass {
    #[default]
    General,
    BlockImage,
}

/// Maximum allowed clock skew (in seconds) for `X-MeshFS-Context-Ts` on HMAC-signed principal headers.
pub const CONTEXT_HMAC_MAX_SKEW_SECS: i64 = 300;

/// Derives a 32-byte `blake3::keyed_hash` key from the shared internal gateway secret.
pub fn derive_internal_hmac_key(secret: &str) -> [u8; 32] {
    blake3::derive_key(
        "podmesh-meshfs-v2.5.2-internal-principal-context-hmac",
        secret.trim().as_bytes(),
    )
}

/// Canonical string serialization of `PrincipalContext` + `timestamp_secs` for HMAC signing.
pub fn canonical_principal_context_payload(
    ctx: &PrincipalContext,
    timestamp_secs: i64,
) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}",
        ctx.principal_id,
        ctx.device_id,
        ctx.session_id,
        ctx.source_ip,
        ctx.copy_source_inode.as_deref().unwrap_or(""),
        timestamp_secs
    )
}

/// Signs `PrincipalContext` + `timestamp_secs` using `blake3::keyed_hash`.
/// Fails closed if `secret` is empty.
pub fn sign_principal_context_hmac(
    ctx: &PrincipalContext,
    timestamp_secs: i64,
    secret: &str,
) -> Result<String, String> {
    if secret.trim().is_empty() {
        return Err(
            "fail-closed: MESHFS_INTERNAL_HMAC_KEY is empty; cannot sign PrincipalContext"
                .to_string(),
        );
    }
    let key = derive_internal_hmac_key(secret);
    let payload = canonical_principal_context_payload(ctx, timestamp_secs);
    Ok(blake3::keyed_hash(&key, payload.as_bytes())
        .to_hex()
        .to_string())
}

/// Constant-time byte slice equality check (avoids timing side-channels on MACs and approval tokens).
pub fn constant_time_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    let ha = blake3::hash(a);
    let hb = blake3::hash(b);
    diff == 0 && ha == hb
}

/// Verifies `X-MeshFS-Context-Hmac` in constant time (`blake3::Hash::eq` + `constant_time_bytes_eq`)
/// and enforces the `±CONTEXT_HMAC_MAX_SKEW_SECS` replay window. Fails closed if `secret` is empty.
pub fn verify_principal_context_hmac(
    ctx: &PrincipalContext,
    timestamp_secs: i64,
    signature_hex: &str,
    secret: &str,
    now_secs: i64,
) -> bool {
    if secret.trim().is_empty() {
        return false;
    }
    if (now_secs - timestamp_secs).abs() > CONTEXT_HMAC_MAX_SKEW_SECS {
        return false;
    }
    let key = derive_internal_hmac_key(secret);
    let payload = canonical_principal_context_payload(ctx, timestamp_secs);
    let expected_hash = blake3::keyed_hash(&key, payload.as_bytes());
    let Ok(provided_hash) = blake3::Hash::from_hex(signature_hex.trim().as_bytes()) else {
        return false;
    };
    expected_hash == provided_hash
}

/// Authenticated caller / session attribution context propagated from FUSE, REST, or S3 Gateway.
/// Enables per-`(volume, principal_id)` velocity tracking and `QuarantineFork` isolation so one
/// compromised S3 access key or workstation does not tarpit unrelated principals sharing the gateway,
/// and tracks `copy_source_inode` lineage for atomic saves (`temp -> rename` or S3 `CopyObject`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalContext {
    pub principal_id: String,
    pub device_id: String,
    pub session_id: String,
    pub source_ip: String,
    pub copy_source_inode: Option<String>,
}

impl Default for PrincipalContext {
    fn default() -> Self {
        Self::local_fuse()
    }
}

impl PrincipalContext {
    /// Default principal attribution for local single-writer FUSE / CLI operations.
    pub fn local_fuse() -> Self {
        Self {
            principal_id: "local-fuse".to_string(),
            device_id: "local-host".to_string(),
            session_id: "fuse-session".to_string(),
            source_ip: "127.0.0.1".to_string(),
            copy_source_inode: None,
        }
    }

    pub fn is_default_local(&self) -> bool {
        self.principal_id.is_empty()
            || self.principal_id == "local-fuse"
            || self.principal_id == "default"
    }
}

/// Per-`(volume, principal_id)` velocity and quarantine isolation state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrincipalSentinelState {
    pub principal_id: String,
    pub device_id: String,
    pub source_ip: String,
    pub quarantine_active: bool,
    pub quarantine_reason: Option<String>,
    pub quarantine_triggered_at: Option<String>,
    pub last_trigger: Option<SentinelTrigger>,
    pub quarantined_writes_count: u64,
    #[serde(skip)]
    pub suspicious_overwrites: VecDeque<(u64, String)>,
}

/// Size of the structural header inspection window (64 KiB) used to detect
/// partial/intermittent encryption (LockBit / BlackCat header-sniping).
pub const HEADER_WINDOW_BYTES: usize = 64 * 1024;

/// Default rolling 24-hour Copy-on-Write mutation budget per volume (5 GiB).
pub const DEFAULT_MUTATION_BUDGET_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Default physical quota cap for a `<volume>__quarantine` branch (5 GiB).
pub const DEFAULT_MAX_QUARANTINE_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Hard ceiling on asynchronous tarpit delay (1500 ms) per Council STOP 3.
pub const MAX_TARPIT_DELAY_MS: u64 = 1500;

/// Default tarpit delay applied to quarantined writes (120 ms).
pub const DEFAULT_TARPIT_DELAY_MS: u64 = 120;

/// Sliding window in seconds for velocity storm detection (30 seconds).
pub const STORM_WINDOW_SECS: u64 = 30;

/// Number of distinct existing files overwritten with suspicious delta-entropy
/// within `STORM_WINDOW_SECS` that triggers a velocity quarantine fork.
pub const MASS_OVERWRITE_THRESHOLD: usize = 10;

/// Number of zero-byte truncations within `STORM_WINDOW_SECS` that triggers quarantine.
pub const MASS_ZERO_TRUNCATE_THRESHOLD: usize = 8;

/// Structural file format classification derived from magic headers and payload inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileFormatClass {
    ZipOoxml,
    Pdf,
    Sqlite,
    Elf,
    MediaCompressed,
    PlainTextOrCode,
    HighEntropyOpaque,
    Unknown,
}

impl FileFormatClass {
    /// Returns true if the format carries a verified structural magic header
    /// that naturally exhibits high compressed entropy ($H(X) \in [7.5, 8.0]$).
    pub fn is_verified_structured_or_compressed(self) -> bool {
        matches!(
            self,
            FileFormatClass::ZipOoxml
                | FileFormatClass::Pdf
                | FileFormatClass::Sqlite
                | FileFormatClass::Elf
                | FileFormatClass::MediaCompressed
        )
    }
}

/// Computes exact 256-bin byte histogram Shannon entropy in bits per byte `[0.0, 8.0]`.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy.clamp(0.0, 8.0)
}

/// Measures the first `64 KiB` header entropy separately from sampled `64 KiB` windows
/// across the remainder of the chunk (up to `4 MiB`) to detect intermittent encryption
/// and header-sniping (e.g., LockBit / BlackCat encrypting only the first 64 KiB).
///
/// Returns `(header_entropy, max_window_entropy)`.
pub fn header_and_window_entropy(data: &[u8]) -> (f64, f64) {
    if data.is_empty() {
        return (0.0, 0.0);
    }
    let head_len = data.len().min(HEADER_WINDOW_BYTES);
    let header_entropy = shannon_entropy(&data[..head_len]);
    if data.len() <= HEADER_WINDOW_BYTES {
        return (header_entropy, header_entropy);
    }

    let body = &data[HEADER_WINDOW_BYTES..];
    let num_windows = (body.len() / HEADER_WINDOW_BYTES).max(1);
    let sample_count = num_windows.min(8);
    let stride = (body.len() / sample_count).max(HEADER_WINDOW_BYTES);

    let mut max_window_entropy = 0.0_f64;
    let mut offset = 0usize;
    while offset < body.len() {
        let end = (offset + HEADER_WINDOW_BYTES).min(body.len());
        let win_h = shannon_entropy(&body[offset..end]);
        if win_h > max_window_entropy {
            max_window_entropy = win_h;
        }
        offset = offset.saturating_add(stride);
    }

    (header_entropy, max_window_entropy.max(header_entropy))
}

/// Classifies a file's structural format from its leading header bytes and path.
pub fn classify_format(path: &str, head: &[u8]) -> FileFormatClass {
    if head.is_empty() {
        return FileFormatClass::Unknown;
    }

    // 1. PKZIP / OOXML (.docx, .xlsx, .pptx, .zip, .jar, .odt)
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        return FileFormatClass::ZipOoxml;
    }

    // 2. PDF document (%PDF-)
    if head.starts_with(b"%PDF-") {
        return FileFormatClass::Pdf;
    }

    // 3. SQLite 3 database header
    if head.starts_with(b"SQLite format 3\0") {
        return FileFormatClass::Sqlite;
    }

    // 4. ELF binary / shared library
    if head.starts_with(b"\x7fELF") {
        return FileFormatClass::Elf;
    }

    // 5. Media & standard compressed streams (PNG, JPEG, GIF, RIFF/WebP, ISO BMFF MP4/HEIC, ZSTD, GZ, XZ, BZ2, 7z, Parquet)
    let is_iso_bmff = head.len() >= 8 && &head[4..8] == b"ftyp";
    let is_riff_media = head.len() >= 12
        && head.starts_with(b"RIFF")
        && (&head[8..12] == b"WEBP" || &head[8..12] == b"AVI " || &head[8..12] == b"WAVE");
    if head.starts_with(b"\x89PNG\r\n\x1a\n")
        || head.starts_with(b"\xff\xd8\xff")
        || head.starts_with(b"GIF87a")
        || head.starts_with(b"GIF89a")
        || is_iso_bmff
        || is_riff_media
        || head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) // Zstandard (.zst)
        || head.starts_with(&[0x1F, 0x8B, 0x08]) // Gzip (.gz)
        || head.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) // XZ (.xz)
        || head.starts_with(b"BZh") // Bzip2 (.bz2)
        || head.starts_with(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C]) // 7-Zip (.7z)
        || head.starts_with(b"PAR1") // Apache Parquet
    {
        return FileFormatClass::MediaCompressed;
    }

    // 6. PlainTextOrCode check: valid UTF-8 or high printable ASCII without null bytes and moderate entropy
    let sample_len = head.len().min(4096);
    let sample = &head[..sample_len];
    let has_null = sample.contains(&0);
    if !has_null {
        let printable_count = sample
            .iter()
            .filter(|&&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
            .count();
        let printable_ratio = (printable_count as f64) / (sample_len as f64);
        let utf8_ok = match std::str::from_utf8(sample) {
            Ok(_) => true,
            Err(e) => e.valid_up_to() >= sample_len.saturating_sub(4) && sample_len > 8,
        };
        let head_h = shannon_entropy(head);
        if (utf8_ok || printable_ratio >= 0.90) && head_h < 6.85 {
            return FileFormatClass::PlainTextOrCode;
        }
    }

    // 7. High-entropy opaque payload (unrecognized magic header + high byte randomness)
    let (h_head, h_win) = header_and_window_entropy(head);
    let overall_h = shannon_entropy(head);
    let _ = path;
    if overall_h >= 7.50 || h_head >= 7.50 || h_win >= 7.60 {
        return FileFormatClass::HighEntropyOpaque;
    }

    FileFormatClass::Unknown
}

/// Infers the expected structural format class from the file path extension, if known.
pub fn expected_format_from_extension(path: &str) -> Option<FileFormatClass> {
    let lower = path.trim().to_ascii_lowercase();
    let ext = lower.rsplit('.').next()?;
    if ext == lower {
        return None;
    }
    match ext {
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar" | "apk" => {
            Some(FileFormatClass::ZipOoxml)
        }
        "pdf" => Some(FileFormatClass::Pdf),
        "sqlite" | "sqlite3" | "db" => Some(FileFormatClass::Sqlite),
        "elf" | "so" => Some(FileFormatClass::Elf),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "mp4" | "mov" | "heic" | "zst" | "gz"
        | "tgz" | "xz" | "bz2" | "7z" | "parquet" => Some(FileFormatClass::MediaCompressed),
        "txt" | "md" | "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "json" | "yaml" | "yml"
        | "toml" | "csv" | "sql" | "xml" | "html" | "css" | "sh" | "c" | "cpp" | "h" | "go" => {
            Some(FileFormatClass::PlainTextOrCode)
        }
        _ => None,
    }
}

/// Checks if a file path bears a known ransomware append extension.
pub fn has_ransomware_extension(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    const RANSOM_EXTS: &[&str] = &[
        ".locked",
        ".encrypted",
        ".crypt",
        ".crypto",
        ".lockbit",
        ".blackcat",
        ".alphv",
        ".ryuk",
        ".conti",
        ".akira",
        ".crypted",
        ".ransom",
        ".wnry",
        ".wcry",
    ];
    RANSOM_EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// Stored structural and entropy profile of a known canonical file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileProfile {
    pub path: String,
    pub size: u64,
    pub format: FileFormatClass,
    pub entropy: f64,
    pub header_entropy: f64,
    pub window_entropy: f64,
}

impl FileProfile {
    pub fn from_bytes(path: &str, data: &[u8]) -> Self {
        let head_end = data.len().min(HEADER_WINDOW_BYTES);
        let format = classify_format(path, &data[..head_end]);
        let entropy = shannon_entropy(data);
        let (header_entropy, window_entropy) = header_and_window_entropy(data);
        Self {
            path: path.to_string(),
            size: data.len() as u64,
            format,
            entropy,
            header_entropy,
            window_entropy,
        }
    }
}

/// Specific trigger reason recorded by the Sentinel analyzer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SentinelTrigger {
    None,
    CanaryTripped,
    FormatInvariantViolation,
    HeaderSnipingDetected,
    SuspiciousDeltaEntropy,
    ExtensionMagicMismatch,
    RansomwareExtension,
    MassOverwriteVelocity,
    MassZeroTruncation,
    MutationBudgetExceeded,
}

/// Output of `evaluate_mutation` comparing previous file state with incoming bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationSignal {
    pub suspicious: bool,
    pub immediate_quarantine: bool,
    pub severity_score: u32,
    pub previous_format: Option<FileFormatClass>,
    pub new_format: FileFormatClass,
    pub previous_entropy: Option<f64>,
    pub new_entropy: f64,
    pub header_entropy: f64,
    pub window_entropy: f64,
    pub delta_entropy: f64,
    pub trigger: SentinelTrigger,
    pub reason: String,
}

/// Evaluates a file write mutation using Delta-Entropy and Format Invariant verification.
///
/// Key properties mandated by the Council of 4:
/// - Legitimate `.docx`, `.xlsx`, `.pdf`, `.mp4`, `.zst`, `.sqlite`, and `.elf` files with
///   intact magic headers are **never** flagged as ransomware even when $H(X) > 7.95$.
/// - Overwriting an existing structured/plaintext file such that its magic header is destroyed
///   and replaced by high-entropy opaque ciphertext (full or 64 KiB header-sniped) triggers
///   an immediate high-severity signal.
pub fn evaluate_mutation(
    path: &str,
    previous: Option<&FileProfile>,
    new_bytes: &[u8],
) -> MutationSignal {
    let head_end = new_bytes.len().min(HEADER_WINDOW_BYTES);
    let new_format = classify_format(path, &new_bytes[..head_end]);
    let new_entropy = shannon_entropy(new_bytes);
    let (header_entropy, window_entropy) = header_and_window_entropy(new_bytes);
    let previous_format = previous.map(|p| p.format);
    let previous_entropy = previous.map(|p| p.entropy);
    let delta_entropy = previous.map(|p| new_entropy - p.entropy).unwrap_or(0.0);

    // 1. Check explicit ransomware extension (.locked, .lockbit, etc.)
    if has_ransomware_extension(path) {
        return MutationSignal {
            suspicious: true,
            immediate_quarantine: true,
            severity_score: 100,
            previous_format,
            new_format,
            previous_entropy,
            new_entropy,
            header_entropy,
            window_entropy,
            delta_entropy,
            trigger: SentinelTrigger::RansomwareExtension,
            reason: format!("ransomware extension detected on '{}'", path),
        };
    }

    // 2. Legitimate compressed/structured format whitelist:
    // If the incoming payload has an intact, verified structural magic header (ZIP/OOXML, PDF,
    // SQLite, ELF, PNG/JPEG/MP4/ZSTD), it is exempt from high-entropy false positives.
    if new_format.is_verified_structured_or_compressed() {
        return MutationSignal {
            suspicious: false,
            immediate_quarantine: false,
            severity_score: 0,
            previous_format,
            new_format,
            previous_entropy,
            new_entropy,
            header_entropy,
            window_entropy,
            delta_entropy,
            trigger: SentinelTrigger::None,
            reason: "verified structural format header intact".to_string(),
        };
    }

    // 3. Evaluate overwrite of an existing file (Delta-Entropy & Format Invariant)
    if let Some(prev) = previous {
        let prev_was_structured_or_text = prev.format.is_verified_structured_or_compressed()
            || prev.format == FileFormatClass::PlainTextOrCode;

        // 3a. Format invariant broken: previously valid structured/text file replaced with opaque high-entropy bytes
        if prev_was_structured_or_text
            && (new_format == FileFormatClass::HighEntropyOpaque
                || header_entropy >= 7.50
                || window_entropy >= 7.60)
        {
            return MutationSignal {
                suspicious: true,
                immediate_quarantine: true,
                severity_score: 95,
                previous_format,
                new_format,
                previous_entropy,
                new_entropy,
                header_entropy,
                window_entropy,
                delta_entropy,
                trigger: SentinelTrigger::FormatInvariantViolation,
                reason: format!(
                    "format invariant broken on '{}': {:?} (H={:.2}) overwritten with {:?} (H={:.2}, H_head={:.2})",
                    path, prev.format, prev.entropy, new_format, new_entropy, header_entropy
                ),
            };
        }

        // 3b. Header-sniping detection (first 64 KiB encrypted while body left low-entropy)
        if new_bytes.len() > HEADER_WINDOW_BYTES
            && header_entropy >= 7.50
            && prev.header_entropy < 6.85
            && (header_entropy - new_entropy) >= 0.75
        {
            return MutationSignal {
                suspicious: true,
                immediate_quarantine: true,
                severity_score: 92,
                previous_format,
                new_format,
                previous_entropy,
                new_entropy,
                header_entropy,
                window_entropy,
                delta_entropy,
                trigger: SentinelTrigger::HeaderSnipingDetected,
                reason: format!(
                    "64 KiB header-sniping detected on '{}': H_head={:.2} vs H_total={:.2}",
                    path, header_entropy, new_entropy
                ),
            };
        }

        // 3c. High delta-entropy jump on existing file
        if delta_entropy >= 1.50
            && (new_entropy >= 7.40 || header_entropy >= 7.50 || window_entropy >= 7.50)
        {
            return MutationSignal {
                suspicious: true,
                immediate_quarantine: true,
                severity_score: 88,
                previous_format,
                new_format,
                previous_entropy,
                new_entropy,
                header_entropy,
                window_entropy,
                delta_entropy,
                trigger: SentinelTrigger::SuspiciousDeltaEntropy,
                reason: format!(
                    "suspicious delta-entropy jump on '{}': +{:.2} bits/byte (H={:.2})",
                    path, delta_entropy, new_entropy
                ),
            };
        }
    }

    // 4. Extension vs Magic mismatch for known structured/text extensions written as opaque ciphertext
    if let Some(expected) = expected_format_from_extension(path) {
        if (expected.is_verified_structured_or_compressed()
            || expected == FileFormatClass::PlainTextOrCode)
            && new_bytes.len() >= 64
            && new_format == FileFormatClass::HighEntropyOpaque
        {
            return MutationSignal {
                suspicious: true,
                immediate_quarantine: true,
                severity_score: 85,
                previous_format,
                new_format,
                previous_entropy,
                new_entropy,
                header_entropy,
                window_entropy,
                delta_entropy,
                trigger: SentinelTrigger::ExtensionMagicMismatch,
                reason: format!(
                    "file '{}' claims {:?} by extension but contains high-entropy opaque data (H={:.2})",
                    path, expected, new_entropy
                ),
            };
        }
    }

    MutationSignal {
        suspicious: false,
        immediate_quarantine: false,
        severity_score: 0,
        previous_format,
        new_format,
        previous_entropy,
        new_entropy,
        header_entropy,
        window_entropy,
        delta_entropy,
        trigger: SentinelTrigger::None,
        reason: "clean write".to_string(),
    }
}

/// Verdict returned by Sentinel before committing a storage mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SentinelVerdict {
    /// Normal write path to the canonical volume.
    Allow,
    /// Redirect write to the isolated CoW quarantine volume `<volume>__quarantine`
    /// after freezing a pre-alert WORM snapshot and applying a bounded tarpit delay.
    QuarantineFork {
        branch_volume: String,
        reason: String,
        tarpit_delay_ms: u64,
    },
}

/// Metadata operation types monitored at the VFS / LiveFs boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataOp {
    ZeroTruncate,
    Unlink,
    Rename { to: String },
}

/// Per-volume rolling mutation state and quarantine status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeSentinelState {
    pub volume: String,
    #[serde(default)]
    pub volume_class: VolumeClass,
    pub quarantine_active: bool,
    pub quarantine_branch: String,
    pub quarantine_reason: Option<String>,
    pub quarantine_triggered_at: Option<String>,
    pub frozen_snapshot_name: Option<String>,
    pub max_daily_mutation_bytes: u64,
    pub max_quarantine_bytes: u64,
    pub tarpit_delay_ms: u64,
    pub rolling_24h_bytes: u64,
    pub alerts_count: u64,
    pub quarantined_writes_count: u64,
    pub last_trigger: SentinelTrigger,
    pub seeded_canaries: Vec<String>,
    pub principals: HashMap<String, PrincipalSentinelState>,
    #[serde(skip)]
    pub canary_set: HashSet<String>,
    #[serde(skip)]
    pub file_profiles: HashMap<String, FileProfile>,
    #[serde(skip)]
    pub mutation_ledger: VecDeque<(u64, u64)>,
    #[serde(skip)]
    pub suspicious_overwrites: VecDeque<(u64, String)>,
    #[serde(skip)]
    pub zero_truncations: VecDeque<(u64, String)>,
}

impl VolumeSentinelState {
    pub fn new(
        volume: &str,
        max_daily_mutation_bytes: u64,
        max_quarantine_bytes: u64,
        tarpit_delay_ms: u64,
    ) -> Self {
        Self {
            volume: volume.to_string(),
            volume_class: VolumeClass::General,
            quarantine_active: false,
            quarantine_branch: format!("{}__quarantine", volume),
            quarantine_reason: None,
            quarantine_triggered_at: None,
            frozen_snapshot_name: None,
            max_daily_mutation_bytes,
            max_quarantine_bytes,
            tarpit_delay_ms: tarpit_delay_ms.min(MAX_TARPIT_DELAY_MS),
            rolling_24h_bytes: 0,
            alerts_count: 0,
            quarantined_writes_count: 0,
            last_trigger: SentinelTrigger::None,
            seeded_canaries: Vec::new(),
            principals: HashMap::new(),
            canary_set: HashSet::new(),
            file_profiles: HashMap::new(),
            mutation_ledger: VecDeque::new(),
            suspicious_overwrites: VecDeque::new(),
            zero_truncations: VecDeque::new(),
        }
    }

    fn prune_windows(&mut self, now_secs: u64) {
        let day_cutoff = now_secs.saturating_sub(86_400);
        while let Some(&(ts, _)) = self.mutation_ledger.front() {
            if ts < day_cutoff {
                self.mutation_ledger.pop_front();
            } else {
                break;
            }
        }
        self.rolling_24h_bytes = self.mutation_ledger.iter().map(|&(_, b)| b).sum();

        let storm_cutoff = now_secs.saturating_sub(STORM_WINDOW_SECS);
        while let Some(&(ts, _)) = self.suspicious_overwrites.front() {
            if ts < storm_cutoff {
                self.suspicious_overwrites.pop_front();
            } else {
                break;
            }
        }
        while let Some(&(ts, _)) = self.zero_truncations.front() {
            if ts < storm_cutoff {
                self.zero_truncations.pop_front();
            } else {
                break;
            }
        }
        for p in self.principals.values_mut() {
            while let Some(&(ts, _)) = p.suspicious_overwrites.front() {
                if ts < storm_cutoff {
                    p.suspicious_overwrites.pop_front();
                } else {
                    break;
                }
            }
        }
    }

    fn activate_quarantine_for_principal(
        &mut self,
        principal: &PrincipalContext,
        trigger: SentinelTrigger,
        reason: String,
    ) -> SentinelVerdict {
        let now_rfc = Utc::now().to_rfc3339();
        if !self.quarantine_active {
            self.quarantine_active = true;
            self.quarantine_reason = Some(reason.clone());
            self.quarantine_triggered_at = Some(now_rfc.clone());
            self.alerts_count += 1;
            self.last_trigger = trigger.clone();
        }
        self.quarantined_writes_count += 1;

        let p_entry = self
            .principals
            .entry(principal.principal_id.clone())
            .or_insert_with(|| PrincipalSentinelState {
                principal_id: principal.principal_id.clone(),
                device_id: principal.device_id.clone(),
                source_ip: principal.source_ip.clone(),
                ..Default::default()
            });
        if !p_entry.quarantine_active {
            p_entry.quarantine_active = true;
            p_entry.quarantine_reason = Some(reason.clone());
            p_entry.quarantine_triggered_at = Some(now_rfc);
            p_entry.last_trigger = Some(trigger);
        }
        p_entry.quarantined_writes_count += 1;

        let reason_out = p_entry
            .quarantine_reason
            .clone()
            .or_else(|| self.quarantine_reason.clone())
            .unwrap_or_else(|| reason.clone());
        SentinelVerdict::QuarantineFork {
            branch_volume: self.quarantine_branch.clone(),
            reason: reason_out,
            tarpit_delay_ms: self.tarpit_delay_ms.min(MAX_TARPIT_DELAY_MS),
        }
    }

    fn activate_quarantine(&mut self, trigger: SentinelTrigger, reason: String) -> SentinelVerdict {
        let default_p = PrincipalContext::local_fuse();
        self.activate_quarantine_for_principal(&default_p, trigger, reason)
    }
}

/// Aggregate multi-volume state inside `SentinelEngine`.
#[derive(Debug, Default)]
pub struct SentinelState {
    pub volumes: HashMap<String, VolumeSentinelState>,
}

/// Thread-safe Kerckhoffs-Compliant Anti-Ransomware & "Fork-on-Alert" Sentinel Engine.
#[derive(Debug)]
pub struct SentinelEngine {
    canary_key: [u8; 32],
    default_mutation_budget_bytes: u64,
    default_max_quarantine_bytes: u64,
    default_tarpit_delay_ms: u64,
    approval_token: RwLock<Option<String>>,
    state: RwLock<SentinelState>,
}

impl Default for SentinelEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SentinelEngine {
    /// Initializes a new `SentinelEngine` reading optional configuration from environment:
    /// - `MESHFS_CANARY_SEED`: secret seed for `blake3::keyed_hash` canary generation
    /// - `MESHFS_MUTATION_BUDGET_BYTES`: rolling 24h CoW mutation budget per volume
    /// - `MESHFS_QUARANTINE_MAX_BYTES`: physical quota ceiling for `<volume>__quarantine`
    /// - `MESHFS_TARPIT_DELAY_MS`: bounded tarpit delay (`<= 1500` ms)
    pub fn new() -> Self {
        let seed = std::env::var("MESHFS_CANARY_SEED")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "meshfs-sovereign-default-vault-seed-2026".to_string());
        Self::with_seed(&seed)
    }

    /// Initializes a `SentinelEngine` with an explicit Space/Vault seed.
    pub fn with_seed(seed: &str) -> Self {
        let canary_key =
            blake3::derive_key("podmesh-meshfs-v2.5-kerckhoffs-canary-key", seed.as_bytes());
        let default_mutation_budget_bytes = std::env::var("MESHFS_MUTATION_BUDGET_BYTES")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MUTATION_BUDGET_BYTES);
        let default_max_quarantine_bytes = std::env::var("MESHFS_QUARANTINE_MAX_BYTES")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MAX_QUARANTINE_BYTES);
        let default_tarpit_delay_ms = std::env::var("MESHFS_TARPIT_DELAY_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|v| v.min(MAX_TARPIT_DELAY_MS))
            .unwrap_or(DEFAULT_TARPIT_DELAY_MS);
        let approval_token = std::env::var("MESHFS_QUARANTINE_APPROVAL_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Self {
            canary_key,
            default_mutation_budget_bytes,
            default_max_quarantine_bytes,
            default_tarpit_delay_ms,
            approval_token: RwLock::new(approval_token),
            state: RwLock::new(SentinelState::default()),
        }
    }

    /// Configures the server-side dual-authorization approval token required to merge a quarantine branch.
    pub fn set_approval_token(&self, token: &str) {
        let trimmed = token.trim();
        let mut guard = self.approval_token.write().unwrap_or_else(|e| e.into_inner());
        if trimmed.is_empty() {
            *guard = None;
        } else {
            *guard = Some(trimmed.to_string());
        }
    }

    /// Constant-time, fail-closed verification of `approval_token` against the configured server token
    /// (or `MESHFS_QUARANTINE_APPROVAL_TOKEN` environment variable).
    /// Fails closed (`false`) if no server approval token is configured or if `provided` does not match.
    pub fn verify_approval_token(&self, provided: Option<&str>) -> bool {
        let provided_str = match provided.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(p) => p,
            None => return false,
        };
        let expected_opt = {
            let guard = self.approval_token.read().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        }
        .or_else(|| {
            std::env::var("MESHFS_QUARANTINE_APPROVAL_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
        let expected = match expected_opt {
            Some(e) if !e.is_empty() => e,
            _ => return false,
        };
        constant_time_bytes_eq(expected.as_bytes(), provided_str.as_bytes())
    }

    /// Sets the server-side `VolumeClass` (`General` vs `BlockImage`) for `volume`.
    /// Never switchable by client HTTP headers.
    pub fn set_volume_class(&self, volume: &str, class: VolumeClass) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        vol_state.volume_class = class;
    }

    /// Returns the server-side `VolumeClass` configured for `volume`.
    pub fn get_volume_class(&self, volume: &str) -> VolumeClass {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .volumes
            .get(volume)
            .map(|v| v.volume_class)
            .unwrap_or(VolumeClass::General)
    }

    /// Transfers/propagates the Delta-Entropy `FileProfile` lineage when an inode is renamed
    /// within `volume` (`old_inode -> new_inode`), ensuring atomic saves (`temp -> rename`)
    /// preserve the canonical file's structural and entropy baseline.
    pub fn notify_rename(&self, volume: &str, old_inode: &str, new_inode: &str) {
        let clean_old = Self::normalize_path(old_inode);
        let clean_new = Self::normalize_path(new_inode);
        if clean_old.is_empty() || clean_new.is_empty() || clean_old == clean_new {
            return;
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        if let Some(mut old_profile) = vol_state.file_profiles.remove(&clean_old) {
            old_profile.path = clean_new.clone();
            vol_state.file_profiles.insert(clean_new, old_profile);
        }
    }

    pub fn normalize_path(path: &str) -> String {
        path.trim().trim_start_matches('/').to_string()
    }

    pub fn quarantine_volume_name(volume: &str) -> String {
        format!("{}__quarantine", volume)
    }

    pub fn max_quarantine_bytes(&self, volume: &str) -> u64 {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .volumes
            .get(volume)
            .map(|v| v.max_quarantine_bytes)
            .unwrap_or(self.default_max_quarantine_bytes)
    }

    pub fn set_max_quarantine_bytes(&self, volume: &str, max_bytes: u64) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let v = self.volume_entry_mut(&mut guard, volume);
        v.max_quarantine_bytes = max_bytes;
    }

    pub fn set_mutation_budget_bytes(&self, volume: &str, budget_bytes: u64) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let v = self.volume_entry_mut(&mut guard, volume);
        v.max_daily_mutation_bytes = budget_bytes;
    }

    fn volume_entry_mut<'a>(
        &self,
        state: &'a mut SentinelState,
        volume: &str,
    ) -> &'a mut VolumeSentinelState {
        let budget = std::env::var("MESHFS_SENTINEL_MAX_DAILY_GB")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&gb| gb > 0)
            .map(|gb| gb.saturating_mul(1024 * 1024 * 1024))
            .unwrap_or(self.default_mutation_budget_bytes);
        let q_max = self.default_max_quarantine_bytes;
        let tarpit = self.default_tarpit_delay_ms;
        state
            .volumes
            .entry(volume.to_string())
            .or_insert_with(|| VolumeSentinelState::new(volume, budget, q_max, tarpit))
    }

    /// Generates deterministic, realistic business canary filenames and keyed watermarked payloads
    /// for a given `(volume, dir)` using `blake3::keyed_hash`.
    pub fn generate_canaries_for_dir(&self, volume: &str, dir: &str) -> Vec<(String, Vec<u8>)> {
        let clean_dir = Self::normalize_path(dir);
        let prefix = if clean_dir.is_empty() {
            String::new()
        } else {
            format!("{}/", clean_dir.trim_end_matches('/'))
        };

        // Select realistic business filenames and deterministically bind keyed watermarks
        let base_templates = [
            ("bilan_comptable_2025.xlsx", "xlsx"),
            ("contrat_cadre_signe.pdf", "pdf"),
            ("export_tresorerie_q4.csv", "csv"),
        ];

        let mut out = Vec::with_capacity(base_templates.len());
        for (fname, kind) in base_templates {
            let rel_path = format!("{}{}", prefix, fname);
            let payload = self.build_canary_payload(volume, &rel_path, kind);
            out.push((rel_path, payload));
        }
        out
    }

    /// Computes the keyed BLAKE3 watermark hex tag for a canary path.
    pub fn canary_watermark_tag(&self, volume: &str, rel_path: &str) -> String {
        let clean_path = Self::normalize_path(rel_path);
        let context = format!("meshfs-canary-v2.5:{}:{}", volume, clean_path);
        blake3::keyed_hash(&self.canary_key, context.as_bytes())
            .to_hex()
            .to_string()
    }

    fn build_canary_payload(&self, volume: &str, rel_path: &str, kind: &str) -> Vec<u8> {
        let tag = self.canary_watermark_tag(volume, rel_path);
        match kind {
            "xlsx" => {
                // Valid PKZIP/OOXML local file header + keyed watermark metadata
                let mut buf = Vec::with_capacity(256);
                buf.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x08\x00");
                buf.extend_from_slice(b"[Content_Types].xml");
                buf.extend_from_slice(format!("|DOCProps-Tag:{}|", tag).as_bytes());
                buf.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
                buf
            }
            "pdf" => {
                format!(
                    "%PDF-1.7\n1 0 obj << /Type /Catalog /ModID ({}) >> endobj\n%%EOF\n",
                    tag
                )
                .into_bytes()
            }
            _ => {
                format!(
                    "date_operation,compte,libelle,montant_eur,reference_audit\n2025-12-31,512000,Cloture Tresorerie Q4,148250.00,{}\n",
                    tag
                )
                .into_bytes()
            }
        }
    }

    /// Verifies whether `data` carries the intact keyed BLAKE3 watermark for `(volume, rel_path)`.
    pub fn verify_canary_watermark(&self, volume: &str, rel_path: &str, data: &[u8]) -> bool {
        let tag = self.canary_watermark_tag(volume, rel_path);
        let tag_bytes = tag.as_bytes();
        data.windows(tag_bytes.len()).any(|w| w == tag_bytes)
    }

    /// Registers seeded canary paths and their baseline profiles for `volume`.
    pub fn register_canaries(&self, volume: &str, canaries: &[(String, Vec<u8>)]) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        for (path, bytes) in canaries {
            let clean = Self::normalize_path(path);
            if !vol_state.canary_set.contains(&clean) {
                vol_state.canary_set.insert(clean.clone());
                vol_state.seeded_canaries.push(clean.clone());
            }
            vol_state
                .file_profiles
                .insert(clean.clone(), FileProfile::from_bytes(&clean, bytes));
        }
    }

    /// Returns true if `path` is a registered keyed canary in `volume`.
    pub fn is_canary(&self, volume: &str, path: &str) -> bool {
        let clean = Self::normalize_path(path);
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .volumes
            .get(volume)
            .is_some_and(|v| v.canary_set.contains(&clean))
    }

    /// Returns true if `volume` already has a `FileProfile` tracked for `path`.
    pub fn has_file_profile(&self, volume: &str, path: &str) -> bool {
        let clean = Self::normalize_path(path);
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .volumes
            .get(volume)
            .is_some_and(|v| v.file_profiles.contains_key(&clean))
    }

    /// Records a clean canonical file write profile so future overwrites have delta-entropy context.
    pub fn record_clean_write(&self, volume: &str, path: &str, data: &[u8]) {
        let clean = Self::normalize_path(path);
        let profile = FileProfile::from_bytes(&clean, data);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        vol_state.file_profiles.insert(clean, profile);
    }

    /// Inspects a metadata operation (`ZeroTruncate`, `Unlink`, `Rename`) for canary tripwires
    /// and mass sabotage storms.
    pub fn inspect_metadata_op(
        &self,
        volume: &str,
        path: &str,
        op: MetadataOp,
    ) -> SentinelVerdict {
        self.inspect_metadata_op_for_principal(volume, path, op, &PrincipalContext::local_fuse())
    }

    /// Principal-aware metadata gate so quarantining one principal does not freeze
    /// unrelated principals on the same volume (preserves per-principal isolation).
    pub fn inspect_metadata_op_for_principal(
        &self,
        volume: &str,
        path: &str,
        op: MetadataOp,
        principal: &PrincipalContext,
    ) -> SentinelVerdict {
        let clean = Self::normalize_path(path);
        let now_secs = Utc::now().timestamp().max(0) as u64;
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        vol_state.prune_windows(now_secs);

        let is_quarantined = if principal.is_default_local() {
            vol_state.quarantine_active
        } else {
            vol_state
                .principals
                .get(&principal.principal_id)
                .is_some_and(|p| p.quarantine_active)
        };
        if is_quarantined {
            let reason = vol_state
                .principals
                .get(&principal.principal_id)
                .and_then(|p| p.quarantine_reason.clone())
                .or_else(|| vol_state.quarantine_reason.clone())
                .unwrap_or_else(|| "quarantine active".to_string());
            let trigger = vol_state.last_trigger.clone();
            return vol_state.activate_quarantine_for_principal(principal, trigger, reason);
        }

        // Check keyed canary tripwire on source or destination path
        if vol_state.canary_set.contains(&clean) {
            return vol_state.activate_quarantine_for_principal(
                principal,
                SentinelTrigger::CanaryTripped,
                format!("keyed canary tripwire triggered on '{}' via {:?}", clean, op),
            );
        }

        match op {
            MetadataOp::Rename { to } => {
                let clean_to = Self::normalize_path(&to);
                if vol_state.canary_set.contains(&clean_to) {
                    return vol_state.activate_quarantine_for_principal(
                        principal,
                        SentinelTrigger::CanaryTripped,
                        format!(
                            "keyed canary tripwire triggered via rename onto '{}'",
                            clean_to
                        ),
                    );
                }
                if has_ransomware_extension(&clean_to) {
                    return vol_state.activate_quarantine_for_principal(
                        principal,
                        SentinelTrigger::RansomwareExtension,
                        format!(
                            "ransomware rename detected: '{}' -> '{}'",
                            clean, clean_to
                        ),
                    );
                }
                // Preserve atomic-save (temp -> rename) Delta-Entropy lineage
                if let Some(mut src_profile) = vol_state.file_profiles.get(&clean).cloned() {
                    src_profile.path = clean_to.clone();
                    vol_state.file_profiles.insert(clean_to, src_profile);
                }
            }
            MetadataOp::ZeroTruncate => {
                vol_state.zero_truncations.push_back((now_secs, clean));
                let distinct: HashSet<&str> = vol_state
                    .zero_truncations
                    .iter()
                    .map(|(_, p)| p.as_str())
                    .collect();
                if distinct.len() >= MASS_ZERO_TRUNCATE_THRESHOLD {
                    return vol_state.activate_quarantine_for_principal(
                        principal,
                        SentinelTrigger::MassZeroTruncation,
                        format!(
                            "mass zero-byte truncation storm detected ({} files in {}s)",
                            distinct.len(),
                            STORM_WINDOW_SECS
                        ),
                    );
                }
            }
            MetadataOp::Unlink => {}
        }

        SentinelVerdict::Allow
    }

    /// Inspects an incoming file write using default local FUSE principal attribution.
    /// Never discards bytes: suspicious writes return `SentinelVerdict::QuarantineFork`.
    pub fn inspect_mutation(&self, volume: &str, path: &str, new_bytes: &[u8]) -> SentinelVerdict {
        self.inspect_write(volume, path, new_bytes, &PrincipalContext::local_fuse())
    }

    /// Leader-First Deterministic Inspection with Per-Principal Attribution (`PrincipalContext`):
    /// - Executes on the OpenRaft leader *before* appending the resolved `target_volume` to the
    ///   Raft log entry so state-machine `apply()` is 100% deterministic across all replicas.
    /// - Tracks velocity and `QuarantineFork` state per `(volume, principal_id)` so a compromised
    ///   client behind an S3 gateway does not tarpit or quarantine unrelated principals.
    /// - Supports `copy_source_inode` lineage so atomic saves (`temp -> rename` or S3 `CopyObject`)
    ///   inherit the prior inode's entropy and format baseline.
    /// Inspect a write at a specific byte offset. Continuation chunks (`offset > 0`)
    /// ALWAYS enforce active quarantine, keyed canary tripwires, and rolling 24h
    /// mutation budget, skipping ONLY byte-0 file magic / delta-entropy checks.
    pub fn inspect_write_at_offset(
        &self,
        volume: &str,
        path: &str,
        new_bytes: &[u8],
        principal: &PrincipalContext,
        offset: u64,
    ) -> SentinelVerdict {
        if offset == 0 {
            return self.inspect_write(volume, path, new_bytes, principal);
        }
        let clean = Self::normalize_path(path);
        let now_secs = Utc::now().timestamp().max(0) as u64;
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        vol_state.prune_windows(now_secs);

        let principal_already_quarantined = if principal.is_default_local() {
            vol_state.quarantine_active
        } else {
            vol_state
                .principals
                .get(&principal.principal_id)
                .is_some_and(|p| p.quarantine_active)
        };
        if principal_already_quarantined {
            let reason = vol_state
                .principals
                .get(&principal.principal_id)
                .and_then(|p| p.quarantine_reason.clone())
                .or_else(|| vol_state.quarantine_reason.clone())
                .unwrap_or_else(|| "volume quarantine active".to_string());
            let trigger = vol_state.last_trigger.clone();
            return vol_state.activate_quarantine_for_principal(principal, trigger, reason);
        }
        if vol_state.canary_set.contains(&clean) {
            return vol_state.activate_quarantine_for_principal(
                principal,
                SentinelTrigger::CanaryTripped,
                format!(
                    "keyed canary tripwire triggered by principal '{}': unauthorized continuation write to '{}'",
                    principal.principal_id, clean
                ),
            );
        }
        let projected_24h = vol_state
            .rolling_24h_bytes
            .saturating_add(new_bytes.len() as u64);
        if projected_24h > vol_state.max_daily_mutation_bytes {
            return vol_state.activate_quarantine_for_principal(
                principal,
                SentinelTrigger::MutationBudgetExceeded,
                format!(
                    "rolling 24h CoW mutation budget exceeded on volume '{}': {} > {} bytes",
                    volume, projected_24h, vol_state.max_daily_mutation_bytes
                ),
            );
        }
        vol_state
            .mutation_ledger
            .push_back((now_secs, new_bytes.len() as u64));
        vol_state.rolling_24h_bytes = projected_24h;
        SentinelVerdict::Allow
    }

    pub fn inspect_write(
        &self,
        volume: &str,
        path: &str,
        new_bytes: &[u8],
        principal: &PrincipalContext,
    ) -> SentinelVerdict {
        let clean = Self::normalize_path(path);
        let now_secs = Utc::now().timestamp().max(0) as u64;
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        vol_state.prune_windows(now_secs);

        // Check if this specific principal (or the default local-fuse session) is already in quarantine
        let principal_already_quarantined = if principal.is_default_local() {
            vol_state.quarantine_active
        } else {
            vol_state
                .principals
                .get(&principal.principal_id)
                .is_some_and(|p| p.quarantine_active)
        };

        if principal_already_quarantined {
            let reason = vol_state
                .principals
                .get(&principal.principal_id)
                .and_then(|p| p.quarantine_reason.clone())
                .or_else(|| vol_state.quarantine_reason.clone())
                .unwrap_or_else(|| "volume quarantine active".to_string());
            let trigger = vol_state.last_trigger.clone();
            return vol_state.activate_quarantine_for_principal(principal, trigger, reason);
        }

        // 1. Keyed Canary Tripwire Check (any modification of a seeded canary trips immediately)
        if vol_state.canary_set.contains(&clean) {
            return vol_state.activate_quarantine_for_principal(
                principal,
                SentinelTrigger::CanaryTripped,
                format!(
                    "keyed canary tripwire triggered by principal '{}': unauthorized write to '{}'",
                    principal.principal_id, clean
                ),
            );
        }

        // 2. Rolling 24h CoW Mutation Budget Check
        let projected_24h = vol_state
            .rolling_24h_bytes
            .saturating_add(new_bytes.len() as u64);
        if projected_24h > vol_state.max_daily_mutation_bytes {
            return vol_state.activate_quarantine_for_principal(
                principal,
                SentinelTrigger::MutationBudgetExceeded,
                format!(
                    "rolling 24h CoW mutation budget exceeded on volume '{}': {} > {} bytes",
                    volume, projected_24h, vol_state.max_daily_mutation_bytes
                ),
            );
        }

        // 3. Server-Side VolumeClass::BlockImage Bypass:
        // Encrypted VM block images (LUKS, ZFS zvol, raw/qcow2 VM disks) naturally exhibit H ~ 8.0.
        // When a volume is configured server-side as VolumeClass::BlockImage, bypass file-level
        // Shannon entropy heuristics and rely on WORM snapshot lineage + rolling 24h budget.
        if vol_state.volume_class == VolumeClass::BlockImage {
            vol_state
                .mutation_ledger
                .push_back((now_secs, new_bytes.len() as u64));
            vol_state.rolling_24h_bytes = projected_24h;
            return SentinelVerdict::Allow;
        }

        // 4. Delta-Entropy & Format Invariant Evaluation (with strict same-volume clean-baseline copy_source_inode check)
        let prev_profile = vol_state.file_profiles.get(&clean).or_else(|| {
            principal
                .copy_source_inode
                .as_deref()
                .map(Self::normalize_path)
                .filter(|src| !src.is_empty() && !src.contains(".."))
                .and_then(|src| vol_state.file_profiles.get(&src))
                .filter(|p| p.format != FileFormatClass::HighEntropyOpaque)
        });
        let signal = evaluate_mutation(&clean, prev_profile, new_bytes);

        if signal.suspicious {
            vol_state
                .suspicious_overwrites
                .push_back((now_secs, clean.clone()));
            let p_entry = vol_state
                .principals
                .entry(principal.principal_id.clone())
                .or_insert_with(|| PrincipalSentinelState {
                    principal_id: principal.principal_id.clone(),
                    device_id: principal.device_id.clone(),
                    source_ip: principal.source_ip.clone(),
                    ..Default::default()
                });
            p_entry
                .suspicious_overwrites
                .push_back((now_secs, clean.clone()));
            let distinct_count = p_entry
                .suspicious_overwrites
                .iter()
                .map(|(_, p)| p.as_str())
                .collect::<HashSet<&str>>()
                .len();
            if distinct_count >= MASS_OVERWRITE_THRESHOLD {
                return vol_state.activate_quarantine_for_principal(
                    principal,
                    SentinelTrigger::MassOverwriteVelocity,
                    format!(
                        "rapid overwrite velocity storm by principal '{}' ({} files in {}s): {}",
                        principal.principal_id,
                        distinct_count,
                        STORM_WINDOW_SECS,
                        signal.reason
                    ),
                );
            }
            if signal.immediate_quarantine {
                return vol_state.activate_quarantine_for_principal(
                    principal,
                    signal.trigger,
                    signal.reason,
                );
            }
        }

        // Record mutation bytes in rolling 24h ledger
        vol_state
            .mutation_ledger
            .push_back((now_secs, new_bytes.len() as u64));
        vol_state.rolling_24h_bytes = projected_24h;

        SentinelVerdict::Allow
    }

    /// Returns the currently frozen pre-alert WORM snapshot name for `volume`, if already snapped.
    pub fn frozen_snapshot_for(&self, volume: &str) -> Option<String> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .volumes
            .get(volume)
            .and_then(|v| v.frozen_snapshot_name.clone())
    }

    /// Records the frozen WORM snapshot name created when `volume` entered quarantine.
    pub fn set_frozen_snapshot(&self, volume: &str, snapshot_name: &str) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        if vol_state.frozen_snapshot_name.is_none() {
            vol_state.frozen_snapshot_name = Some(snapshot_name.to_string());
        }
    }

    /// Returns true if `volume` is currently in active `QuarantineFork` alert state.
    pub fn is_quarantine_active(&self, volume: &str) -> bool {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .volumes
            .get(volume)
            .is_some_and(|v| v.quarantine_active)
    }

    /// Clears the active quarantine alert state for `volume` after operator `merge` or `discard`.
    pub fn clear_quarantine(&self, volume: &str) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(vol_state) = guard.volumes.get_mut(volume) {
            vol_state.quarantine_active = false;
            vol_state.quarantine_reason = None;
            vol_state.quarantine_triggered_at = None;
            vol_state.frozen_snapshot_name = None;
            vol_state.last_trigger = SentinelTrigger::None;
            vol_state.suspicious_overwrites.clear();
            vol_state.zero_truncations.clear();
            vol_state.principals.clear();
        }
    }

    /// Produces a structured JSON telemetry report for `volume` (or default state if uninitialized).
    pub fn status(&self, volume: &str) -> serde_json::Value {
        let now_secs = Utc::now().timestamp().max(0) as u64;
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let vol_state = self.volume_entry_mut(&mut guard, volume);
        vol_state.prune_windows(now_secs);

        serde_json::json!({
            "ok": true,
            "volume": vol_state.volume,
            "volume_class": vol_state.volume_class,
            "quarantine_active": vol_state.quarantine_active,
            "quarantine_branch": vol_state.quarantine_branch,
            "quarantine_reason": vol_state.quarantine_reason,
            "quarantine_triggered_at": vol_state.quarantine_triggered_at,
            "frozen_snapshot_name": vol_state.frozen_snapshot_name,
            "max_daily_mutation_bytes": vol_state.max_daily_mutation_bytes,
            "rolling_24h_bytes": vol_state.rolling_24h_bytes,
            "max_quarantine_bytes": vol_state.max_quarantine_bytes,
            "tarpit_delay_ms": vol_state.tarpit_delay_ms,
            "alerts_count": vol_state.alerts_count,
            "quarantined_writes_count": vol_state.quarantined_writes_count,
            "last_trigger": vol_state.last_trigger,
            "seeded_canaries": vol_state.seeded_canaries,
            "principals": vol_state.principals,
            "tracked_files_count": vol_state.file_profiles.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::MeshFSEngine;

    /// Generates deterministic pseudo-random high-entropy bytes ($H(X) > 7.95$) using BLAKE3 XOF.
    fn make_high_entropy_bytes(seed_label: &str, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut hasher = blake3::Hasher::new();
        hasher.update(seed_label.as_bytes());
        let mut reader = hasher.finalize_xof();
        reader.fill(&mut out);
        out
    }

    #[test]
    fn valid_docx_zip_with_high_entropy_does_not_trigger_false_positive() {
        // Construct a realistic .docx / ZIP payload with valid PK\x03\x04 header and > 7.95 entropy body
        let mut docx_bytes = make_high_entropy_bytes("legitimate-compressed-docx-stream", 131_072);
        docx_bytes[0..4].copy_from_slice(b"PK\x03\x04");

        let entropy = shannon_entropy(&docx_bytes);
        assert!(
            entropy > 7.95,
            "expected high entropy > 7.95, got {}",
            entropy
        );

        let format = classify_format("finance/rapport_2026.docx", &docx_bytes[..65_536]);
        assert_eq!(format, FileFormatClass::ZipOoxml);

        let signal = evaluate_mutation("finance/rapport_2026.docx", None, &docx_bytes);
        assert!(!signal.suspicious);
        assert!(!signal.immediate_quarantine);
        assert_eq!(signal.trigger, SentinelTrigger::None);

        let sentinel = SentinelEngine::with_seed("unit-test-seed-1");
        let verdict =
            sentinel.inspect_mutation("default", "finance/rapport_2026.docx", &docx_bytes);
        assert_eq!(verdict, SentinelVerdict::Allow);
    }

    #[test]
    fn existing_pdf_or_sql_overwritten_with_ciphertext_triggers_quarantine_fork() {
        let sentinel = SentinelEngine::with_seed("unit-test-seed-2");

        // 1. Write legitimate PDF and SQL dump
        let mut valid_pdf = Vec::from(&b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n"[..]);
        valid_pdf.extend_from_slice(&b"Quarterly financial statement content.\n".repeat(200));

        let valid_sql = b"CREATE TABLE invoices (id INT PRIMARY KEY, total DECIMAL(10,2));\nINSERT INTO invoices VALUES (1, 4200.00);\n".repeat(80);

        assert_eq!(
            sentinel.inspect_mutation("default", "contracts/devis.pdf", &valid_pdf),
            SentinelVerdict::Allow
        );
        sentinel.record_clean_write("default", "contracts/devis.pdf", &valid_pdf);

        assert_eq!(
            sentinel.inspect_mutation("default", "backups/dump.sql", &valid_sql),
            SentinelVerdict::Allow
        );
        sentinel.record_clean_write("default", "backups/dump.sql", &valid_sql);

        // 2. Ransomware overwrites devis.pdf with high-entropy ciphertext (destroying %PDF- magic)
        let ciphertext = make_high_entropy_bytes("lockbit-aes-stream-1", 65_536);
        let verdict = sentinel.inspect_mutation("default", "contracts/devis.pdf", &ciphertext);
        match verdict {
            SentinelVerdict::QuarantineFork {
                branch_volume,
                reason,
                tarpit_delay_ms,
            } => {
                assert_eq!(branch_volume, "default__quarantine");
                assert!(reason.contains("format invariant broken"));
                assert!(tarpit_delay_ms <= MAX_TARPIT_DELAY_MS);
            }
            SentinelVerdict::Allow => panic!("expected QuarantineFork on encrypted PDF overwrite"),
        }
    }

    #[test]
    fn keyed_canary_tripwire_triggers_immediate_quarantine_fork() {
        let sentinel = SentinelEngine::with_seed("kerckhoffs-vault-secret-2026");
        let canaries = sentinel.generate_canaries_for_dir("default", "comptabilite");
        assert_eq!(canaries.len(), 3);
        sentinel.register_canaries("default", &canaries);

        let (canary_path, canary_bytes) = &canaries[0];
        assert!(canary_path.ends_with("bilan_comptable_2025.xlsx"));
        assert!(sentinel.verify_canary_watermark("default", canary_path, canary_bytes));

        // Even a low-entropy overwrite of a keyed canary immediately triggers QuarantineFork
        let verdict = sentinel.inspect_mutation(
            "default",
            canary_path,
            b"ransomware note or wiped content",
        );
        match verdict {
            SentinelVerdict::QuarantineFork {
                branch_volume,
                reason,
                ..
            } => {
                assert_eq!(branch_volume, "default__quarantine");
                assert!(reason.contains("keyed canary tripwire"));
            }
            SentinelVerdict::Allow => panic!("expected CanaryTripped QuarantineFork"),
        }
    }

    #[tokio::test]
    async fn full_fork_on_alert_workflow_preserves_canonical_and_supports_merge_or_discard() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "meshfs-sentinel-fork-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let engine = MeshFSEngine::new(&tmp_dir, "sentinel-cluster", 0)
            .await
            .unwrap();

        // 1. Seed dynamic keyed canaries in directory "finance"
        let seeded = engine.seed_canaries("default", "finance").await.unwrap();
        assert_eq!(seeded.len(), 3);
        assert!(seeded
            .iter()
            .any(|p| p == "finance/bilan_comptable_2025.xlsx"));

        // 2. Store a canonical SQL file and a high-entropy valid .docx file
        let canonical_sql = b"SELECT * FROM ledger WHERE year = 2026;\n".repeat(120);
        engine
            .put_file("default", "finance/ledger.sql", &canonical_sql)
            .await
            .unwrap();

        let mut valid_docx = make_high_entropy_bytes("valid-ooxml-archive", 96_000);
        valid_docx[0..4].copy_from_slice(b"PK\x03\x04");
        engine
            .put_file("default", "finance/report.docx", &valid_docx)
            .await
            .unwrap();

        let status_clean = engine.sentinel_status("default").await;
        assert_eq!(status_clean["quarantine_active"], false);

        // 3. Simulate ransomware overwriting finance/ledger.sql with high-entropy ciphertext
        let ransomware_payload = make_high_entropy_bytes("ransomware-ciphertext-payload", 96_000);
        engine
            .put_file("default", "finance/ledger.sql", &ransomware_payload)
            .await
            .unwrap();

        // Verify Fork-on-Alert activated:
        // - Canonical volume still holds the intact original SQL!
        // - Quarantine volume `default__quarantine` holds the suspect payload (zero data loss)!
        // - Pre-alert WORM snapshot `snap_worm_pre_alert_*` was automatically created!
        let status_alert = engine.sentinel_status("default").await;
        assert_eq!(status_alert["quarantine_active"], true);
        assert!(status_alert["frozen_snapshot_name"]
            .as_str()
            .unwrap()
            .starts_with("snap_worm_pre_alert_"));

        let canonical_read = engine
            .get_file("default", "finance/ledger.sql")
            .await
            .unwrap();
        assert_eq!(canonical_read, canonical_sql);

        let quarantine_read = engine
            .get_file("default__quarantine", "finance/ledger.sql")
            .await
            .unwrap();
        assert_eq!(quarantine_read, ransomware_payload);

        // 4. Confirmed ransomware: discard_quarantine purges `default__quarantine` in O(1)
        let discarded = engine.discard_quarantine("default").await.unwrap();
        assert_eq!(discarded, 1);
        assert_eq!(
            engine.sentinel_status("default").await["quarantine_active"],
            false
        );
        assert!(engine
            .get_file("default__quarantine", "finance/ledger.sql")
            .await
            .is_err());
        assert_eq!(
            engine
                .get_file("default", "finance/ledger.sql")
                .await
                .unwrap(),
            canonical_sql
        );

        // 5. Test false-positive recovery via merge_quarantine_authorized (Fail-Closed by default!):
        // Suppose an operator exported an encrypted custom blob onto `finance/ledger.sql`
        // and then confirmed it was intentional.
        let intentional_encrypted_blob =
            make_high_entropy_bytes("operator-gpg-export-stream", 64_000);
        engine
            .put_file("default", "finance/ledger.sql", &intentional_encrypted_blob)
            .await
            .unwrap();
        assert_eq!(
            engine.sentinel_status("default").await["quarantine_active"],
            true
        );

        // Unauthenticated merge MUST fail closed with PermissionDenied!
        assert!(engine.merge_quarantine("default").await.is_err());

        // Configure server-side dual-auth approval token and verify wrong token fails closed
        engine
            .sentinel
            .set_approval_token("sovereign-operator-approval-token-2026");
        assert!(engine
            .merge_quarantine_authorized("default", Some("forged-token"))
            .await
            .is_err());

        // Merge quarantine back into canonical volume with valid approval token and 0 bits lost
        let merged = engine
            .merge_quarantine_authorized("default", Some("sovereign-operator-approval-token-2026"))
            .await
            .unwrap();
        assert_eq!(merged, 1);
        assert_eq!(
            engine.sentinel_status("default").await["quarantine_active"],
            false
        );
        assert_eq!(
            engine
                .get_file("default", "finance/ledger.sql")
                .await
                .unwrap(),
            intentional_encrypted_blob
        );

        // 6. Verify quarantine physical quota enforcement (ENOSPC)
        engine.sentinel.set_max_quarantine_bytes("default", 16_384);
        let oversized_ransom = make_high_entropy_bytes("oversized-quarantine-flood", 32_768);
        let err = engine
            .put_file(
                "default",
                "finance/bilan_comptable_2025.xlsx",
                &oversized_ransom,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ENOSPC"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn header_sniping_64kib_caught_despite_low_overall_entropy() {
        let mut original = vec![b'A'; 256 * 1024];
        original[0..16].copy_from_slice(b"SQLite format 3\0");
        let prev_profile = FileProfile::from_bytes("db/app.sqlite", &original);
        assert_eq!(prev_profile.format, FileFormatClass::Sqlite);

        // Encrypt only the first 64 KiB (LockBit / BlackCat header-sniping)
        let mut sniped = original.clone();
        let encrypted_header = make_high_entropy_bytes("lockbit-64kib-header-snipe", 65_536);
        sniped[0..65_536].copy_from_slice(&encrypted_header);

        let total_h = shannon_entropy(&sniped);
        let (head_h, _win_h) = header_and_window_entropy(&sniped);
        assert!(total_h < 3.5, "overall entropy should be low: {}", total_h);
        assert!(head_h > 7.90, "64 KiB header entropy should be > 7.90: {}", head_h);

        let signal = evaluate_mutation("db/app.sqlite", Some(&prev_profile), &sniped);
        assert!(signal.suspicious);
        assert!(signal.immediate_quarantine);
    }

    #[test]
    fn per_principal_isolation_quarantines_attacker_while_clean_principal_continues() {
        let sentinel = SentinelEngine::with_seed("principal-isolation-seed-v251");
        let principal_a = PrincipalContext {
            principal_id: "AKIA_COMPROMISED_WORKSTATION_A".to_string(),
            device_id: "win11-ws-04".to_string(),
            session_id: "sess-a".to_string(),
            source_ip: "198.51.100.114".to_string(),
            copy_source_inode: None,
        };
        let principal_b = PrincipalContext {
            principal_id: "AKIA_CLEAN_BACKUP_RUNNER_B".to_string(),
            device_id: "pve9-node1".to_string(),
            session_id: "sess-b".to_string(),
            source_ip: "198.51.100.210".to_string(),
            copy_source_inode: None,
        };

        // Seed baseline files for both principals
        let clean_sql = b"INSERT INTO accounting VALUES (1, 'clean');\n".repeat(120);
        sentinel.record_clean_write("default", "shared/a_table.sql", &clean_sql);
        sentinel.record_clean_write("default", "shared/b_table.sql", &clean_sql);

        // Principal A overwrites shared/a_table.sql with ransomware ciphertext -> QuarantineFork
        let cipher = make_high_entropy_bytes("principal-a-lockbit", 65_536);
        let verdict_a =
            sentinel.inspect_write("default", "shared/a_table.sql", &cipher, &principal_a);
        assert!(matches!(verdict_a, SentinelVerdict::QuarantineFork { .. }));

        // Subsequent writes from Principal A remain quarantined
        let verdict_a2 = sentinel.inspect_write(
            "default",
            "shared/notes_a.txt",
            b"normal text from compromised principal",
            &principal_a,
        );
        assert!(matches!(verdict_a2, SentinelVerdict::QuarantineFork { .. }));

        // Meanwhile, Principal B (sharing the same S3 gateway & volume) is NOT tarpitted or quarantined!
        let verdict_b = sentinel.inspect_write(
            "default",
            "shared/b_table.sql",
            &clean_sql,
            &principal_b,
        );
        assert_eq!(verdict_b, SentinelVerdict::Allow);
    }

    #[test]
    fn copy_source_inode_lineage_preserves_atomic_save_delta_entropy_baseline() {
        let sentinel = SentinelEngine::with_seed("atomic-save-lineage-seed-v251");

        // 1. High-entropy valid .docx saved via temp file + copy_source_inode lineage -> Allow
        let mut docx = make_high_entropy_bytes("valid-docx-stream-v1", 96_000);
        docx[0..4].copy_from_slice(b"PK\x03\x04");
        sentinel.record_clean_write("default", "docs/contract.docx", &docx);

        let mut docx_v2 = make_high_entropy_bytes("valid-docx-stream-v2", 96_000);
        docx_v2[0..4].copy_from_slice(b"PK\x03\x04");
        let atomic_ctx = PrincipalContext {
            principal_id: "office-writer".to_string(),
            device_id: "ws-01".to_string(),
            session_id: "s1".to_string(),
            source_ip: "127.0.0.1".to_string(),
            copy_source_inode: Some("docs/contract.docx".to_string()),
        };
        assert_eq!(
            sentinel.inspect_write("default", "docs/.~tmp_contract.tmp", &docx_v2, &atomic_ctx),
            SentinelVerdict::Allow
        );

        // 2. Conversely, if an attacker writes raw ciphertext to a `.tmp` file whose lineage
        // (`copy_source_inode`) is an existing plaintext SQL file, Delta-Entropy catches it!
        let sql_data = b"SELECT id, balance FROM accounts WHERE active = 1;\n".repeat(100);
        sentinel.record_clean_write("default", "db/accounts.sql", &sql_data);
        let ransom_ctx = PrincipalContext {
            principal_id: "attacker-proc".to_string(),
            device_id: "ws-01".to_string(),
            session_id: "s2".to_string(),
            source_ip: "127.0.0.1".to_string(),
            copy_source_inode: Some("db/accounts.sql".to_string()),
        };
        let cipher = make_high_entropy_bytes("temp-rename-ransomware", 65_536);
        let verdict =
            sentinel.inspect_write("default", "db/.accounts.sql.tmp", &cipher, &ransom_ctx);
        assert!(matches!(verdict, SentinelVerdict::QuarantineFork { .. }));
    }

    #[test]
    fn millisecond_worm_snapshot_ids_never_collide() {
        let mut seen = HashSet::new();
        for _ in 0..256 {
            let name = next_worm_snapshot_name();
            assert!(name.starts_with("snap_worm_pre_alert_"));
            assert!(
                seen.insert(name.clone()),
                "duplicate WORM snapshot name generated: {}",
                name
            );
        }
    }

    #[test]
    fn hmac_principal_context_signing_and_constant_time_verification_rejects_forgery() {
        let secret = "internal-gateway-hmac-secret-v252";
        let ctx = PrincipalContext {
            principal_id: "s3:AKIA_ATTACKER_01".to_string(),
            device_id: "compromised-ws-09".to_string(),
            session_id: "s3-sess-1".to_string(),
            source_ip: "198.51.100.99".to_string(),
            copy_source_inode: Some("docs/report.pdf".to_string()),
        };
        let ts = 1_793_825_000_i64;
        let sig = sign_principal_context_hmac(&ctx, ts, secret).unwrap();
        assert!(verify_principal_context_hmac(&ctx, ts, &sig, secret, ts + 5));

        // Spoofing principal_id to frame "alice-clean" while reusing signature MUST fail
        let mut forged = ctx.clone();
        forged.principal_id = "s3:AKIA_ALICE_CLEAN".to_string();
        assert!(!verify_principal_context_hmac(&forged, ts, &sig, secret, ts + 5));

        // Expired timestamp beyond ±300s skew MUST fail
        assert!(!verify_principal_context_hmac(&ctx, ts, &sig, secret, ts + 305));

        // Empty secret MUST fail closed
        assert!(sign_principal_context_hmac(&ctx, ts, "   ").is_err());
        assert!(!verify_principal_context_hmac(&ctx, ts, &sig, "", ts));
    }

    #[test]
    fn server_side_volume_class_block_image_and_notify_rename_and_copy_source_anti_spoofing() {
        let sentinel = SentinelEngine::with_seed("v252-block-image-and-rename-seed");

        // 1. Server-side VolumeClass::BlockImage allows high-entropy LUKS/VM disk overwrites cleanly
        sentinel.set_volume_class("vm-disks", VolumeClass::BlockImage);
        assert_eq!(sentinel.get_volume_class("vm-disks"), VolumeClass::BlockImage);
        let luks_header = b"LUKS\xba\xbe\x00\x02".to_vec();
        sentinel.record_clean_write("vm-disks", "vm-100-disk-0.raw", &luks_header);
        let luks_blocks = make_high_entropy_bytes("luks-encrypted-vm-blocks", 131_072);
        assert_eq!(
            sentinel.inspect_mutation("vm-disks", "vm-100-disk-0.raw", &luks_blocks),
            SentinelVerdict::Allow
        );

        // 2. notify_rename transfers entropy lineage across atomic temp -> rename patterns
        let clean_pdf = b"%PDF-1.7\nClean corporate financial statement\n".repeat(400);
        sentinel.record_clean_write("default", "finance/statement.pdf", &clean_pdf);
        sentinel.notify_rename("default", "finance/statement.pdf", "finance/.statement.pdf.staging");
        let ransom_cipher = make_high_entropy_bytes("ransom-after-rename-staging", 65_536);
        let verdict = sentinel.inspect_mutation(
            "default",
            "finance/.statement.pdf.staging",
            &ransom_cipher,
        );
        assert!(matches!(verdict, SentinelVerdict::QuarantineFork { .. }));

        // 3. copy_source_inode anti-spoofing: pointing copy_source_inode at an unrelated
        // HighEntropyOpaque blob or another volume cannot suppress extension/magic mismatch detection
        let sentinel2 = SentinelEngine::with_seed("v252-copy-source-spoof-seed");
        let opaque_blob = make_high_entropy_bytes("unrelated-encrypted-blob", 65_536);
        sentinel2.record_clean_write("default", "vault/opaque.bin", &opaque_blob);
        let spoof_ctx = PrincipalContext {
            principal_id: "attacker-01".to_string(),
            device_id: "ws-09".to_string(),
            session_id: "s9".to_string(),
            source_ip: "198.51.100.99".to_string(),
            copy_source_inode: Some("vault/opaque.bin".to_string()),
        };
        let verdict_spoof =
            sentinel2.inspect_write("default", "finance/hijack.pdf", &opaque_blob, &spoof_ctx);
        assert!(matches!(verdict_spoof, SentinelVerdict::QuarantineFork { .. }));
    }

    #[test]
    fn inspect_write_at_offset_enforces_quarantine_canary_and_budget_on_continuations() {
        let sentinel = SentinelEngine::with_seed("v217-offset-test-seed");
        sentinel.set_mutation_budget_bytes("vol", 1024);
        let pctx = PrincipalContext {
            principal_id: "user-1".to_string(),
            device_id: "dev-1".to_string(),
            session_id: "sess-1".to_string(),
            source_ip: "10.0.0.5".to_string(),
            copy_source_inode: None,
        };

        // 1. Continuation chunk (offset > 0) with high-entropy bytes is allowed within budget
        //    (skips byte-0 magic check so legitimate multi-chunk JPEGs/MP4s succeed).
        let random_chunk = make_high_entropy_bytes("jpeg-body-chunk", 512);
        assert_eq!(
            sentinel.inspect_write_at_offset("vol", "photo.jpg", &random_chunk, &pctx, 4 * 1024 * 1024),
            SentinelVerdict::Allow
        );

        // 2. offset == 0 still enforces extension/magic mismatch.
        let mismatch = sentinel.inspect_write_at_offset("vol", "fake.jpg", &random_chunk, &pctx, 0);
        assert!(matches!(mismatch, SentinelVerdict::QuarantineFork { .. }));

        // 3. Once quarantined, continuation chunk (offset > 0) is also blocked.
        let blocked = sentinel.inspect_write_at_offset("vol", "other.bin", b"ok", &pctx, 128);
        assert!(matches!(blocked, SentinelVerdict::QuarantineFork { .. }));

        // 4. Keyed canary tripwire triggers even on offset > 0.
        let sentinel_canary = SentinelEngine::with_seed("v217-canary-offset-seed");
        let canaries = sentinel_canary.generate_canaries_for_dir("vol", "docs");
        let canary_path = canaries[0].0.clone();
        sentinel_canary.register_canaries("vol", &canaries);
        let v_canary = sentinel_canary.inspect_write_at_offset(
            "vol",
            &canary_path,
            b"tamper",
            &PrincipalContext::local_fuse(),
            64,
        );
        assert!(matches!(v_canary, SentinelVerdict::QuarantineFork { .. }));

        // 5. Rolling 24h mutation budget is enforced on offset > 0.
        let sentinel_budget = SentinelEngine::with_seed("v217-budget-offset-seed");
        sentinel_budget.set_mutation_budget_bytes("vol", 100);
        let v_ok = sentinel_budget.inspect_write_at_offset("vol", "big.bin", &[0u8; 60], &pctx, 4096);
        assert_eq!(v_ok, SentinelVerdict::Allow);
        let v_over = sentinel_budget.inspect_write_at_offset("vol", "big.bin", &[0u8; 60], &pctx, 8192);
        assert!(matches!(v_over, SentinelVerdict::QuarantineFork { .. }));
    }

    #[test]
    fn metadata_op_preserves_per_principal_isolation() {
        let sentinel = SentinelEngine::with_seed("v217-meta-isolation-seed");
        let attacker = PrincipalContext {
            principal_id: "attacker".to_string(),
            device_id: "d1".to_string(),
            session_id: "s1".to_string(),
            source_ip: "10.0.0.9".to_string(),
            copy_source_inode: None,
        };
        let clean = PrincipalContext {
            principal_id: "clean-user".to_string(),
            device_id: "d2".to_string(),
            session_id: "s2".to_string(),
            source_ip: "10.0.0.10".to_string(),
            copy_source_inode: None,
        };

        // Quarantine attacker via fake JPEG write.
        let random_chunk = make_high_entropy_bytes("attacker-ransom", 512);
        let qv = sentinel.inspect_write_at_offset("vol", "bad.jpg", &random_chunk, &attacker, 0);
        assert!(matches!(qv, SentinelVerdict::QuarantineFork { .. }));

        // Attacker metadata op is blocked.
        let atk_meta = sentinel.inspect_metadata_op_for_principal(
            "vol",
            "doc.txt",
            MetadataOp::Unlink,
            &attacker,
        );
        assert!(matches!(atk_meta, SentinelVerdict::QuarantineFork { .. }));

        // Clean principal metadata op on the same volume remains allowed.
        let clean_meta = sentinel.inspect_metadata_op_for_principal(
            "vol",
            "doc.txt",
            MetadataOp::Unlink,
            &clean,
        );
        assert_eq!(clean_meta, SentinelVerdict::Allow);
    }
}
