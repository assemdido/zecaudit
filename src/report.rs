use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::keys::MAX_KEY_FILE_BYTES;
use crate::scanner::{
    CLASSIFICATION_NO_RISK_INDICATORS, CLASSIFICATION_UNVERIFIABLE, DetectedPool, MemoStatus,
    PoolSummary, derive_verification_and_risk, format_zat_as_zec, is_invisible_format_or_bidi,
};
use crate::store::{AuditStore, StoreError, StoredDonation};

pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";
pub const SIGNATURE_ALGORITHM: &str = "Ed25519";
pub const DEFAULT_MIN_CONFIRMATIONS: u64 = 1;
pub const MAX_REPORT_JSON_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_REPORT_CSV_BYTES: u64 = 512 * 1024 * 1024;
const CSV_HASH_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReportMetadata {
    pub tool_name: String,
    pub tool_version: String,
    pub report_schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub network: String,
    pub start_height: u64,
    pub end_height: u64,
    pub scanned_height_range: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scanned_ranges: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unscanned_gaps: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_confirmations_applied: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_unconfirmed_count: Option<usize>,
    pub end_block_hash: String,
    pub transparent_gap_limit: u32,
    pub latest_scan_run_id: i64,
    pub latest_scan_at_utc: String,
    pub total_scan_runs: usize,
    pub memos_included: bool,
    pub generated_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassificationDefinition {
    pub label: String,
    pub meaning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MethodologyAndLimitations {
    pub verification_scope: String,
    pub cryptographic_integrity: String,
    pub data_completeness: String,
    pub shielded_pool_limitations: String,
    pub classification_definitions: Vec<ClassificationDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReportSummary {
    pub transparent: PoolSummary,
    pub sapling: PoolSummary,
    pub orchard: PoolSummary,
    pub ironwood: PoolSummary,
    pub total: PoolSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReportPayment {
    pub network: String,
    pub txid: String,
    pub pool: DetectedPool,
    pub output_index: u32,
    pub amount_zat: u64,
    pub amount_zec: String,
    pub block_height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<u64>,
    pub detected: bool,
    pub sender_identified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_assessment: Option<String>,
    pub classification: String,
    pub limitations: String,
    pub memo_status: MemoStatus,
    pub memo: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReportSignature {
    pub algorithm: String,
    pub public_key_hex: String,
    pub payload_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedAuditReport {
    pub metadata: ReportMetadata,
    pub methodology_and_limitations: MethodologyAndLimitations,
    pub summary: ReportSummary,
    pub payments: Vec<ReportPayment>,
    pub csv_sha256: String,
    pub signature: ReportSignature,
}

#[derive(Serialize)]
struct CanonicalPayloadRef<'a> {
    metadata: &'a ReportMetadata,
    methodology_and_limitations: &'a MethodologyAndLimitations,
    summary: &'a ReportSummary,
    payments: &'a [ReportPayment],
    csv_sha256: &'a str,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ExportResult {
    pub json_report_path: String,
    pub csv_report_path: String,
    pub pdf_report_path: String,
    pub report_id: String,
    pub signing_key_fingerprint: String,
    pub signing_key_generated: bool,
    pub memos_included: bool,
    pub min_confirmations_applied: u64,
    pub excluded_unconfirmed_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub algorithm: &'static str,
    pub public_key_hex: String,
    pub payload_sha256: String,
    pub csv_sha256: String,
    pub payments_count: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PublicKeyExportResult {
    pub public_key_path: String,
    pub algorithm: &'static str,
    pub public_key_hex: String,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct VerifyOptions<'a> {
    pub csv_override: Option<&'a Path>,
    pub json_only: bool,
    pub expected_pubkey: Option<&'a str>,
}

#[derive(Debug)]
pub enum ReportError {
    Store(StoreError),
    NoScanRunsFound,
    NoScanRunsForNetwork(String),
    PendingRollbackRecovery {
        network: String,
        rollback_height: u64,
    },
    InvalidEndBlockHash {
        end_height: u64,
    },
    CorruptCoverage {
        start_height: u64,
        end_height: u64,
    },
    InconsistentDonationHeight {
        txid: String,
        block_height: u64,
        end_height: u64,
    },
    DonationOutsideCoverage {
        txid: String,
        block_height: u64,
        scanned_ranges: String,
    },
    AmountOverflow,
    SigningKeyNotFound(String),
    SymlinkNotAllowed(String),
    NotRegularFile(String),
    KeyFileTooLarge {
        max_bytes: u64,
    },
    ReportFileTooLarge {
        max_bytes: u64,
    },
    CsvFileTooLarge {
        max_bytes: u64,
    },
    KeyIoFailed,
    InvalidSigningKey,
    OutDirCreateFailed(String),
    WriteReportFailed(String),
    ReadReportFailed(String),
    ReadCsvFailed(String),
    CsvFileMissing(String),
    InvalidReportJson(String),
    UnsupportedAlgorithm(String),
    HashMismatch,
    CsvHashMismatch,
    InvalidPublicKey,
    InvalidExpectedPublicKey,
    PublicKeyMismatch {
        expected: String,
        actual: String,
    },
    KeyFingerprintMismatch {
        expected: String,
        claimed: String,
    },
    InvalidSignatureEncoding,
    SignatureVerificationFailed,
    CsvEncodeFailed(String),
    SerializeFailed,
    TimeError,
}

impl From<StoreError> for ReportError {
    fn from(value: StoreError) -> Self {
        ReportError::Store(value)
    }
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReportError::Store(err) => write!(f, "{err}"),
            ReportError::NoScanRunsFound => {
                write!(
                    f,
                    "no scan runs found in database; run 'zecaudit scan' before exporting a report"
                )
            }
            ReportError::NoScanRunsForNetwork(network) => {
                write!(
                    f,
                    "no scan runs found in database for network '{network}'; run 'zecaudit scan --network {network}' before exporting a report"
                )
            }
            ReportError::PendingRollbackRecovery {
                network,
                rollback_height,
            } => {
                write!(
                    f,
                    "cannot export report for network '{network}': pending rollback recovery at height {rollback_height}; re-run 'zecaudit scan --network {network}' to complete recovery first"
                )
            }
            ReportError::InvalidEndBlockHash { end_height } => {
                write!(
                    f,
                    "missing or invalid end_block_hash for end_height {end_height} (expected 64 hex characters)"
                )
            }
            ReportError::CorruptCoverage {
                start_height,
                end_height,
            } => {
                write!(
                    f,
                    "corrupt or inverted scan coverage range: start_height ({start_height}), end_height ({end_height})"
                )
            }
            ReportError::InconsistentDonationHeight {
                txid,
                block_height,
                end_height,
            } => {
                write!(
                    f,
                    "inconsistent database state: donation '{txid}' has block_height {block_height} above scanned end_height {end_height}"
                )
            }
            ReportError::DonationOutsideCoverage {
                txid,
                block_height,
                scanned_ranges,
            } => {
                write!(
                    f,
                    "inconsistent database state: donation '{txid}' has block_height {block_height} outside scanned coverage ranges ({scanned_ranges}); scan the missing block range to cover height {block_height} or inspect the database for stale or corrupted rows"
                )
            }
            ReportError::AmountOverflow => {
                write!(f, "integer overflow while aggregating report totals")
            }
            ReportError::SigningKeyNotFound(path) => {
                write!(f, "Ed25519 signing key file not found at '{path}'")
            }
            ReportError::SymlinkNotAllowed(path) => {
                write!(f, "refusing to operate on symlink path '{path}'")
            }
            ReportError::NotRegularFile(path) => {
                write!(f, "path '{path}' is not a regular file")
            }
            ReportError::KeyFileTooLarge { max_bytes } => {
                write!(
                    f,
                    "key file exceeds maximum allowed size of {max_bytes} bytes"
                )
            }
            ReportError::ReportFileTooLarge { max_bytes } => {
                write!(
                    f,
                    "audit report JSON exceeds maximum allowed size of {max_bytes} bytes"
                )
            }
            ReportError::CsvFileTooLarge { max_bytes } => {
                write!(
                    f,
                    "CSV report file exceeds maximum allowed size of {max_bytes} bytes"
                )
            }
            ReportError::KeyIoFailed => {
                write!(f, "failed to read or write Ed25519 signing key file")
            }
            ReportError::InvalidSigningKey => {
                write!(
                    f,
                    "signing key file does not contain a valid 32-byte Ed25519 key"
                )
            }
            ReportError::OutDirCreateFailed(msg) => {
                write!(f, "failed to create report output directory: {msg}")
            }
            ReportError::WriteReportFailed(msg) => {
                write!(f, "failed to write report file: {msg}")
            }
            ReportError::ReadReportFailed(msg) => {
                write!(f, "failed to read report file: {msg}")
            }
            ReportError::ReadCsvFailed(msg) => {
                write!(f, "failed to read CSV report file: {msg}")
            }
            ReportError::CsvFileMissing(path) => {
                write!(
                    f,
                    "signed report includes csv_sha256, but companion CSV file was not found at '{path}' (pass --csv <PATH> or --json-only explicitly)"
                )
            }
            ReportError::InvalidReportJson(msg) => {
                write!(f, "invalid audit report JSON: {msg}")
            }
            ReportError::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported signature algorithm: '{alg}'")
            }
            ReportError::HashMismatch => {
                write!(
                    f,
                    "SHA-256 payload digest mismatch (report content was modified)"
                )
            }
            ReportError::CsvHashMismatch => {
                write!(
                    f,
                    "SHA-256 CSV digest mismatch (audit_report.csv was modified)"
                )
            }
            ReportError::InvalidPublicKey => {
                write!(f, "invalid Ed25519 public key encoding in report")
            }
            ReportError::InvalidExpectedPublicKey => {
                write!(
                    f,
                    "invalid --expected-pubkey value (expected 64-char Ed25519 hex string or path to a file containing one)"
                )
            }
            ReportError::PublicKeyMismatch { expected, actual } => {
                write!(
                    f,
                    "Ed25519 public key mismatch: expected '{expected}', but report was signed by '{actual}'"
                )
            }
            ReportError::KeyFingerprintMismatch { expected, claimed } => {
                write!(
                    f,
                    "signing_key_fingerprint mismatch: metadata claims '{claimed}', but Ed25519 public key fingerprint is '{expected}'"
                )
            }
            ReportError::InvalidSignatureEncoding => {
                write!(f, "invalid Ed25519 signature encoding in report")
            }
            ReportError::SignatureVerificationFailed => {
                write!(f, "Ed25519 signature verification failed")
            }
            ReportError::CsvEncodeFailed(msg) => {
                write!(f, "failed to encode CSV audit report: {msg}")
            }
            ReportError::SerializeFailed => write!(f, "failed to serialize audit report"),
            ReportError::TimeError => {
                write!(f, "system clock error while formatting report timestamp")
            }
        }
    }
}

/// Reads a secret key file with symlink rejection, regular-file validation, permissive-mode
/// warning on Unix (inspected on the open handle), and strict byte bounds into `Zeroizing<String>`.
pub(crate) fn read_secret_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<String>, ReportError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ReportError::SymlinkNotAllowed(path.display().to_string()));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ReportError::SigningKeyNotFound(path.display().to_string()));
        }
        Err(_) => return Err(ReportError::KeyIoFailed),
    }

    let file = File::open(path).map_err(|_| ReportError::KeyIoFailed)?;
    let meta = file.metadata().map_err(|_| ReportError::KeyIoFailed)?;
    if !meta.is_file() {
        return Err(ReportError::NotRegularFile(path.display().to_string()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            eprintln!(
                "warning: Ed25519 signing key file '{}' has overly permissive permissions (group/other accessible); run 'chmod 600' to protect key material",
                path.display()
            );
        }
    }

    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| ReportError::KeyIoFailed)?;
    if (buf.len() as u64) > max_bytes {
        return Err(ReportError::KeyFileTooLarge { max_bytes });
    }
    let raw_bytes = std::mem::take(&mut *buf);
    match String::from_utf8(raw_bytes) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(err) => {
            let _zeroed = Zeroizing::new(err.into_bytes());
            Err(ReportError::InvalidSigningKey)
        }
    }
}

/// Loads an existing Ed25519 signing key from `key_file`, zeroizing intermediate secret buffers.
/// Never prints or includes raw private key bytes in errors or logs.
pub fn load_existing_signing_key(key_file: &Path) -> Result<SigningKey, ReportError> {
    let raw = read_secret_file_bounded(key_file, MAX_KEY_FILE_BYTES)?;
    let decoded =
        Zeroizing::new(hex::decode(raw.trim()).map_err(|_| ReportError::InvalidSigningKey)?);
    if decoded.len() != 32 {
        return Err(ReportError::InvalidSigningKey);
    }
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&decoded);
    Ok(SigningKey::from_bytes(&key_bytes))
}

/// Loads an existing Ed25519 signing key or generates a new one with 0600 permissions on Unix.
/// All intermediate private key material is wrapped in `Zeroizing` and cleared on drop.
/// Never prints or includes raw private key bytes in errors or logs.
pub fn load_or_generate_signing_key(key_file: &Path) -> Result<(SigningKey, bool), ReportError> {
    match fs::symlink_metadata(key_file) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ReportError::SymlinkNotAllowed(
                key_file.display().to_string(),
            ));
        }
        Ok(_) => return Ok((load_existing_signing_key(key_file)?, false)),
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            return Err(ReportError::KeyIoFailed);
        }
        Err(_) => {}
    }

    if let Some(parent) = key_file.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        let parent_existed = parent.exists();
        fs::create_dir_all(parent).map_err(|_| ReportError::KeyIoFailed)?;
        #[cfg(unix)]
        if !parent_existed {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let key_hex = Zeroizing::new(format!("{}\n", hex::encode(signing_key.to_bytes())));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(key_file).map_err(|_| ReportError::KeyIoFailed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| ReportError::KeyIoFailed)?;
    }
    file.write_all(key_hex.as_bytes())
        .map_err(|_| ReportError::KeyIoFailed)?;
    file.sync_all().map_err(|_| ReportError::KeyIoFailed)?;

    Ok((signing_key, true))
}

/// Extracts the Ed25519 public key (hex) from `key_file` and writes it atomically to `out_path`
/// (with `0644` permissions on Unix) for independent out-of-band distribution and
/// `--expected-pubkey` verification pinning.
pub fn export_public_key(
    key_file: &Path,
    out_path: &Path,
) -> Result<PublicKeyExportResult, ReportError> {
    let signing_key = load_existing_signing_key(key_file)?;
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

    if let Ok(meta) = fs::symlink_metadata(out_path)
        && meta.file_type().is_symlink()
    {
        return Err(ReportError::SymlinkNotAllowed(
            out_path.display().to_string(),
        ));
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
    }

    let content = format!("{public_key_hex}\n");
    write_file_atomic_with_mode(out_path, content.as_bytes(), 0o644)?;

    Ok(PublicKeyExportResult {
        public_key_path: out_path.display().to_string(),
        algorithm: SIGNATURE_ALGORITHM,
        public_key_hex,
    })
}

/// Formats a Unix timestamp (seconds since 1970-01-01T00:00:00Z) as an RFC 3339 UTC string.
pub fn format_unix_utc(secs: u64) -> String {
    let days_since_epoch = (secs / 86_400) as i64;
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian calendar).
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn default_methodology(unscanned_gaps: &[String]) -> MethodologyAndLimitations {
    let data_completeness = if unscanned_gaps.is_empty() {
        "Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height). Export fails closed if any stored donation falls outside metadata.scanned_ranges.".to_string()
    } else {
        format!(
            "Data Completeness: WARNING -- INCOMPLETE COVERAGE DETECTED. This database contains disjoint scanned block ranges with unscanned gaps ({}). Export fails closed if any stored donation falls outside metadata.scanned_ranges (before start_height, inside an unscanned gap, or above end_height), so donations confirmed inside those unscanned block heights are not included in this report. Furthermore, completeness always depends on scanning from the true wallet creation (birthday) height through the target end height using a trustworthy, fully synced Zaino indexer (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height).",
            unscanned_gaps.join(", ")
        )
    };
    MethodologyAndLimitations {
        verification_scope: "All shielded notes across Sapling, Orchard, and Ironwood (NU6.3) were detected locally via trial decryption using a read-only Unified Incoming Viewing Key (UIVK). Transparent external p2pkh receiving addresses (m/44'/133'/account'/0/i) were derived locally in consecutive dynamic gap-limit batches and queried against the local Zaino gRPC indexer until a full empty batch was observed. No seed phrase or spending key was ever requested, and no viewing key material was logged, persisted in SQLite, or transmitted over any network.".to_string(),
        cryptographic_integrity: "Cryptographic Integrity: The Ed25519 signature and SHA-256 digests (payload_sha256 and csv_sha256) prove only that audit_report.json and audit_report.csv have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.".to_string(),
        data_completeness,
        shielded_pool_limitations: "Zcash shielded pools (Sapling, Orchard, and Ironwood) cryptographically conceal sender addresses and funding provenance on-chain. An Incoming Viewing Key proves receipt of confirmed funds and exact amounts, but cannot cryptographically identify the sender or source pool for shielded transactions or shielded-to-transparent deshielding outputs. Such transactions are explicitly labeled as 'Insufficient information / Unverifiable' with sender_identified set to false. Any decrypted memo text is self-declared free text from the sender (not cryptographic proof of identity) and is redacted by default unless --include-memos is explicitly enabled.".to_string(),
        classification_definitions: vec![
            ClassificationDefinition {
                label: CLASSIFICATION_NO_RISK_INDICATORS.to_string(),
                meaning: "Observable transparent inputs or coinbase origins were inspected with no automated risk flags triggered in local verification scope. This is NOT an AML, KYC, or legal compliance clearance, and real-world identity cannot be established from chain data alone.".to_string(),
            },
            ClassificationDefinition {
                label: "Potential risk indicators detected".to_string(),
                meaning: "Observable on-chain data triggered a locally configured review indicator requiring manual compliance follow-up.".to_string(),
            },
            ClassificationDefinition {
                label: "High-risk association detected".to_string(),
                meaning: "Observable transparent input data matched a verified high-risk indicator under local screening rules.".to_string(),
            },
            ClassificationDefinition {
                label: CLASSIFICATION_UNVERIFIABLE.to_string(),
                meaning: "Sender address or funding provenance is cryptographically hidden (e.g., Sapling, Orchard, Ironwood, or shielded-funded transparent output) and cannot be verified from viewing keys alone.".to_string(),
            },
        ],
    }
}

fn summarize_report_payments(payments: &[ReportPayment]) -> Result<ReportSummary, ReportError> {
    let mut transparent = (0usize, 0u64);
    let mut sapling = (0usize, 0u64);
    let mut orchard = (0usize, 0u64);
    let mut ironwood = (0usize, 0u64);

    for payment in payments {
        match payment.pool {
            DetectedPool::Transparent => {
                transparent.0 += 1;
                transparent.1 = transparent
                    .1
                    .checked_add(payment.amount_zat)
                    .ok_or(ReportError::AmountOverflow)?;
            }
            DetectedPool::Sapling => {
                sapling.0 += 1;
                sapling.1 = sapling
                    .1
                    .checked_add(payment.amount_zat)
                    .ok_or(ReportError::AmountOverflow)?;
            }
            DetectedPool::Orchard => {
                orchard.0 += 1;
                orchard.1 = orchard
                    .1
                    .checked_add(payment.amount_zat)
                    .ok_or(ReportError::AmountOverflow)?;
            }
            DetectedPool::Ironwood => {
                ironwood.0 += 1;
                ironwood.1 = ironwood
                    .1
                    .checked_add(payment.amount_zat)
                    .ok_or(ReportError::AmountOverflow)?;
            }
        }
    }

    let total_count = transparent.0 + sapling.0 + orchard.0 + ironwood.0;
    let total_zat = transparent
        .1
        .checked_add(sapling.1)
        .and_then(|v| v.checked_add(orchard.1))
        .and_then(|v| v.checked_add(ironwood.1))
        .ok_or(ReportError::AmountOverflow)?;

    let make = |(count, zat)| PoolSummary {
        count,
        total_zat: zat,
        total_zec: format_zat_as_zec(zat),
    };

    Ok(ReportSummary {
        transparent: make(transparent),
        sapling: make(sapling),
        orchard: make(orchard),
        ironwood: make(ironwood),
        total: make((total_count, total_zat)),
    })
}

fn generate_report_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    // Format as canonical UUIDv4-style identifier prefixed with `zecaudit-`.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "zecaudit-{}-{}-{}-{}-{}",
        hex::encode(&bytes[0..4]),
        hex::encode(&bytes[4..6]),
        hex::encode(&bytes[6..8]),
        hex::encode(&bytes[8..10]),
        hex::encode(&bytes[10..16]),
    )
}

/// Computes the first 16 hex characters of SHA-256 over the 32-byte Ed25519 public key.
pub fn signing_key_fingerprint(verifying_key: &VerifyingKey) -> String {
    let full = sha256_hex(&verifying_key.to_bytes());
    full[..16].to_string()
}

fn to_report_payment(
    donation: StoredDonation,
    include_memos: bool,
    confirmations: u64,
) -> ReportPayment {
    let amount_zec = format_zat_as_zec(donation.amount_zat);
    let memo = if include_memos {
        donation.memo_text
    } else {
        None
    };
    let (verification_status, risk_assessment) = derive_verification_and_risk(
        donation.pool,
        donation.sender_identified,
        &donation.classification,
        &donation.limitations,
    );
    ReportPayment {
        network: donation.network,
        txid: donation.txid,
        pool: donation.pool,
        output_index: donation.output_index,
        amount_zat: donation.amount_zat,
        amount_zec,
        block_height: donation.block_height,
        confirmations: Some(confirmations),
        detected: donation.detected,
        sender_identified: donation.sender_identified,
        verification_status: Some(verification_status.to_string()),
        risk_assessment: Some(risk_assessment.to_string()),
        classification: donation.classification,
        limitations: donation.limitations,
        memo_status: donation.memo_status,
        memo,
    }
}

fn canonical_payload_bytes(
    metadata: &ReportMetadata,
    methodology_and_limitations: &MethodologyAndLimitations,
    summary: &ReportSummary,
    payments: &[ReportPayment],
    csv_sha256: &str,
) -> Result<Vec<u8>, ReportError> {
    let payload = CanonicalPayloadRef {
        metadata,
        methodology_and_limitations,
        summary,
        payments,
        csv_sha256,
    };
    serde_json::to_vec(&payload).map_err(|_| ReportError::SerializeFailed)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn pool_csv_name(pool: DetectedPool) -> &'static str {
    match pool {
        DetectedPool::Transparent => "transparent",
        DetectedPool::Sapling => "sapling",
        DetectedPool::Orchard => "orchard",
        DetectedPool::Ironwood => "ironwood",
    }
}

/// Neutralizes CSV formula injection (Excel/Calc/Sheets) for any cell whose first visible
/// character (after skipping whitespace and invisible format/Bidi characters) is `=`, `+`, `-`,
/// or `@`, or that starts with `=`, `+`, `-`, `@`, `\t`, `\r`, or `\n`.
pub fn sanitize_csv_cell(value: &str) -> String {
    let first = value.chars().next();
    let first_visible = value
        .chars()
        .find(|c| !c.is_whitespace() && !is_invisible_format_or_bidi(*c));
    let dangerous = matches!(first, Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\n'))
        || matches!(first_visible, Some('=' | '+' | '-' | '@'));
    if dangerous {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

/// Renders an RFC 4180 compliant, deterministically ordered CSV accounting ledger.
/// When `include_memos` is `false`, only `memo_status` is exported and memo text is omitted.
/// When `include_memos` is `true`, a sanitized `memo` column is appended.
pub fn render_audit_report_csv(
    payments: &[ReportPayment],
    include_memos: bool,
) -> Result<Vec<u8>, ReportError> {
    let mut ordered: Vec<&ReportPayment> = payments.iter().collect();
    ordered.sort_by(|a, b| {
        a.block_height
            .cmp(&b.block_height)
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| pool_csv_name(a.pool).cmp(pool_csv_name(b.pool)))
            .then_with(|| a.output_index.cmp(&b.output_index))
    });

    let mut writer = csv::Writer::from_writer(Vec::new());
    let mut header = vec![
        "network",
        "block_height",
        "confirmations",
        "txid",
        "pool",
        "output_index",
        "amount_zat",
        "amount_zec",
        "detected",
        "sender_identified",
        "verification_status",
        "risk_assessment",
        "classification",
        "limitations",
        "memo_status",
    ];
    if include_memos {
        header.push("memo");
    }
    writer
        .write_record(&header)
        .map_err(|e| ReportError::CsvEncodeFailed(e.to_string()))?;

    for payment in ordered {
        let mut row = vec![
            sanitize_csv_cell(&payment.network),
            payment.block_height.to_string(),
            payment
                .confirmations
                .map_or_else(String::new, |c| c.to_string()),
            sanitize_csv_cell(&payment.txid),
            sanitize_csv_cell(pool_csv_name(payment.pool)),
            payment.output_index.to_string(),
            payment.amount_zat.to_string(),
            payment.amount_zec.clone(),
            payment.detected.to_string(),
            payment.sender_identified.to_string(),
            sanitize_csv_cell(payment.verification_status.as_deref().unwrap_or("")),
            sanitize_csv_cell(payment.risk_assessment.as_deref().unwrap_or("")),
            sanitize_csv_cell(&payment.classification),
            sanitize_csv_cell(&payment.limitations),
            sanitize_csv_cell(payment.memo_status.as_str()),
        ];
        if include_memos {
            row.push(sanitize_csv_cell(payment.memo.as_deref().unwrap_or("")));
        }
        writer
            .write_record(&row)
            .map_err(|e| ReportError::CsvEncodeFailed(e.to_string()))?;
    }

    writer
        .into_inner()
        .map_err(|e| ReportError::CsvEncodeFailed(e.to_string()))
}

fn normalize_issuer(issuer: Option<&str>) -> Option<String> {
    issuer
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

#[cfg(unix)]
fn is_world_writable_non_sticky(mode: u32) -> bool {
    (mode & 0o002) != 0 && (mode & 0o1000) == 0
}

/// Normalizes bare filenames (whose `parent()` is `Some("")` or `None`) to `"."`.
pub(crate) fn normalized_parent_dir(target: &Path) -> &Path {
    match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Writes `bytes` to a sibling temporary file in the same directory (with `unix_mode` on Unix),
/// calls `sync_all()`, and atomically renames it into place at `target`.
fn write_file_atomic_with_mode(
    target: &Path,
    bytes: &[u8],
    unix_mode: u32,
) -> Result<(), ReportError> {
    let parent = normalized_parent_dir(target);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(parent)
            && is_world_writable_non_sticky(meta.permissions().mode())
        {
            eprintln!(
                "warning: report output directory '{}' is world-writable without the sticky bit; exported files are written with {unix_mode:04o} permissions, but a private directory (0700/0755) is recommended",
                parent.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = unix_mode;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{nanos}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(unix_mode);
        }
        let mut f = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(unix_mode))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ReportError::WriteReportFailed(err.to_string()));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ReportError::WriteReportFailed(err.to_string()));
    }

    Ok(())
}

/// Writes `bytes` atomically with `0600` permissions on Unix.
fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), ReportError> {
    write_file_atomic_with_mode(target, bytes, 0o600)
}

/// Returns `true` when `hash` is a valid 64-character ASCII hexadecimal block hash.
pub(crate) fn is_valid_block_hash_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` when `height` is positive and falls within at least one inclusive scanned range.
fn height_in_scanned_ranges(height: u64, ranges: &[(u64, u64)]) -> bool {
    height > 0 && ranges.iter().any(|&(s, e)| height >= s && height <= e)
}

/// Computes snapshot confirmations relative to `end_height`, returning an inconsistency error
/// if a database row records `block_height > end_height`.
pub(crate) fn compute_confirmations(
    txid: &str,
    block_height: u64,
    end_height: u64,
) -> Result<u64, ReportError> {
    if block_height > end_height {
        Err(ReportError::InconsistentDonationHeight {
            txid: txid.to_string(),
            block_height,
            end_height,
        })
    } else {
        Ok((end_height - block_height).saturating_add(1))
    }
}

/// Builds and signs an audit report directly from an open `AuditStore`, returning
/// both the signed report structure and the exact deterministic CSV bytes.
pub fn build_signed_report(
    store: &AuditStore,
    signing_key: &SigningKey,
    include_memos: bool,
    issuer: Option<&str>,
    min_confirmations: u64,
    network: Option<&str>,
) -> Result<(SignedAuditReport, Vec<u8>), ReportError> {
    let snapshot = store.load_report_snapshot(network)?.ok_or_else(|| {
        if let Some(net) = network {
            ReportError::NoScanRunsForNetwork(net.to_string())
        } else {
            ReportError::NoScanRunsFound
        }
    })?;

    if let Some(rollback_height) = snapshot.network_state.pending_rollback_height {
        return Err(ReportError::PendingRollbackRecovery {
            network: snapshot.coverage_tip_run.network,
            rollback_height,
        });
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ReportError::TimeError)?
        .as_secs();

    let coverage_tip_run = snapshot.coverage_tip_run;
    let effective_transparent_gap_limit = snapshot.effective_transparent_gap_limit;
    let total_scan_runs = snapshot.total_scan_runs;
    let stored_donations = snapshot.donations;
    let cum_start = snapshot.coverage.min_start_height;
    let cum_end = snapshot.coverage.max_end_height;
    let raw_scanned_ranges = snapshot.coverage.scanned_ranges;
    if cum_start == 0
        || cum_start > cum_end
        || raw_scanned_ranges.is_empty()
        || raw_scanned_ranges.iter().any(|&(s, e)| s == 0 || s > e)
    {
        return Err(ReportError::CorruptCoverage {
            start_height: cum_start,
            end_height: cum_end,
        });
    }
    let scanned_ranges: Vec<String> = raw_scanned_ranges
        .iter()
        .map(|&(s, e)| format!("{s}..={e}"))
        .collect();
    let unscanned_gaps: Vec<String> = snapshot
        .coverage
        .unscanned_gaps
        .into_iter()
        .map(|(s, e)| format!("{s}..={e}"))
        .collect();
    let coverage_complete = snapshot.coverage.coverage_complete;

    if !is_valid_block_hash_hex(&snapshot.end_block_hash) {
        return Err(ReportError::InvalidEndBlockHash {
            end_height: cum_end,
        });
    }

    let scanned_height_range = if coverage_complete {
        format!("{cum_start}..={cum_end}")
    } else {
        format!(
            "{} (GAPS: {})",
            scanned_ranges.join(", "),
            unscanned_gaps.join(", ")
        )
    };
    let effective_min_conf = min_confirmations.max(1);
    let mut payments: Vec<ReportPayment> = Vec::with_capacity(stored_donations.len());
    let mut excluded_unconfirmed_count = 0usize;
    for donation in stored_donations {
        let confirmations = compute_confirmations(&donation.txid, donation.block_height, cum_end)?;
        if !height_in_scanned_ranges(donation.block_height, &raw_scanned_ranges) {
            return Err(ReportError::DonationOutsideCoverage {
                txid: donation.txid,
                block_height: donation.block_height,
                scanned_ranges: scanned_ranges.join(", "),
            });
        }
        if confirmations < effective_min_conf {
            excluded_unconfirmed_count += 1;
            continue;
        }
        payments.push(to_report_payment(donation, include_memos, confirmations));
    }
    payments.sort_by(|a, b| {
        a.block_height
            .cmp(&b.block_height)
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| pool_csv_name(a.pool).cmp(pool_csv_name(b.pool)))
            .then_with(|| a.output_index.cmp(&b.output_index))
    });
    let summary = summarize_report_payments(&payments)?;

    let report_id = generate_report_id();
    let fingerprint = signing_key_fingerprint(&signing_key.verifying_key());
    let methodology_and_limitations = default_methodology(&unscanned_gaps);
    let metadata = ReportMetadata {
        tool_name: env!("CARGO_PKG_NAME").to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        report_schema_version: REPORT_SCHEMA_VERSION.to_string(),
        report_id: Some(report_id),
        signing_key_fingerprint: Some(fingerprint),
        issuer: normalize_issuer(issuer),
        network: coverage_tip_run.network,
        start_height: cum_start,
        end_height: cum_end,
        scanned_height_range,
        scanned_ranges,
        unscanned_gaps: Some(unscanned_gaps),
        coverage_complete: Some(coverage_complete),
        min_confirmations_applied: Some(effective_min_conf),
        excluded_unconfirmed_count: Some(excluded_unconfirmed_count),
        end_block_hash: snapshot.end_block_hash,
        transparent_gap_limit: effective_transparent_gap_limit,
        latest_scan_run_id: coverage_tip_run.id,
        latest_scan_at_utc: format_unix_utc(coverage_tip_run.scanned_at_unix),
        total_scan_runs,
        memos_included: include_memos,
        generated_at_utc: format_unix_utc(now_unix),
    };

    let csv_bytes = render_audit_report_csv(&payments, include_memos)?;
    let csv_sha256 = sha256_hex(&csv_bytes);

    let canonical_bytes = canonical_payload_bytes(
        &metadata,
        &methodology_and_limitations,
        &summary,
        &payments,
        &csv_sha256,
    )?;
    let payload_sha256 = sha256_hex(&canonical_bytes);
    let signature = signing_key.sign(&canonical_bytes);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let signature_hex = hex::encode(signature.to_bytes());

    let report = SignedAuditReport {
        metadata,
        methodology_and_limitations,
        summary,
        payments,
        csv_sha256,
        signature: ReportSignature {
            algorithm: SIGNATURE_ALGORITHM.to_string(),
            public_key_hex,
            payload_sha256,
            signature_hex,
        },
    };

    Ok((report, csv_bytes))
}

/// Exports signed `audit_report.json`, deterministic `audit_report.csv`, and formatted
/// `audit_report.pdf` atomically into `out_dir`, reading SQLite strictly in read-only mode.
pub fn export_reports(
    db_path: &Path,
    key_file: &Path,
    out_dir: &Path,
    include_memos: bool,
    issuer: Option<&str>,
    min_confirmations: u64,
    network: Option<&str>,
) -> Result<ExportResult, ReportError> {
    let store = AuditStore::open_read_only(db_path)?;
    let (signing_key, signing_key_generated) = load_or_generate_signing_key(key_file)?;
    let (report, csv_bytes) = build_signed_report(
        &store,
        &signing_key,
        include_memos,
        issuer,
        min_confirmations,
        network,
    )?;

    fs::create_dir_all(out_dir).map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;

    let json_path: PathBuf = out_dir.join("audit_report.json");
    let csv_path: PathBuf = out_dir.join("audit_report.csv");
    let pdf_path: PathBuf = out_dir.join("audit_report.pdf");

    write_file_atomic(&csv_path, &csv_bytes)?;

    let json_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&report).map_err(|_| ReportError::SerializeFailed)?
    );
    write_file_atomic(&json_path, json_text.as_bytes())?;

    let pdf_bytes = render_audit_report_pdf(&report);
    write_file_atomic(&pdf_path, &pdf_bytes)?;

    Ok(ExportResult {
        json_report_path: json_path.display().to_string(),
        csv_report_path: csv_path.display().to_string(),
        pdf_report_path: pdf_path.display().to_string(),
        report_id: report.metadata.report_id.unwrap_or_default(),
        signing_key_fingerprint: report.metadata.signing_key_fingerprint.unwrap_or_default(),
        signing_key_generated,
        memos_included: include_memos,
        min_confirmations_applied: report
            .metadata
            .min_confirmations_applied
            .unwrap_or(min_confirmations.max(1)),
        excluded_unconfirmed_count: report.metadata.excluded_unconfirmed_count.unwrap_or(0),
        issuer: report.metadata.issuer,
        algorithm: SIGNATURE_ALGORITHM,
        public_key_hex: report.signature.public_key_hex,
        payload_sha256: report.signature.payload_sha256,
        csv_sha256: report.csv_sha256,
        payments_count: report.payments.len(),
    })
}

/// Verifies a signed JSON audit report string by recomputing SHA-256 and checking Ed25519.
pub fn verify_report_json(json_text: &str) -> Result<SignedAuditReport, ReportError> {
    let report: SignedAuditReport = serde_json::from_str(json_text)
        .map_err(|e| ReportError::InvalidReportJson(e.to_string()))?;

    if report.signature.algorithm != SIGNATURE_ALGORITHM {
        return Err(ReportError::UnsupportedAlgorithm(
            report.signature.algorithm,
        ));
    }

    let canonical_bytes = canonical_payload_bytes(
        &report.metadata,
        &report.methodology_and_limitations,
        &report.summary,
        &report.payments,
        &report.csv_sha256,
    )?;

    let computed_hash = sha256_hex(&canonical_bytes);
    if computed_hash != report.signature.payload_sha256 {
        return Err(ReportError::HashMismatch);
    }

    let pk_vec =
        hex::decode(&report.signature.public_key_hex).map_err(|_| ReportError::InvalidPublicKey)?;
    let pk_bytes: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| ReportError::InvalidPublicKey)?;
    let verifying_key =
        VerifyingKey::from_bytes(&pk_bytes).map_err(|_| ReportError::InvalidPublicKey)?;

    if let Some(ref claimed_fp) = report.metadata.signing_key_fingerprint {
        let actual_fp = signing_key_fingerprint(&verifying_key);
        if claimed_fp != &actual_fp {
            return Err(ReportError::KeyFingerprintMismatch {
                expected: actual_fp,
                claimed: claimed_fp.clone(),
            });
        }
    }

    let sig_vec = hex::decode(&report.signature.signature_hex)
        .map_err(|_| ReportError::InvalidSignatureEncoding)?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| ReportError::InvalidSignatureEncoding)?;
    let signature = Signature::from_bytes(&sig_bytes);

    verifying_key
        .verify_strict(&canonical_bytes, &signature)
        .map_err(|_| ReportError::SignatureVerificationFailed)?;

    let is_non_legacy =
        report.metadata.report_id.is_some() || report.metadata.signing_key_fingerprint.is_some();
    if (report.metadata.end_block_hash.is_empty() && is_non_legacy)
        || (!report.metadata.end_block_hash.is_empty()
            && !is_valid_block_hash_hex(&report.metadata.end_block_hash))
    {
        return Err(ReportError::InvalidEndBlockHash {
            end_height: report.metadata.end_height,
        });
    }

    Ok(report)
}

/// Reads an audit report JSON file with regular-file validation and a strict byte limit.
pub(crate) fn read_report_json_bounded(path: &Path, max_bytes: u64) -> Result<String, ReportError> {
    let file = File::open(path).map_err(|e| ReportError::ReadReportFailed(e.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| ReportError::ReadReportFailed(e.to_string()))?;
    if !meta.is_file() {
        return Err(ReportError::NotRegularFile(path.display().to_string()));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ReportError::ReadReportFailed(e.to_string()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(ReportError::ReportFileTooLarge { max_bytes });
    }
    String::from_utf8(buf).map_err(|e| ReportError::ReadReportFailed(e.to_string()))
}

/// Reads an `--expected-pubkey` file with regular-file validation and a strict byte limit.
pub(crate) fn read_expected_pubkey_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<String, ReportError> {
    let file = File::open(path).map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    let meta = file
        .metadata()
        .map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    if !meta.is_file() {
        return Err(ReportError::NotRegularFile(path.display().to_string()));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    if (buf.len() as u64) > max_bytes {
        return Err(ReportError::KeyFileTooLarge { max_bytes });
    }
    String::from_utf8(buf).map_err(|_| ReportError::InvalidExpectedPublicKey)
}

/// Streams a file in fixed-size chunks to compute lowercase hex SHA-256 with O(1) memory,
/// rejecting non-regular files and streams exceeding `max_bytes`.
pub(crate) fn hash_file_sha256_streaming(
    path: &Path,
    max_bytes: u64,
) -> Result<String, ReportError> {
    let mut file = File::open(path).map_err(|e| ReportError::ReadCsvFailed(e.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| ReportError::ReadCsvFailed(e.to_string()))?;
    if !meta.is_file() {
        return Err(ReportError::NotRegularFile(path.display().to_string()));
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CSV_HASH_CHUNK_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ReportError::ReadCsvFailed(e.to_string()))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > max_bytes {
            return Err(ReportError::CsvFileTooLarge { max_bytes });
        }
        hasher.update(&buf[..n]);
    }

    Ok(hex::encode(hasher.finalize()))
}

fn resolve_expected_pubkey(spec: &str) -> Result<String, ReportError> {
    let raw = if fs::metadata(spec).is_ok_and(|m| m.is_file()) {
        read_expected_pubkey_file_bounded(Path::new(spec), MAX_KEY_FILE_BYTES)?
    } else {
        spec.to_string()
    };
    let trimmed = raw.trim();
    let pk_vec = hex::decode(trimmed).map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    let pk_bytes: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    VerifyingKey::from_bytes(&pk_bytes).map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    Ok(hex::encode(pk_bytes))
}

/// Reads and verifies a signed JSON audit report from disk.
/// - If `options.expected_pubkey` is supplied (as hex or file path), pins `public_key_hex`
///   and rejects mismatches with `ReportError::PublicKeyMismatch`. Otherwise emits a warning
///   on `stderr` noting that verification relied on the embedded key.
/// - Whenever `csv_sha256` is non-empty, requires verifying either `options.csv_override` or
///   the sibling `audit_report.csv`, failing with `ReportError::CsvFileMissing` if absent
///   unless `options.json_only` is explicitly `true`.
pub fn verify_report_file(
    report_path: &Path,
    options: VerifyOptions<'_>,
) -> Result<SignedAuditReport, ReportError> {
    let json_text = read_report_json_bounded(report_path, MAX_REPORT_JSON_BYTES)?;
    let report = verify_report_json(&json_text)?;

    match options.expected_pubkey {
        Some(spec) => {
            let expected_hex = resolve_expected_pubkey(spec)?;
            let actual_hex = report.signature.public_key_hex.to_ascii_lowercase();
            if expected_hex != actual_hex {
                return Err(ReportError::PublicKeyMismatch {
                    expected: expected_hex,
                    actual: report.signature.public_key_hex,
                });
            }
        }
        None => {
            eprintln!(
                "warning: --expected-pubkey not supplied; verified signature against the public key embedded inside the report itself ({}). Pass --expected-pubkey <HEX_OR_FILE> to pin the issuer's official public key.",
                report.signature.public_key_hex
            );
        }
    }

    let csv_to_verify: Option<PathBuf> = if let Some(path) = options.csv_override {
        Some(path.to_path_buf())
    } else if options.json_only || report.csv_sha256.is_empty() {
        None
    } else {
        let sibling = report_path.with_file_name("audit_report.csv");
        if !sibling.exists() {
            return Err(ReportError::CsvFileMissing(sibling.display().to_string()));
        }
        Some(sibling)
    };

    if let Some(csv_path) = csv_to_verify {
        let computed_csv_hash = hash_file_sha256_streaming(&csv_path, MAX_REPORT_CSV_BYTES)?;
        if computed_csv_hash != report.csv_sha256 {
            return Err(ReportError::CsvHashMismatch);
        }
    }

    Ok(report)
}

// ---------------------------------------------------------------------------
// Pure-Rust PDF rendering using standard built-in PDF Type1 fonts
// (Helvetica, Helvetica-Bold, Courier) with zero external font dependencies.
// ---------------------------------------------------------------------------

const PAGE_WIDTH: f32 = 595.0; // A4 width in points
const PAGE_HEIGHT: f32 = 842.0; // A4 height in points
const MARGIN_X: f32 = 46.0;
const MARGIN_TOP: f32 = 48.0;
const MARGIN_BOTTOM: f32 = 52.0;

const FONT_REGULAR: Name<'static> = Name(b"F1");
const FONT_BOLD: Name<'static> = Name(b"F2");
const FONT_MONO: Name<'static> = Name(b"F3");

#[derive(Clone, Copy)]
enum PdfFont {
    Regular,
    Bold,
    Mono,
}

impl PdfFont {
    fn name(self) -> Name<'static> {
        match self {
            PdfFont::Regular => FONT_REGULAR,
            PdfFont::Bold => FONT_BOLD,
            PdfFont::Mono => FONT_MONO,
        }
    }
}

struct PdfLayout {
    pages: Vec<Content>,
    current: Content,
    y: f32,
}

impl PdfLayout {
    fn new() -> Self {
        Self {
            pages: Vec::new(),
            current: Content::new(),
            y: PAGE_HEIGHT - MARGIN_TOP,
        }
    }

    fn ensure_space(&mut self, needed: f32) {
        if self.y - needed < MARGIN_BOTTOM {
            let finished = std::mem::replace(&mut self.current, Content::new());
            self.pages.push(finished);
            self.y = PAGE_HEIGHT - MARGIN_TOP;
        }
    }

    fn draw_text_at(
        &mut self,
        x: f32,
        y: f32,
        font: PdfFont,
        size: f32,
        text: &str,
        rgb: (f32, f32, f32),
    ) {
        let ascii = sanitize_pdf_ascii(text);
        self.current.save_state();
        self.current.set_fill_rgb(rgb.0, rgb.1, rgb.2);
        self.current.begin_text();
        self.current.set_font(font.name(), size);
        self.current.next_line(x, y);
        self.current.show(Str(ascii.as_bytes()));
        self.current.end_text();
        self.current.restore_state();
    }

    fn draw_line(&mut self, y: f32, width: f32, rgb: (f32, f32, f32)) {
        self.current.save_state();
        self.current.set_stroke_rgb(rgb.0, rgb.1, rgb.2);
        self.current.set_line_width(width);
        self.current.move_to(MARGIN_X, y);
        self.current.line_to(PAGE_WIDTH - MARGIN_X, y);
        self.current.stroke();
        self.current.restore_state();
    }

    fn draw_filled_rect(&mut self, x: f32, y: f32, w: f32, h: f32, rgb: (f32, f32, f32)) {
        self.current.save_state();
        self.current.set_fill_rgb(rgb.0, rgb.1, rgb.2);
        self.current.rect(x, y, w, h);
        self.current.fill_nonzero();
        self.current.restore_state();
    }

    fn add_section_heading(&mut self, title: &str) {
        self.ensure_space(34.0);
        self.y -= 8.0;
        self.draw_text_at(
            MARGIN_X,
            self.y,
            PdfFont::Bold,
            12.0,
            title,
            (0.10, 0.22, 0.38),
        );
        self.y -= 5.0;
        self.draw_line(self.y, 0.8, (0.75, 0.80, 0.88));
        self.y -= 14.0;
    }

    fn add_wrapped_paragraph(
        &mut self,
        text: &str,
        font: PdfFont,
        size: f32,
        max_chars: usize,
        leading: f32,
        rgb: (f32, f32, f32),
    ) {
        for line in wrap_words(text, max_chars) {
            self.ensure_space(leading + 2.0);
            self.draw_text_at(MARGIN_X, self.y, font, size, &line, rgb);
            self.y -= leading;
        }
        self.y -= 4.0;
    }

    fn add_labeled_value(&mut self, label: &str, value: &str, mono_value: bool) {
        self.ensure_space(15.0);
        self.draw_text_at(
            MARGIN_X,
            self.y,
            PdfFont::Bold,
            9.5,
            label,
            (0.20, 0.20, 0.20),
        );
        let font = if mono_value {
            PdfFont::Mono
        } else {
            PdfFont::Regular
        };
        self.draw_text_at(
            MARGIN_X + 145.0,
            self.y,
            font,
            9.0,
            value,
            (0.12, 0.12, 0.12),
        );
        self.y -= 14.0;
    }

    fn finish_pages(mut self) -> Vec<Content> {
        self.pages.push(self.current);
        let total = self.pages.len();
        for (idx, content) in self.pages.iter_mut().enumerate() {
            let footer = format!(
                "ZecAudit Local-First Verifiable Donation Audit Report  |  Page {} of {}",
                idx + 1,
                total
            );
            content.save_state();
            content.set_stroke_rgb(0.82, 0.84, 0.88);
            content.set_line_width(0.5);
            content.move_to(MARGIN_X, MARGIN_BOTTOM - 12.0);
            content.line_to(PAGE_WIDTH - MARGIN_X, MARGIN_BOTTOM - 12.0);
            content.stroke();
            content.set_fill_rgb(0.42, 0.45, 0.50);
            content.begin_text();
            content.set_font(FONT_REGULAR, 8.0);
            content.next_line(MARGIN_X, MARGIN_BOTTOM - 24.0);
            content.show(Str(footer.as_bytes()));
            content.end_text();
            content.restore_state();
        }
        self.pages
    }
}

fn sanitize_pdf_ascii(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            ' '..='~' => c,
            '\u{2013}' | '\u{2014}' => '-',
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201C}' | '\u{201D}' => '"',
            '\t' | '\n' | '\r' => ' ',
            _ => '?',
        })
        .collect()
}

/// Wraps text to lines of at most `max_chars` characters, breaking long unbroken tokens
/// (such as URLs or long hashes without whitespace) cleanly so nothing overflows PDF margins.
pub fn wrap_words(text: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(1);
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_len = 0usize;

    for word in text.split_whitespace() {
        let word_chars: Vec<char> = word.chars().collect();
        if word_chars.len() > limit {
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
                current_len = 0;
            }
            for chunk in word_chars.chunks(limit) {
                let piece: String = chunk.iter().collect();
                if chunk.len() == limit {
                    lines.push(piece);
                } else {
                    current = piece;
                    current_len = chunk.len();
                }
            }
            continue;
        }

        if current.is_empty() {
            current.push_str(word);
            current_len = word_chars.len();
        } else if current_len + 1 + word_chars.len() <= limit {
            current.push(' ');
            current.push_str(word);
            current_len += 1 + word_chars.len();
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
            current_len = word_chars.len();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn wrap_fixed_chunks(text: &str, chunk_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let end = (i + chunk_len).min(bytes.len());
        out.push(String::from_utf8_lossy(&bytes[i..end]).into_owned());
        i = end;
    }
    out
}

fn pool_display_name(pool: DetectedPool) -> &'static str {
    match pool {
        DetectedPool::Transparent => "Transparent",
        DetectedPool::Sapling => "Sapling",
        DetectedPool::Orchard => "Orchard",
        DetectedPool::Ironwood => "Ironwood (NU6.3)",
    }
}

/// Maximum character width for a single Helvetica-Bold 8.5pt line inside the shaded
/// Section 3 donation header box (`491 pt` usable width inside A4 margins).
pub(crate) const DONATION_HEADER_MAX_CHARS: usize = 88;

/// Formats the shaded Section 3 donation card header into 1 or 2 bounded lines so extreme
/// Mainnet block heights and theoretical maximum Zcash amounts (`21000000.00000000 ZEC` /
/// `2100000000000000 zat`) never overlap or overflow the right margin.
pub(crate) fn format_donation_header_lines(idx: usize, payment: &ReportPayment) -> Vec<String> {
    let conf_suffix = payment
        .confirmations
        .map(|c| format!(" | Conf: {c}"))
        .unwrap_or_default();
    let left_header = format!(
        "#{} | Height {}{} | Pool: {} | Out #{}",
        idx + 1,
        payment.block_height,
        conf_suffix,
        pool_display_name(payment.pool),
        payment.output_index,
    );
    let amount_header = format!("{} ZEC ({} zat)", payment.amount_zec, payment.amount_zat);
    let combined = format!("{left_header} | {amount_header}");
    if combined.len() <= DONATION_HEADER_MAX_CHARS {
        vec![combined]
    } else {
        let mut lines = wrap_words(&left_header, DONATION_HEADER_MAX_CHARS);
        lines.extend(wrap_words(&amount_header, DONATION_HEADER_MAX_CHARS));
        lines
    }
}

/// Renders a formatted, multi-page A4 English audit report PDF using built-in standard PDF fonts.
pub fn render_audit_report_pdf(report: &SignedAuditReport) -> Vec<u8> {
    let mut layout = PdfLayout::new();

    // Header banner
    let banner_h = 52.0;
    let banner_y = layout.y - banner_h + 14.0;
    layout.draw_filled_rect(
        MARGIN_X,
        banner_y,
        PAGE_WIDTH - 2.0 * MARGIN_X,
        banner_h,
        (0.10, 0.22, 0.38),
    );
    layout.draw_text_at(
        MARGIN_X + 14.0,
        banner_y + 30.0,
        PdfFont::Bold,
        16.0,
        "ZecAudit - Verifiable Zcash Donation Audit Report",
        (1.0, 1.0, 1.0),
    );
    let subtitle = format!(
        "Local-First Selective Disclosure Report  |  Network: {}  |  Tool v{}",
        report.metadata.network.to_uppercase(),
        report.metadata.tool_version
    );
    layout.draw_text_at(
        MARGIN_X + 14.0,
        banner_y + 12.0,
        PdfFont::Regular,
        9.5,
        &subtitle,
        (0.84, 0.90, 0.96),
    );
    layout.y = banner_y - 18.0;

    // Section 1: Metadata
    layout.add_section_heading("1. Audit Metadata");
    if let Some(report_id) = &report.metadata.report_id {
        layout.add_labeled_value("Report ID:", report_id, true);
    }
    if let Some(fp) = &report.metadata.signing_key_fingerprint {
        layout.add_labeled_value("Signing Key Fingerprint:", fp, true);
    }
    if let Some(issuer) = &report.metadata.issuer {
        let safe_issuer = sanitize_pdf_ascii(issuer);
        let wrapped = wrap_words(&safe_issuer, 68);
        for (idx, line) in wrapped.iter().enumerate() {
            let label = if idx == 0 { "Issuer:" } else { "" };
            layout.add_labeled_value(label, line, false);
        }
    }
    layout.add_labeled_value(
        "Tool & Schema:",
        &format!(
            "{} v{} (schema {})",
            report.metadata.tool_name,
            report.metadata.tool_version,
            report.metadata.report_schema_version
        ),
        false,
    );
    layout.add_labeled_value("Network:", &report.metadata.network, false);
    let range_display = format!("{} (inclusive)", report.metadata.scanned_height_range);
    for (idx, line) in wrap_words(&range_display, 68).iter().enumerate() {
        let label = if idx == 0 {
            "Scanned Height Range:"
        } else {
            ""
        };
        layout.add_labeled_value(label, line, false);
    }
    if report.metadata.coverage_complete == Some(false) {
        let gaps_str = report
            .metadata
            .unscanned_gaps
            .as_deref()
            .unwrap_or(&[])
            .join(", ");
        let warning = format!("WARNING - INCOMPLETE COVERAGE (unscanned gaps: {gaps_str})");
        for (idx, line) in wrap_words(&warning, 66).iter().enumerate() {
            layout.ensure_space(15.0);
            if idx == 0 {
                layout.draw_text_at(
                    MARGIN_X,
                    layout.y,
                    PdfFont::Bold,
                    9.5,
                    "Coverage Status:",
                    (0.68, 0.12, 0.12),
                );
            }
            layout.draw_text_at(
                MARGIN_X + 145.0,
                layout.y,
                PdfFont::Bold,
                9.0,
                line,
                (0.68, 0.12, 0.12),
            );
            layout.y -= 14.0;
        }
    } else if report.metadata.coverage_complete == Some(true) {
        layout.add_labeled_value(
            "Coverage Status:",
            "Complete (contiguous scanned range)",
            false,
        );
    }
    if !report.metadata.end_block_hash.is_empty() {
        layout.add_labeled_value("End Block Hash:", &report.metadata.end_block_hash, true);
    }
    layout.add_labeled_value(
        "Transparent Gap Limit:",
        &format!(
            "{} p2pkh indices (min effective across covered heights)",
            report.metadata.transparent_gap_limit
        ),
        false,
    );
    layout.add_labeled_value(
        "Tip Scan Run:",
        &format!(
            "Run #{} at {} ({} total runs)",
            report.metadata.latest_scan_run_id,
            report.metadata.latest_scan_at_utc,
            report.metadata.total_scan_runs
        ),
        false,
    );
    if let Some(min_conf) = report.metadata.min_confirmations_applied {
        let excluded = report.metadata.excluded_unconfirmed_count.unwrap_or(0);
        let conf_text = if excluded > 0 {
            format!("{min_conf} block(s) ({excluded} payment(s) excluded below threshold)")
        } else {
            format!("{min_conf} block(s) (0 excluded)")
        };
        layout.add_labeled_value("Min Confirmations:", &conf_text, false);
    }
    layout.add_labeled_value(
        "Memo Disclosure:",
        if report.metadata.memos_included {
            "Included (opt-in via --include-memos)"
        } else {
            "Redacted by default (pass --include-memos to disclose)"
        },
        false,
    );
    layout.add_labeled_value(
        "Report Generated (UTC):",
        &report.metadata.generated_at_utc,
        false,
    );
    layout.add_labeled_value(
        "Confirmation Snapshot:",
        &format!(
            "Measured at end_height {} (not live chain tip)",
            report.metadata.end_height
        ),
        false,
    );

    // Section 2: Summary Table
    layout.add_section_heading("2. Donation Summary by Pool");
    layout.ensure_space(120.0);

    // Table header bar
    let row_h = 18.0;
    layout.draw_filled_rect(
        MARGIN_X,
        layout.y - 4.0,
        PAGE_WIDTH - 2.0 * MARGIN_X,
        row_h,
        (0.92, 0.94, 0.97),
    );
    layout.draw_text_at(
        MARGIN_X + 8.0,
        layout.y + 1.0,
        PdfFont::Bold,
        9.5,
        "Value Pool",
        (0.10, 0.22, 0.38),
    );
    layout.draw_text_at(
        MARGIN_X + 175.0,
        layout.y + 1.0,
        PdfFont::Bold,
        9.5,
        "Payments",
        (0.10, 0.22, 0.38),
    );
    layout.draw_text_at(
        MARGIN_X + 255.0,
        layout.y + 1.0,
        PdfFont::Bold,
        9.5,
        "Total (ZEC)",
        (0.10, 0.22, 0.38),
    );
    layout.draw_text_at(
        MARGIN_X + 375.0,
        layout.y + 1.0,
        PdfFont::Bold,
        9.5,
        "Total (zatoshi)",
        (0.10, 0.22, 0.38),
    );
    layout.y -= row_h;

    let summary_rows = [
        ("Transparent (p2pkh)", &report.summary.transparent, false),
        ("Sapling", &report.summary.sapling, false),
        ("Orchard", &report.summary.orchard, false),
        ("Ironwood (NU6.3)", &report.summary.ironwood, false),
        ("TOTAL", &report.summary.total, true),
    ];

    for (label, stats, is_total) in summary_rows {
        if is_total {
            layout.draw_line(layout.y + 12.0, 0.8, (0.45, 0.50, 0.58));
            layout.draw_filled_rect(
                MARGIN_X,
                layout.y - 4.0,
                PAGE_WIDTH - 2.0 * MARGIN_X,
                row_h,
                (0.95, 0.96, 0.98),
            );
        }
        let font = if is_total {
            PdfFont::Bold
        } else {
            PdfFont::Regular
        };
        layout.draw_text_at(
            MARGIN_X + 8.0,
            layout.y + 1.0,
            font,
            9.5,
            label,
            (0.12, 0.12, 0.12),
        );
        layout.draw_text_at(
            MARGIN_X + 175.0,
            layout.y + 1.0,
            PdfFont::Mono,
            9.0,
            &stats.count.to_string(),
            (0.12, 0.12, 0.12),
        );
        layout.draw_text_at(
            MARGIN_X + 255.0,
            layout.y + 1.0,
            PdfFont::Mono,
            9.0,
            &stats.total_zec,
            (0.12, 0.12, 0.12),
        );
        layout.draw_text_at(
            MARGIN_X + 375.0,
            layout.y + 1.0,
            PdfFont::Mono,
            9.0,
            &stats.total_zat.to_string(),
            (0.12, 0.12, 0.12),
        );
        layout.y -= row_h;
    }
    layout.y -= 6.0;

    // Section 3: Confirmed Donations Table / Detailed Entries
    layout.add_section_heading("3. Confirmed Donations");
    layout.add_wrapped_paragraph(
        &format!(
            "Note: Confirmation counts (Conf) reflect a snapshot measured at end_height {} and do not update automatically as later blocks are mined.",
            report.metadata.end_height
        ),
        PdfFont::Regular,
        8.5,
        96,
        11.5,
        (0.32, 0.36, 0.42),
    );
    if report.payments.is_empty() {
        let excluded = report.metadata.excluded_unconfirmed_count.unwrap_or(0);
        let empty_message = if excluded > 0 {
            let min_conf = report.metadata.min_confirmations_applied.unwrap_or(1);
            format!(
                "No donations met the --min-confirmations {min_conf} threshold ({excluded} recorded payment(s) excluded below the confirmation threshold)."
            )
        } else {
            "No confirmed donations were recorded for the scanned block range.".to_string()
        };
        layout.add_wrapped_paragraph(
            &empty_message,
            PdfFont::Regular,
            9.5,
            92,
            13.0,
            (0.25, 0.25, 0.25),
        );
    } else {
        for (idx, payment) in report.payments.iter().enumerate() {
            let header_lines = format_donation_header_lines(idx, payment);
            let header_line_h = 12.0;
            let header_rect_h = (header_lines.len() as f32) * header_line_h + 4.0;
            layout
                .ensure_space(98.0 + (header_lines.len().saturating_sub(1) as f32) * header_line_h);
            let rect_bottom =
                layout.y - (header_lines.len().saturating_sub(1) as f32) * header_line_h - 3.0;
            layout.draw_filled_rect(
                MARGIN_X,
                rect_bottom,
                PAGE_WIDTH - 2.0 * MARGIN_X,
                header_rect_h,
                (0.95, 0.96, 0.98),
            );
            for (line_idx, line) in header_lines.iter().enumerate() {
                layout.draw_text_at(
                    MARGIN_X + 6.0,
                    layout.y + 1.0 - (line_idx as f32) * header_line_h,
                    PdfFont::Bold,
                    8.5,
                    line,
                    (0.10, 0.22, 0.38),
                );
            }
            layout.y -= header_rect_h + 1.0;

            layout.draw_text_at(
                MARGIN_X + 6.0,
                layout.y,
                PdfFont::Bold,
                8.5,
                "TXID:",
                (0.25, 0.25, 0.25),
            );
            layout.draw_text_at(
                MARGIN_X + 42.0,
                layout.y,
                PdfFont::Mono,
                8.2,
                &payment.txid,
                (0.12, 0.12, 0.12),
            );
            layout.y -= 12.5;

            let meta_line = format!(
                "Detected: {}  |  Sender Identified: {}  |  Classification: {}",
                payment.detected, payment.sender_identified, payment.classification
            );
            for line in wrap_words(&meta_line, 94) {
                layout.ensure_space(12.0);
                layout.draw_text_at(
                    MARGIN_X + 6.0,
                    layout.y,
                    PdfFont::Regular,
                    8.4,
                    &line,
                    (0.15, 0.15, 0.15),
                );
                layout.y -= 11.5;
            }

            if let Some(vs) = &payment.verification_status {
                let risk = payment.risk_assessment.as_deref().unwrap_or("");
                let axes_line = format!("Verification: {vs}  |  Risk: {risk}");
                for line in wrap_words(&axes_line, 94) {
                    layout.ensure_space(12.0);
                    layout.draw_text_at(
                        MARGIN_X + 6.0,
                        layout.y,
                        PdfFont::Regular,
                        8.2,
                        &line,
                        (0.18, 0.24, 0.32),
                    );
                    layout.y -= 11.5;
                }
            }

            for line in wrap_words(&format!("Limitations: {}", payment.limitations), 96) {
                layout.ensure_space(12.0);
                layout.draw_text_at(
                    MARGIN_X + 6.0,
                    layout.y,
                    PdfFont::Regular,
                    8.2,
                    &line,
                    (0.32, 0.34, 0.38),
                );
                layout.y -= 11.5;
            }

            let memo_display = if report.metadata.memos_included {
                match &payment.memo {
                    Some(text) => format!("Memo ({}): {}", payment.memo_status.as_str(), text),
                    None => format!("Memo Status: {}", payment.memo_status.as_str()),
                }
            } else if payment.memo_status == MemoStatus::Text {
                format!(
                    "Memo Status: {} ([REDACTED - pass --include-memos to disclose])",
                    payment.memo_status.as_str()
                )
            } else {
                format!("Memo Status: {}", payment.memo_status.as_str())
            };
            for line in wrap_words(&memo_display, 96) {
                layout.ensure_space(12.0);
                layout.draw_text_at(
                    MARGIN_X + 6.0,
                    layout.y,
                    PdfFont::Regular,
                    8.2,
                    &line,
                    (0.22, 0.25, 0.30),
                );
                layout.y -= 11.5;
            }
            layout.y -= 6.0;
        }
    }

    // Section 4: Methodology & Cryptographic Limitations
    layout.add_section_heading("4. Methodology & Cryptographic Limitations");
    layout.ensure_space(20.0);
    layout.draw_text_at(
        MARGIN_X,
        layout.y,
        PdfFont::Bold,
        9.5,
        "Verification Scope",
        (0.15, 0.15, 0.15),
    );
    layout.y -= 13.0;
    layout.add_wrapped_paragraph(
        &report.methodology_and_limitations.verification_scope,
        PdfFont::Regular,
        9.0,
        94,
        12.5,
        (0.18, 0.18, 0.18),
    );

    layout.ensure_space(20.0);
    layout.draw_text_at(
        MARGIN_X,
        layout.y,
        PdfFont::Bold,
        9.5,
        "Cryptographic Integrity vs. Data Completeness",
        (0.15, 0.15, 0.15),
    );
    layout.y -= 13.0;
    layout.add_wrapped_paragraph(
        &report.methodology_and_limitations.cryptographic_integrity,
        PdfFont::Regular,
        9.0,
        94,
        12.5,
        (0.18, 0.18, 0.18),
    );
    layout.add_wrapped_paragraph(
        &report.methodology_and_limitations.data_completeness,
        PdfFont::Regular,
        9.0,
        94,
        12.5,
        (0.18, 0.18, 0.18),
    );

    layout.ensure_space(20.0);
    layout.draw_text_at(
        MARGIN_X,
        layout.y,
        PdfFont::Bold,
        9.5,
        "Shielded Pool Privacy Limitations",
        (0.15, 0.15, 0.15),
    );
    layout.y -= 13.0;
    layout.add_wrapped_paragraph(
        &report.methodology_and_limitations.shielded_pool_limitations,
        PdfFont::Regular,
        9.0,
        94,
        12.5,
        (0.18, 0.18, 0.18),
    );

    layout.ensure_space(20.0);
    layout.draw_text_at(
        MARGIN_X,
        layout.y,
        PdfFont::Bold,
        9.5,
        "Classification Definitions",
        (0.15, 0.15, 0.15),
    );
    layout.y -= 13.0;
    for def in &report
        .methodology_and_limitations
        .classification_definitions
    {
        let entry = format!("- {}: {}", def.label, def.meaning);
        layout.add_wrapped_paragraph(&entry, PdfFont::Regular, 8.5, 96, 11.5, (0.22, 0.22, 0.22));
    }

    // Section 5: Cryptographic Integrity & Signature
    layout.add_section_heading("5. Cryptographic Integrity & Ed25519 Signature");
    layout.add_labeled_value("Signature Algorithm:", &report.signature.algorithm, false);
    layout.add_labeled_value(
        "Public Key (Ed25519):",
        &report.signature.public_key_hex,
        true,
    );
    layout.add_labeled_value("Payload SHA-256:", &report.signature.payload_sha256, true);
    layout.add_labeled_value("CSV SHA-256:", &report.csv_sha256, true);

    layout.ensure_space(36.0);
    layout.draw_text_at(
        MARGIN_X,
        layout.y,
        PdfFont::Bold,
        9.5,
        "Signature (hex):",
        (0.20, 0.20, 0.20),
    );
    let sig_chunks = wrap_fixed_chunks(&report.signature.signature_hex, 64);
    for (idx, chunk) in sig_chunks.iter().enumerate() {
        if idx > 0 {
            layout.y -= 12.0;
            layout.ensure_space(14.0);
        }
        layout.draw_text_at(
            MARGIN_X + 145.0,
            layout.y,
            PdfFont::Mono,
            8.5,
            chunk,
            (0.12, 0.12, 0.12),
        );
    }
    layout.y -= 18.0;

    layout.add_wrapped_paragraph(
        "To verify this report offline, run: zecaudit verify-report --report ./reports_out/audit_report.json",
        PdfFont::Mono,
        8.5,
        88,
        12.0,
        (0.10, 0.22, 0.38),
    );

    let page_contents = layout.finish_pages();

    // Assemble final PDF document using pdf-writer
    let mut pdf = Pdf::new();
    let catalog_id = Ref::new(1);
    let page_tree_id = Ref::new(2);
    let font_regular_id = Ref::new(3);
    let font_bold_id = Ref::new(4);
    let font_mono_id = Ref::new(5);

    let mut next_id = 6;
    let mut page_ids = Vec::with_capacity(page_contents.len());
    let mut content_ids = Vec::with_capacity(page_contents.len());
    for _ in 0..page_contents.len() {
        page_ids.push(Ref::new(next_id));
        next_id += 1;
        content_ids.push(Ref::new(next_id));
        next_id += 1;
    }

    pdf.catalog(catalog_id).pages(page_tree_id);
    pdf.pages(page_tree_id)
        .kids(page_ids.iter().copied())
        .count(page_ids.len() as i32);

    pdf.type1_font(font_regular_id)
        .base_font(Name(b"Helvetica"));
    pdf.type1_font(font_bold_id)
        .base_font(Name(b"Helvetica-Bold"));
    pdf.type1_font(font_mono_id).base_font(Name(b"Courier"));

    for ((&page_id, &content_id), content) in
        page_ids.iter().zip(content_ids.iter()).zip(page_contents)
    {
        let mut page = pdf.page(page_id);
        page.media_box(Rect::new(0.0, 0.0, PAGE_WIDTH, PAGE_HEIGHT));
        page.parent(page_tree_id);
        page.contents(content_id);
        let mut resources = page.resources();
        let mut fonts = resources.fonts();
        fonts.pair(FONT_REGULAR, font_regular_id);
        fonts.pair(FONT_BOLD, font_bold_id);
        fonts.pair(FONT_MONO, font_mono_id);
        fonts.finish();
        resources.finish();
        page.finish();

        pdf.stream(content_id, &content.finish());
    }

    pdf.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_clarifies_confirmation_snapshot_at_end_height_without_changing_schema() {
        let payment = ReportPayment {
            network: "regtest".to_string(),
            txid: "aa".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 0,
            amount_zat: 125_000_000,
            amount_zec: "1.25000000".to_string(),
            block_height: 1020,
            confirmations: Some(31),
            detected: true,
            sender_identified: false,
            verification_status: Some(
                "Cryptographically Verified Receipt (Shielded Unverifiable Origin)".to_string(),
            ),
            risk_assessment: Some("No automated risk indicators triggered".to_string()),
            classification: CLASSIFICATION_UNVERIFIABLE.to_string(),
            limitations: "Synthetic shielded test payment.".to_string(),
            memo_status: MemoStatus::Empty,
            memo: None,
        };

        let metadata = ReportMetadata {
            tool_name: "zecaudit".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            report_schema_version: REPORT_SCHEMA_VERSION.to_string(),
            report_id: Some("zecaudit-00000000-0000-4000-8000-000000000001".to_string()),
            signing_key_fingerprint: Some("0123456789abcdef".to_string()),
            issuer: Some("Synthetic Test Foundation".to_string()),
            network: "regtest".to_string(),
            start_height: 1000,
            end_height: 1050,
            scanned_height_range: "1000..=1050".to_string(),
            scanned_ranges: vec!["1000..=1050".to_string()],
            unscanned_gaps: Some(Vec::new()),
            coverage_complete: Some(true),
            min_confirmations_applied: Some(1),
            excluded_unconfirmed_count: Some(0),
            end_block_hash: "bb".repeat(32),
            transparent_gap_limit: 20,
            latest_scan_run_id: 1,
            latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
            total_scan_runs: 1,
            memos_included: false,
            generated_at_utc: "2026-01-01T00:05:00Z".to_string(),
        };

        // 1. Verify ReportMetadata keeps schema 1.0.0 and strict deny_unknown_fields.
        assert_eq!(metadata.report_schema_version, "1.0.0");
        let meta_json = serde_json::to_string(&metadata).expect("serialize ReportMetadata");
        let roundtrip: ReportMetadata =
            serde_json::from_str(&meta_json).expect("deserialize ReportMetadata");
        assert_eq!(roundtrip, metadata);
        let mut with_unknown: serde_json::Value =
            serde_json::from_str(&meta_json).expect("parse metadata json value");
        with_unknown["unexpected_snapshot_field"] = serde_json::Value::Bool(true);
        assert!(
            serde_json::from_value::<ReportMetadata>(with_unknown).is_err(),
            "ReportMetadata must reject unknown fields via deny_unknown_fields"
        );

        // 2. Verify format_donation_header_lines remains completely unchanged.
        let header_lines = format_donation_header_lines(0, &payment);
        assert_eq!(
            header_lines,
            vec![
                "#1 | Height 1020 | Conf: 31 | Pool: Ironwood (NU6.3) | Out #0".to_string(),
                "1.25000000 ZEC (125000000 zat)".to_string(),
            ]
        );

        // 3. Verify Section 1 snapshot line and Section 3 clarifying note render in PDF.
        let report = SignedAuditReport {
            metadata,
            methodology_and_limitations: default_methodology(&[]),
            summary: summarize_report_payments(std::slice::from_ref(&payment))
                .expect("summarize test payment"),
            payments: vec![payment],
            csv_sha256: "cc".repeat(32),
            signature: ReportSignature {
                algorithm: SIGNATURE_ALGORITHM.to_string(),
                public_key_hex: "dd".repeat(32),
                payload_sha256: "ee".repeat(32),
                signature_hex: "ff".repeat(64),
            },
        };
        let pdf_bytes = render_audit_report_pdf(&report);
        let pdf_text = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_text.contains("Confirmation Snapshot:"));
        assert!(
            pdf_text.contains("Measured at end_height 1050 (not live chain tip)")
                || pdf_text.contains("Measured at end_height 1050 \\(not live chain tip\\)")
        );
        assert!(pdf_text.contains("snapshot measured at end_height 1050"));
        assert!(pdf_text.contains("update automatically as later blocks are mined."));
    }

    fn make_isolated_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zecaudit_report_perms_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create isolated temp dir");
        dir
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_creates_new_file_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = make_isolated_temp_dir("new_0600");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))
            .expect("set temp dir mode 0755");
        let target = dir.join("audit_report.json");
        let payload = b"{\"synthetic\":true}\n";

        write_file_atomic(&target, payload).expect("write_file_atomic must succeed");

        let read_back = fs::read(&target).expect("read written target");
        assert_eq!(read_back, payload);

        let file_mode = fs::metadata(&target)
            .expect("stat target")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "new atomic file must have 0600 mode");

        let dir_mode = fs::metadata(&dir).expect("stat dir").permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o755,
            "parent directory permissions must remain unchanged"
        );

        let entries: Vec<String> = fs::read_dir(&dir)
            .expect("read dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec!["audit_report.json".to_string()],
            "no leftover .tmp. files may remain"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_overwrites_existing_0644_file_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = make_isolated_temp_dir("overwrite_0644");
        let target = dir.join("audit_report.csv");
        fs::write(&target, b"old,data\n").expect("seed existing target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644))
            .expect("set existing target mode 0644");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let updated = b"new,data\n";
        write_file_atomic(&target, updated).expect("overwrite via write_file_atomic must succeed");

        let read_back = fs::read(&target).expect("read overwritten target");
        assert_eq!(read_back, updated);

        let file_mode = fs::metadata(&target)
            .expect("stat target")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            file_mode, 0o600,
            "overwritten atomic file must tighten permissions to 0600"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_world_writable_non_sticky_detection() {
        assert!(!is_world_writable_non_sticky(0o0700));
        assert!(!is_world_writable_non_sticky(0o0755));
        assert!(!is_world_writable_non_sticky(0o0775));
        assert!(!is_world_writable_non_sticky(0o1777));
        assert!(is_world_writable_non_sticky(0o0777));
    }

    #[test]
    fn f11_bounded_report_readers_and_streaming_csv_hash() {
        let dir = make_isolated_temp_dir("f11_bounded");

        let json_path = dir.join("audit_report.json");
        fs::write(&json_path, vec![b'{'; 128]).expect("write oversized json");
        let err = read_report_json_bounded(&json_path, 64).expect_err("oversize json rejected");
        assert!(matches!(
            err,
            ReportError::ReportFileTooLarge { max_bytes: 64 }
        ));

        let pk_path = dir.join("pub.hex");
        fs::write(&pk_path, vec![b'a'; 128]).expect("write oversized pubkey");
        let err =
            read_expected_pubkey_file_bounded(&pk_path, 64).expect_err("oversize pubkey rejected");
        assert!(matches!(
            err,
            ReportError::KeyFileTooLarge { max_bytes: 64 }
        ));

        let key_path = dir.join("signing.key");
        fs::write(&key_path, vec![b'a'; 128]).expect("write oversized signing key");
        let err = read_secret_file_bounded(&key_path, 64).expect_err("oversize key rejected");
        assert!(matches!(
            err,
            ReportError::KeyFileTooLarge { max_bytes: 64 }
        ));

        let csv_path = dir.join("audit_report.csv");
        let payload = vec![b'Z'; 150 * 1024 + 37];
        fs::write(&csv_path, &payload).expect("write multi-chunk csv");
        let expected = sha256_hex(&payload);
        let actual = hash_file_sha256_streaming(&csv_path, 200 * 1024).expect("stream hash");
        assert_eq!(actual, expected);

        let err = hash_file_sha256_streaming(&csv_path, 64 * 1024)
            .expect_err("oversize csv stream rejected");
        assert!(matches!(
            err,
            ReportError::CsvFileTooLarge { max_bytes } if max_bytes == 64 * 1024
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn f12_export_public_key_writes_0644_atomically_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::fs::symlink;

        let dir = make_isolated_temp_dir("f12_export_pubkey");
        let key_path = dir.join("signing.key");
        let (sk, generated) = load_or_generate_signing_key(&key_path).expect("generate key");
        assert!(generated);

        let pub_path = dir.join("pub.hex");
        let exported = export_public_key(&key_path, &pub_path).expect("export pubkey");
        assert_eq!(
            exported.public_key_hex,
            hex::encode(sk.verifying_key().to_bytes())
        );

        let mode = fs::metadata(&pub_path)
            .expect("stat pub.hex")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "pub.hex must have exact 0644 permissions");

        let entries: Vec<String> = fs::read_dir(&dir)
            .expect("read dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !entries.iter().any(|n| n.contains(".tmp.")),
            "no leftover .tmp. files may remain: {entries:?}"
        );

        let target = dir.join("target.txt");
        let link = dir.join("link.hex");
        symlink(&target, &link).expect("create symlink");
        let err = export_public_key(&key_path, &link).expect_err("symlink dest must be rejected");
        assert!(matches!(err, ReportError::SymlinkNotAllowed(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f13_f10b_sanitize_csv_cell_neutralizes_invisible_prefixes_and_newline() {
        assert_eq!(
            sanitize_csv_cell("\u{FEFF}=HYPERLINK(\"https://example.invalid\")"),
            "'\u{FEFF}=HYPERLINK(\"https://example.invalid\")"
        );
        assert_eq!(sanitize_csv_cell("\u{200B}=CMD|test"), "'\u{200B}=CMD|test");
        assert_eq!(sanitize_csv_cell("\u{202E}=1+1"), "'\u{202E}=1+1");
        assert_eq!(sanitize_csv_cell("\n=1+1"), "'\n=1+1");
        assert_eq!(sanitize_csv_cell("  \u{2066}+1"), "'  \u{2066}+1");
        assert_eq!(sanitize_csv_cell("ordinary memo"), "ordinary memo");
    }

    #[cfg(unix)]
    #[test]
    fn f14_signing_key_symlink_rejection_and_parent_mode_preservation() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::fs::symlink;

        assert_eq!(
            normalized_parent_dir(Path::new("audit_report.json")),
            Path::new(".")
        );

        let base = make_isolated_temp_dir("f14_signing");

        // Dangling symlink must be rejected before creation.
        let dangling_target = base.join("does_not_exist.key");
        let dangling_link = base.join("dangling.key");
        symlink(&dangling_target, &dangling_link).expect("create dangling symlink");
        let err =
            load_or_generate_signing_key(&dangling_link).expect_err("dangling symlink rejected");
        assert!(matches!(err, ReportError::SymlinkNotAllowed(_)));

        // Pre-existing parent directory keeps its mode (0755).
        let existing_parent = base.join("existing_parent");
        fs::create_dir_all(&existing_parent).expect("create existing parent");
        fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o755))
            .expect("set parent 0755");
        let key_in_existing = existing_parent.join("signing.key");
        let (_, created) =
            load_or_generate_signing_key(&key_in_existing).expect("create key in existing parent");
        assert!(created);
        assert_eq!(
            fs::metadata(&existing_parent)
                .expect("stat parent")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&key_in_existing)
                .expect("stat key")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Newly created parent directory gets 0700 and key gets 0600.
        let new_parent = base.join("new_private_parent");
        let key_in_new = new_parent.join("signing.key");
        let (_, created2) =
            load_or_generate_signing_key(&key_in_new).expect("create key in new parent");
        assert!(created2);
        assert_eq!(
            fs::metadata(&new_parent)
                .expect("stat new parent")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&key_in_new)
                .expect("stat new key")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn f15_verify_report_json_rejects_spoofed_fingerprint_and_accepts_none() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let make_signed_json = |fp: Option<String>| {
            let metadata = ReportMetadata {
                tool_name: "zecaudit".to_string(),
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                report_schema_version: REPORT_SCHEMA_VERSION.to_string(),
                report_id: Some("zecaudit-00000000-0000-4000-8000-0000000000f5".to_string()),
                signing_key_fingerprint: fp,
                issuer: None,
                network: "regtest".to_string(),
                start_height: 1,
                end_height: 10,
                scanned_height_range: "1..=10".to_string(),
                scanned_ranges: vec!["1..=10".to_string()],
                unscanned_gaps: Some(Vec::new()),
                coverage_complete: Some(true),
                min_confirmations_applied: Some(1),
                excluded_unconfirmed_count: Some(0),
                end_block_hash: "00".repeat(32),
                transparent_gap_limit: 20,
                latest_scan_run_id: 1,
                latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
                total_scan_runs: 1,
                memos_included: false,
                generated_at_utc: "2026-01-01T00:00:00Z".to_string(),
            };
            let methodology_and_limitations = default_methodology(&[]);
            let summary = summarize_report_payments(&[]).expect("summarize empty payments");
            let payments: Vec<ReportPayment> = Vec::new();
            let csv_sha256 = sha256_hex(b"");
            let canonical = canonical_payload_bytes(
                &metadata,
                &methodology_and_limitations,
                &summary,
                &payments,
                &csv_sha256,
            )
            .expect("canonical bytes");
            let payload_sha256 = sha256_hex(&canonical);
            let signature = sk.sign(&canonical);
            let report = SignedAuditReport {
                metadata,
                methodology_and_limitations,
                summary,
                payments,
                csv_sha256,
                signature: ReportSignature {
                    algorithm: SIGNATURE_ALGORITHM.to_string(),
                    public_key_hex: hex::encode(vk.to_bytes()),
                    payload_sha256,
                    signature_hex: hex::encode(signature.to_bytes()),
                },
            };
            serde_json::to_string(&report).expect("serialize report")
        };

        let spoofed_json = make_signed_json(Some("deadbeefdeadbeef".to_string()));
        let err =
            verify_report_json(&spoofed_json).expect_err("spoofed fingerprint must be rejected");
        assert!(matches!(
            err,
            ReportError::KeyFingerprintMismatch { expected, claimed }
            if expected == signing_key_fingerprint(&vk) && claimed == "deadbeefdeadbeef"
        ));

        let legacy_json = make_signed_json(None);
        assert!(verify_report_json(&legacy_json).is_ok());
    }

    #[test]
    fn f20a_compute_confirmations_rejects_block_exceeding_end() {
        let txid = "aa".repeat(32);
        let err = compute_confirmations(&txid, 105, 100)
            .expect_err("block_height > end_height must fail");
        assert!(matches!(
            err,
            ReportError::InconsistentDonationHeight {
                block_height: 105,
                end_height: 100,
                ..
            }
        ));
        assert_eq!(compute_confirmations(&txid, 100, 100).unwrap(), 1);
        assert_eq!(compute_confirmations(&txid, 95, 100).unwrap(), 6);
    }

    #[test]
    fn v026_summarize_report_payments_returns_overflow_error() {
        let make_payment = |pool: DetectedPool, amount_zat: u64| ReportPayment {
            network: "regtest".to_string(),
            txid: "aa".repeat(32),
            pool,
            output_index: 0,
            amount_zat,
            amount_zec: format_zat_as_zec(amount_zat),
            block_height: 10,
            confirmations: Some(1),
            detected: true,
            sender_identified: false,
            verification_status: None,
            risk_assessment: None,
            classification: CLASSIFICATION_UNVERIFIABLE.to_string(),
            limitations: "test".to_string(),
            memo_status: MemoStatus::Empty,
            memo: None,
        };

        // Single-pool overflow: u64::MAX + 1.
        let single_pool = vec![
            make_payment(DetectedPool::Sapling, u64::MAX),
            make_payment(DetectedPool::Sapling, 1),
        ];
        assert!(matches!(
            summarize_report_payments(&single_pool),
            Err(ReportError::AmountOverflow)
        ));

        // Cross-pool overflow: Sapling u64::MAX + Orchard 1.
        let cross_pool = vec![
            make_payment(DetectedPool::Sapling, u64::MAX),
            make_payment(DetectedPool::Orchard, 1),
        ];
        assert!(matches!(
            summarize_report_payments(&cross_pool),
            Err(ReportError::AmountOverflow)
        ));
    }

    #[test]
    fn v026_verify_report_json_rejects_empty_or_invalid_end_block_hash() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let vk = sk.verifying_key();
        let make_signed = |report_id: Option<String>, fp: Option<String>, end_hash: String| {
            let metadata = ReportMetadata {
                tool_name: "zecaudit".to_string(),
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                report_schema_version: REPORT_SCHEMA_VERSION.to_string(),
                report_id,
                signing_key_fingerprint: fp,
                issuer: None,
                network: "regtest".to_string(),
                start_height: 1,
                end_height: 10,
                scanned_height_range: "1..=10".to_string(),
                scanned_ranges: vec!["1..=10".to_string()],
                unscanned_gaps: Some(Vec::new()),
                coverage_complete: Some(true),
                min_confirmations_applied: Some(1),
                excluded_unconfirmed_count: Some(0),
                end_block_hash: end_hash,
                transparent_gap_limit: 20,
                latest_scan_run_id: 1,
                latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
                total_scan_runs: 1,
                memos_included: false,
                generated_at_utc: "2026-01-01T00:00:00Z".to_string(),
            };
            let methodology_and_limitations = default_methodology(&[]);
            let summary = summarize_report_payments(&[]).expect("empty summary");
            let payments: Vec<ReportPayment> = Vec::new();
            let csv_sha256 = sha256_hex(b"");
            let canonical = canonical_payload_bytes(
                &metadata,
                &methodology_and_limitations,
                &summary,
                &payments,
                &csv_sha256,
            )
            .expect("canonical bytes");
            let payload_sha256 = sha256_hex(&canonical);
            let signature = sk.sign(&canonical);
            let report = SignedAuditReport {
                metadata,
                methodology_and_limitations,
                summary,
                payments,
                csv_sha256,
                signature: ReportSignature {
                    algorithm: SIGNATURE_ALGORITHM.to_string(),
                    public_key_hex: hex::encode(vk.to_bytes()),
                    payload_sha256,
                    signature_hex: hex::encode(signature.to_bytes()),
                },
            };
            serde_json::to_string(&report).expect("serialize report")
        };

        let non_legacy_empty = make_signed(
            Some("zecaudit-00000000-0000-4000-8000-000000000020".to_string()),
            Some(signing_key_fingerprint(&vk)),
            String::new(),
        );
        assert!(matches!(
            verify_report_json(&non_legacy_empty),
            Err(ReportError::InvalidEndBlockHash { end_height: 10 })
        ));

        let non_legacy_bad_hex = make_signed(
            Some("zecaudit-00000000-0000-4000-8000-000000000020".to_string()),
            Some(signing_key_fingerprint(&vk)),
            "not-a-valid-hash".to_string(),
        );
        assert!(matches!(
            verify_report_json(&non_legacy_bad_hex),
            Err(ReportError::InvalidEndBlockHash { end_height: 10 })
        ));

        let legacy_empty = make_signed(None, None, String::new());
        assert!(
            verify_report_json(&legacy_empty).is_ok(),
            "legacy v0.1.0 report with empty end_block_hash must remain valid"
        );
    }

    #[test]
    fn issue24_inverted_coverage_fails_export() {
        let dir = make_isolated_temp_dir("issue24_inverted_cov");
        let db_path = dir.join("corrupt_cov.db");
        let key_path = dir.join("signing.key");
        let (sk, _) = load_or_generate_signing_key(&key_path).expect("generate key");

        // Case 1: Only an inverted scan_runs row exists (must never fall back to coverage_complete = true).
        {
            let store = AuditStore::open(&db_path).expect("open db");
            drop(store);
            let raw = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
            raw.execute(
                "INSERT INTO scan_runs (
                    network, endpoint, start_height, end_height, end_block_hash,
                    transparent_gap_limit, detected_count, newly_inserted, already_recorded,
                    scanned_at_unix
                ) VALUES ('regtest', 'http://127.0.0.1:28137', 200, 100, ?1, 20, 0, 0, 0, 1700000000)",
                rusqlite::params!["aa".repeat(32)],
            )
            .expect("insert inverted run");
        }
        let store1 = AuditStore::open_read_only(&db_path).expect("open ro");
        let err1 = build_signed_report(&store1, &sk, false, None, 1, Some("regtest"))
            .expect_err("inverted-only coverage must fail export");
        assert!(matches!(
            err1,
            ReportError::Store(StoreError::CorruptScanRunCoverage {
                start_height: 200,
                end_height: 100,
                ..
            })
        ));
        drop(store1);

        // Case 2: Valid run alongside an inverted scan_runs row must still fail export.
        {
            let raw = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
            raw.execute(
                "INSERT INTO scan_runs (
                    network, endpoint, start_height, end_height, end_block_hash,
                    transparent_gap_limit, detected_count, newly_inserted, already_recorded,
                    scanned_at_unix
                ) VALUES ('regtest', 'http://127.0.0.1:28137', 1, 50, ?1, 20, 0, 0, 0, 1700000001)",
                rusqlite::params!["bb".repeat(32)],
            )
            .expect("insert valid run alongside inverted run");
        }
        let store2 = AuditStore::open_read_only(&db_path).expect("open ro");
        let err2 = build_signed_report(&store2, &sk, false, None, 1, Some("regtest"))
            .expect_err("mixed valid + inverted coverage must fail export");
        assert!(matches!(
            err2,
            ReportError::Store(StoreError::CorruptScanRunCoverage {
                start_height: 200,
                end_height: 100,
                ..
            })
        ));

        drop(store2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue24_disagreeing_end_hash_sources_fail_export() {
        let dir = make_isolated_temp_dir("issue24_end_hash_conflict");
        let db_path = dir.join("conflict.db");
        let key_path = dir.join("signing.key");
        let (sk, _) = load_or_generate_signing_key(&key_path).expect("generate key");

        let hash_a = "aa".repeat(32);
        let hash_b = "bb".repeat(32);

        // Case 1: block_checkpoints disagrees with scan_runs at cum_end.
        {
            let mut store = AuditStore::open(&db_path).expect("open db");
            store
                .record_scan_run_with_state(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    100,
                    &hash_a,
                    20,
                    &[],
                    &[],
                    None,
                )
                .expect("seed run");
            drop(store);
            let raw = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
            raw.execute(
                "UPDATE block_checkpoints SET block_hash = ?1 WHERE network = 'regtest' AND height = 100",
                rusqlite::params![hash_b],
            )
            .expect("corrupt checkpoint hash");
        }
        let store1 = AuditStore::open_read_only(&db_path).expect("open ro");
        let err1 = build_signed_report(&store1, &sk, false, None, 1, Some("regtest"))
            .expect_err("checkpoint vs scan_run hash conflict must fail export");
        assert!(matches!(
            err1,
            ReportError::Store(StoreError::BlockHashConflict { height: 100, .. })
        ));
        drop(store1);

        // Case 2: Two scan_runs rows ending at cum_end disagree (no checkpoint row present).
        {
            let raw = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
            raw.execute(
                "DELETE FROM block_checkpoints WHERE network = 'regtest' AND height = 100",
                [],
            )
            .expect("delete checkpoint");
            raw.execute(
                "INSERT INTO scan_runs (
                    network, endpoint, start_height, end_height, end_block_hash,
                    transparent_gap_limit, detected_count, newly_inserted, already_recorded,
                    scanned_at_unix
                ) VALUES ('regtest', 'http://127.0.0.1:28137', 50, 100, ?1, 20, 0, 0, 0, 1700000002)",
                rusqlite::params![hash_b],
            )
            .expect("insert conflicting scan_runs row");
        }
        let store2 = AuditStore::open_read_only(&db_path).expect("open ro");
        let err2 = build_signed_report(&store2, &sk, false, None, 1, Some("regtest"))
            .expect_err("disagreeing scan_runs hashes at cum_end must fail export");
        assert!(matches!(
            err2,
            ReportError::Store(StoreError::BlockHashConflict { height: 100, .. })
        ));

        drop(store2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue1_metadata_matches_cumulative_coverage_across_historical_rescan() {
        let dir = make_isolated_temp_dir("issue1_meta_coverage");
        let key_path = dir.join("signing.key");
        let (sk, _) = load_or_generate_signing_key(&key_path).expect("generate key");
        let hash_100 = "11".repeat(32);
        let hash_200 = "22".repeat(32);

        // Case 1: Historical rescan at HIGHER gap limit (1..=200 @ 20, then 1..=100 @ 50).
        // Must report gap_limit = 20 (do not overclaim 50 for 101..=200) and tip run #1.
        let db1 = dir.join("case1.db");
        {
            let mut store = AuditStore::open(&db1).expect("open case1 db");
            store
                .record_scan_run_with_state(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    200,
                    &hash_200,
                    20,
                    &[],
                    &[],
                    None,
                )
                .expect("run 1");
            store
                .record_scan_run_with_state(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    100,
                    &hash_100,
                    50,
                    &[],
                    &[],
                    None,
                )
                .expect("run 2");
            drop(store);
            let raw = rusqlite::Connection::open(&db1).expect("raw sqlite");
            raw.execute(
                "UPDATE scan_runs SET scanned_at_unix = 1700000100 WHERE id = 1",
                [],
            )
            .expect("set run 1 timestamp");
            raw.execute(
                "UPDATE scan_runs SET scanned_at_unix = 1700000200 WHERE id = 2",
                [],
            )
            .expect("set run 2 timestamp");
        }
        let s1 = AuditStore::open_read_only(&db1).expect("open case1 ro");
        let (r1, _) = build_signed_report(&s1, &sk, false, None, 1, Some("regtest"))
            .expect("export case1 report");
        assert_eq!(r1.metadata.start_height, 1);
        assert_eq!(r1.metadata.end_height, 200);
        assert_eq!(r1.metadata.end_block_hash, hash_200);
        assert_eq!(r1.metadata.transparent_gap_limit, 20);
        assert_eq!(r1.metadata.latest_scan_run_id, 1);
        assert_eq!(
            r1.metadata.latest_scan_at_utc,
            format_unix_utc(1_700_000_100)
        );
        assert_eq!(r1.metadata.total_scan_runs, 2);
        let r1_json = serde_json::to_string(&r1).expect("serialize case1");
        verify_report_json(&r1_json).expect("case1 report must verify VALID");
        drop(s1);

        // Case 2: Historical rescan at LOWER gap limit (1..=200 @ 50, then 1..=100 @ 20).
        // Coverage across 1..=200 is guaranteed at 50 by run 1; tip run is still #1.
        let mut s2 = AuditStore::open_in_memory().expect("open case2");
        s2.record_scan_run_with_state(
            "regtest",
            "http://127.0.0.1:28137",
            1,
            200,
            &hash_200,
            50,
            &[],
            &[],
            None,
        )
        .unwrap();
        s2.record_scan_run_with_state(
            "regtest",
            "http://127.0.0.1:28137",
            1,
            100,
            &hash_100,
            20,
            &[],
            &[],
            None,
        )
        .unwrap();
        let (r2, _) = build_signed_report(&s2, &sk, false, None, 1, Some("regtest")).unwrap();
        assert_eq!(r2.metadata.transparent_gap_limit, 50);
        assert_eq!(r2.metadata.latest_scan_run_id, 1);

        // Case 3: Contiguous forward split with higher gap limit on later range (1..=100 @ 20, 101..=200 @ 50).
        // Effective minimum across 1..=200 is 20; tip run covering 200 is #2.
        let mut s3 = AuditStore::open_in_memory().expect("open case3");
        s3.record_scan_run_with_state(
            "regtest",
            "http://127.0.0.1:28137",
            1,
            100,
            &hash_100,
            20,
            &[],
            &[],
            None,
        )
        .unwrap();
        s3.record_scan_run_with_state(
            "regtest",
            "http://127.0.0.1:28137",
            101,
            200,
            &hash_200,
            50,
            &[],
            &[],
            None,
        )
        .unwrap();
        let (r3, _) = build_signed_report(&s3, &sk, false, None, 1, Some("regtest")).unwrap();
        assert_eq!(r3.metadata.transparent_gap_limit, 20);
        assert_eq!(r3.metadata.latest_scan_run_id, 2);

        // Case 4: Full-range rescan upgrade (1..=100 @ 20, then 1..=100 @ 50).
        // Every height is now covered at 50; tip run is #2.
        let mut s4 = AuditStore::open_in_memory().expect("open case4");
        s4.record_scan_run_with_state(
            "regtest",
            "http://127.0.0.1:28137",
            1,
            100,
            &hash_100,
            20,
            &[],
            &[],
            None,
        )
        .unwrap();
        s4.record_scan_run_with_state(
            "regtest",
            "http://127.0.0.1:28137",
            1,
            100,
            &hash_100,
            50,
            &[],
            &[],
            None,
        )
        .unwrap();
        let (r4, _) = build_signed_report(&s4, &sk, false, None, 1, Some("regtest")).unwrap();
        assert_eq!(r4.metadata.transparent_gap_limit, 50);
        assert_eq!(r4.metadata.latest_scan_run_id, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue1_export_racing_rollback_and_rescan_never_produces_mixed_report() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        use crate::scanner::DetectedPayment;

        let dir = make_isolated_temp_dir("issue1_concurrency");
        let db_path = dir.join("race.db");
        let key_path = dir.join("signing.key");
        let (sk, _) = load_or_generate_signing_key(&key_path).expect("generate key");

        let hash_a = |h: u64| format!("aa{h:062x}");
        let hash_b = |h: u64| format!("bb{h:062x}");
        let tx_50 = "50".repeat(32);
        let tx_105 = "a5".repeat(32);
        let tx_108 = "b8".repeat(32);

        let pay_50 = DetectedPayment {
            network: "regtest",
            txid: tx_50.clone(),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: 50,
            detected: true,
            sender_identified: false,
            classification: CLASSIFICATION_UNVERIFIABLE,
            limitations: "Sapling shielded test payment.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };
        let pay_105 = DetectedPayment {
            network: "regtest",
            txid: tx_105.clone(),
            pool: DetectedPool::Orchard,
            output_index: 0,
            amount_zat: 105_000_000,
            block_height: 105,
            detected: true,
            sender_identified: false,
            classification: CLASSIFICATION_UNVERIFIABLE,
            limitations: "Orchard shielded test payment.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };
        let pay_108 = DetectedPayment {
            network: "regtest",
            txid: tx_108.clone(),
            pool: DetectedPool::Ironwood,
            output_index: 0,
            amount_zat: 108_000_000,
            block_height: 108,
            detected: true,
            sender_identified: false,
            classification: CLASSIFICATION_UNVERIFIABLE,
            limitations: "Ironwood shielded test payment.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };

        let checkpoints_a_1_110: Vec<(u64, String)> =
            (1u64..=110).map(|h| (h, hash_a(h))).collect();
        let checkpoints_a_100_110: Vec<(u64, String)> =
            (100u64..=110).map(|h| (h, hash_a(h))).collect();
        let checkpoints_b_100_115: Vec<(u64, String)> =
            (100u64..=115).map(|h| (h, hash_b(h))).collect();

        let hash_a_110 = hash_a(110);
        let hash_b_115 = hash_b(115);

        // Seed State A: 1..=110, [tx_50, tx_105].
        {
            let mut store = AuditStore::open(&db_path).expect("seed race db");
            store
                .record_scan_run_with_state(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    110,
                    &hash_a_110,
                    20,
                    &[pay_50, pay_105.clone()],
                    &checkpoints_a_1_110,
                    None,
                )
                .expect("seed state A");
        }

        let stop = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(4));
        let total_reads = Arc::new(AtomicUsize::new(0));
        let state_a_reads = Arc::new(AtomicUsize::new(0));
        let state_c_reads = Arc::new(AtomicUsize::new(0));
        let pending_err_reads = Arc::new(AtomicUsize::new(0));
        let sqlite_err_reads = Arc::new(AtomicUsize::new(0));

        struct StopOnDrop(Arc<AtomicBool>);
        impl Drop for StopOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let writer_db = db_path.clone();
        let writer_stop = Arc::clone(&stop);
        let writer_barrier = Arc::clone(&barrier);
        let writer_a = Arc::clone(&state_a_reads);
        let writer_c = Arc::clone(&state_c_reads);
        let writer_hash_a_110 = hash_a_110.clone();
        let writer_hash_b_115 = hash_b_115.clone();
        let writer = std::thread::spawn(move || {
            let _stop_guard = StopOnDrop(writer_stop);
            let mut store = AuditStore::open(&writer_db).expect("writer open db");
            writer_barrier.wait();
            let mut cycle = 0usize;
            while cycle < 50
                || (cycle < 400
                    && (writer_a.load(Ordering::Acquire) == 0
                        || writer_c.load(Ordering::Acquire) == 0))
            {
                // State B: rollback from 100 (pending_rollback_height = Some(100)).
                store
                    .rollback_from_height("regtest", 100)
                    .expect("rollback to 100");
                std::thread::yield_now();

                // State C: 1..=115, [tx_50, tx_108].
                store
                    .record_scan_run_with_state(
                        "regtest",
                        "http://127.0.0.1:28137",
                        100,
                        115,
                        &writer_hash_b_115,
                        20,
                        std::slice::from_ref(&pay_108),
                        &checkpoints_b_100_115,
                        None,
                    )
                    .expect("commit state C");
                std::thread::sleep(std::time::Duration::from_micros(300));

                // State B: rollback from 100.
                store
                    .rollback_from_height("regtest", 100)
                    .expect("rollback to 100 again");
                std::thread::yield_now();

                // State A: 1..=110, [tx_50, tx_105].
                store
                    .record_scan_run_with_state(
                        "regtest",
                        "http://127.0.0.1:28137",
                        100,
                        110,
                        &writer_hash_a_110,
                        20,
                        std::slice::from_ref(&pay_105),
                        &checkpoints_a_100_110,
                        None,
                    )
                    .expect("commit state A");
                std::thread::sleep(std::time::Duration::from_micros(300));
                cycle += 1;
            }
        });

        let mut readers = Vec::new();
        for _ in 0..3 {
            let r_db = db_path.clone();
            let r_stop = Arc::clone(&stop);
            let r_barrier = Arc::clone(&barrier);
            let r_total = Arc::clone(&total_reads);
            let r_a = Arc::clone(&state_a_reads);
            let r_c = Arc::clone(&state_c_reads);
            let r_p = Arc::clone(&pending_err_reads);
            let r_sq = Arc::clone(&sqlite_err_reads);
            let r_sk_bytes = sk.to_bytes();
            let r_hash_a_110 = hash_a_110.clone();
            let r_hash_b_115 = hash_b_115.clone();
            let r_tx_50 = tx_50.clone();
            let r_tx_105 = tx_105.clone();
            let r_tx_108 = tx_108.clone();

            readers.push(std::thread::spawn(move || {
                let r_sk = SigningKey::from_bytes(&r_sk_bytes);
                let persistent = AuditStore::open_read_only(&r_db).expect("persistent ro open");
                let mut expected_a = vec![r_tx_50.clone(), r_tx_105];
                expected_a.sort();
                let mut expected_c = vec![r_tx_50, r_tx_108];
                expected_c.sort();

                r_barrier.wait();
                let mut iter = 0usize;
                while !r_stop.load(Ordering::Acquire) {
                    let result = if iter.is_multiple_of(2) {
                        match AuditStore::open_read_only(&r_db) {
                            Ok(fresh) => {
                                build_signed_report(&fresh, &r_sk, false, None, 1, Some("regtest"))
                            }
                            Err(e) => Err(ReportError::Store(e)),
                        }
                    } else {
                        build_signed_report(&persistent, &r_sk, false, None, 1, Some("regtest"))
                    };
                    iter += 1;
                    r_total.fetch_add(1, Ordering::Relaxed);

                    match result {
                        Ok((report, _)) => {
                            let serialized =
                                serde_json::to_string(&report).expect("serialize raced report");
                            verify_report_json(&serialized)
                                .expect("raced report must verify VALID");
                            let mut txids: Vec<String> =
                                report.payments.into_iter().map(|p| p.txid).collect();
                            txids.sort();
                            if report.metadata.end_height == 110
                                && report.metadata.end_block_hash == r_hash_a_110
                                && txids == expected_a
                            {
                                r_a.fetch_add(1, Ordering::Relaxed);
                            } else if report.metadata.end_height == 115
                                && report.metadata.end_block_hash == r_hash_b_115
                                && txids == expected_c
                            {
                                r_c.fetch_add(1, Ordering::Relaxed);
                            } else {
                                panic!(
                                    "mixed snapshot observed! end_height={}, end_block_hash={}, txids={txids:?}",
                                    report.metadata.end_height, report.metadata.end_block_hash
                                );
                            }
                        }
                        Err(ReportError::PendingRollbackRecovery {
                            rollback_height: 100,
                            ..
                        }) => {
                            r_p.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(ReportError::Store(StoreError::Sqlite(_))) => {
                            r_sq.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => {
                            panic!("unexpected error during export-vs-rollback race: {other}");
                        }
                    }
                }
            }));
        }

        writer.join().expect("writer thread completed cleanly");
        for reader in readers {
            reader.join().expect("reader thread completed cleanly");
        }
        let total = total_reads.load(Ordering::Relaxed);
        let a = state_a_reads.load(Ordering::Relaxed);
        let c = state_c_reads.load(Ordering::Relaxed);
        let pending = pending_err_reads.load(Ordering::Relaxed);
        let sqlite_errs = sqlite_err_reads.load(Ordering::Relaxed);
        let ok_reads = a + c;
        assert!(
            total > 0,
            "readers must execute at least one snapshot export during race"
        );
        assert!(
            a > 0 && c > 0,
            "readers must observe BOTH legal states (state_a={a}, state_c={c}, pending={pending}, sqlite_errs={sqlite_errs}, total={total})"
        );
        assert!(
            ok_reads * 10 >= total,
            "successful snapshot reads must not be a tiny minority (ok={ok_reads}, total={total}, pending={pending}, sqlite_errs={sqlite_errs})"
        );
        assert!(
            sqlite_errs * 2 <= total,
            "transient SQLite errors must not dominate (sqlite_errs={sqlite_errs}, total={total})"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue4_20_25_in_gap_and_before_start_donations_fail_export_and_methodology_matches() {
        use crate::scanner::DetectedPayment;

        let dir = make_isolated_temp_dir("issue4_20_25_gap_donations");
        let db_path = dir.join("gaps.db");
        let key_path = dir.join("signing.key");
        let (sk, _) = load_or_generate_signing_key(&key_path).expect("generate key");

        let hash_200 = "aa".repeat(32);
        let hash_600 = "bb".repeat(32);

        let pay_150 = DetectedPayment {
            network: "regtest",
            txid: "15".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 10_000_000,
            block_height: 150,
            detected: true,
            sender_identified: false,
            classification: CLASSIFICATION_UNVERIFIABLE,
            limitations: "Sapling shielded test payment.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };
        let pay_550 = DetectedPayment {
            network: "regtest",
            txid: "55".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 0,
            amount_zat: 20_000_000,
            block_height: 550,
            detected: true,
            sender_identified: false,
            classification: CLASSIFICATION_UNVERIFIABLE,
            limitations: "Ironwood shielded test payment.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };

        // Seed disjoint scanned ranges 100..=200 and 500..=600 (gap: 201..=499).
        {
            let mut store = AuditStore::open(&db_path).expect("open db");
            store
                .record_scan_run_with_state(
                    "regtest",
                    "http://127.0.0.1:28137",
                    100,
                    200,
                    &hash_200,
                    20,
                    &[pay_150],
                    &[],
                    None,
                )
                .expect("seed run 1");
            store
                .record_scan_run_with_state(
                    "regtest",
                    "http://127.0.0.1:28137",
                    500,
                    600,
                    &hash_600,
                    20,
                    &[pay_550],
                    &[],
                    None,
                )
                .expect("seed run 2");
        }

        // Clean export succeeds and methodology accurately reflects fail-closed behavior.
        let ro_clean = AuditStore::open_read_only(&db_path).expect("open clean ro");
        let (clean_report, _) =
            build_signed_report(&ro_clean, &sk, false, None, 1, Some("regtest"))
                .expect("clean disjoint export must succeed");
        assert_eq!(clean_report.metadata.coverage_complete, Some(false));
        assert_eq!(
            clean_report.metadata.unscanned_gaps,
            Some(vec!["201..=499".to_string()])
        );
        assert!(
            clean_report
                .methodology_and_limitations
                .data_completeness
                .contains("Export fails closed if any stored donation falls outside metadata.scanned_ranges")
        );
        assert!(
            clean_report
                .methodology_and_limitations
                .data_completeness
                .contains("201..=499")
        );
        verify_report_json(&serde_json::to_string(&clean_report).unwrap())
            .expect("clean gap report verifies VALID");
        drop(ro_clean);

        let inject_donation = |txid: &str, height: i64| {
            let raw = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
            raw.execute(
                "INSERT INTO donations (
                    network, txid, pool, output_index, amount_zat, block_height,
                    detected, sender_identified, classification, limitations,
                    memo_status, memo_text, first_seen_run_id
                ) VALUES ('regtest', ?1, 'sapling', 0, 1000, ?2, 1, 0, 'Insufficient information / Unverifiable', 'none', 'empty', NULL, 1)",
                rusqlite::params![txid, height],
            )
            .expect("inject raw donation");
        };
        let delete_donation = |txid: &str| {
            let raw = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
            raw.execute(
                "DELETE FROM donations WHERE txid = ?1",
                rusqlite::params![txid],
            )
            .expect("delete injected donation");
        };

        // 1. In-gap donation (height 350 inside 201..=499) fails closed even if min_confirmations would exclude it.
        let tx_gap = "35".repeat(32);
        inject_donation(&tx_gap, 350);
        let ro_gap = AuditStore::open_read_only(&db_path).expect("open gap ro");
        for min_conf in [1u64, 1_000u64] {
            let err = build_signed_report(&ro_gap, &sk, false, None, min_conf, Some("regtest"))
                .expect_err("in-gap donation must fail export regardless of min_confirmations");
            assert!(matches!(
                err,
                ReportError::DonationOutsideCoverage {
                    block_height: 350,
                    ..
                }
            ));
            let msg = err.to_string();
            assert!(
                msg.contains("scan the missing block range")
                    && msg.contains("inspect the database"),
                "DonationOutsideCoverage must include operator remedy: {msg}"
            );
        }
        drop(ro_gap);
        delete_donation(&tx_gap);

        // 2. Before-start donation (height 50 < 100) fails closed.
        let tx_before = "05".repeat(32);
        inject_donation(&tx_before, 50);
        let ro_before = AuditStore::open_read_only(&db_path).expect("open before ro");
        let err_before = build_signed_report(&ro_before, &sk, false, None, 1, Some("regtest"))
            .expect_err("before-start donation must fail export");
        assert!(matches!(
            err_before,
            ReportError::DonationOutsideCoverage {
                block_height: 50,
                ..
            }
        ));
        drop(ro_before);
        delete_donation(&tx_before);

        // 3. Height 0 donation fails closed with DonationOutsideCoverage.
        let tx_zero = "00".repeat(32);
        inject_donation(&tx_zero, 0);
        let ro_zero = AuditStore::open_read_only(&db_path).expect("open zero ro");
        let err_zero = build_signed_report(&ro_zero, &sk, false, None, 1, Some("regtest"))
            .expect_err("height 0 donation must fail export");
        assert!(matches!(
            err_zero,
            ReportError::DonationOutsideCoverage {
                block_height: 0,
                ..
            }
        ));
        drop(ro_zero);
        delete_donation(&tx_zero);

        // 4. Above-end donation (height 650 > 600) fails closed with InconsistentDonationHeight.
        let tx_above = "65".repeat(32);
        inject_donation(&tx_above, 650);
        let ro_above = AuditStore::open_read_only(&db_path).expect("open above ro");
        let err_above = build_signed_report(&ro_above, &sk, false, None, 1, Some("regtest"))
            .expect_err("above-end donation must fail export");
        assert!(matches!(
            err_above,
            ReportError::InconsistentDonationHeight {
                block_height: 650,
                end_height: 600,
                ..
            }
        ));
        drop(ro_above);

        let _ = fs::remove_dir_all(&dir);
    }
}
