use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};
use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::keys::MAX_KEY_FILE_BYTES;
use crate::memo_crypto::{MEMO_AEAD_ALGORITHM, MEMO_KEY_LEN, MemoKey};
use crate::scanner::{
    CLASSIFICATION_NO_RISK_INDICATORS, CLASSIFICATION_UNVERIFIABLE, DetectedPool, MemoStatus,
    PaymentClassification, PoolSummary, RiskAssessment, VerificationStatus, derive_risk_assessment,
    derive_verification_and_risk, format_zat_as_zec, is_invisible_format_or_bidi,
};
use crate::store::{
    AuditStore, StoreError, StoredDonation, StoredPoolCoverage, StoredPoolCoverageEntry,
    StoredPoolCoverageStatus,
};

pub const REPORT_SCHEMA_VERSION_1_0_0: &str = "1.0.0";
pub const REPORT_SCHEMA_VERSION_1_1_0: &str = "1.1.0";
pub const REPORT_SCHEMA_VERSION_1_2_0: &str = "1.2.0";
pub const REPORT_SCHEMA_VERSION: &str = REPORT_SCHEMA_VERSION_1_2_0;
pub const SUPPORTED_REPORT_SCHEMA_VERSIONS: &[&str] = &[
    REPORT_SCHEMA_VERSION_1_0_0,
    REPORT_SCHEMA_VERSION_1_1_0,
    REPORT_SCHEMA_VERSION_1_2_0,
];
pub const SUPPORTED_REPORT_NETWORKS: &[&str] = &["mainnet", "testnet", "regtest"];
pub const MAX_ZCASH_SUPPLY_ZAT: u64 = 2_100_000_000_000_000;
pub const EXIT_CODE_VALID: u8 = 0;
pub const EXIT_CODE_INVALID: u8 = 1;
pub const EXIT_CODE_VALID_UNPINNED: u8 = 3;
pub const EXIT_CODE_VERIFY_IO_ERROR: u8 = 4;
pub const EXIT_CODE_VALID_WITH_SCAN_WARNINGS: u8 = 5;
pub const EXIT_CODE_VALID_UNPINNED_WITH_SCAN_WARNINGS: u8 = 6;
pub const SIGNATURE_ALGORITHM: &str = "Ed25519";
pub const DEFAULT_MIN_CONFIRMATIONS: u64 = 1;
pub const MIN_MIN_CONFIRMATIONS: u64 = 1;
pub const MAX_MIN_CONFIRMATIONS: u64 = 1_000_000;
pub const MAX_REPORT_JSON_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_REPORT_CSV_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_REPORT_PDF_BYTES: u64 = 128 * 1024 * 1024;
const CSV_HASH_CHUNK_BYTES: usize = 64 * 1024;
const BUNDLE_FILENAMES: &[&str] = &["audit_report.json", "audit_report.csv", "audit_report.pdf"];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PoolCoverageStatus {
    Scanned,
    Partial,
    NotScanned,
    NotRecorded,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolCoverageEntry {
    pub status: PoolCoverageStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scanned_ranges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolCoverage {
    pub transparent: PoolCoverageEntry,
    pub sapling: PoolCoverageEntry,
    pub orchard: PoolCoverageEntry,
    pub ironwood: PoolCoverageEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissingPrevHashOverride {
    pub used: bool,
    pub affected_scan_runs: usize,
    pub missing_prev_hash_blocks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unrecorded_scan_runs: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransparentQuarantineSummary {
    pub transparent_stream_incomplete: bool,
    pub quarantined_txs: u64,
    pub affected_scan_runs: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_height_ranges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SaplingActivationOverrideSummary {
    pub used: bool,
    pub affected_scan_runs: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reported_heights: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScanIntegrity {
    pub quarantine: TransparentQuarantineSummary,
    pub sapling_activation_override: SaplingActivationOverrideSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unrecorded_scan_runs: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleManifestPayload {
    pub bundle_schema_version: String,
    pub report_id: String,
    pub signing_key_fingerprint: String,
    pub report_payload_sha256: String,
    pub report_signature_hex: String,
    pub csv_sha256: String,
    pub csv_bytes: u64,
    pub pdf_sha256: String,
    pub pdf_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedBundleManifest {
    pub payload: BundleManifestPayload,
    pub signature: ReportSignature,
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_coverage: Option<PoolCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_prev_hash_override: Option<MissingPrevHashOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_integrity: Option<ScanIntegrity>,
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
    pub verification_status: Option<VerificationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_assessment: Option<RiskAssessment>,
    pub classification: PaymentClassification,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_manifest: Option<SignedBundleManifest>,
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
    pub pdf_sha256: String,
    pub payments_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SigningKeyInitResult {
    pub key_file_path: String,
    pub algorithm: &'static str,
    pub public_key_hex: String,
    pub signing_key_fingerprint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MemoKeyInitResult {
    pub memo_key_path: String,
    pub algorithm: &'static str,
    pub key_fingerprint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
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
    pub pdf_override: Option<&'a Path>,
    pub json_only: bool,
    pub expected_pubkey: Option<&'a str>,
}

#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyVerdict {
    ValidPinned,
    ValidUnpinned,
    ValidPinnedWithScanWarnings,
    ValidUnpinnedWithScanWarnings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    pub verdict: VerifyVerdict,
    pub signing_key_fingerprint: String,
    pub legacy_exemptions: Vec<String>,
    pub scan_integrity_warnings: Vec<String>,
    pub pdf_verified: bool,
    pub pdf_warnings: Vec<String>,
    pub report: SignedAuditReport,
}

impl VerificationResult {
    pub fn unpinned_warning(&self) -> Option<String> {
        if matches!(
            self.verdict,
            VerifyVerdict::ValidUnpinned | VerifyVerdict::ValidUnpinnedWithScanWarnings
        ) {
            Some(format!(
                "warning: --expected-pubkey not supplied; verified signature against the public key embedded inside the report itself ({}, fingerprint {}). Pass --expected-pubkey <HEX_OR_FILE> to pin the issuer's official public key.",
                self.report.signature.public_key_hex, self.signing_key_fingerprint
            ))
        } else {
            None
        }
    }

    pub fn legacy_warning(&self) -> Option<String> {
        if !self.legacy_exemptions.is_empty() {
            Some(format!(
                "warning: verified legacy v{} report using compatibility exemptions: {}",
                self.report.metadata.tool_version,
                self.legacy_exemptions.join(", ")
            ))
        } else {
            None
        }
    }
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
    SigningKeyAlreadyExists(String),
    MemoKeyNotFound(String),
    MemoKeyAlreadyExists(String),
    InsecureKeyDirectory(String),
    KeyPermissionFailed,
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
    PdfFileTooLarge {
        max_bytes: u64,
    },
    KeyIoFailed,
    InvalidSigningKey,
    InvalidMemoKey,
    OutDirCreateFailed(String),
    OutDirNotDedicatedBundleDir(String),
    WriteReportFailed(String),
    ReadReportFailed(String),
    ReadCsvFailed(String),
    ReadPdfFailed(String),
    CsvFileMissing(String),
    InvalidReportJson(String),
    UnsupportedAlgorithm(String),
    HashMismatch,
    CsvHashMismatch,
    PdfHashMismatch,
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
    UnsupportedSchemaVersion(String),
    UnsupportedFieldForSchemaVersion {
        field: &'static str,
        schema_version: String,
    },
    MissingBundleManifest,
    BundleManifestHashMismatch,
    BundleManifestSignatureFailed,
    BundleManifestMismatch(String),
    InvalidPoolCoverage(String),
    InvalidMissingPrevHashOverride(String),
    InvalidScanIntegrity(String),
    EmptyCsvSha256,
    InvalidCsvSha256,
    MissingSigningKeyFingerprint,
    MissingReportId,
    InvalidCoverageMetadata(String),
    MalformedCoverageRange {
        field: &'static str,
        value: String,
    },
    SummaryMismatch {
        detail: String,
    },
    PaymentNetworkMismatch {
        txid: String,
        payment_network: String,
        report_network: String,
    },
    DuplicatePayment {
        txid: String,
        pool: String,
        output_index: u32,
    },
    AmountFormatMismatch {
        txid: String,
        amount_zat: u64,
        claimed_zec: String,
        expected_zec: String,
    },
    PaymentOutsideCoverage {
        txid: String,
        block_height: u64,
        scanned_ranges: String,
    },
    ConfirmationsMismatch {
        txid: String,
        block_height: u64,
        end_height: u64,
        claimed: u64,
        expected: u64,
    },
    MissingConfirmations {
        txid: String,
    },
    MemoPolicyViolation {
        txid: String,
        detail: String,
    },
    ClassificationConsistencyViolation {
        txid: String,
        detail: String,
    },
    InvalidToolVersion(String),
    UnsupportedNetwork(String),
    MethodologyMismatch {
        detail: String,
    },
    MissingMinConfirmationsApplied,
    InvalidMinConfirmationsApplied(u64),
    InvalidMinConfirmations {
        value: u64,
        min: u64,
        max: u64,
    },
    PaymentBelowMinConfirmations {
        txid: String,
        confirmations: u64,
        min_confirmations_applied: u64,
    },
    InvalidPaymentTxid {
        txid: String,
    },
    InvalidPaymentAmount {
        txid: String,
        amount_zat: u64,
    },
    UndetectedPayment {
        txid: String,
    },
    CsvContentMismatch(String),
    CsvMemoPolicyViolation(String),
    CsvEncodeFailed(String),
    SerializeFailed,
    TimeError,
    RandomSourceFailed,
}

impl ReportError {
    /// Returns the distinct CLI exit code for `verify-report` failures:
    /// - `EXIT_CODE_VERIFY_IO_ERROR` (4) for missing/unreadable/symlinked/non-regular/oversized inputs
    /// - `EXIT_CODE_INVALID` (1) for cryptographic, schema, semantic, or key-pinning failures
    pub fn verify_exit_code(&self) -> u8 {
        match self {
            ReportError::ReadReportFailed(_)
            | ReportError::ReadCsvFailed(_)
            | ReportError::ReadPdfFailed(_)
            | ReportError::CsvFileMissing(_)
            | ReportError::SymlinkNotAllowed(_)
            | ReportError::NotRegularFile(_)
            | ReportError::ReportFileTooLarge { .. }
            | ReportError::CsvFileTooLarge { .. }
            | ReportError::PdfFileTooLarge { .. }
            | ReportError::KeyFileTooLarge { .. }
            | ReportError::KeyIoFailed => EXIT_CODE_VERIFY_IO_ERROR,
            _ => EXIT_CODE_INVALID,
        }
    }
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
                write!(
                    f,
                    "Ed25519 signing key file not found at '{path}'; run 'zecaudit init-signing-key --key-file {path}' or pass '--generate-signing-key' explicitly to create a new signing identity"
                )
            }
            ReportError::SigningKeyAlreadyExists(path) => {
                write!(
                    f,
                    "refusing to overwrite existing Ed25519 signing key file at '{path}'"
                )
            }
            ReportError::MemoKeyNotFound(path) => {
                write!(
                    f,
                    "memo encryption key file not found at '{path}'; run 'zecaudit init-memo-key --memo-key {path}' to create a new memo encryption key"
                )
            }
            ReportError::MemoKeyAlreadyExists(path) => {
                write!(
                    f,
                    "refusing to overwrite existing memo encryption key file at '{path}'"
                )
            }
            ReportError::InsecureKeyDirectory(path) => {
                write!(
                    f,
                    "refusing to create or read secret key inside world-writable non-sticky directory '{path}'; move the key to a private directory (0700)"
                )
            }
            ReportError::KeyPermissionFailed => {
                write!(
                    f,
                    "failed to set restrictive Unix permissions (0600/0700) on secret key path"
                )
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
            ReportError::PdfFileTooLarge { max_bytes } => {
                write!(
                    f,
                    "PDF report file exceeds maximum allowed size of {max_bytes} bytes"
                )
            }
            ReportError::KeyIoFailed => {
                write!(f, "failed to read or write secret key file")
            }
            ReportError::InvalidSigningKey => {
                write!(
                    f,
                    "signing key file does not contain a valid 32-byte Ed25519 key"
                )
            }
            ReportError::InvalidMemoKey => {
                write!(
                    f,
                    "memo encryption key file does not contain a valid 32-byte hex key"
                )
            }
            ReportError::OutDirCreateFailed(msg) => {
                write!(f, "failed to create report output directory: {msg}")
            }
            ReportError::OutDirNotDedicatedBundleDir(msg) => {
                write!(
                    f,
                    "refusing atomic bundle replace on output directory: {msg}"
                )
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
            ReportError::ReadPdfFailed(msg) => {
                write!(f, "failed to read PDF report file: {msg}")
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
            ReportError::PdfHashMismatch => {
                write!(
                    f,
                    "SHA-256 PDF digest mismatch (audit_report.pdf was modified or is stale)"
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
            ReportError::UnsupportedSchemaVersion(version) => {
                write!(
                    f,
                    "unsupported report_schema_version '{version}' (supported: {})",
                    SUPPORTED_REPORT_SCHEMA_VERSIONS.join(", ")
                )
            }
            ReportError::UnsupportedFieldForSchemaVersion {
                field,
                schema_version,
            } => {
                write!(
                    f,
                    "field '{field}' is not allowed in report_schema_version '{schema_version}'"
                )
            }
            ReportError::MissingBundleManifest => {
                write!(
                    f,
                    "schema 1.1.0/1.2.0 report is missing required bundle_manifest binding JSON, CSV, and PDF"
                )
            }
            ReportError::BundleManifestHashMismatch => {
                write!(
                    f,
                    "SHA-256 digest mismatch in bundle_manifest (manifest payload was modified)"
                )
            }
            ReportError::BundleManifestSignatureFailed => {
                write!(
                    f,
                    "Ed25519 signature verification failed for bundle_manifest"
                )
            }
            ReportError::BundleManifestMismatch(detail) => {
                write!(f, "bundle_manifest mismatch: {detail}")
            }
            ReportError::InvalidPoolCoverage(detail) => {
                write!(f, "invalid pool_coverage metadata: {detail}")
            }
            ReportError::InvalidMissingPrevHashOverride(detail) => {
                write!(f, "invalid missing_prev_hash_override metadata: {detail}")
            }
            ReportError::InvalidScanIntegrity(detail) => {
                write!(f, "invalid scan_integrity metadata: {detail}")
            }
            ReportError::EmptyCsvSha256 => {
                write!(
                    f,
                    "signed report has empty csv_sha256 (pass --json-only explicitly to verify JSON without CSV integrity)"
                )
            }
            ReportError::InvalidCsvSha256 => {
                write!(
                    f,
                    "invalid csv_sha256 digest in report (expected 64 lowercase hex characters)"
                )
            }
            ReportError::MissingSigningKeyFingerprint => {
                write!(
                    f,
                    "missing required signing_key_fingerprint metadata for report tool_version"
                )
            }
            ReportError::MissingReportId => {
                write!(
                    f,
                    "missing required report_id metadata for report tool_version"
                )
            }
            ReportError::InvalidCoverageMetadata(detail) => {
                write!(f, "invalid coverage metadata: {detail}")
            }
            ReportError::MalformedCoverageRange { field, value } => {
                write!(
                    f,
                    "malformed height range in '{field}': '{value}' (expected '<start>..=<end>' with 1 <= start <= end)"
                )
            }
            ReportError::SummaryMismatch { detail } => {
                write!(f, "report summary does not match payments: {detail}")
            }
            ReportError::PaymentNetworkMismatch {
                txid,
                payment_network,
                report_network,
            } => {
                write!(
                    f,
                    "payment '{txid}' has network '{payment_network}' which does not match report network '{report_network}'"
                )
            }
            ReportError::DuplicatePayment {
                txid,
                pool,
                output_index,
            } => {
                write!(
                    f,
                    "duplicate payment entry for txid '{txid}', pool '{pool}', output_index {output_index}"
                )
            }
            ReportError::AmountFormatMismatch {
                txid,
                amount_zat,
                claimed_zec,
                expected_zec,
            } => {
                write!(
                    f,
                    "payment '{txid}' has amount_zec '{claimed_zec}' which does not match exact amount_zat {amount_zat} (expected '{expected_zec}')"
                )
            }
            ReportError::PaymentOutsideCoverage {
                txid,
                block_height,
                scanned_ranges,
            } => {
                write!(
                    f,
                    "payment '{txid}' at block_height {block_height} falls outside scanned coverage ranges ({scanned_ranges})"
                )
            }
            ReportError::ConfirmationsMismatch {
                txid,
                block_height,
                end_height,
                claimed,
                expected,
            } => {
                write!(
                    f,
                    "payment '{txid}' at block_height {block_height} claims {claimed} confirmations, expected {expected} from end_height {end_height}"
                )
            }
            ReportError::MissingConfirmations { txid } => {
                write!(
                    f,
                    "payment '{txid}' is missing required confirmations field for report tool_version"
                )
            }
            ReportError::MemoPolicyViolation { txid, detail } => {
                write!(f, "memo policy violation for payment '{txid}': {detail}")
            }
            ReportError::ClassificationConsistencyViolation { txid, detail } => {
                write!(
                    f,
                    "payment '{txid}' violates classification consistency: {detail}"
                )
            }
            ReportError::InvalidToolVersion(version) => {
                write!(
                    f,
                    "invalid report tool_version '{version}' (expected canonical released semver >= 0.1.0 without leading zeros)"
                )
            }
            ReportError::UnsupportedNetwork(network) => {
                write!(
                    f,
                    "unsupported report network '{network}' (expected one of: mainnet, testnet, regtest)"
                )
            }
            ReportError::MethodologyMismatch { detail } => {
                write!(f, "methodology_and_limitations mismatch: {detail}")
            }
            ReportError::MissingMinConfirmationsApplied => {
                write!(
                    f,
                    "missing required min_confirmations_applied metadata for report tool_version"
                )
            }
            ReportError::InvalidMinConfirmationsApplied(value) => {
                write!(
                    f,
                    "invalid min_confirmations_applied value {value} (must be >= 1)"
                )
            }
            ReportError::InvalidMinConfirmations { value, min, max } => {
                write!(
                    f,
                    "--min-confirmations must be between {min} and {max}, got {value}"
                )
            }
            ReportError::PaymentBelowMinConfirmations {
                txid,
                confirmations,
                min_confirmations_applied,
            } => {
                write!(
                    f,
                    "payment '{txid}' has {confirmations} confirmations, below metadata.min_confirmations_applied ({min_confirmations_applied})"
                )
            }
            ReportError::InvalidPaymentTxid { txid } => {
                write!(
                    f,
                    "invalid payment txid '{txid}' (expected 64 hexadecimal ASCII characters)"
                )
            }
            ReportError::InvalidPaymentAmount { txid, amount_zat } => {
                write!(
                    f,
                    "payment '{txid}' has invalid amount_zat {amount_zat} (must be between 1 and {MAX_ZCASH_SUPPLY_ZAT} zatoshis)"
                )
            }
            ReportError::UndetectedPayment { txid } => {
                write!(
                    f,
                    "payment '{txid}' has detected=false; verified reports may only contain detected payments"
                )
            }
            ReportError::CsvContentMismatch(detail) => {
                write!(
                    f,
                    "CSV content does not match verified JSON report: {detail}"
                )
            }
            ReportError::CsvMemoPolicyViolation(detail) => {
                write!(f, "CSV memo policy violation: {detail}")
            }
            ReportError::CsvEncodeFailed(msg) => {
                write!(f, "failed to encode CSV audit report: {msg}")
            }
            ReportError::SerializeFailed => write!(f, "failed to serialize audit report"),
            ReportError::TimeError => {
                write!(f, "system clock error while formatting report timestamp")
            }
            ReportError::RandomSourceFailed => {
                write!(
                    f,
                    "system random source unavailable; retry on a healthy OS entropy source"
                )
            }
        }
    }
}

/// Rejects `path` if `path` itself or any existing ancestor component is a symbolic link
/// (including dangling symlinks). Stops scanning once a component does not exist yet.
pub(crate) fn reject_symlinked_path_and_parents(path: &Path) -> Result<(), ReportError> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
                continue;
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
                continue;
            }
            _ => cur.push(comp.as_os_str()),
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(ReportError::SymlinkNotAllowed(cur.display().to_string()));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err(ReportError::KeyIoFailed),
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum SecretKeyKind {
    Signing,
    Memo,
}

impl SecretKeyKind {
    fn label(self) -> &'static str {
        match self {
            SecretKeyKind::Signing => "Ed25519 signing key",
            SecretKeyKind::Memo => "memo encryption key",
        }
    }

    fn slug(self) -> &'static str {
        match self {
            SecretKeyKind::Signing => "signing-key",
            SecretKeyKind::Memo => "memo-key",
        }
    }

    fn not_found(self, path: &Path) -> ReportError {
        let s = path.display().to_string();
        match self {
            SecretKeyKind::Signing => ReportError::SigningKeyNotFound(s),
            SecretKeyKind::Memo => ReportError::MemoKeyNotFound(s),
        }
    }

    fn already_exists(self, path: &Path) -> ReportError {
        let s = path.display().to_string();
        match self {
            SecretKeyKind::Signing => ReportError::SigningKeyAlreadyExists(s),
            SecretKeyKind::Memo => ReportError::MemoKeyAlreadyExists(s),
        }
    }

    fn invalid(self) -> ReportError {
        match self {
            SecretKeyKind::Signing => ReportError::InvalidSigningKey,
            SecretKeyKind::Memo => ReportError::InvalidMemoKey,
        }
    }
}

#[cfg(unix)]
fn is_world_writable_sticky(mode: u32) -> bool {
    (mode & 0o002) != 0 && (mode & 0o1000) != 0
}

#[cfg(unix)]
fn check_key_parent_dir_mode_for(
    dir_display: &Path,
    mode: u32,
    kind: SecretKeyKind,
) -> Result<Option<String>, ReportError> {
    if is_world_writable_non_sticky(mode) {
        return Err(ReportError::InsecureKeyDirectory(
            dir_display.display().to_string(),
        ));
    }
    if is_world_writable_sticky(mode) {
        return Ok(Some(format!(
            "warning: {} directory '{}' is world-writable with the sticky bit set; store keys in a private directory (0700) instead",
            kind.label(),
            dir_display.display()
        )));
    }
    Ok(None)
}

/// Validates ALL existing ancestor directories for a secret key path without creating directories.
/// Refuses any world-writable non-sticky directory (`0o0777`) anywhere above the key file on Unix.
/// When the full parent already exists and is world-writable with the sticky bit (`0o1777`), returns
/// a warning message; when the key lives inside a private (`0o0700`) subdirectory beneath a sticky
/// ancestor (such as `/tmp`), no warning is emitted.
fn check_key_parent_dir_before_access_for(
    key_file: &Path,
    kind: SecretKeyKind,
) -> Result<Option<String>, ReportError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let parent = normalized_parent_dir(key_file);
        let full_parent = if parent.is_absolute() {
            parent.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|_| ReportError::KeyIoFailed)?
                .join(parent)
        };

        let mut cur = PathBuf::new();
        let mut missing_child = false;
        let mut last_existing: Option<(PathBuf, u32)> = None;

        for comp in full_parent.components() {
            match comp {
                Component::Prefix(p) => {
                    cur.push(p.as_os_str());
                    continue;
                }
                Component::RootDir => {
                    cur.push(comp.as_os_str());
                }
                Component::CurDir => continue,
                Component::ParentDir => {
                    cur.push("..");
                }
                Component::Normal(name) => {
                    cur.push(name);
                }
            }
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(ReportError::SymlinkNotAllowed(cur.display().to_string()));
                    }
                    if !meta.is_dir() {
                        return Err(ReportError::KeyIoFailed);
                    }
                    let mode = meta.permissions().mode();
                    if is_world_writable_non_sticky(mode) {
                        return Err(ReportError::InsecureKeyDirectory(cur.display().to_string()));
                    }
                    last_existing = Some((cur.clone(), mode));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing_child = true;
                    break;
                }
                Err(_) => return Err(ReportError::KeyIoFailed),
            }
        }

        if !missing_child
            && let Some((dir_path, mode)) = last_existing
            && is_world_writable_sticky(mode)
        {
            return Ok(Some(format!(
                "warning: {} directory '{}' is world-writable with the sticky bit set; store keys in a private directory (0700) instead",
                kind.label(),
                dir_path.display()
            )));
        }
        Ok(None)
    }
    #[cfg(not(unix))]
    {
        let _ = (key_file, kind);
        Ok(None)
    }
}

fn check_key_parent_dir_before_access(key_file: &Path) -> Result<Option<String>, ReportError> {
    check_key_parent_dir_before_access_for(key_file, SecretKeyKind::Signing)
}

/// Anchored `openat`/`O_NOFOLLOW` directory operations on Linux and macOS (zero external crates).
/// Eliminates path re-resolution TOCTOU windows for key creation/loading, atomic temp-file writes,
/// and bundle staging/rename/cleanup. Other Unix platforms and Windows fall back cleanly to
/// path-based checks as documented in SECURITY.md.
#[cfg(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
))]
mod dirfd_ops {
    use std::ffi::{CString, c_char, c_int};
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path};

    use super::ReportError;

    #[cfg(target_os = "linux")]
    type ModeT = u32;
    #[cfg(target_os = "macos")]
    type ModeT = u16;

    #[cfg(target_os = "linux")]
    const AT_FDCWD: c_int = -100;
    #[cfg(target_os = "linux")]
    const AT_REMOVEDIR: c_int = 0x200;
    #[cfg(target_os = "linux")]
    const O_RDONLY: c_int = 0;
    #[cfg(target_os = "linux")]
    const O_WRONLY: c_int = 1;
    #[cfg(target_os = "linux")]
    const O_CREAT: c_int = 0o100;
    #[cfg(target_os = "linux")]
    const O_EXCL: c_int = 0o200;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    const O_DIRECTORY: c_int = 0o200000;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    const O_NOFOLLOW: c_int = 0o400000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_DIRECTORY: c_int = 0o40000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_NOFOLLOW: c_int = 0o100000;
    #[cfg(target_os = "linux")]
    const O_CLOEXEC: c_int = 0o2000000;
    #[cfg(target_os = "linux")]
    const O_NONBLOCK: c_int = 0o4000;
    #[cfg(target_os = "linux")]
    pub(super) const ELOOP: i32 = 40;
    #[cfg(target_os = "linux")]
    pub(super) const ENOTDIR: i32 = 20;

    #[cfg(target_os = "macos")]
    const AT_FDCWD: c_int = -2;
    #[cfg(target_os = "macos")]
    const AT_REMOVEDIR: c_int = 0x0080;
    #[cfg(target_os = "macos")]
    const O_RDONLY: c_int = 0;
    #[cfg(target_os = "macos")]
    const O_WRONLY: c_int = 1;
    #[cfg(target_os = "macos")]
    const O_CREAT: c_int = 0x0200;
    #[cfg(target_os = "macos")]
    const O_EXCL: c_int = 0x0800;
    #[cfg(target_os = "macos")]
    const O_DIRECTORY: c_int = 0x100000;
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(target_os = "macos")]
    const O_CLOEXEC: c_int = 0x1000000;
    #[cfg(target_os = "macos")]
    const O_NONBLOCK: c_int = 0x0004;
    #[cfg(target_os = "macos")]
    pub(super) const ELOOP: i32 = 62;
    #[cfg(target_os = "macos")]
    pub(super) const ENOTDIR: i32 = 20;

    unsafe extern "C" {
        fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
        fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: ModeT) -> c_int;
        fn renameat(
            olddirfd: c_int,
            oldpath: *const c_char,
            newdirfd: c_int,
            newpath: *const c_char,
        ) -> c_int;
        fn linkat(
            olddirfd: c_int,
            oldpath: *const c_char,
            newdirfd: c_int,
            newpath: *const c_char,
            flags: c_int,
        ) -> c_int;
        fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    }

    fn to_cstring_bytes(bytes: &[u8]) -> io::Result<CString> {
        CString::new(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
    }

    fn open_base_dir(abs: bool) -> io::Result<File> {
        let base = if abs { c"/" } else { c"." };
        // SAFETY: `base` is a valid static NUL-terminated C string and `openat` returns either a
        // fresh owned fd (>= 0) or -1 with errno set.
        let fd = unsafe { openat(AT_FDCWD, base.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(File::from(owned))
    }

    pub(super) fn open_dir_nofollow_at_bytes(dir: &File, comp: &[u8]) -> io::Result<File> {
        let c_name = to_cstring_bytes(comp)?;
        // SAFETY: `dir.as_raw_fd()` is open for the duration of the call, `c_name` is a valid
        // NUL-terminated C string, and `openat` returns either a fresh fd or -1.
        let fd = unsafe {
            openat(
                dir.as_raw_fd(),
                c_name.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is uniquely owned and valid.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(File::from(owned))
    }

    pub(super) fn open_dir_nofollow_at(dir: &File, name: &str) -> io::Result<File> {
        open_dir_nofollow_at_bytes(dir, name.as_bytes())
    }

    pub(super) fn open_file_read_nofollow_at(dir: &File, name: &str) -> io::Result<File> {
        let c_name = to_cstring_bytes(name.as_bytes())?;
        // SAFETY: `dir` is open and `c_name` is valid NUL-terminated UTF-8 bytes.
        // `O_NONBLOCK` ensures opening a FIFO/device never hangs before `fstat` rejects it.
        let fd = unsafe {
            openat(
                dir.as_raw_fd(),
                c_name.as_ptr(),
                O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is uniquely owned and valid.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(File::from(owned))
    }

    pub(super) fn create_new_file_at(dir: &File, name: &str, mode: u32) -> io::Result<File> {
        let c_name = to_cstring_bytes(name.as_bytes())?;
        // SAFETY: `dir` is open, `c_name` is valid, and `O_CREAT` guarantees `openat` reads the
        // `mode` variadic argument as `unsigned int` (promoted from `mode_t` on both Linux/macOS).
        let fd = unsafe {
            openat(
                dir.as_raw_fd(),
                c_name.as_ptr(),
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                mode,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is uniquely owned and valid.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(File::from(owned))
    }

    pub(super) fn mkdir_at_bytes(dir: &File, comp: &[u8], mode: u32) -> io::Result<()> {
        let c_name = to_cstring_bytes(comp)?;
        // SAFETY: `dir` is open and `c_name` is valid.
        let rc = unsafe { mkdirat(dir.as_raw_fd(), c_name.as_ptr(), mode as ModeT) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn mkdir_at(dir: &File, name: &str, mode: u32) -> io::Result<()> {
        mkdir_at_bytes(dir, name.as_bytes(), mode)
    }

    pub(super) fn link_at(dir: &File, old_name: &str, new_name: &str) -> io::Result<()> {
        let c_old = to_cstring_bytes(old_name.as_bytes())?;
        let c_new = to_cstring_bytes(new_name.as_bytes())?;
        // SAFETY: `dir` is open and both C strings are valid. `flags = 0` avoids following symlinks
        // at the target name.
        let rc = unsafe {
            linkat(
                dir.as_raw_fd(),
                c_old.as_ptr(),
                dir.as_raw_fd(),
                c_new.as_ptr(),
                0,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn rename_at(dir: &File, old_name: &str, new_name: &str) -> io::Result<()> {
        let c_old = to_cstring_bytes(old_name.as_bytes())?;
        let c_new = to_cstring_bytes(new_name.as_bytes())?;
        // SAFETY: `dir` is open and both C strings are valid.
        let rc = unsafe {
            renameat(
                dir.as_raw_fd(),
                c_old.as_ptr(),
                dir.as_raw_fd(),
                c_new.as_ptr(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn unlink_file_at(dir: &File, name: &str) -> io::Result<()> {
        let c_name = to_cstring_bytes(name.as_bytes())?;
        // SAFETY: `dir` is open and `c_name` is valid.
        let rc = unsafe { unlinkat(dir.as_raw_fd(), c_name.as_ptr(), 0) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn unlink_dir_at_bytes(dir: &File, comp: &[u8]) -> io::Result<()> {
        let c_name = to_cstring_bytes(comp)?;
        // SAFETY: `dir` is open and `c_name` is valid.
        let rc = unsafe { unlinkat(dir.as_raw_fd(), c_name.as_ptr(), AT_REMOVEDIR) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn unlink_dir_at(dir: &File, name: &str) -> io::Result<()> {
        unlink_dir_at_bytes(dir, name.as_bytes())
    }

    pub(super) fn is_symlink_open_err(err: &io::Error, path_hint: &Path) -> bool {
        match err.raw_os_error() {
            Some(ELOOP) => true,
            Some(ENOTDIR) => {
                std::fs::symlink_metadata(path_hint).is_ok_and(|m| m.file_type().is_symlink())
            }
            _ => false,
        }
    }

    pub(super) fn open_dir_nofollow_walk_with_policy(
        path: &Path,
        enforce_key_dir_policy: bool,
    ) -> Result<File, ReportError> {
        use std::os::unix::fs::PermissionsExt;

        let mut cur = open_base_dir(path.is_absolute()).map_err(|_| ReportError::KeyIoFailed)?;
        let mut display = if path.is_absolute() {
            std::path::PathBuf::from("/")
        } else {
            std::path::PathBuf::new()
        };
        if enforce_key_dir_policy {
            let meta = cur.metadata().map_err(|_| ReportError::KeyIoFailed)?;
            if super::is_world_writable_non_sticky(meta.permissions().mode()) {
                let err_path = if display.as_os_str().is_empty() {
                    ".".to_string()
                } else {
                    display.display().to_string()
                };
                return Err(ReportError::InsecureKeyDirectory(err_path));
            }
        }
        for comp in path.components() {
            match comp {
                Component::RootDir | Component::CurDir | Component::Prefix(_) => continue,
                Component::ParentDir => {
                    display.push("..");
                    cur = open_dir_nofollow_at_bytes(&cur, b"..").map_err(|err| {
                        if is_symlink_open_err(&err, &display) {
                            ReportError::SymlinkNotAllowed(display.display().to_string())
                        } else {
                            ReportError::KeyIoFailed
                        }
                    })?;
                }
                Component::Normal(name) => {
                    display.push(name);
                    cur = open_dir_nofollow_at_bytes(&cur, name.as_bytes()).map_err(|err| {
                        if is_symlink_open_err(&err, &display) {
                            ReportError::SymlinkNotAllowed(display.display().to_string())
                        } else {
                            ReportError::KeyIoFailed
                        }
                    })?;
                }
            }
            if enforce_key_dir_policy {
                let meta = cur.metadata().map_err(|_| ReportError::KeyIoFailed)?;
                if super::is_world_writable_non_sticky(meta.permissions().mode()) {
                    return Err(ReportError::InsecureKeyDirectory(
                        display.display().to_string(),
                    ));
                }
            }
        }
        Ok(cur)
    }

    pub(super) fn open_dir_nofollow_walk(path: &Path) -> Result<File, ReportError> {
        open_dir_nofollow_walk_with_policy(path, false)
    }

    pub(super) fn ensure_private_parent_dir_anchored<F>(
        parent: &Path,
        mut set_dir_mode: F,
        enforce_key_dir_policy: bool,
    ) -> Result<File, ReportError>
    where
        F: FnMut(&File) -> io::Result<()>,
    {
        use std::os::unix::fs::PermissionsExt;

        let mut cur = open_base_dir(parent.is_absolute()).map_err(|_| ReportError::KeyIoFailed)?;
        let mut display = if parent.is_absolute() {
            std::path::PathBuf::from("/")
        } else {
            std::path::PathBuf::new()
        };
        if enforce_key_dir_policy {
            let meta = cur.metadata().map_err(|_| ReportError::KeyIoFailed)?;
            if super::is_world_writable_non_sticky(meta.permissions().mode()) {
                let err_path = if display.as_os_str().is_empty() {
                    ".".to_string()
                } else {
                    display.display().to_string()
                };
                return Err(ReportError::InsecureKeyDirectory(err_path));
            }
        }
        let mut created: Vec<(File, Vec<u8>)> = Vec::new();
        let mut creating = false;

        let rollback_created = |created_dirs: Vec<(File, Vec<u8>)>| {
            for (parent_fd, name) in created_dirs.into_iter().rev() {
                let _ = unlink_dir_at_bytes(&parent_fd, &name);
            }
        };

        for comp in parent.components() {
            let comp_bytes = match comp {
                Component::RootDir | Component::CurDir | Component::Prefix(_) => continue,
                Component::ParentDir => {
                    display.push("..");
                    b"..".to_vec()
                }
                Component::Normal(name) => {
                    display.push(name);
                    name.as_bytes().to_vec()
                }
            };

            if !creating {
                match open_dir_nofollow_at_bytes(&cur, &comp_bytes) {
                    Ok(next) => {
                        if enforce_key_dir_policy {
                            let meta = next.metadata().map_err(|_| ReportError::KeyIoFailed)?;
                            if super::is_world_writable_non_sticky(meta.permissions().mode()) {
                                return Err(ReportError::InsecureKeyDirectory(
                                    display.display().to_string(),
                                ));
                            }
                        }
                        cur = next;
                        continue;
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        if enforce_key_dir_policy {
                            let meta = cur.metadata().map_err(|_| ReportError::KeyIoFailed)?;
                            if super::is_world_writable_non_sticky(meta.permissions().mode()) {
                                let err_path = if display
                                    .parent()
                                    .is_some_and(|p| !p.as_os_str().is_empty())
                                {
                                    display.parent().unwrap().display().to_string()
                                } else {
                                    ".".to_string()
                                };
                                return Err(ReportError::InsecureKeyDirectory(err_path));
                            }
                        }
                        creating = true;
                    }
                    Err(err) if is_symlink_open_err(&err, &display) => {
                        return Err(ReportError::SymlinkNotAllowed(
                            display.display().to_string(),
                        ));
                    }
                    Err(_) => return Err(ReportError::KeyIoFailed),
                }
            }

            // Hold a dup of `cur` so rollback can unlink via the exact anchored parent dirfd.
            match mkdir_at_bytes(&cur, &comp_bytes, 0o700) {
                Ok(()) => {
                    let parent_clone = cur.try_clone().map_err(|_| ReportError::KeyIoFailed)?;
                    created.push((parent_clone, comp_bytes.clone()));
                    let next = match open_dir_nofollow_at_bytes(&cur, &comp_bytes) {
                        Ok(f) => f,
                        Err(err) => {
                            let is_sym = is_symlink_open_err(&err, &display);
                            rollback_created(created);
                            return Err(if is_sym {
                                ReportError::SymlinkNotAllowed(display.display().to_string())
                            } else {
                                ReportError::KeyIoFailed
                            });
                        }
                    };
                    if set_dir_mode(&next).is_err()
                        || next
                            .set_permissions(std::fs::Permissions::from_mode(0o700))
                            .is_err()
                    {
                        drop(next);
                        rollback_created(created);
                        return Err(ReportError::KeyPermissionFailed);
                    }
                    if cur.sync_all().is_err() {
                        drop(next);
                        rollback_created(created);
                        return Err(ReportError::KeyIoFailed);
                    }
                    cur = next;
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    let next = match open_dir_nofollow_at_bytes(&cur, &comp_bytes) {
                        Ok(f) => f,
                        Err(open_err) => {
                            let is_sym = is_symlink_open_err(&open_err, &display);
                            rollback_created(created);
                            return Err(if is_sym {
                                ReportError::SymlinkNotAllowed(display.display().to_string())
                            } else {
                                ReportError::KeyIoFailed
                            });
                        }
                    };
                    if set_dir_mode(&next).is_err()
                        || next
                            .set_permissions(std::fs::Permissions::from_mode(0o700))
                            .is_err()
                    {
                        drop(next);
                        rollback_created(created);
                        return Err(ReportError::KeyPermissionFailed);
                    }
                    cur = next;
                }
                Err(_) => {
                    rollback_created(created);
                    return Err(ReportError::KeyIoFailed);
                }
            }
        }

        Ok(cur)
    }
}

#[cfg(all(
    unix,
    not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))
))]
fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    let f = File::open(dir)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn fsync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
type DirModeTarget = File;
#[cfg(not(unix))]
type DirModeTarget = Path;

#[cfg(unix)]
fn apply_dir_mode_0700(dir: &File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    dir.set_permissions(fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn apply_dir_mode_0700(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn apply_file_mode_0600(file: &File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn apply_file_mode_0600(_file: &File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
)))]
fn ensure_private_parent_dir_with_hook<F>(
    parent: &Path,
    mut set_dir_mode: F,
) -> Result<(), ReportError>
where
    F: FnMut(&DirModeTarget) -> std::io::Result<()>,
{
    if parent.as_os_str().is_empty() || parent == Path::new(".") {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = parent.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ReportError::SymlinkNotAllowed(cur.display().to_string()));
                }
                if !meta.is_dir() {
                    return Err(ReportError::KeyIoFailed);
                }
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cur.clone());
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() && p != cur => {
                        cur = p.to_path_buf();
                    }
                    _ => break,
                }
            }
            Err(_) => return Err(ReportError::KeyIoFailed),
        }
    }

    let mut created_dirs: Vec<PathBuf> = Vec::new();
    for dir in missing.into_iter().rev() {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => {
                created_dirs.push(dir.clone());
                #[cfg(unix)]
                let mode_res = File::open(&dir).and_then(|f| set_dir_mode(&f));
                #[cfg(not(unix))]
                let mode_res = set_dir_mode(&dir);
                if mode_res.is_err() {
                    for created in created_dirs.into_iter().rev() {
                        let _ = fs::remove_dir(&created);
                    }
                    return Err(ReportError::KeyPermissionFailed);
                }
                if fsync_dir(normalized_parent_dir(&dir)).is_err() {
                    for created in created_dirs.into_iter().rev() {
                        let _ = fs::remove_dir(&created);
                    }
                    return Err(ReportError::KeyIoFailed);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&dir).map_err(|_| ReportError::KeyIoFailed)?;
                if meta.file_type().is_symlink() {
                    return Err(ReportError::SymlinkNotAllowed(dir.display().to_string()));
                }
                if !meta.is_dir() {
                    return Err(ReportError::KeyIoFailed);
                }
                #[cfg(unix)]
                let mode_res = File::open(&dir).and_then(|f| set_dir_mode(&f));
                #[cfg(not(unix))]
                let mode_res = set_dir_mode(&dir);
                mode_res.map_err(|_| ReportError::KeyPermissionFailed)?;
            }
            Err(_) => {
                for created in created_dirs.into_iter().rev() {
                    let _ = fs::remove_dir(&created);
                }
                return Err(ReportError::KeyIoFailed);
            }
        }
    }
    Ok(())
}

fn is_signing_key_temp_name(entry_name: &str, key_file_name: &str) -> Option<u32> {
    let prefix = format!(".{key_file_name}.tmp.");
    let rest = entry_name.strip_prefix(&prefix)?;
    let (pid_str, hex_suffix) = rest.split_once('.')?;
    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if hex_suffix.len() != 32
        || !hex_suffix
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    pid_str.parse::<u32>().ok()
}

fn detect_stale_key_temp_files(
    parent: &Path,
    key_file_name: &str,
    kind: SecretKeyKind,
) -> Vec<String> {
    #[allow(unused_mut)]
    let mut warnings = Vec::new();
    let current_pid = std::process::id();
    let Ok(entries) = fs::read_dir(parent) else {
        return warnings;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(pid) = is_signing_key_temp_name(name_str, key_file_name) else {
            continue;
        };
        // Skip temp files belonging to this active process (e.g., concurrent in-process threads).
        if pid == current_pid {
            continue;
        }
        let path = entry.path();
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => warnings.push(format!(
                "warning: detected stale {} temp entry '{}' (symlink; not followed or removed). Inspect and remove it manually if unused.",
                kind.slug(),
                path.display()
            )),
            Ok(_) => warnings.push(format!(
                "warning: detected stale {} temp file '{}' left by an interrupted process (pid {pid}). Inspect and securely remove it manually if unused.",
                kind.slug(),
                path.display()
            )),
            Err(_) => {}
        }
    }
    warnings.sort();
    warnings
}

fn fill_random_bytes(buf: &mut [u8]) -> Result<(), ReportError> {
    SysRng
        .try_fill_bytes(buf)
        .map_err(|_| ReportError::RandomSourceFailed)
}

fn random_hex_16_with_rng<FR>(mut fill_random: FR) -> Result<String, ReportError>
where
    FR: FnMut(&mut [u8]) -> Result<(), ReportError>,
{
    let mut rand_bytes = [0u8; 16];
    fill_random(&mut rand_bytes)?;
    Ok(hex::encode(rand_bytes))
}

fn random_hex_16() -> Result<String, ReportError> {
    random_hex_16_with_rng(fill_random_bytes)
}

/// Writes `key_hex` atomically to `key_file` using a unique `create_new` temp file in the same
/// directory, fatal `0600` permissions on Unix, `fsync`, non-overwriting `hard_link` publish,
/// temp unlink, and directory `fsync`. On Linux/macOS, operations are anchored to an opened
/// `dirfd` (`openat`/`O_NOFOLLOW`/`linkat`/`unlinkat`). Refuses world-writable non-sticky key
/// directories on Unix and emits a warning for world-writable sticky key directories.
/// Returns `Ok((true, warnings))` if this call created `key_file`, or `Ok((false, warnings))` if
/// another writer won the race and `exclusive` is `false`.
#[allow(clippy::too_many_arguments)]
fn write_secret_key_atomic_with_hooks<FD, FF, FR>(
    key_file: &Path,
    key_hex: &str,
    exclusive: bool,
    kind: SecretKeyKind,
    set_dir_mode: FD,
    mut set_file_mode: FF,
    fill_random: FR,
) -> Result<(bool, Vec<String>), ReportError>
where
    FD: FnMut(&DirModeTarget) -> std::io::Result<()>,
    FF: FnMut(&File) -> std::io::Result<()>,
    FR: FnMut(&mut [u8]) -> Result<(), ReportError>,
{
    reject_symlinked_path_and_parents(key_file)?;
    let _ = check_key_parent_dir_before_access_for(key_file, kind)?;
    let parent = normalized_parent_dir(key_file);
    let file_name = key_file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(ReportError::KeyIoFailed)?;
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        random_hex_16_with_rng(fill_random)?
    );

    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    {
        use std::os::unix::fs::PermissionsExt;
        let parent_dir = dirfd_ops::ensure_private_parent_dir_anchored(parent, set_dir_mode, true)?;
        let parent_mode = parent_dir
            .metadata()
            .map_err(|_| ReportError::KeyIoFailed)?
            .permissions()
            .mode();
        #[allow(unused_mut)]
        let mut warnings = Vec::new();
        if let Some(dir_warn) = check_key_parent_dir_mode_for(parent, parent_mode, kind)? {
            warnings.push(dir_warn);
        }
        warnings.extend(detect_stale_key_temp_files(parent, file_name, kind));

        let write_res: Result<(), ReportError> = (|| {
            let mut file = dirfd_ops::create_new_file_at(&parent_dir, &tmp_name, 0o600)
                .map_err(|_| ReportError::KeyIoFailed)?;
            set_file_mode(&file).map_err(|_| ReportError::KeyPermissionFailed)?;
            file.write_all(key_hex.as_bytes())
                .map_err(|_| ReportError::KeyIoFailed)?;
            file.sync_all().map_err(|_| ReportError::KeyIoFailed)?;
            drop(file);
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = dirfd_ops::unlink_file_at(&parent_dir, &tmp_name);
            return Err(err);
        }

        match dirfd_ops::link_at(&parent_dir, &tmp_name, file_name) {
            Ok(()) => {
                dirfd_ops::unlink_file_at(&parent_dir, &tmp_name)
                    .map_err(|_| ReportError::KeyIoFailed)?;
                parent_dir
                    .sync_all()
                    .map_err(|_| ReportError::KeyIoFailed)?;
                Ok((true, warnings))
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = dirfd_ops::unlink_file_at(&parent_dir, &tmp_name);
                if exclusive {
                    Err(kind.already_exists(key_file))
                } else {
                    Ok((false, warnings))
                }
            }
            Err(_) => {
                let _ = dirfd_ops::unlink_file_at(&parent_dir, &tmp_name);
                Err(ReportError::KeyIoFailed)
            }
        }
    }

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    )))]
    {
        ensure_private_parent_dir_with_hook(parent, set_dir_mode)?;
        #[allow(unused_mut)]
        let mut warnings = Vec::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let parent_mode = fs::metadata(parent)
                .map_err(|_| ReportError::KeyIoFailed)?
                .permissions()
                .mode();
            if let Some(dir_warn) = check_key_parent_dir_mode_for(parent, parent_mode, kind)? {
                warnings.push(dir_warn);
            }
        }
        warnings.extend(detect_stale_key_temp_files(parent, file_name, kind));
        let tmp_path = parent.join(&tmp_name);

        let write_res: Result<(), ReportError> = (|| {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path).map_err(|_| ReportError::KeyIoFailed)?;
            set_file_mode(&file).map_err(|_| ReportError::KeyPermissionFailed)?;
            file.write_all(key_hex.as_bytes())
                .map_err(|_| ReportError::KeyIoFailed)?;
            file.sync_all().map_err(|_| ReportError::KeyIoFailed)?;
            drop(file);
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = reject_symlinked_path_and_parents(key_file) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        match fs::hard_link(&tmp_path, key_file) {
            Ok(()) => {
                fs::remove_file(&tmp_path).map_err(|_| ReportError::KeyIoFailed)?;
                fsync_dir(parent).map_err(|_| ReportError::KeyIoFailed)?;
                Ok((true, warnings))
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                if exclusive {
                    Err(kind.already_exists(key_file))
                } else {
                    Ok((false, warnings))
                }
            }
            Err(_) => {
                let _ = fs::remove_file(&tmp_path);
                Err(ReportError::KeyIoFailed)
            }
        }
    }
}

#[cfg(test)]
fn write_signing_key_atomic_with_hooks<FD, FF, FR>(
    key_file: &Path,
    key_hex: &str,
    exclusive: bool,
    set_dir_mode: FD,
    set_file_mode: FF,
    fill_random: FR,
) -> Result<(bool, Vec<String>), ReportError>
where
    FD: FnMut(&DirModeTarget) -> std::io::Result<()>,
    FF: FnMut(&File) -> std::io::Result<()>,
    FR: FnMut(&mut [u8]) -> Result<(), ReportError>,
{
    write_secret_key_atomic_with_hooks(
        key_file,
        key_hex,
        exclusive,
        SecretKeyKind::Signing,
        set_dir_mode,
        set_file_mode,
        fill_random,
    )
}

/// Reads a secret key file with symlink rejection on the path and all parent directories,
/// world-writable key directory enforcement on Unix, non-blocking regular-file validation
/// (pre-check + `O_NONBLOCK` + `fstat`), permissive-mode warning on Unix (inspected on the open
/// handle), and strict byte bounds into `Zeroizing<String>`.
fn read_secret_file_bounded_with_warnings_and_hook_for<F>(
    path: &Path,
    max_bytes: u64,
    kind: SecretKeyKind,
    before_open: F,
) -> Result<(Zeroizing<String>, Vec<String>), ReportError>
where
    F: FnOnce(),
{
    reject_symlinked_path_and_parents(path)?;
    let _ = check_key_parent_dir_before_access_for(path, kind)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ReportError::SymlinkNotAllowed(path.display().to_string()));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(ReportError::NotRegularFile(path.display().to_string()));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(kind.not_found(path));
        }
        Err(_) => return Err(ReportError::KeyIoFailed),
    }
    #[allow(unused_mut)]
    let mut warnings = Vec::new();

    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    let file = {
        use std::os::unix::fs::PermissionsExt;
        let parent = normalized_parent_dir(path);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ReportError::KeyIoFailed)?;
        let parent_dir = match dirfd_ops::open_dir_nofollow_walk_with_policy(parent, true) {
            Ok(d) => d,
            Err(ReportError::KeyIoFailed) => match fs::symlink_metadata(path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(kind.not_found(path));
                }
                _ => return Err(ReportError::KeyIoFailed),
            },
            Err(err) => return Err(err),
        };
        let parent_mode = parent_dir
            .metadata()
            .map_err(|_| ReportError::KeyIoFailed)?
            .permissions()
            .mode();
        if let Some(dir_warn) = check_key_parent_dir_mode_for(parent, parent_mode, kind)? {
            warnings.push(dir_warn);
        }
        before_open();
        dirfd_ops::open_file_read_nofollow_at(&parent_dir, file_name).map_err(|err| {
            if dirfd_ops::is_symlink_open_err(&err, path) {
                ReportError::SymlinkNotAllowed(path.display().to_string())
            } else if err.kind() == std::io::ErrorKind::NotFound {
                kind.not_found(path)
            } else {
                ReportError::KeyIoFailed
            }
        })?
    };

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    )))]
    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let parent = normalized_parent_dir(path);
            let parent_mode = fs::metadata(parent)
                .map_err(|_| ReportError::KeyIoFailed)?
                .permissions()
                .mode();
            if let Some(dir_warn) = check_key_parent_dir_mode_for(parent, parent_mode, kind)? {
                warnings.push(dir_warn);
            }
        }
        before_open();
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0o4000 | 0o2000000); // O_NONBLOCK | O_CLOEXEC
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0x0004 | 0x1000000); // O_NONBLOCK | O_CLOEXEC
        }
        opts.open(path).map_err(|_| ReportError::KeyIoFailed)?
    };

    let meta = file.metadata().map_err(|_| ReportError::KeyIoFailed)?;
    if !meta.is_file() {
        return Err(ReportError::NotRegularFile(path.display().to_string()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            warnings.push(format!(
                "warning: {} file '{}' has overly permissive permissions (group/other accessible); run 'chmod 600' to protect key material",
                kind.label(),
                path.display()
            ));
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
        Ok(s) => Ok((Zeroizing::new(s), warnings)),
        Err(err) => {
            let _zeroed = Zeroizing::new(err.into_bytes());
            Err(kind.invalid())
        }
    }
}

#[cfg(test)]
fn read_secret_file_bounded_with_warnings_and_hook<F>(
    path: &Path,
    max_bytes: u64,
    before_open: F,
) -> Result<(Zeroizing<String>, Vec<String>), ReportError>
where
    F: FnOnce(),
{
    read_secret_file_bounded_with_warnings_and_hook_for(
        path,
        max_bytes,
        SecretKeyKind::Signing,
        before_open,
    )
}

fn read_secret_file_bounded_with_warnings(
    path: &Path,
    max_bytes: u64,
) -> Result<(Zeroizing<String>, Vec<String>), ReportError> {
    read_secret_file_bounded_with_warnings_and_hook_for(
        path,
        max_bytes,
        SecretKeyKind::Signing,
        || {},
    )
}

#[cfg(test)]
pub(crate) fn read_secret_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<String>, ReportError> {
    let (contents, warnings) = read_secret_file_bounded_with_warnings(path, max_bytes)?;
    for w in warnings {
        eprintln!("{w}");
    }
    Ok(contents)
}

fn load_existing_signing_key_with_warnings(
    key_file: &Path,
) -> Result<(SigningKey, Vec<String>), ReportError> {
    let (raw, warnings) = read_secret_file_bounded_with_warnings(key_file, MAX_KEY_FILE_BYTES)?;
    let decoded =
        Zeroizing::new(hex::decode(raw.trim()).map_err(|_| ReportError::InvalidSigningKey)?);
    if decoded.len() != 32 {
        return Err(ReportError::InvalidSigningKey);
    }
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&decoded);
    Ok((SigningKey::from_bytes(&key_bytes), warnings))
}

/// Loads an existing Ed25519 signing key from `key_file`, zeroizing intermediate secret buffers.
/// Never prints or includes raw private key bytes in errors or logs.
pub fn load_existing_signing_key(key_file: &Path) -> Result<SigningKey, ReportError> {
    let (sk, warnings) = load_existing_signing_key_with_warnings(key_file)?;
    for w in warnings {
        eprintln!("{w}");
    }
    Ok(sk)
}

/// Explicitly generates a new Ed25519 signing key atomically at `key_file` with 0600 permissions
/// on Unix (and 0700 on any newly created parent directories). Fails closed if `key_file` already
/// exists, if `key_file` or any parent directory is a symlink, or if the parent directory is
/// world-writable without the sticky bit.
pub fn init_signing_key(key_file: &Path) -> Result<SigningKeyInitResult, ReportError> {
    init_signing_key_with_rng(key_file, fill_random_bytes)
}

fn init_signing_key_with_rng<FR>(
    key_file: &Path,
    mut fill_random: FR,
) -> Result<SigningKeyInitResult, ReportError>
where
    FR: FnMut(&mut [u8]) -> Result<(), ReportError>,
{
    reject_symlinked_path_and_parents(key_file)?;
    let _ = check_key_parent_dir_before_access(key_file)?;
    match fs::symlink_metadata(key_file) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ReportError::SymlinkNotAllowed(
                key_file.display().to_string(),
            ));
        }
        Ok(_) => {
            return Err(ReportError::SigningKeyAlreadyExists(
                key_file.display().to_string(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ReportError::KeyIoFailed),
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    fill_random(&mut *seed)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let key_hex = Zeroizing::new(format!("{}\n", hex::encode(signing_key.to_bytes())));

    let (_won, warnings) = write_secret_key_atomic_with_hooks(
        key_file,
        &key_hex,
        true,
        SecretKeyKind::Signing,
        apply_dir_mode_0700,
        apply_file_mode_0600,
        fill_random,
    )?;

    let verifying_key = signing_key.verifying_key();
    let public_key_hex = hex::encode(verifying_key.to_bytes());
    let fingerprint = signing_key_fingerprint(&verifying_key);

    Ok(SigningKeyInitResult {
        key_file_path: key_file.display().to_string(),
        algorithm: SIGNATURE_ALGORITHM,
        public_key_hex,
        signing_key_fingerprint: fingerprint,
        warnings,
    })
}

/// Explicitly generates a new 32-byte XChaCha20-Poly1305 memo encryption key atomically at
/// `memo_key_file` with 0600 permissions on Unix (and 0700 on newly created parent directories).
/// Fails closed if the file already exists, if the path or any parent directory is a symlink,
/// if the parent directory is world-writable without the sticky bit, or if OS entropy fails.
pub fn init_memo_key(memo_key_file: &Path) -> Result<MemoKeyInitResult, ReportError> {
    init_memo_key_with_rng(memo_key_file, fill_random_bytes)
}

fn init_memo_key_with_rng<FR>(
    memo_key_file: &Path,
    mut fill_random: FR,
) -> Result<MemoKeyInitResult, ReportError>
where
    FR: FnMut(&mut [u8]) -> Result<(), ReportError>,
{
    reject_symlinked_path_and_parents(memo_key_file)?;
    let _ = check_key_parent_dir_before_access_for(memo_key_file, SecretKeyKind::Memo)?;
    match fs::symlink_metadata(memo_key_file) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ReportError::SymlinkNotAllowed(
                memo_key_file.display().to_string(),
            ));
        }
        Ok(_) => {
            return Err(ReportError::MemoKeyAlreadyExists(
                memo_key_file.display().to_string(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ReportError::KeyIoFailed),
    }

    let mut raw_key = Zeroizing::new([0u8; MEMO_KEY_LEN]);
    fill_random(&mut *raw_key)?;
    let memo_key = MemoKey::from_bytes(*raw_key);
    let key_hex = Zeroizing::new(format!("{}\n", hex::encode(memo_key.as_bytes())));

    let (_won, warnings) = write_secret_key_atomic_with_hooks(
        memo_key_file,
        &key_hex,
        true,
        SecretKeyKind::Memo,
        apply_dir_mode_0700,
        apply_file_mode_0600,
        fill_random,
    )?;

    Ok(MemoKeyInitResult {
        memo_key_path: memo_key_file.display().to_string(),
        algorithm: MEMO_AEAD_ALGORITHM,
        key_fingerprint: memo_key.fingerprint(),
        warnings,
    })
}

/// Loads an existing 32-byte hex memo encryption key from `memo_key_file`, zeroizing intermediate
/// secret buffers. Never prints or includes raw key bytes in errors or logs.
pub fn load_memo_key_with_warnings(
    memo_key_file: &Path,
) -> Result<(MemoKey, Vec<String>), ReportError> {
    let (raw, warnings) = read_secret_file_bounded_with_warnings_and_hook_for(
        memo_key_file,
        MAX_KEY_FILE_BYTES,
        SecretKeyKind::Memo,
        || {},
    )?;
    let decoded = Zeroizing::new(hex::decode(raw.trim()).map_err(|_| ReportError::InvalidMemoKey)?);
    if decoded.len() != MEMO_KEY_LEN {
        return Err(ReportError::InvalidMemoKey);
    }
    let mut key_bytes = Zeroizing::new([0u8; MEMO_KEY_LEN]);
    key_bytes.copy_from_slice(&decoded);
    Ok((MemoKey::from_bytes(*key_bytes), warnings))
}

fn load_or_generate_signing_key_with_warnings(
    key_file: &Path,
) -> Result<(SigningKey, bool, Vec<String>), ReportError> {
    load_or_generate_signing_key_with_warnings_and_rng(key_file, fill_random_bytes)
}

fn load_or_generate_signing_key_with_warnings_and_rng<FR>(
    key_file: &Path,
    mut fill_random: FR,
) -> Result<(SigningKey, bool, Vec<String>), ReportError>
where
    FR: FnMut(&mut [u8]) -> Result<(), ReportError>,
{
    reject_symlinked_path_and_parents(key_file)?;
    let _ = check_key_parent_dir_before_access(key_file)?;
    match fs::symlink_metadata(key_file) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ReportError::SymlinkNotAllowed(
                key_file.display().to_string(),
            ));
        }
        Ok(_) => {
            let (sk, warnings) = load_existing_signing_key_with_warnings(key_file)?;
            return Ok((sk, false, warnings));
        }
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            return Err(ReportError::KeyIoFailed);
        }
        Err(_) => {}
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    fill_random(&mut *seed)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let key_hex = Zeroizing::new(format!("{}\n", hex::encode(signing_key.to_bytes())));

    let (won, mut warnings) = write_secret_key_atomic_with_hooks(
        key_file,
        &key_hex,
        false,
        SecretKeyKind::Signing,
        apply_dir_mode_0700,
        apply_file_mode_0600,
        fill_random,
    )?;

    if won {
        Ok((signing_key, true, warnings))
    } else {
        let (sk, load_warnings) = load_existing_signing_key_with_warnings(key_file)?;
        warnings.extend(load_warnings);
        Ok((sk, false, warnings))
    }
}

/// Loads an existing Ed25519 signing key or generates a new one atomically with 0600 permissions
/// on Unix. Concurrent first-run callers race cleanly so exactly one key wins and losing callers
/// load the winning key without ever observing a partial file.
/// All intermediate private key material is wrapped in `Zeroizing` and cleared on drop.
/// Never prints or includes raw private key bytes in errors or logs.
#[cfg(test)]
pub fn load_or_generate_signing_key(key_file: &Path) -> Result<(SigningKey, bool), ReportError> {
    load_or_generate_signing_key_with_warnings(key_file).map(|(sk, generated, _)| (sk, generated))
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

    reject_symlinked_path_and_parents(out_path)?;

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

#[cfg(test)]
fn default_methodology(unscanned_gaps: &[String]) -> MethodologyAndLimitations {
    default_methodology_for_schema(REPORT_SCHEMA_VERSION, unscanned_gaps)
}

fn default_methodology_for_schema(
    schema_version: &str,
    unscanned_gaps: &[String],
) -> MethodologyAndLimitations {
    let data_completeness = if unscanned_gaps.is_empty() {
        let mut s = "Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height). Export fails closed if any stored donation falls outside metadata.scanned_ranges.".to_string();
        if schema_version != REPORT_SCHEMA_VERSION_1_0_0 {
            s.push_str(" When present, metadata.missing_prev_hash_override reports totals across recorded surviving scan runs contributing to covered height intervals (counts may still reflect overlapping rescans), while unrecorded_scan_runs discloses contributing runs lacking recorded override metadata (omitting missing_prev_hash_override means no contributing run recorded override metadata, never that the override was unused).");
        }
        if schema_version == REPORT_SCHEMA_VERSION_1_2_0 {
            s.push_str(" When present, metadata.scan_integrity aggregates transparent quarantine counts/ranges and Sapling activation override provenance across recorded surviving scan runs contributing to covered height intervals (omitting metadata.scan_integrity or reporting unrecorded_scan_runs > 0 means scan integrity was not fully recorded, never that no quarantine or override occurred).");
        }
        s
    } else {
        let mut s = format!(
            "Data Completeness: WARNING -- INCOMPLETE COVERAGE DETECTED. This database contains disjoint scanned block ranges with unscanned gaps ({}). Export fails closed if any stored donation falls outside metadata.scanned_ranges (before start_height, inside an unscanned gap, or above end_height), so donations confirmed inside those unscanned block heights are not included in this report. Furthermore, completeness always depends on scanning from the true wallet creation (birthday) height through the target end height using a trustworthy, fully synced Zaino indexer (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height).",
            unscanned_gaps.join(", ")
        );
        if schema_version != REPORT_SCHEMA_VERSION_1_0_0 {
            s.push_str(" When present, metadata.missing_prev_hash_override reports totals across recorded surviving scan runs contributing to covered height intervals (counts may still reflect overlapping rescans), while unrecorded_scan_runs discloses contributing runs lacking recorded override metadata (omitting missing_prev_hash_override means no contributing run recorded override metadata, never that the override was unused).");
        }
        if schema_version == REPORT_SCHEMA_VERSION_1_2_0 {
            s.push_str(" When present, metadata.scan_integrity aggregates transparent quarantine counts/ranges and Sapling activation override provenance across recorded surviving scan runs contributing to covered height intervals (omitting metadata.scan_integrity or reporting unrecorded_scan_runs > 0 means scan integrity was not fully recorded, never that no quarantine or override occurred).");
        }
        s
    };
    let cryptographic_integrity = if schema_version == REPORT_SCHEMA_VERSION_1_0_0 {
        "Cryptographic Integrity: The Ed25519 signature and SHA-256 digests (payload_sha256 and csv_sha256) prove only that audit_report.json and audit_report.csv have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.".to_string()
    } else {
        "Cryptographic Integrity: The Ed25519 signatures and SHA-256 digests (payload_sha256, csv_sha256, and bundle_manifest.payload.pdf_sha256) prove only that audit_report.json, audit_report.csv, and audit_report.pdf have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.".to_string()
    };
    MethodologyAndLimitations {
        verification_scope: "All shielded notes across Sapling, Orchard, and Ironwood (NU6.3) were detected locally via trial decryption using a read-only Unified Incoming Viewing Key (UIVK). Transparent external p2pkh receiving addresses (m/44'/133'/account'/0/i) were derived locally in consecutive dynamic gap-limit batches and queried against the local Zaino gRPC indexer until a full empty batch was observed. No seed phrase or spending key was ever requested, and no viewing key material was logged, persisted in SQLite, or transmitted over any network.".to_string(),
        cryptographic_integrity,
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
                transparent.0 = transparent
                    .0
                    .checked_add(1)
                    .ok_or(ReportError::AmountOverflow)?;
                transparent.1 = transparent
                    .1
                    .checked_add(payment.amount_zat)
                    .ok_or(ReportError::AmountOverflow)?;
            }
            DetectedPool::Sapling => {
                sapling.0 = sapling
                    .0
                    .checked_add(1)
                    .ok_or(ReportError::AmountOverflow)?;
                sapling.1 = sapling
                    .1
                    .checked_add(payment.amount_zat)
                    .ok_or(ReportError::AmountOverflow)?;
            }
            DetectedPool::Orchard => {
                orchard.0 = orchard
                    .0
                    .checked_add(1)
                    .ok_or(ReportError::AmountOverflow)?;
                orchard.1 = orchard
                    .1
                    .checked_add(payment.amount_zat)
                    .ok_or(ReportError::AmountOverflow)?;
            }
            DetectedPool::Ironwood => {
                ironwood.0 = ironwood
                    .0
                    .checked_add(1)
                    .ok_or(ReportError::AmountOverflow)?;
                ironwood.1 = ironwood
                    .1
                    .checked_add(payment.amount_zat)
                    .ok_or(ReportError::AmountOverflow)?;
            }
        }
    }

    let total_count = transparent
        .0
        .checked_add(sapling.0)
        .and_then(|v| v.checked_add(orchard.0))
        .and_then(|v| v.checked_add(ironwood.0))
        .ok_or(ReportError::AmountOverflow)?;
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

fn generate_report_id_with_rng<FR>(mut fill_random: FR) -> Result<String, ReportError>
where
    FR: FnMut(&mut [u8]) -> Result<(), ReportError>,
{
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes)?;
    // Format as canonical UUIDv4-style identifier prefixed with `zecaudit-`.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "zecaudit-{}-{}-{}-{}-{}",
        hex::encode(&bytes[0..4]),
        hex::encode(&bytes[4..6]),
        hex::encode(&bytes[6..8]),
        hex::encode(&bytes[8..10]),
        hex::encode(&bytes[10..16]),
    ))
}

fn generate_report_id() -> Result<String, ReportError> {
    generate_report_id_with_rng(fill_random_bytes)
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
        donation.classification,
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
        verification_status: Some(verification_status),
        risk_assessment: Some(risk_assessment),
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
            sanitize_csv_cell(
                payment
                    .verification_status
                    .map_or("", VerificationStatus::as_str),
            ),
            sanitize_csv_cell(payment.risk_assessment.map_or("", RiskAssessment::as_str)),
            sanitize_csv_cell(payment.classification.as_str()),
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
/// calls `sync_all()`, and atomically renames it into place at `target`. On Linux/macOS, temp
/// creation, rename, and parent `fsync` are anchored to an opened `dirfd`.
fn write_file_atomic_with_mode(
    target: &Path,
    bytes: &[u8],
    unix_mode: u32,
) -> Result<(), ReportError> {
    let parent = normalized_parent_dir(target);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        random_hex_16()?
    );

    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    {
        use std::os::unix::fs::PermissionsExt;
        let parent_dir = dirfd_ops::open_dir_nofollow_walk(parent)
            .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
        if let Ok(meta) = parent_dir.metadata()
            && is_world_writable_non_sticky(meta.permissions().mode())
        {
            eprintln!(
                "warning: report output directory '{}' is world-writable without the sticky bit; exported files are written with {unix_mode:04o} permissions, but a private directory (0700/0755) is recommended",
                parent.display()
            );
        }

        let write_res = (|| -> std::io::Result<()> {
            let mut f = dirfd_ops::create_new_file_at(&parent_dir, &tmp_name, unix_mode)?;
            f.set_permissions(fs::Permissions::from_mode(unix_mode))?;
            f.write_all(bytes)?;
            f.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = dirfd_ops::unlink_file_at(&parent_dir, &tmp_name);
            return Err(ReportError::WriteReportFailed(err.to_string()));
        }

        if let Err(err) = dirfd_ops::rename_at(&parent_dir, &tmp_name, file_name) {
            let _ = dirfd_ops::unlink_file_at(&parent_dir, &tmp_name);
            return Err(ReportError::WriteReportFailed(err.to_string()));
        }
        parent_dir
            .sync_all()
            .map_err(|err| ReportError::WriteReportFailed(err.to_string()))?;
        Ok(())
    }

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    )))]
    {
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

        let tmp_path = parent.join(&tmp_name);
        let write_res = (|| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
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
        fsync_dir(parent).map_err(|err| ReportError::WriteReportFailed(err.to_string()))?;
        Ok(())
    }
}

/// Writes `bytes` atomically with `0600` permissions on Unix.
#[cfg(test)]
fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), ReportError> {
    write_file_atomic_with_mode(target, bytes, 0o600)
}

/// Validates that `dir` is a real (non-symlink) directory containing only expected bundle files
/// (`audit_report.json`, `audit_report.csv`, `audit_report.pdf`) with no symlinks or foreign entries.
fn validate_bundle_dir_contents(dir: &Path) -> Result<Vec<PathBuf>, ReportError> {
    let meta =
        fs::symlink_metadata(dir).map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(ReportError::SymlinkNotAllowed(dir.display().to_string()));
    }
    if !meta.is_dir() {
        return Err(ReportError::OutDirNotDedicatedBundleDir(format!(
            "output path '{}' exists and is not a directory",
            dir.display()
        )));
    }
    let mut files = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        let name = entry.file_name();
        let name_str = name.to_str().unwrap_or("");
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        let item_meta = fs::symlink_metadata(&path)
            .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        if ft.is_symlink() || item_meta.file_type().is_symlink() {
            return Err(ReportError::SymlinkNotAllowed(path.display().to_string()));
        }
        if !BUNDLE_FILENAMES.contains(&name_str) || !ft.is_file() || !item_meta.is_file() {
            return Err(ReportError::OutDirNotDedicatedBundleDir(format!(
                "output directory '{}' contains unexpected non-bundle entry '{}'; use a dedicated report directory",
                dir.display(),
                entry.file_name().to_string_lossy()
            )));
        }
        files.push(path);
    }
    Ok(files)
}

#[cfg(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
))]
fn validate_bundle_dir_contents_at(
    parent_dir: &File,
    dir_name: &str,
    dir_display: &Path,
) -> Result<(File, Vec<String>), ReportError> {
    use std::os::unix::fs::MetadataExt;

    let dir_file = match dirfd_ops::open_dir_nofollow_at(parent_dir, dir_name) {
        Ok(f) => f,
        Err(err) if dirfd_ops::is_symlink_open_err(&err, dir_display) => {
            return Err(ReportError::SymlinkNotAllowed(
                dir_display.display().to_string(),
            ));
        }
        Err(err) if err.raw_os_error() == Some(dirfd_ops::ENOTDIR) => {
            return Err(ReportError::OutDirNotDedicatedBundleDir(format!(
                "output path '{}' exists and is not a directory",
                dir_display.display()
            )));
        }
        Err(err) => return Err(ReportError::OutDirCreateFailed(err.to_string())),
    };
    let dir_meta = dir_file
        .metadata()
        .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
    let path_meta = fs::symlink_metadata(dir_display)
        .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
    if path_meta.file_type().is_symlink() {
        return Err(ReportError::SymlinkNotAllowed(
            dir_display.display().to_string(),
        ));
    }
    if path_meta.dev() != dir_meta.dev() || path_meta.ino() != dir_meta.ino() {
        return Err(ReportError::OutDirNotDedicatedBundleDir(format!(
            "output directory '{}' changed concurrently during validation",
            dir_display.display()
        )));
    }

    let mut names = Vec::new();
    let entries =
        fs::read_dir(dir_display).map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        let name = entry.file_name();
        let name_str = name.to_str().unwrap_or("");
        let ft = entry
            .file_type()
            .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        if ft.is_symlink() {
            return Err(ReportError::SymlinkNotAllowed(
                dir_display.join(&name).display().to_string(),
            ));
        }
        if !BUNDLE_FILENAMES.contains(&name_str) || !ft.is_file() {
            return Err(ReportError::OutDirNotDedicatedBundleDir(format!(
                "output directory '{}' contains unexpected non-bundle entry '{}'; use a dedicated report directory",
                dir_display.display(),
                name.to_string_lossy()
            )));
        }
        let item_file = match dirfd_ops::open_file_read_nofollow_at(&dir_file, name_str) {
            Ok(f) => f,
            Err(err) if dirfd_ops::is_symlink_open_err(&err, &dir_display.join(name_str)) => {
                return Err(ReportError::SymlinkNotAllowed(
                    dir_display.join(name_str).display().to_string(),
                ));
            }
            Err(err) => return Err(ReportError::OutDirCreateFailed(err.to_string())),
        };
        let item_meta = item_file
            .metadata()
            .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        if !item_meta.is_file() {
            return Err(ReportError::OutDirNotDedicatedBundleDir(format!(
                "output directory '{}' contains unexpected non-regular entry '{}'; use a dedicated report directory",
                dir_display.display(),
                name_str
            )));
        }
        names.push(name_str.to_string());
    }
    Ok((dir_file, names))
}

#[cfg(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
))]
fn remove_validated_bundle_dir_at(
    parent_dir: &File,
    dir_name: &str,
    dir_display: &Path,
) -> Result<(), ReportError> {
    let (dir_file, names) = validate_bundle_dir_contents_at(parent_dir, dir_name, dir_display)?;
    for name in names {
        dirfd_ops::unlink_file_at(&dir_file, &name)
            .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    }
    drop(dir_file);
    dirfd_ops::unlink_dir_at(parent_dir, dir_name)
        .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    Ok(())
}

/// Removes a bundle directory ONLY after re-validating that it contains strictly expected bundle
/// files and no symlinks or foreign entries. Never calls recursive `remove_dir_all`.
#[cfg(not(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
)))]
fn remove_validated_bundle_dir(dir: &Path) -> Result<(), ReportError> {
    let files = validate_bundle_dir_contents(dir)?;
    for path in files {
        fs::remove_file(&path).map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    }
    fs::remove_dir(dir).map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    Ok(())
}

fn is_scoped_bundle_temp_name(entry_name: &str, kind: &str, out_dir_name: &str) -> bool {
    let prefix = format!(".zecaudit_bundle_{kind}.{out_dir_name}.");
    let Some(rest) = entry_name.strip_prefix(&prefix) else {
        return false;
    };
    let Some((pid_str, hex_suffix)) = rest.split_once('.') else {
        return false;
    };
    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    hex_suffix.len() == 32
        && hex_suffix
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Validates and normalizes `out_dir` for atomic bundle publication without side effects.
/// Rejects symlinks anywhere in `out_dir` or its ancestors, non-directory targets, bare
/// roots (`.`, `..`, `/`), non-UTF-8 directory names, and existing directories containing
/// files outside the bundle set.
fn normalize_and_validate_bundle_out_dir(
    out_dir: &Path,
) -> Result<(PathBuf, PathBuf, String), ReportError> {
    reject_symlinked_path_and_parents(out_dir)?;
    let normalized: PathBuf = out_dir.components().collect();
    let Some(out_dir_name) = normalized
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToString::to_string)
    else {
        return Err(ReportError::OutDirNotDedicatedBundleDir(format!(
            "output directory '{}' must be a named UTF-8 directory (not '.', '..', or root)",
            out_dir.display()
        )));
    };
    match fs::symlink_metadata(&normalized) {
        Ok(_) => {
            let _ = validate_bundle_dir_contents(&normalized)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(ReportError::OutDirCreateFailed(err.to_string())),
    }
    let parent = normalized_parent_dir(&normalized).to_path_buf();
    Ok((normalized, parent, out_dir_name))
}

#[derive(Debug)]
struct PublishedBundle {
    json_path: PathBuf,
    csv_path: PathBuf,
    pdf_path: PathBuf,
    warnings: Vec<String>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BundleCrashPoint {
    CsvWrite,
    JsonWrite,
    PdfWrite,
    StagingFsync,
    BackupRenameRollback,
    BackupRenameHardCrash,
    PublishBeforeCleanup,
    PostPublishFsyncFailure,
    PostPublishCleanupFailure,
    InjectForeignFileInBackup,
}

fn recover_and_cleanup_bundle_temps(
    normalized: &Path,
    parent: &Path,
    out_dir_name: &str,
    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    parent_dir: &File,
    warnings: &mut Vec<String>,
) -> Result<(), ReportError> {
    let entries = match fs::read_dir(parent) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ReportError::OutDirCreateFailed(err.to_string())),
    };
    let mut orphan_backups = Vec::new();
    let mut stale_stagings = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if is_scoped_bundle_temp_name(name_str, "backup", out_dir_name) {
            orphan_backups.push((name_str.to_string(), entry.path()));
        } else if is_scoped_bundle_temp_name(name_str, "staging", out_dir_name) {
            stale_stagings.push((name_str.to_string(), entry.path()));
        }
    }
    orphan_backups.sort();
    stale_stagings.sort();

    let out_missing = match fs::symlink_metadata(normalized) {
        Ok(_) => false,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(err) => return Err(ReportError::OutDirCreateFailed(err.to_string())),
    };

    if out_missing && !orphan_backups.is_empty() {
        if orphan_backups.len() > 1 {
            return Err(ReportError::WriteReportFailed(format!(
                "multiple orphan backup directories found for '{}' ({} found); inspect and recover manually before exporting",
                normalized.display(),
                orphan_backups.len()
            )));
        }
        let (backup_name, backup) = &orphan_backups[0];
        #[cfg(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos"
        ))]
        {
            let _ = validate_bundle_dir_contents_at(parent_dir, backup_name, backup)?;
            dirfd_ops::rename_at(parent_dir, backup_name, out_dir_name).map_err(|e| {
                ReportError::WriteReportFailed(format!(
                    "failed to recover orphan backup '{}' to '{}': {e}",
                    backup.display(),
                    normalized.display()
                ))
            })?;
            parent_dir
                .sync_all()
                .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
        }
        #[cfg(not(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos"
        )))]
        {
            let _ = backup_name;
            let _ = validate_bundle_dir_contents(backup)?;
            fs::rename(backup, normalized).map_err(|e| {
                ReportError::WriteReportFailed(format!(
                    "failed to recover orphan backup '{}' to '{}': {e}",
                    backup.display(),
                    normalized.display()
                ))
            })?;
            fsync_dir(parent).map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
        }
        warnings.push(format!(
            "warning: recovered orphan backup bundle '{}' back to '{}' after a previous interrupted export",
            backup.display(),
            normalized.display()
        ));
    }

    for (stale_name, stale) in stale_stagings {
        #[cfg(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos"
        ))]
        {
            remove_validated_bundle_dir_at(parent_dir, &stale_name, &stale)?;
            parent_dir
                .sync_all()
                .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
        }
        #[cfg(not(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos"
        )))]
        {
            let _ = stale_name;
            remove_validated_bundle_dir(&stale)?;
            fsync_dir(parent).map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
        }
        warnings.push(format!(
            "warning: removed stale staging directory '{}' left by a previous interrupted export",
            stale.display()
        ));
    }

    Ok(())
}

#[cfg(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
))]
fn write_bundle_file_in_staging_at(
    dir: &File,
    name: &str,
    bytes: &[u8],
) -> Result<(), ReportError> {
    use std::os::unix::fs::PermissionsExt;
    let mut f = dirfd_ops::create_new_file_at(dir, name, 0o600)
        .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    f.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    f.sync_all()
        .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    Ok(())
}

#[cfg(not(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
)))]
fn write_bundle_file_in_staging(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), ReportError> {
    let path = dir.join(name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&path)
        .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    }
    f.write_all(bytes)
        .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    f.sync_all()
        .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
    Ok(())
}

fn publish_report_bundle_inner(
    out_dir: &Path,
    json_bytes: &[u8],
    csv_bytes: &[u8],
    pdf_bytes: &[u8],
    #[cfg(test)] crash_point: Option<BundleCrashPoint>,
) -> Result<PublishedBundle, ReportError> {
    let (normalized, parent, out_dir_name) = normalize_and_validate_bundle_out_dir(out_dir)?;

    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    let parent_dir = if !parent.as_os_str().is_empty() && parent != Path::new(".") {
        dirfd_ops::ensure_private_parent_dir_anchored(&parent, apply_dir_mode_0700, false)
            .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?
    } else {
        dirfd_ops::open_dir_nofollow_walk(Path::new("."))
            .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?
    };

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    )))]
    if !parent.as_os_str().is_empty() && parent != Path::new(".") {
        ensure_private_parent_dir_with_hook(&parent, apply_dir_mode_0700)
            .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
    }

    #[allow(unused_mut)]
    let mut warnings = Vec::new();
    recover_and_cleanup_bundle_temps(
        &normalized,
        &parent,
        &out_dir_name,
        #[cfg(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos"
        ))]
        &parent_dir,
        &mut warnings,
    )?;

    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    let existing_mode = match dirfd_ops::open_dir_nofollow_at(&parent_dir, &out_dir_name) {
        Ok(f) => {
            use std::os::unix::fs::PermissionsExt;
            f.metadata().ok().map(|m| m.permissions().mode() & 0o777)
        }
        Err(_) => None,
    };
    #[cfg(all(
        unix,
        not(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos"
        ))
    ))]
    let existing_mode = fs::symlink_metadata(&normalized).ok().map(|m| {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o777
    });

    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = parent_dir.metadata()
            && is_world_writable_non_sticky(meta.permissions().mode())
        {
            eprintln!(
                "warning: report output parent directory '{}' is world-writable without the sticky bit; exported files are written with 0600 permissions, but a private directory (0700/0755) is recommended",
                parent.display()
            );
        }
    }
    #[cfg(all(
        unix,
        not(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos"
        ))
    ))]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&parent)
            && is_world_writable_non_sticky(meta.permissions().mode())
        {
            eprintln!(
                "warning: report output parent directory '{}' is world-writable without the sticky bit; exported files are written with 0600 permissions, but a private directory (0700/0755) is recommended",
                parent.display()
            );
        }
    }

    let staging_name = format!(
        ".zecaudit_bundle_staging.{out_dir_name}.{}.{}",
        std::process::id(),
        random_hex_16()?
    );
    let staging_dir = parent.join(&staging_name);

    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    let res = {
        use std::os::unix::fs::PermissionsExt;
        let mode = existing_mode.unwrap_or(0o700);
        dirfd_ops::mkdir_at(&parent_dir, &staging_name, mode)
            .map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        let staging_file = match dirfd_ops::open_dir_nofollow_at(&parent_dir, &staging_name) {
            Ok(f) => f,
            Err(err) => {
                let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
                return Err(ReportError::OutDirCreateFailed(err.to_string()));
            }
        };
        if let Err(err) = staging_file.set_permissions(fs::Permissions::from_mode(mode)) {
            drop(staging_file);
            let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
            return Err(ReportError::OutDirCreateFailed(err.to_string()));
        }

        let stage_res: Result<(), ReportError> = (|| {
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::CsvWrite) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash before csv write".to_string(),
                ));
            }
            write_bundle_file_in_staging_at(&staging_file, "audit_report.csv", csv_bytes)?;
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::JsonWrite) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash after csv write".to_string(),
                ));
            }
            write_bundle_file_in_staging_at(&staging_file, "audit_report.json", json_bytes)?;
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::PdfWrite) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash after json write".to_string(),
                ));
            }
            write_bundle_file_in_staging_at(&staging_file, "audit_report.pdf", pdf_bytes)?;
            staging_file
                .sync_all()
                .map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::StagingFsync) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash after staging fsync".to_string(),
                ));
            }
            Ok(())
        })();
        drop(staging_file);

        if let Err(err) = stage_res {
            let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
            return Err(err);
        }

        let out_existed = match dirfd_ops::open_dir_nofollow_at(&parent_dir, &out_dir_name) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) if dirfd_ops::is_symlink_open_err(&err, &normalized) => {
                let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
                return Err(ReportError::SymlinkNotAllowed(
                    normalized.display().to_string(),
                ));
            }
            Err(err) => {
                let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
                return Err(ReportError::OutDirCreateFailed(err.to_string()));
            }
        };

        if !out_existed {
            if let Err(err) = dirfd_ops::rename_at(&parent_dir, &staging_name, &out_dir_name) {
                let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
                return Err(ReportError::WriteReportFailed(err.to_string()));
            }
            #[cfg(test)]
            let post_fsync_res: std::io::Result<()> =
                if crash_point == Some(BundleCrashPoint::PostPublishFsyncFailure) {
                    Err(std::io::Error::other(
                        "simulated post-publish fsync failure",
                    ))
                } else {
                    parent_dir.sync_all()
                };
            #[cfg(not(test))]
            let post_fsync_res: std::io::Result<()> = parent_dir.sync_all();
            if let Err(err) = post_fsync_res {
                warnings.push(format!(
                    "warning: new report bundle IS LIVE at '{}', but post-publish parent directory fsync failed ({err}); durability across power loss is not guaranteed",
                    normalized.display()
                ));
            }
        } else {
            let backup_suffix = match random_hex_16() {
                Ok(suffix) => suffix,
                Err(err) => {
                    let _ =
                        remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
                    return Err(err);
                }
            };
            let backup_name = format!(
                ".zecaudit_bundle_backup.{out_dir_name}.{}.{}",
                std::process::id(),
                backup_suffix
            );
            let backup_dir = parent.join(&backup_name);
            if let Err(err) = dirfd_ops::rename_at(&parent_dir, &out_dir_name, &backup_name) {
                let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
                return Err(ReportError::WriteReportFailed(err.to_string()));
            }
            if let Err(err) = parent_dir.sync_all() {
                let rollback_res = dirfd_ops::rename_at(&parent_dir, &backup_name, &out_dir_name)
                    .and_then(|()| parent_dir.sync_all());
                let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
                return Err(match rollback_res {
                    Ok(()) => ReportError::WriteReportFailed(format!(
                        "parent directory fsync after backup rename failed ({err}); previous bundle was rolled back"
                    )),
                    Err(rb_err) => ReportError::WriteReportFailed(format!(
                        "parent directory fsync after backup rename failed ({err}) and rollback failed ({rb_err}); backup remains at '{}'",
                        backup_dir.display()
                    )),
                });
            }
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::BackupRenameHardCrash) {
                return Err(ReportError::WriteReportFailed(
                    "simulated hard crash after backup rename".to_string(),
                ));
            }
            #[cfg(test)]
            let swap_res: Result<(), std::io::Error> =
                if crash_point == Some(BundleCrashPoint::BackupRenameRollback) {
                    Err(std::io::Error::other(
                        "simulated failure after backup rename before publish",
                    ))
                } else {
                    dirfd_ops::rename_at(&parent_dir, &staging_name, &out_dir_name)
                };
            #[cfg(not(test))]
            let swap_res: Result<(), std::io::Error> =
                dirfd_ops::rename_at(&parent_dir, &staging_name, &out_dir_name);
            if let Err(err) = swap_res {
                let rollback_res = dirfd_ops::rename_at(&parent_dir, &backup_name, &out_dir_name)
                    .and_then(|()| parent_dir.sync_all());
                let _ = remove_validated_bundle_dir_at(&parent_dir, &staging_name, &staging_dir);
                return Err(match rollback_res {
                    Ok(()) => ReportError::WriteReportFailed(format!(
                        "bundle publish rename failed ({err}); previous bundle was rolled back"
                    )),
                    Err(rb_err) => ReportError::WriteReportFailed(format!(
                        "bundle publish rename failed ({err}) and rollback failed ({rb_err}); backup remains at '{}'",
                        backup_dir.display()
                    )),
                });
            }
            #[cfg(test)]
            let post_fsync_res: std::io::Result<()> =
                if crash_point == Some(BundleCrashPoint::PostPublishFsyncFailure) {
                    Err(std::io::Error::other(
                        "simulated post-publish fsync failure",
                    ))
                } else {
                    parent_dir.sync_all()
                };
            #[cfg(not(test))]
            let post_fsync_res: std::io::Result<()> = parent_dir.sync_all();
            if let Err(err) = post_fsync_res {
                warnings.push(format!(
                    "warning: new report bundle IS LIVE at '{}', but post-publish parent directory fsync failed ({err}); durability across power loss is not guaranteed",
                    normalized.display()
                ));
            }
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::PublishBeforeCleanup) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash after publish before backup cleanup".to_string(),
                ));
            }
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::InjectForeignFileInBackup) {
                let _ = fs::write(backup_dir.join("foreign_keep.txt"), b"do-not-delete");
            }
            #[cfg(test)]
            let cleanup_res: Result<(), ReportError> =
                if crash_point == Some(BundleCrashPoint::PostPublishCleanupFailure) {
                    Err(ReportError::WriteReportFailed(
                        "simulated backup cleanup failure".to_string(),
                    ))
                } else {
                    remove_validated_bundle_dir_at(&parent_dir, &backup_name, &backup_dir)
                };
            #[cfg(not(test))]
            let cleanup_res: Result<(), ReportError> =
                remove_validated_bundle_dir_at(&parent_dir, &backup_name, &backup_dir);
            match cleanup_res {
                Ok(()) => {
                    if let Err(err) = parent_dir.sync_all() {
                        warnings.push(format!(
                            "warning: new report bundle IS LIVE at '{}', but parent directory fsync after backup cleanup failed ({err})",
                            normalized.display()
                        ));
                    }
                }
                Err(err) => {
                    warnings.push(format!(
                        "warning: new report bundle IS LIVE at '{}', but previous backup directory '{}' could not be removed ({err}); it may contain previous report/memo artifacts and should be inspected and removed manually",
                        normalized.display(),
                        backup_dir.display()
                    ));
                }
            }
        }

        Ok(PublishedBundle {
            json_path: normalized.join("audit_report.json"),
            csv_path: normalized.join("audit_report.csv"),
            pdf_path: normalized.join("audit_report.pdf"),
            warnings,
        })
    };

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    )))]
    let res = {
        fs::create_dir(&staging_dir).map_err(|e| ReportError::OutDirCreateFailed(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = existing_mode.unwrap_or(0o700);
            if let Err(err) = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(mode)) {
                let _ = remove_validated_bundle_dir(&staging_dir);
                return Err(ReportError::OutDirCreateFailed(err.to_string()));
            }
        }

        let stage_res: Result<(), ReportError> = (|| {
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::CsvWrite) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash before csv write".to_string(),
                ));
            }
            write_bundle_file_in_staging(&staging_dir, "audit_report.csv", csv_bytes)?;
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::JsonWrite) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash after csv write".to_string(),
                ));
            }
            write_bundle_file_in_staging(&staging_dir, "audit_report.json", json_bytes)?;
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::PdfWrite) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash after json write".to_string(),
                ));
            }
            write_bundle_file_in_staging(&staging_dir, "audit_report.pdf", pdf_bytes)?;
            fsync_dir(&staging_dir).map_err(|e| ReportError::WriteReportFailed(e.to_string()))?;
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::StagingFsync) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash after staging fsync".to_string(),
                ));
            }
            Ok(())
        })();

        if let Err(err) = stage_res {
            let _ = remove_validated_bundle_dir(&staging_dir);
            return Err(err);
        }

        let out_existed = match fs::symlink_metadata(&normalized) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let _ = remove_validated_bundle_dir(&staging_dir);
                return Err(ReportError::SymlinkNotAllowed(
                    normalized.display().to_string(),
                ));
            }
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                let _ = remove_validated_bundle_dir(&staging_dir);
                return Err(ReportError::OutDirCreateFailed(err.to_string()));
            }
        };

        if !out_existed {
            if let Err(err) = fs::rename(&staging_dir, &normalized) {
                let _ = remove_validated_bundle_dir(&staging_dir);
                return Err(ReportError::WriteReportFailed(err.to_string()));
            }
            #[cfg(test)]
            let post_fsync_res: std::io::Result<()> =
                if crash_point == Some(BundleCrashPoint::PostPublishFsyncFailure) {
                    Err(std::io::Error::other(
                        "simulated post-publish fsync failure",
                    ))
                } else {
                    fsync_dir(&parent)
                };
            #[cfg(not(test))]
            let post_fsync_res: std::io::Result<()> = fsync_dir(&parent);
            if let Err(err) = post_fsync_res {
                warnings.push(format!(
                    "warning: new report bundle IS LIVE at '{}', but post-publish parent directory fsync failed ({err}); durability across power loss is not guaranteed",
                    normalized.display()
                ));
            }
        } else {
            let backup_suffix = match random_hex_16() {
                Ok(suffix) => suffix,
                Err(err) => {
                    let _ = remove_validated_bundle_dir(&staging_dir);
                    return Err(err);
                }
            };
            let backup_dir = parent.join(format!(
                ".zecaudit_bundle_backup.{out_dir_name}.{}.{}",
                std::process::id(),
                backup_suffix
            ));
            if let Err(err) = fs::rename(&normalized, &backup_dir) {
                let _ = remove_validated_bundle_dir(&staging_dir);
                return Err(ReportError::WriteReportFailed(err.to_string()));
            }
            if let Err(err) = fsync_dir(&parent) {
                let rollback_res =
                    fs::rename(&backup_dir, &normalized).and_then(|()| fsync_dir(&parent));
                let _ = remove_validated_bundle_dir(&staging_dir);
                return Err(match rollback_res {
                    Ok(()) => ReportError::WriteReportFailed(format!(
                        "parent directory fsync after backup rename failed ({err}); previous bundle was rolled back"
                    )),
                    Err(rb_err) => ReportError::WriteReportFailed(format!(
                        "parent directory fsync after backup rename failed ({err}) and rollback failed ({rb_err}); backup remains at '{}'",
                        backup_dir.display()
                    )),
                });
            }
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::BackupRenameHardCrash) {
                return Err(ReportError::WriteReportFailed(
                    "simulated hard crash after backup rename".to_string(),
                ));
            }
            #[cfg(test)]
            let swap_res: Result<(), std::io::Error> =
                if crash_point == Some(BundleCrashPoint::BackupRenameRollback) {
                    Err(std::io::Error::other(
                        "simulated failure after backup rename before publish",
                    ))
                } else {
                    fs::rename(&staging_dir, &normalized)
                };
            #[cfg(not(test))]
            let swap_res: Result<(), std::io::Error> = fs::rename(&staging_dir, &normalized);
            if let Err(err) = swap_res {
                let rollback_res =
                    fs::rename(&backup_dir, &normalized).and_then(|()| fsync_dir(&parent));
                let _ = remove_validated_bundle_dir(&staging_dir);
                return Err(match rollback_res {
                    Ok(()) => ReportError::WriteReportFailed(format!(
                        "bundle publish rename failed ({err}); previous bundle was rolled back"
                    )),
                    Err(rb_err) => ReportError::WriteReportFailed(format!(
                        "bundle publish rename failed ({err}) and rollback failed ({rb_err}); backup remains at '{}'",
                        backup_dir.display()
                    )),
                });
            }
            #[cfg(test)]
            let post_fsync_res: std::io::Result<()> =
                if crash_point == Some(BundleCrashPoint::PostPublishFsyncFailure) {
                    Err(std::io::Error::other(
                        "simulated post-publish fsync failure",
                    ))
                } else {
                    fsync_dir(&parent)
                };
            #[cfg(not(test))]
            let post_fsync_res: std::io::Result<()> = fsync_dir(&parent);
            if let Err(err) = post_fsync_res {
                warnings.push(format!(
                    "warning: new report bundle IS LIVE at '{}', but post-publish parent directory fsync failed ({err}); durability across power loss is not guaranteed",
                    normalized.display()
                ));
            }
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::PublishBeforeCleanup) {
                return Err(ReportError::WriteReportFailed(
                    "simulated crash after publish before backup cleanup".to_string(),
                ));
            }
            #[cfg(test)]
            if crash_point == Some(BundleCrashPoint::InjectForeignFileInBackup) {
                let _ = fs::write(backup_dir.join("foreign_keep.txt"), b"do-not-delete");
            }
            #[cfg(test)]
            let cleanup_res: Result<(), ReportError> =
                if crash_point == Some(BundleCrashPoint::PostPublishCleanupFailure) {
                    Err(ReportError::WriteReportFailed(
                        "simulated backup cleanup failure".to_string(),
                    ))
                } else {
                    remove_validated_bundle_dir(&backup_dir)
                };
            #[cfg(not(test))]
            let cleanup_res: Result<(), ReportError> = remove_validated_bundle_dir(&backup_dir);
            match cleanup_res {
                Ok(()) => {
                    if let Err(err) = fsync_dir(&parent) {
                        warnings.push(format!(
                            "warning: new report bundle IS LIVE at '{}', but parent directory fsync after backup cleanup failed ({err})",
                            normalized.display()
                        ));
                    }
                }
                Err(err) => {
                    warnings.push(format!(
                        "warning: new report bundle IS LIVE at '{}', but previous backup directory '{}' could not be removed ({err}); it may contain previous report/memo artifacts and should be inspected and removed manually",
                        normalized.display(),
                        backup_dir.display()
                    ));
                }
            }
        }

        Ok(PublishedBundle {
            json_path: normalized.join("audit_report.json"),
            csv_path: normalized.join("audit_report.csv"),
            pdf_path: normalized.join("audit_report.pdf"),
            warnings,
        })
    };

    res
}

#[cfg(test)]
fn publish_report_bundle(
    out_dir: &Path,
    json_bytes: &[u8],
    csv_bytes: &[u8],
    pdf_bytes: &[u8],
) -> Result<PublishedBundle, ReportError> {
    publish_report_bundle_inner(out_dir, json_bytes, csv_bytes, pdf_bytes, None)
}

/// Returns `true` when `hash` is a valid 64-character ASCII hexadecimal block hash.
pub(crate) fn is_valid_block_hash_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` when `txid` is strictly 64 hexadecimal ASCII characters.
pub(crate) fn is_valid_txid_hex(txid: &str) -> bool {
    txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` when `height` is positive and falls within at least one inclusive scanned range.
fn height_in_scanned_ranges(height: u64, ranges: &[(u64, u64)]) -> bool {
    height > 0 && ranges.iter().any(|&(s, e)| height >= s && height <= e)
}

/// Computes snapshot confirmations relative to `end_height`, returning an inconsistency error
/// if a database row records `block_height > end_height` or if the confirmation count overflows.
pub(crate) fn compute_confirmations(
    txid: &str,
    block_height: u64,
    end_height: u64,
) -> Result<u64, ReportError> {
    let diff = end_height.checked_sub(block_height).ok_or_else(|| {
        ReportError::InconsistentDonationHeight {
            txid: txid.to_string(),
            block_height,
            end_height,
        }
    })?;
    diff.checked_add(1).ok_or(ReportError::AmountOverflow)
}

struct PreparedUnsignedReport {
    network: String,
    cum_start: u64,
    cum_end: u64,
    scanned_height_range: String,
    scanned_ranges: Vec<String>,
    unscanned_gaps: Vec<String>,
    coverage_complete: bool,
    effective_min_conf: u64,
    excluded_unconfirmed_count: usize,
    end_block_hash: String,
    effective_transparent_gap_limit: u32,
    latest_scan_run_id: i64,
    latest_scan_at_utc: String,
    total_scan_runs: usize,
    include_memos: bool,
    issuer: Option<String>,
    now_unix: u64,
    missing_prev_hash_override: Option<MissingPrevHashOverride>,
    pool_coverage: PoolCoverage,
    scan_integrity: Option<ScanIntegrity>,
    payments: Vec<ReportPayment>,
    summary: ReportSummary,
    csv_bytes: Vec<u8>,
    csv_sha256: String,
}

/// Validates that `--min-confirmations` is within `[MIN_MIN_CONFIRMATIONS, MAX_MIN_CONFIRMATIONS]`.
pub fn validate_min_confirmations(min_confirmations: u64) -> Result<u64, ReportError> {
    if !(MIN_MIN_CONFIRMATIONS..=MAX_MIN_CONFIRMATIONS).contains(&min_confirmations) {
        return Err(ReportError::InvalidMinConfirmations {
            value: min_confirmations,
            min: MIN_MIN_CONFIRMATIONS,
            max: MAX_MIN_CONFIRMATIONS,
        });
    }
    Ok(min_confirmations)
}

fn map_pool_coverage_entry(entry: StoredPoolCoverageEntry) -> PoolCoverageEntry {
    let status = match entry.status {
        StoredPoolCoverageStatus::Scanned => PoolCoverageStatus::Scanned,
        StoredPoolCoverageStatus::Partial => PoolCoverageStatus::Partial,
        StoredPoolCoverageStatus::NotScanned => PoolCoverageStatus::NotScanned,
        StoredPoolCoverageStatus::NotRecorded => PoolCoverageStatus::NotRecorded,
    };
    let scanned_ranges = entry
        .scanned_ranges
        .into_iter()
        .map(|(s, e)| format!("{s}..={e}"))
        .collect();
    PoolCoverageEntry {
        status,
        scanned_ranges,
    }
}

fn map_pool_coverage(stored: StoredPoolCoverage) -> PoolCoverage {
    PoolCoverage {
        transparent: map_pool_coverage_entry(stored.transparent),
        sapling: map_pool_coverage_entry(stored.sapling),
        orchard: map_pool_coverage_entry(stored.orchard),
        ironwood: map_pool_coverage_entry(stored.ironwood),
    }
}

struct SignedReportBundle {
    report: SignedAuditReport,
    json_bytes: Vec<u8>,
    csv_bytes: Vec<u8>,
    pdf_bytes: Vec<u8>,
    pdf_sha256: String,
}

/// Phase 1 of report generation: reads SQLite snapshot and runs every fallible validation
/// (network ambiguity, pending rollback, coverage, end hash, donations, amount overflow, CSV
/// rendering) BEFORE any signing key is loaded or generated.
fn prepare_unsigned_report(
    store: &AuditStore,
    include_memos: bool,
    issuer: Option<&str>,
    min_confirmations: u64,
    network: Option<&str>,
) -> Result<PreparedUnsignedReport, ReportError> {
    let snapshot = store
        .load_report_snapshot_for_export(network, include_memos)?
        .ok_or_else(|| {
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
    let effective_min_conf = validate_min_confirmations(min_confirmations)?;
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
            excluded_unconfirmed_count = excluded_unconfirmed_count
                .checked_add(1)
                .ok_or(ReportError::AmountOverflow)?;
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
    let csv_bytes = render_audit_report_csv(&payments, include_memos)?;
    let csv_sha256 = sha256_hex(&csv_bytes);
    let missing_prev_hash_override =
        snapshot
            .missing_prev_hash_override
            .map(|ov| MissingPrevHashOverride {
                used: ov.used,
                affected_scan_runs: ov.affected_scan_runs,
                missing_prev_hash_blocks: ov.missing_prev_hash_blocks,
                unrecorded_scan_runs: (ov.unrecorded_scan_runs > 0)
                    .then_some(ov.unrecorded_scan_runs),
            });

    let pool_coverage = map_pool_coverage(snapshot.pool_coverage);
    let scan_integrity = snapshot.scan_integrity.map(|si| ScanIntegrity {
        quarantine: TransparentQuarantineSummary {
            transparent_stream_incomplete: si.quarantine.transparent_stream_incomplete,
            quarantined_txs: si.quarantine.quarantined_txs,
            affected_scan_runs: si.quarantine.affected_scan_runs,
            affected_height_ranges: si
                .quarantine
                .affected_height_ranges
                .into_iter()
                .map(|(s, e)| format!("{s}..={e}"))
                .collect(),
        },
        sapling_activation_override: SaplingActivationOverrideSummary {
            used: si.sapling_activation_override.used,
            affected_scan_runs: si.sapling_activation_override.affected_scan_runs,
            expected_height: si.sapling_activation_override.expected_height,
            reported_heights: si.sapling_activation_override.reported_heights,
        },
        unrecorded_scan_runs: (si.unrecorded_scan_runs > 0).then_some(si.unrecorded_scan_runs),
    });

    Ok(PreparedUnsignedReport {
        network: coverage_tip_run.network,
        cum_start,
        cum_end,
        scanned_height_range,
        scanned_ranges,
        unscanned_gaps,
        coverage_complete,
        effective_min_conf,
        excluded_unconfirmed_count,
        end_block_hash: snapshot.end_block_hash,
        effective_transparent_gap_limit,
        latest_scan_run_id: coverage_tip_run.id,
        latest_scan_at_utc: format_unix_utc(coverage_tip_run.scanned_at_unix),
        total_scan_runs,
        include_memos,
        issuer: normalize_issuer(issuer),
        now_unix,
        missing_prev_hash_override,
        pool_coverage,
        scan_integrity,
        payments,
        summary,
        csv_bytes,
        csv_sha256,
    })
}

fn sign_bundle_manifest(
    signing_key: &SigningKey,
    payload: BundleManifestPayload,
) -> Result<SignedBundleManifest, ReportError> {
    let manifest_bytes = serde_json::to_vec(&payload).map_err(|_| ReportError::SerializeFailed)?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);
    let manifest_sig = signing_key.sign(&manifest_bytes);
    Ok(SignedBundleManifest {
        payload,
        signature: ReportSignature {
            algorithm: SIGNATURE_ALGORITHM.to_string(),
            public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            payload_sha256: manifest_sha256,
            signature_hex: hex::encode(manifest_sig.to_bytes()),
        },
    })
}

/// Phase 2 of report generation (two-stage non-circular PDF integrity):
/// - Stage 1 signs `CanonicalPayloadRef` (metadata incl. `missing_prev_hash_override` and optional
///   `pool_coverage`, methodology, summary, payments, `csv_sha256`).
/// - Renders `audit_report.pdf` from Stage 1 (PDF displays Stage-1 hashes/signature, NOT the
///   Stage-2 `bundle_manifest`).
/// - Stage 2 signs `BundleManifestPayload` binding the Stage-1 report digest/signature, exact CSV
///   hash+length, and exact PDF hash+length, attaching `bundle_manifest` to the JSON report.
fn sign_prepared_report(
    prepared: PreparedUnsignedReport,
    signing_key: &SigningKey,
) -> Result<SignedReportBundle, ReportError> {
    let report_id = generate_report_id()?;
    let fingerprint = signing_key_fingerprint(&signing_key.verifying_key());
    let methodology_and_limitations =
        default_methodology_for_schema(REPORT_SCHEMA_VERSION, &prepared.unscanned_gaps);
    let metadata = ReportMetadata {
        tool_name: env!("CARGO_PKG_NAME").to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        report_schema_version: REPORT_SCHEMA_VERSION.to_string(),
        report_id: Some(report_id.clone()),
        signing_key_fingerprint: Some(fingerprint.clone()),
        issuer: prepared.issuer,
        network: prepared.network,
        start_height: prepared.cum_start,
        end_height: prepared.cum_end,
        scanned_height_range: prepared.scanned_height_range,
        scanned_ranges: prepared.scanned_ranges,
        unscanned_gaps: Some(prepared.unscanned_gaps),
        coverage_complete: Some(prepared.coverage_complete),
        min_confirmations_applied: Some(prepared.effective_min_conf),
        excluded_unconfirmed_count: Some(prepared.excluded_unconfirmed_count),
        end_block_hash: prepared.end_block_hash,
        transparent_gap_limit: prepared.effective_transparent_gap_limit,
        latest_scan_run_id: prepared.latest_scan_run_id,
        latest_scan_at_utc: prepared.latest_scan_at_utc,
        total_scan_runs: prepared.total_scan_runs,
        memos_included: prepared.include_memos,
        generated_at_utc: format_unix_utc(prepared.now_unix),
        pool_coverage: Some(prepared.pool_coverage),
        missing_prev_hash_override: prepared.missing_prev_hash_override,
        scan_integrity: prepared.scan_integrity,
    };

    let canonical_bytes = canonical_payload_bytes(
        &metadata,
        &methodology_and_limitations,
        &prepared.summary,
        &prepared.payments,
        &prepared.csv_sha256,
    )?;
    let payload_sha256 = sha256_hex(&canonical_bytes);
    let signature = signing_key.sign(&canonical_bytes);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let signature_hex = hex::encode(signature.to_bytes());

    let mut report = SignedAuditReport {
        metadata,
        methodology_and_limitations,
        summary: prepared.summary,
        payments: prepared.payments,
        csv_sha256: prepared.csv_sha256,
        signature: ReportSignature {
            algorithm: SIGNATURE_ALGORITHM.to_string(),
            public_key_hex,
            payload_sha256: payload_sha256.clone(),
            signature_hex: signature_hex.clone(),
        },
        bundle_manifest: None,
    };

    let pdf_bytes = render_audit_report_pdf(&report);
    let pdf_sha256 = sha256_hex(&pdf_bytes);
    let bundle_manifest = sign_bundle_manifest(
        signing_key,
        BundleManifestPayload {
            bundle_schema_version: REPORT_SCHEMA_VERSION.to_string(),
            report_id,
            signing_key_fingerprint: fingerprint,
            report_payload_sha256: payload_sha256,
            report_signature_hex: signature_hex,
            csv_sha256: report.csv_sha256.clone(),
            csv_bytes: prepared.csv_bytes.len() as u64,
            pdf_sha256: pdf_sha256.clone(),
            pdf_bytes: pdf_bytes.len() as u64,
        },
    )?;
    report.bundle_manifest = Some(bundle_manifest);

    let json_bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&report).map_err(|_| ReportError::SerializeFailed)?
    )
    .into_bytes();

    Ok(SignedReportBundle {
        report,
        json_bytes,
        csv_bytes: prepared.csv_bytes,
        pdf_bytes,
        pdf_sha256,
    })
}

/// Builds and signs an audit report directly from an open `AuditStore`, returning
/// both the signed report structure (with Stage-2 `bundle_manifest`) and the exact CSV bytes.
#[cfg(test)]
pub fn build_signed_report(
    store: &AuditStore,
    signing_key: &SigningKey,
    include_memos: bool,
    issuer: Option<&str>,
    min_confirmations: u64,
    network: Option<&str>,
) -> Result<(SignedAuditReport, Vec<u8>), ReportError> {
    let prepared =
        prepare_unsigned_report(store, include_memos, issuer, min_confirmations, network)?;
    let bundle = sign_prepared_report(prepared, signing_key)?;
    Ok((bundle.report, bundle.csv_bytes))
}

#[allow(clippy::too_many_arguments)]
fn export_reports_inner(
    db_path: &Path,
    key_file: &Path,
    out_dir: &Path,
    include_memos: bool,
    issuer: Option<&str>,
    min_confirmations: u64,
    network: Option<&str>,
    generate_signing_key: bool,
    allow_immutable_db: bool,
    memo_key_file: Option<&Path>,
    #[cfg(test)] crash_point: Option<BundleCrashPoint>,
) -> Result<ExportResult, ReportError> {
    // Validate key path, key directory permissions, --min-confirmations, and bundle output directory
    // before touching SQLite or creating any files.
    let min_confirmations = validate_min_confirmations(min_confirmations)?;
    reject_symlinked_path_and_parents(key_file)?;
    let _ = check_key_parent_dir_before_access(key_file)?;
    let _ = normalize_and_validate_bundle_out_dir(out_dir)?;

    let (memo_key_opt, memo_key_warnings) = match memo_key_file {
        Some(mk_path) => {
            let (mk, mk_warnings) = load_memo_key_with_warnings(mk_path)?;
            (Some(mk), mk_warnings)
        }
        None => (None, Vec::new()),
    };

    let mut store = AuditStore::open_read_only_with_options(db_path, allow_immutable_db)?;
    if let Some(mk) = memo_key_opt {
        store.set_memo_key(mk);
    }
    let prepared =
        prepare_unsigned_report(&store, include_memos, issuer, min_confirmations, network)?;

    let (signing_key, signing_key_generated, mut warnings) = if generate_signing_key {
        load_or_generate_signing_key_with_warnings(key_file)?
    } else {
        let (sk, load_warnings) = load_existing_signing_key_with_warnings(key_file)?;
        (sk, false, load_warnings)
    };
    warnings.splice(0..0, memo_key_warnings);

    let bundle = sign_prepared_report(prepared, &signing_key)?;
    let published = publish_report_bundle_inner(
        out_dir,
        &bundle.json_bytes,
        &bundle.csv_bytes,
        &bundle.pdf_bytes,
        #[cfg(test)]
        crash_point,
    )?;
    warnings.extend(published.warnings);

    Ok(ExportResult {
        json_report_path: published.json_path.display().to_string(),
        csv_report_path: published.csv_path.display().to_string(),
        pdf_report_path: published.pdf_path.display().to_string(),
        report_id: bundle.report.metadata.report_id.unwrap_or_default(),
        signing_key_fingerprint: bundle
            .report
            .metadata
            .signing_key_fingerprint
            .unwrap_or_default(),
        signing_key_generated,
        memos_included: include_memos,
        min_confirmations_applied: bundle
            .report
            .metadata
            .min_confirmations_applied
            .unwrap_or(min_confirmations),
        excluded_unconfirmed_count: bundle
            .report
            .metadata
            .excluded_unconfirmed_count
            .unwrap_or(0),
        issuer: bundle.report.metadata.issuer,
        algorithm: SIGNATURE_ALGORITHM,
        public_key_hex: bundle.report.signature.public_key_hex,
        payload_sha256: bundle.report.signature.payload_sha256,
        csv_sha256: bundle.report.csv_sha256,
        pdf_sha256: bundle.pdf_sha256,
        payments_count: bundle.report.payments.len(),
        warnings,
    })
}

/// Exports signed `audit_report.json` (schema 1.2.0 with `bundle_manifest`), deterministic
/// `audit_report.csv`, and formatted `audit_report.pdf` as a single dedicated directory bundle.
/// All SQLite, coverage, and semantic validations run BEFORE loading or generating the signing
/// key. Note that with `generate_signing_key == true`, a newly created signing key may remain
/// on disk if bundle publishing subsequently fails.
#[allow(clippy::too_many_arguments)]
pub fn export_reports_with_options(
    db_path: &Path,
    key_file: &Path,
    out_dir: &Path,
    include_memos: bool,
    issuer: Option<&str>,
    min_confirmations: u64,
    network: Option<&str>,
    generate_signing_key: bool,
    allow_immutable_db: bool,
    memo_key_file: Option<&Path>,
) -> Result<ExportResult, ReportError> {
    export_reports_inner(
        db_path,
        key_file,
        out_dir,
        include_memos,
        issuer,
        min_confirmations,
        network,
        generate_signing_key,
        allow_immutable_db,
        memo_key_file,
        #[cfg(test)]
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn export_reports(
    db_path: &Path,
    key_file: &Path,
    out_dir: &Path,
    include_memos: bool,
    issuer: Option<&str>,
    min_confirmations: u64,
    network: Option<&str>,
    generate_signing_key: bool,
) -> Result<ExportResult, ReportError> {
    export_reports_with_options(
        db_path,
        key_file,
        out_dir,
        include_memos,
        issuer,
        min_confirmations,
        network,
        generate_signing_key,
        false,
        None,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SchemaToolPolicy {
    /// True only for schema 1.0.0 reports emitted by tool_version < 0.2.0 (v0.1.0, v0.1.1, v0.1.2).
    allow_pre_0_2_0_omissions: bool,
    /// True only for schema 1.0.0 reports emitted by tool_version < 0.1.2 (v0.1.0, v0.1.1).
    allow_pre_0_1_2_coverage_omissions: bool,
}

fn parse_canonical_tool_version(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if [major_s, minor_s, patch_s].iter().any(|p| {
        p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
    }) {
        return None;
    }
    let major = major_s.parse::<u64>().ok()?;
    let minor = minor_s.parse::<u64>().ok()?;
    let patch = patch_s.parse::<u64>().ok()?;
    if (major, minor, patch) < (0, 1, 0) {
        return None;
    }
    if major == 0 && minor == 1 && patch > 2 {
        return None;
    }
    Some((major, minor, patch))
}

fn resolve_tool_policy(metadata: &ReportMetadata) -> Result<SchemaToolPolicy, ReportError> {
    parse_canonical_tool_version(&metadata.tool_version)
        .ok_or_else(|| ReportError::InvalidToolVersion(metadata.tool_version.clone()))?;
    if metadata.report_schema_version != "1.0.0" {
        return Ok(SchemaToolPolicy {
            allow_pre_0_2_0_omissions: false,
            allow_pre_0_1_2_coverage_omissions: false,
        });
    }
    Ok(match metadata.tool_version.as_str() {
        "0.1.0" | "0.1.1" => SchemaToolPolicy {
            allow_pre_0_2_0_omissions: true,
            allow_pre_0_1_2_coverage_omissions: true,
        },
        "0.1.2" => SchemaToolPolicy {
            allow_pre_0_2_0_omissions: true,
            allow_pre_0_1_2_coverage_omissions: false,
        },
        _ => SchemaToolPolicy {
            allow_pre_0_2_0_omissions: false,
            allow_pre_0_1_2_coverage_omissions: false,
        },
    })
}

fn is_valid_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_height_range(field: &'static str, value: &str) -> Result<(u64, u64), ReportError> {
    let mut parts = value.split("..=");
    let start_s = parts
        .next()
        .ok_or_else(|| ReportError::MalformedCoverageRange {
            field,
            value: value.to_string(),
        })?;
    let end_s = parts
        .next()
        .ok_or_else(|| ReportError::MalformedCoverageRange {
            field,
            value: value.to_string(),
        })?;
    if parts.next().is_some() {
        return Err(ReportError::MalformedCoverageRange {
            field,
            value: value.to_string(),
        });
    }
    if [start_s, end_s]
        .iter()
        .any(|p| p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ReportError::MalformedCoverageRange {
            field,
            value: value.to_string(),
        });
    }
    let start = start_s
        .parse::<u64>()
        .map_err(|_| ReportError::MalformedCoverageRange {
            field,
            value: value.to_string(),
        })?;
    let end = end_s
        .parse::<u64>()
        .map_err(|_| ReportError::MalformedCoverageRange {
            field,
            value: value.to_string(),
        })?;
    if start == 0 || start > end {
        return Err(ReportError::MalformedCoverageRange {
            field,
            value: value.to_string(),
        });
    }
    Ok((start, end))
}

fn v0_2_data_completeness(unscanned_gaps: &[String]) -> String {
    if unscanned_gaps.is_empty() {
        "Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches.".to_string()
    } else {
        format!(
            "Data Completeness: WARNING -- INCOMPLETE COVERAGE DETECTED. This database contains disjoint scanned block ranges with unscanned gaps ({}). Any donations confirmed inside those unscanned block heights are NOT included in this report. Furthermore, completeness always depends on scanning from the true wallet creation (birthday) height through the target end height using a trustworthy, fully synced Zaino indexer.",
            unscanned_gaps.join(", ")
        )
    }
}

fn validate_report_methodology(
    report: &SignedAuditReport,
    expected_gaps: &[String],
    policy: SchemaToolPolicy,
    legacy_exemptions: &mut Vec<String>,
) -> Result<(), ReportError> {
    if policy.allow_pre_0_2_0_omissions {
        legacy_exemptions.push("legacy_methodology_exemption".to_string());
        return Ok(());
    }

    let expected =
        default_methodology_for_schema(&report.metadata.report_schema_version, expected_gaps);
    let actual = &report.methodology_and_limitations;

    let is_released_v02 = matches!(
        report.metadata.tool_version.as_str(),
        "0.2.0" | "0.2.1" | "0.2.2" | "0.2.3" | "0.2.4" | "0.2.5" | "0.2.6" | "0.2.7"
    );
    let data_completeness_ok = actual.data_completeness == expected.data_completeness
        || (report.metadata.report_schema_version == REPORT_SCHEMA_VERSION_1_0_0
            && is_released_v02
            && actual.data_completeness == v0_2_data_completeness(expected_gaps));
    if !data_completeness_ok {
        return Err(ReportError::MethodologyMismatch {
            detail: "data_completeness does not match verified coverage and unscanned_gaps"
                .to_string(),
        });
    }
    if actual.verification_scope != expected.verification_scope {
        return Err(ReportError::MethodologyMismatch {
            detail: "verification_scope does not match expected methodology".to_string(),
        });
    }
    if actual.cryptographic_integrity != expected.cryptographic_integrity {
        return Err(ReportError::MethodologyMismatch {
            detail: "cryptographic_integrity does not match expected methodology".to_string(),
        });
    }
    if actual.shielded_pool_limitations != expected.shielded_pool_limitations {
        return Err(ReportError::MethodologyMismatch {
            detail: "shielded_pool_limitations does not match expected methodology".to_string(),
        });
    }
    if actual.classification_definitions != expected.classification_definitions {
        return Err(ReportError::MethodologyMismatch {
            detail: "classification_definitions does not match expected methodology".to_string(),
        });
    }
    Ok(())
}

struct ValidatedCoverage {
    effective_ranges: Vec<(u64, u64)>,
    effective_ranges_display: String,
    expected_gap_strs: Vec<String>,
}

fn validate_report_coverage(
    metadata: &ReportMetadata,
    policy: SchemaToolPolicy,
    legacy_exemptions: &mut Vec<String>,
) -> Result<ValidatedCoverage, ReportError> {
    if metadata.start_height == 0 || metadata.start_height > metadata.end_height {
        return Err(ReportError::CorruptCoverage {
            start_height: metadata.start_height,
            end_height: metadata.end_height,
        });
    }

    if metadata.scanned_ranges.is_empty() {
        if !policy.allow_pre_0_1_2_coverage_omissions {
            return Err(ReportError::InvalidCoverageMetadata(
                "scanned_ranges must not be empty".to_string(),
            ));
        }
        if metadata.unscanned_gaps.is_some() || metadata.coverage_complete.is_some() {
            return Err(ReportError::InvalidCoverageMetadata(
                "unscanned_gaps or coverage_complete present while scanned_ranges is empty"
                    .to_string(),
            ));
        }
        let expected_range_str = format!("{}..={}", metadata.start_height, metadata.end_height);
        if metadata.scanned_height_range != expected_range_str {
            return Err(ReportError::InvalidCoverageMetadata(format!(
                "scanned_height_range '{}' does not match expected '{expected_range_str}'",
                metadata.scanned_height_range
            )));
        }
        legacy_exemptions.push("missing_scanned_ranges".to_string());
        legacy_exemptions.push("missing_unscanned_gaps".to_string());
        legacy_exemptions.push("missing_coverage_complete".to_string());
        return Ok(ValidatedCoverage {
            effective_ranges: vec![(metadata.start_height, metadata.end_height)],
            effective_ranges_display: expected_range_str,
            expected_gap_strs: Vec::new(),
        });
    }

    let mut parsed_ranges = Vec::with_capacity(metadata.scanned_ranges.len());
    for entry in &metadata.scanned_ranges {
        parsed_ranges.push(parse_height_range("scanned_ranges", entry)?);
    }

    let mut expected_gaps: Vec<(u64, u64)> = Vec::new();
    for window in parsed_ranges.windows(2) {
        let (_s1, e1) = window[0];
        let (s2, _e2) = window[1];
        if s2 <= e1 {
            return Err(ReportError::InvalidCoverageMetadata(
                "scanned_ranges contains overlapping or unsorted intervals".to_string(),
            ));
        }
        if e1.checked_add(1) == Some(s2) {
            return Err(ReportError::InvalidCoverageMetadata(
                "scanned_ranges contains unmerged adjacent intervals".to_string(),
            ));
        }
        let gap_start = e1.checked_add(1).ok_or_else(|| {
            ReportError::InvalidCoverageMetadata("height overflow computing gap start".to_string())
        })?;
        let gap_end = s2.checked_sub(1).ok_or_else(|| {
            ReportError::InvalidCoverageMetadata("height underflow computing gap end".to_string())
        })?;
        expected_gaps.push((gap_start, gap_end));
    }

    if parsed_ranges[0].0 != metadata.start_height {
        return Err(ReportError::InvalidCoverageMetadata(format!(
            "scanned_ranges start height {} does not match metadata.start_height {}",
            parsed_ranges[0].0, metadata.start_height
        )));
    }
    let last_end = parsed_ranges[parsed_ranges.len() - 1].1;
    if last_end != metadata.end_height {
        return Err(ReportError::InvalidCoverageMetadata(format!(
            "scanned_ranges end height {last_end} does not match metadata.end_height {}",
            metadata.end_height
        )));
    }

    let expected_complete = expected_gaps.is_empty();
    let expected_gap_strs: Vec<String> = expected_gaps
        .iter()
        .map(|(s, e)| format!("{s}..={e}"))
        .collect();

    match &metadata.unscanned_gaps {
        Some(claimed_strs) => {
            let mut claimed_gaps = Vec::with_capacity(claimed_strs.len());
            for entry in claimed_strs {
                claimed_gaps.push(parse_height_range("unscanned_gaps", entry)?);
            }
            if claimed_gaps != expected_gaps {
                return Err(ReportError::InvalidCoverageMetadata(
                    "unscanned_gaps does not match gaps implied by scanned_ranges".to_string(),
                ));
            }
        }
        None => {
            if !policy.allow_pre_0_1_2_coverage_omissions {
                return Err(ReportError::InvalidCoverageMetadata(
                    "missing unscanned_gaps".to_string(),
                ));
            }
            legacy_exemptions.push("missing_unscanned_gaps".to_string());
        }
    }

    match metadata.coverage_complete {
        Some(claimed_complete) => {
            if claimed_complete != expected_complete {
                return Err(ReportError::InvalidCoverageMetadata(format!(
                    "coverage_complete={claimed_complete} contradicts scanned_ranges (expected {expected_complete})"
                )));
            }
        }
        None => {
            if !policy.allow_pre_0_1_2_coverage_omissions {
                return Err(ReportError::InvalidCoverageMetadata(
                    "missing coverage_complete".to_string(),
                ));
            }
            legacy_exemptions.push("missing_coverage_complete".to_string());
        }
    }

    let ranges_display = metadata.scanned_ranges.join(", ");
    let expected_range_str = if expected_complete {
        format!("{}..={}", metadata.start_height, metadata.end_height)
    } else {
        format!("{ranges_display} (GAPS: {})", expected_gap_strs.join(", "))
    };
    if metadata.scanned_height_range != expected_range_str {
        return Err(ReportError::InvalidCoverageMetadata(format!(
            "scanned_height_range '{}' does not match expected '{expected_range_str}'",
            metadata.scanned_height_range
        )));
    }

    Ok(ValidatedCoverage {
        effective_ranges: parsed_ranges,
        effective_ranges_display: ranges_display,
        expected_gap_strs,
    })
}

fn validate_pool_summary(
    pool_name: &str,
    claimed: &PoolSummary,
    expected: &PoolSummary,
) -> Result<(), ReportError> {
    if claimed.count != expected.count {
        return Err(ReportError::SummaryMismatch {
            detail: format!(
                "{pool_name}.count claimed {}, expected {}",
                claimed.count, expected.count
            ),
        });
    }
    if claimed.total_zat != expected.total_zat {
        return Err(ReportError::SummaryMismatch {
            detail: format!(
                "{pool_name}.total_zat claimed {}, expected {}",
                claimed.total_zat, expected.total_zat
            ),
        });
    }
    if claimed.total_zec != expected.total_zec {
        return Err(ReportError::SummaryMismatch {
            detail: format!(
                "{pool_name}.total_zec claimed '{}', expected '{}'",
                claimed.total_zec, expected.total_zec
            ),
        });
    }
    Ok(())
}

fn check_payment_classification_consistency(payment: &ReportPayment) -> Result<(), String> {
    let vs = payment
        .verification_status
        .ok_or_else(|| "missing required verification_status".to_string())?;
    let ra = payment
        .risk_assessment
        .ok_or_else(|| "missing required risk_assessment".to_string())?;

    let expected_risk = derive_risk_assessment(payment.classification);
    if ra != expected_risk {
        return Err(format!(
            "risk_assessment '{}' contradicts classification '{}' (expected '{}')",
            ra.as_str(),
            payment.classification.as_str(),
            expected_risk.as_str()
        ));
    }

    match payment.pool {
        DetectedPool::Sapling | DetectedPool::Orchard | DetectedPool::Ironwood => {
            if payment.sender_identified {
                return Err(format!(
                    "shielded pool '{}' cannot claim sender_identified=true",
                    pool_csv_name(payment.pool)
                ));
            }
            if payment.classification != PaymentClassification::Unverifiable {
                return Err(format!(
                    "shielded pool '{}' must have classification '{}' (got '{}')",
                    pool_csv_name(payment.pool),
                    PaymentClassification::Unverifiable.as_str(),
                    payment.classification.as_str()
                ));
            }
            if vs != VerificationStatus::ShieldedUnverifiable {
                return Err(format!(
                    "shielded pool '{}' must have verification_status '{}' (got '{}')",
                    pool_csv_name(payment.pool),
                    VerificationStatus::ShieldedUnverifiable.as_str(),
                    vs.as_str()
                ));
            }
        }
        DetectedPool::Transparent => match vs {
            VerificationStatus::ShieldedUnverifiable => {
                return Err(format!(
                    "transparent payment cannot have shielded verification_status '{}'",
                    vs.as_str()
                ));
            }
            VerificationStatus::TransparentInputsInspected => {
                if payment.classification == PaymentClassification::Unverifiable {
                    return Err(format!(
                        "transparent payment with verification_status '{}' cannot claim classification '{}'",
                        vs.as_str(),
                        payment.classification.as_str()
                    ));
                }
            }
            VerificationStatus::ShieldedFundedTransparent => {
                if payment.sender_identified {
                    return Err(format!(
                        "transparent payment with verification_status '{}' cannot claim sender_identified=true",
                        vs.as_str()
                    ));
                }
                if payment.classification != PaymentClassification::Unverifiable {
                    return Err(format!(
                        "transparent payment with verification_status '{}' must have classification '{}' (got '{}')",
                        vs.as_str(),
                        PaymentClassification::Unverifiable.as_str(),
                        payment.classification.as_str()
                    ));
                }
                if payment.limitations.trim().is_empty() {
                    return Err(
                        "unverifiable transparent payment must state a non-empty limitations cause"
                            .to_string(),
                    );
                }
            }
        },
    }

    Ok(())
}

fn validate_report_payments_and_summary(
    report: &SignedAuditReport,
    policy: SchemaToolPolicy,
    effective_ranges: &[(u64, u64)],
    effective_ranges_display: &str,
    effective_min_conf: Option<u64>,
    legacy_exemptions: &mut Vec<String>,
) -> Result<(), ReportError> {
    let mut seen: HashSet<(String, DetectedPool, u32)> =
        HashSet::with_capacity(report.payments.len());
    let mut used_missing_conf_exemption = false;
    let mut used_legacy_classification_exemption = false;

    for payment in &report.payments {
        if payment.network != report.metadata.network {
            return Err(ReportError::PaymentNetworkMismatch {
                txid: payment.txid.clone(),
                payment_network: payment.network.clone(),
                report_network: report.metadata.network.clone(),
            });
        }

        if !is_valid_txid_hex(&payment.txid) {
            return Err(ReportError::InvalidPaymentTxid {
                txid: payment.txid.clone(),
            });
        }

        if !payment.detected {
            return Err(ReportError::UndetectedPayment {
                txid: payment.txid.clone(),
            });
        }

        if payment.amount_zat == 0 || payment.amount_zat > MAX_ZCASH_SUPPLY_ZAT {
            return Err(ReportError::InvalidPaymentAmount {
                txid: payment.txid.clone(),
                amount_zat: payment.amount_zat,
            });
        }

        let dedup_key = (
            payment.txid.to_ascii_lowercase(),
            payment.pool,
            payment.output_index,
        );
        if !seen.insert(dedup_key) {
            return Err(ReportError::DuplicatePayment {
                txid: payment.txid.clone(),
                pool: pool_csv_name(payment.pool).to_string(),
                output_index: payment.output_index,
            });
        }

        let expected_zec = format_zat_as_zec(payment.amount_zat);
        if payment.amount_zec != expected_zec {
            return Err(ReportError::AmountFormatMismatch {
                txid: payment.txid.clone(),
                amount_zat: payment.amount_zat,
                claimed_zec: payment.amount_zec.clone(),
                expected_zec,
            });
        }

        if payment.block_height > report.metadata.end_height
            || !height_in_scanned_ranges(payment.block_height, effective_ranges)
        {
            return Err(ReportError::PaymentOutsideCoverage {
                txid: payment.txid.clone(),
                block_height: payment.block_height,
                scanned_ranges: effective_ranges_display.to_string(),
            });
        }

        let expected_conf = report
            .metadata
            .end_height
            .checked_sub(payment.block_height)
            .and_then(|d| d.checked_add(1))
            .ok_or(ReportError::AmountOverflow)?;
        match payment.confirmations {
            Some(claimed_conf) => {
                if claimed_conf != expected_conf {
                    return Err(ReportError::ConfirmationsMismatch {
                        txid: payment.txid.clone(),
                        block_height: payment.block_height,
                        end_height: report.metadata.end_height,
                        claimed: claimed_conf,
                        expected: expected_conf,
                    });
                }
            }
            None => {
                if !policy.allow_pre_0_2_0_omissions {
                    return Err(ReportError::MissingConfirmations {
                        txid: payment.txid.clone(),
                    });
                }
                used_missing_conf_exemption = true;
            }
        }

        if let Some(min_conf) = effective_min_conf
            && expected_conf < min_conf
        {
            return Err(ReportError::PaymentBelowMinConfirmations {
                txid: payment.txid.clone(),
                confirmations: expected_conf,
                min_confirmations_applied: min_conf,
            });
        }

        // Memo policy: pool-vs-status and memos_included consistency (never echo memo plaintext).
        if payment.pool == DetectedPool::Transparent {
            if payment.memo_status != MemoStatus::NotApplicable {
                return Err(ReportError::MemoPolicyViolation {
                    txid: payment.txid.clone(),
                    detail: format!(
                        "transparent payment must have memo_status 'not_applicable' (got '{}')",
                        payment.memo_status.as_str()
                    ),
                });
            }
            if payment.memo.is_some() {
                return Err(ReportError::MemoPolicyViolation {
                    txid: payment.txid.clone(),
                    detail: "transparent payment must not carry memo text".to_string(),
                });
            }
        } else if payment.memo_status == MemoStatus::NotApplicable {
            return Err(ReportError::MemoPolicyViolation {
                txid: payment.txid.clone(),
                detail: "shielded payment cannot have memo_status 'not_applicable'".to_string(),
            });
        }

        if !report.metadata.memos_included {
            if payment.memo.is_some() {
                return Err(ReportError::MemoPolicyViolation {
                    txid: payment.txid.clone(),
                    detail:
                        "report has memos_included=false (redacted), but payment carries memo text"
                            .to_string(),
                });
            }
        } else if payment.memo_status == MemoStatus::Text {
            if !payment.memo.as_deref().is_some_and(|s| !s.is_empty()) {
                return Err(ReportError::MemoPolicyViolation {
                    txid: payment.txid.clone(),
                    detail: "report has memos_included=true and memo_status='text', but memo text is missing or empty".to_string(),
                });
            }
        } else if payment.memo.is_some() {
            return Err(ReportError::MemoPolicyViolation {
                txid: payment.txid.clone(),
                detail: format!(
                    "payment with memo_status '{}' must not carry memo text",
                    payment.memo_status.as_str()
                ),
            });
        }
        if let Err(detail) = check_payment_classification_consistency(payment) {
            if !policy.allow_pre_0_2_0_omissions {
                return Err(ReportError::ClassificationConsistencyViolation {
                    txid: payment.txid.clone(),
                    detail,
                });
            }
            used_legacy_classification_exemption = true;
        }
    }

    if used_missing_conf_exemption {
        legacy_exemptions.push("missing_payment_confirmations".to_string());
    }
    if used_legacy_classification_exemption {
        legacy_exemptions.push("legacy_classification_consistency_exemption".to_string());
    }

    let expected_summary = summarize_report_payments(&report.payments)?;
    validate_pool_summary(
        "transparent",
        &report.summary.transparent,
        &expected_summary.transparent,
    )?;
    validate_pool_summary(
        "sapling",
        &report.summary.sapling,
        &expected_summary.sapling,
    )?;
    validate_pool_summary(
        "orchard",
        &report.summary.orchard,
        &expected_summary.orchard,
    )?;
    validate_pool_summary(
        "ironwood",
        &report.summary.ironwood,
        &expected_summary.ironwood,
    )?;
    validate_pool_summary("total", &report.summary.total, &expected_summary.total)?;

    Ok(())
}

fn validate_pool_coverage_entry(
    pool_name: &'static str,
    entry: &PoolCoverageEntry,
    report_ranges: &[(u64, u64)],
) -> Result<(), ReportError> {
    let mut parsed = Vec::with_capacity(entry.scanned_ranges.len());
    for range_str in &entry.scanned_ranges {
        let (s, e) = parse_height_range("pool_coverage.scanned_ranges", range_str)
            .map_err(|err| ReportError::InvalidPoolCoverage(format!("{pool_name}: {err}")))?;
        parsed.push((s, e));
    }
    for window in parsed.windows(2) {
        let (_s1, e1) = window[0];
        let (s2, _e2) = window[1];
        if s2 <= e1 {
            return Err(ReportError::InvalidPoolCoverage(format!(
                "{pool_name} scanned_ranges contains overlapping or unsorted intervals"
            )));
        }
        if e1.checked_add(1) == Some(s2) {
            return Err(ReportError::InvalidPoolCoverage(format!(
                "{pool_name} scanned_ranges contains unmerged adjacent intervals"
            )));
        }
    }
    match entry.status {
        PoolCoverageStatus::NotScanned | PoolCoverageStatus::NotRecorded => {
            if !parsed.is_empty() {
                let status_label = if entry.status == PoolCoverageStatus::NotScanned {
                    "not_scanned"
                } else {
                    "not_recorded"
                };
                return Err(ReportError::InvalidPoolCoverage(format!(
                    "{pool_name} has status '{status_label}' but non-empty scanned_ranges"
                )));
            }
        }
        PoolCoverageStatus::Scanned => {
            if parsed.is_empty() || parsed != report_ranges {
                return Err(ReportError::InvalidPoolCoverage(format!(
                    "{pool_name} has status 'scanned' but scanned_ranges does not equal overall report scanned_ranges"
                )));
            }
        }
        PoolCoverageStatus::Partial => {
            if parsed.is_empty() {
                return Err(ReportError::InvalidPoolCoverage(format!(
                    "{pool_name} has status 'partial' but scanned_ranges is empty"
                )));
            }
            for &(ps, pe) in &parsed {
                let contained = report_ranges.iter().any(|&(rs, re)| rs <= ps && pe <= re);
                if !contained {
                    return Err(ReportError::InvalidPoolCoverage(format!(
                        "{pool_name} partial range '{ps}..={pe}' is not contained within report scanned_ranges"
                    )));
                }
            }
            if parsed == report_ranges {
                return Err(ReportError::InvalidPoolCoverage(format!(
                    "{pool_name} has status 'partial' but covers the entire report scanned_ranges (use 'scanned')"
                )));
            }
        }
    }
    Ok(())
}

fn validate_pool_coverage(
    metadata: &ReportMetadata,
    report_ranges: &[(u64, u64)],
) -> Result<(), ReportError> {
    let Some(pc) = &metadata.pool_coverage else {
        return Ok(());
    };
    validate_pool_coverage_entry("transparent", &pc.transparent, report_ranges)?;
    validate_pool_coverage_entry("sapling", &pc.sapling, report_ranges)?;
    validate_pool_coverage_entry("orchard", &pc.orchard, report_ranges)?;
    validate_pool_coverage_entry("ironwood", &pc.ironwood, report_ranges)?;
    Ok(())
}

fn validate_missing_prev_hash_override(metadata: &ReportMetadata) -> Result<(), ReportError> {
    let Some(ov) = &metadata.missing_prev_hash_override else {
        return Ok(());
    };
    if ov.used {
        if ov.missing_prev_hash_blocks == 0 {
            return Err(ReportError::InvalidMissingPrevHashOverride(
                "missing_prev_hash_blocks must be > 0 when used=true".to_string(),
            ));
        }
        if ov.affected_scan_runs == 0
            || (ov.affected_scan_runs as u64) > ov.missing_prev_hash_blocks
            || ov.affected_scan_runs > metadata.total_scan_runs
        {
            return Err(ReportError::InvalidMissingPrevHashOverride(format!(
                "affected_scan_runs ({}) must be between 1 and min(missing_prev_hash_blocks={}, total_scan_runs={}) when used=true",
                ov.affected_scan_runs, ov.missing_prev_hash_blocks, metadata.total_scan_runs
            )));
        }
    } else if ov.affected_scan_runs != 0 || ov.missing_prev_hash_blocks != 0 {
        return Err(ReportError::InvalidMissingPrevHashOverride(
            "affected_scan_runs and missing_prev_hash_blocks must both be 0 when used=false"
                .to_string(),
        ));
    }
    if let Some(unrecorded) = ov.unrecorded_scan_runs {
        let combined = ov
            .affected_scan_runs
            .checked_add(unrecorded)
            .ok_or_else(|| {
                ReportError::InvalidMissingPrevHashOverride(
                    "affected_scan_runs + unrecorded_scan_runs overflow".to_string(),
                )
            })?;
        if combined > metadata.total_scan_runs {
            return Err(ReportError::InvalidMissingPrevHashOverride(format!(
                "affected_scan_runs ({}) + unrecorded_scan_runs ({unrecorded}) exceeds total_scan_runs ({})",
                ov.affected_scan_runs, metadata.total_scan_runs
            )));
        }
        if metadata.total_scan_runs > 0 && unrecorded >= metadata.total_scan_runs {
            return Err(ReportError::InvalidMissingPrevHashOverride(format!(
                "unrecorded_scan_runs ({unrecorded}) must be < total_scan_runs ({}) when missing_prev_hash_override is present",
                metadata.total_scan_runs
            )));
        }
    }
    Ok(())
}

fn validate_scan_integrity(
    metadata: &ReportMetadata,
    report_ranges: &[(u64, u64)],
) -> Result<(), ReportError> {
    let Some(si) = &metadata.scan_integrity else {
        return Ok(());
    };

    let q = &si.quarantine;
    let expected_incomplete = q.quarantined_txs > 0;
    if q.transparent_stream_incomplete != expected_incomplete {
        return Err(ReportError::InvalidScanIntegrity(format!(
            "quarantine.transparent_stream_incomplete ({}) must equal (quarantined_txs > 0) ({expected_incomplete})",
            q.transparent_stream_incomplete
        )));
    }
    if q.quarantined_txs == 0 {
        if q.affected_scan_runs != 0 {
            return Err(ReportError::InvalidScanIntegrity(
                "quarantine.affected_scan_runs must be 0 when quarantined_txs is 0".to_string(),
            ));
        }
        if !q.affected_height_ranges.is_empty() {
            return Err(ReportError::InvalidScanIntegrity(
                "quarantine.affected_height_ranges must be empty when quarantined_txs is 0"
                    .to_string(),
            ));
        }
    } else {
        if q.affected_scan_runs == 0
            || (q.affected_scan_runs as u64) > q.quarantined_txs
            || q.affected_scan_runs > metadata.total_scan_runs
        {
            return Err(ReportError::InvalidScanIntegrity(format!(
                "quarantine.affected_scan_runs ({}) must be between 1 and min(quarantined_txs={}, total_scan_runs={}) when quarantined_txs > 0",
                q.affected_scan_runs, q.quarantined_txs, metadata.total_scan_runs
            )));
        }
        if q.affected_height_ranges.is_empty() {
            return Err(ReportError::InvalidScanIntegrity(
                "quarantine.affected_height_ranges must be non-empty when quarantined_txs > 0"
                    .to_string(),
            ));
        }
        if q.affected_height_ranges.len() > q.affected_scan_runs {
            return Err(ReportError::InvalidScanIntegrity(format!(
                "quarantine.affected_height_ranges count ({}) cannot exceed quarantine.affected_scan_runs ({})",
                q.affected_height_ranges.len(),
                q.affected_scan_runs
            )));
        }
        let mut parsed = Vec::with_capacity(q.affected_height_ranges.len());
        for range_str in &q.affected_height_ranges {
            let (s, e) = parse_height_range(
                "scan_integrity.quarantine.affected_height_ranges",
                range_str,
            )
            .map_err(|err| ReportError::InvalidScanIntegrity(err.to_string()))?;
            parsed.push((s, e));
        }
        for window in parsed.windows(2) {
            let (_s1, e1) = window[0];
            let (s2, _e2) = window[1];
            if s2 <= e1 {
                return Err(ReportError::InvalidScanIntegrity(
                    "quarantine.affected_height_ranges contains overlapping or unsorted intervals"
                        .to_string(),
                ));
            }
            if e1.checked_add(1) == Some(s2) {
                return Err(ReportError::InvalidScanIntegrity(
                    "quarantine.affected_height_ranges contains unmerged adjacent intervals"
                        .to_string(),
                ));
            }
        }
        for &(qs, qe) in &parsed {
            let contained = report_ranges.iter().any(|&(rs, re)| rs <= qs && qe <= re);
            if !contained {
                return Err(ReportError::InvalidScanIntegrity(format!(
                    "quarantine.affected_height_ranges entry '{qs}..={qe}' is not contained within report scanned_ranges"
                )));
            }
        }
    }

    let ov = &si.sapling_activation_override;
    if !ov.used {
        if ov.affected_scan_runs != 0 {
            return Err(ReportError::InvalidScanIntegrity(
                "sapling_activation_override.affected_scan_runs must be 0 when used=false"
                    .to_string(),
            ));
        }
        if ov.expected_height.is_some() {
            return Err(ReportError::InvalidScanIntegrity(
                "sapling_activation_override.expected_height must be omitted when used=false"
                    .to_string(),
            ));
        }
        if !ov.reported_heights.is_empty() {
            return Err(ReportError::InvalidScanIntegrity(
                "sapling_activation_override.reported_heights must be empty when used=false"
                    .to_string(),
            ));
        }
    } else {
        if ov.affected_scan_runs == 0 || ov.affected_scan_runs > metadata.total_scan_runs {
            return Err(ReportError::InvalidScanIntegrity(format!(
                "sapling_activation_override.affected_scan_runs ({}) must be between 1 and total_scan_runs ({}) when used=true",
                ov.affected_scan_runs, metadata.total_scan_runs
            )));
        }
        let Some(exp_h) = ov.expected_height else {
            return Err(ReportError::InvalidScanIntegrity(
                "sapling_activation_override.expected_height must be present when used=true"
                    .to_string(),
            ));
        };
        if exp_h == 0 {
            return Err(ReportError::InvalidScanIntegrity(
                "sapling_activation_override.expected_height must be >= 1 when used=true"
                    .to_string(),
            ));
        }
        if ov.reported_heights.is_empty() {
            return Err(ReportError::InvalidScanIntegrity(
                "sapling_activation_override.reported_heights must be non-empty when used=true"
                    .to_string(),
            ));
        }
        if ov.reported_heights.len() > ov.affected_scan_runs {
            return Err(ReportError::InvalidScanIntegrity(format!(
                "sapling_activation_override.reported_heights count ({}) cannot exceed sapling_activation_override.affected_scan_runs ({})",
                ov.reported_heights.len(),
                ov.affected_scan_runs
            )));
        }
        for window in ov.reported_heights.windows(2) {
            if window[1] <= window[0] {
                return Err(ReportError::InvalidScanIntegrity(
                    "sapling_activation_override.reported_heights must be strictly ascending without duplicates".to_string(),
                ));
            }
        }
        for &rep_h in &ov.reported_heights {
            if rep_h == exp_h {
                return Err(ReportError::InvalidScanIntegrity(format!(
                    "sapling_activation_override.reported_heights cannot equal expected_height ({exp_h}) when used=true"
                )));
            }
        }
    }

    if let Some(unrec) = si.unrecorded_scan_runs {
        let max_affected = q.affected_scan_runs.max(ov.affected_scan_runs);
        let combined = max_affected.checked_add(unrec).ok_or_else(|| {
            ReportError::InvalidScanIntegrity(
                "max affected_scan_runs + unrecorded_scan_runs overflow".to_string(),
            )
        })?;
        if combined > metadata.total_scan_runs {
            return Err(ReportError::InvalidScanIntegrity(format!(
                "max(quarantine.affected_scan_runs={}, sapling_activation_override.affected_scan_runs={}) + unrecorded_scan_runs ({unrec}) exceeds total_scan_runs ({})",
                q.affected_scan_runs, ov.affected_scan_runs, metadata.total_scan_runs
            )));
        }
        if metadata.total_scan_runs > 0 && unrec >= metadata.total_scan_runs {
            return Err(ReportError::InvalidScanIntegrity(format!(
                "unrecorded_scan_runs ({unrec}) must be < total_scan_runs ({}) when scan_integrity is present",
                metadata.total_scan_runs
            )));
        }
    }

    Ok(())
}

fn collect_scan_integrity_warnings(metadata: &ReportMetadata) -> Vec<String> {
    if metadata.report_schema_version != REPORT_SCHEMA_VERSION_1_2_0 {
        return Vec::new();
    }
    let Some(si) = &metadata.scan_integrity else {
        return vec![
            "warning: schema 1.2.0 report omits metadata.scan_integrity (scan integrity not recorded; absence does not mean no quarantine or Sapling override occurred)."
                .to_string(),
        ];
    };
    let mut warnings = Vec::new();
    let q = &si.quarantine;
    if q.quarantined_txs > 0 {
        warnings.push(format!(
            "warning: transparent stream incomplete; {} malformed non-paying transparent transaction(s) quarantined across {} scan run(s) covering {}.",
            q.quarantined_txs,
            q.affected_scan_runs,
            q.affected_height_ranges.join(", ")
        ));
    }
    let ov = &si.sapling_activation_override;
    if ov.used {
        let exp = ov.expected_height.unwrap_or(0);
        let reported: Vec<String> = ov.reported_heights.iter().map(u64::to_string).collect();
        warnings.push(format!(
            "warning: --allow-sapling-activation-mismatch override was used across {} scan run(s) (expected height {}, reported height(s): {}).",
            ov.affected_scan_runs,
            exp,
            reported.join(", ")
        ));
    }
    if let Some(unrec) = si.unrecorded_scan_runs
        && unrec > 0
    {
        warnings.push(format!(
            "warning: {unrec} contributing scan run(s) lacked recorded scan integrity metadata (unrecorded does not mean clean)."
        ));
    }
    warnings
}

fn validate_bundle_manifest(
    report: &SignedAuditReport,
    verifying_key: &VerifyingKey,
    actual_fp: &str,
) -> Result<(), ReportError> {
    let manifest = report
        .bundle_manifest
        .as_ref()
        .ok_or(ReportError::MissingBundleManifest)?;
    if manifest.signature.algorithm != SIGNATURE_ALGORITHM {
        return Err(ReportError::UnsupportedAlgorithm(
            manifest.signature.algorithm.clone(),
        ));
    }
    if !manifest
        .signature
        .public_key_hex
        .eq_ignore_ascii_case(&report.signature.public_key_hex)
    {
        return Err(ReportError::BundleManifestMismatch(
            "manifest public_key_hex does not match report public_key_hex".to_string(),
        ));
    }
    let manifest_bytes =
        serde_json::to_vec(&manifest.payload).map_err(|_| ReportError::SerializeFailed)?;
    let computed_manifest_hash = sha256_hex(&manifest_bytes);
    if computed_manifest_hash != manifest.signature.payload_sha256 {
        return Err(ReportError::BundleManifestHashMismatch);
    }
    let sig_vec = hex::decode(&manifest.signature.signature_hex)
        .map_err(|_| ReportError::InvalidSignatureEncoding)?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| ReportError::InvalidSignatureEncoding)?;
    let manifest_sig = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(&manifest_bytes, &manifest_sig)
        .map_err(|_| ReportError::BundleManifestSignatureFailed)?;

    let p = &manifest.payload;
    if p.bundle_schema_version != report.metadata.report_schema_version {
        return Err(ReportError::BundleManifestMismatch(format!(
            "bundle_schema_version '{}' does not match report_schema_version '{}'",
            p.bundle_schema_version, report.metadata.report_schema_version
        )));
    }
    if p.report_id.is_empty() || report.metadata.report_id.as_deref() != Some(p.report_id.as_str())
    {
        return Err(ReportError::BundleManifestMismatch(
            "report_id does not match metadata.report_id".to_string(),
        ));
    }
    if p.signing_key_fingerprint != actual_fp {
        return Err(ReportError::BundleManifestMismatch(
            "signing_key_fingerprint does not match report signing key".to_string(),
        ));
    }
    if p.report_payload_sha256 != report.signature.payload_sha256 {
        return Err(ReportError::BundleManifestMismatch(
            "report_payload_sha256 does not match signature.payload_sha256".to_string(),
        ));
    }
    if p.report_signature_hex != report.signature.signature_hex {
        return Err(ReportError::BundleManifestMismatch(
            "report_signature_hex does not match signature.signature_hex".to_string(),
        ));
    }
    if p.csv_sha256 != report.csv_sha256 || !is_valid_lowercase_sha256_hex(&p.csv_sha256) {
        return Err(ReportError::BundleManifestMismatch(
            "csv_sha256 does not match valid report csv_sha256".to_string(),
        ));
    }
    if p.csv_bytes == 0 || p.csv_bytes > MAX_REPORT_CSV_BYTES {
        return Err(ReportError::BundleManifestMismatch(format!(
            "csv_bytes ({}) must be between 1 and {MAX_REPORT_CSV_BYTES}",
            p.csv_bytes
        )));
    }
    if !is_valid_lowercase_sha256_hex(&p.pdf_sha256) {
        return Err(ReportError::BundleManifestMismatch(
            "pdf_sha256 must be 64 lowercase hexadecimal characters".to_string(),
        ));
    }
    if p.pdf_bytes == 0 || p.pdf_bytes > MAX_REPORT_PDF_BYTES {
        return Err(ReportError::BundleManifestMismatch(format!(
            "pdf_bytes ({}) must be between 1 and {MAX_REPORT_PDF_BYTES}",
            p.pdf_bytes
        )));
    }
    Ok(())
}

fn verify_report_json_inner(
    json_text: &str,
    allow_empty_csv_sha256: bool,
) -> Result<(SignedAuditReport, String, SchemaToolPolicy, Vec<String>), ReportError> {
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

    let actual_fp = signing_key_fingerprint(&verifying_key);
    if let Some(ref claimed_fp) = report.metadata.signing_key_fingerprint
        && claimed_fp != &actual_fp
    {
        return Err(ReportError::KeyFingerprintMismatch {
            expected: actual_fp,
            claimed: claimed_fp.clone(),
        });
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

    if !SUPPORTED_REPORT_SCHEMA_VERSIONS.contains(&report.metadata.report_schema_version.as_str()) {
        return Err(ReportError::UnsupportedSchemaVersion(
            report.metadata.report_schema_version,
        ));
    }

    if report.metadata.report_schema_version == REPORT_SCHEMA_VERSION_1_0_0 {
        if report.bundle_manifest.is_some() {
            return Err(ReportError::UnsupportedFieldForSchemaVersion {
                field: "bundle_manifest",
                schema_version: report.metadata.report_schema_version,
            });
        }
        if report.metadata.pool_coverage.is_some() {
            return Err(ReportError::UnsupportedFieldForSchemaVersion {
                field: "metadata.pool_coverage",
                schema_version: report.metadata.report_schema_version,
            });
        }
        if report.metadata.missing_prev_hash_override.is_some() {
            return Err(ReportError::UnsupportedFieldForSchemaVersion {
                field: "metadata.missing_prev_hash_override",
                schema_version: report.metadata.report_schema_version,
            });
        }
        if report.metadata.scan_integrity.is_some() {
            return Err(ReportError::UnsupportedFieldForSchemaVersion {
                field: "metadata.scan_integrity",
                schema_version: report.metadata.report_schema_version,
            });
        }
    } else if report.metadata.report_schema_version == REPORT_SCHEMA_VERSION_1_1_0
        && report.metadata.scan_integrity.is_some()
    {
        return Err(ReportError::UnsupportedFieldForSchemaVersion {
            field: "metadata.scan_integrity",
            schema_version: report.metadata.report_schema_version,
        });
    }

    let policy = resolve_tool_policy(&report.metadata)?;
    let mut legacy_exemptions: Vec<String> = Vec::new();

    if !SUPPORTED_REPORT_NETWORKS.contains(&report.metadata.network.as_str()) {
        return Err(ReportError::UnsupportedNetwork(report.metadata.network));
    }

    if report.metadata.end_block_hash.is_empty() {
        if !policy.allow_pre_0_2_0_omissions {
            return Err(ReportError::InvalidEndBlockHash {
                end_height: report.metadata.end_height,
            });
        }
        legacy_exemptions.push("empty_end_block_hash".to_string());
    } else if !is_valid_block_hash_hex(&report.metadata.end_block_hash) {
        return Err(ReportError::InvalidEndBlockHash {
            end_height: report.metadata.end_height,
        });
    }

    if report.metadata.signing_key_fingerprint.is_none() {
        if !policy.allow_pre_0_2_0_omissions {
            return Err(ReportError::MissingSigningKeyFingerprint);
        }
        legacy_exemptions.push("missing_signing_key_fingerprint".to_string());
    }
    if report.metadata.report_id.is_none() {
        if !policy.allow_pre_0_2_0_omissions {
            return Err(ReportError::MissingReportId);
        }
        legacy_exemptions.push("missing_report_id".to_string());
    }

    let effective_min_conf = match report.metadata.min_confirmations_applied {
        Some(0) => return Err(ReportError::InvalidMinConfirmationsApplied(0)),
        Some(n) => Some(n),
        None => {
            if !policy.allow_pre_0_2_0_omissions {
                return Err(ReportError::MissingMinConfirmationsApplied);
            }
            legacy_exemptions.push("missing_min_confirmations_applied".to_string());
            None
        }
    };

    if report.csv_sha256.is_empty() {
        if !allow_empty_csv_sha256 {
            return Err(ReportError::EmptyCsvSha256);
        }
    } else if !is_valid_lowercase_sha256_hex(&report.csv_sha256) {
        return Err(ReportError::InvalidCsvSha256);
    }

    let coverage = validate_report_coverage(&report.metadata, policy, &mut legacy_exemptions)?;
    if matches!(
        report.metadata.report_schema_version.as_str(),
        REPORT_SCHEMA_VERSION_1_1_0 | REPORT_SCHEMA_VERSION_1_2_0
    ) {
        validate_pool_coverage(&report.metadata, &coverage.effective_ranges)?;
        validate_missing_prev_hash_override(&report.metadata)?;
        if report.metadata.report_schema_version == REPORT_SCHEMA_VERSION_1_2_0 {
            validate_scan_integrity(&report.metadata, &coverage.effective_ranges)?;
        }
        validate_bundle_manifest(&report, &verifying_key, &actual_fp)?;
    }

    validate_report_methodology(
        &report,
        &coverage.expected_gap_strs,
        policy,
        &mut legacy_exemptions,
    )?;
    validate_report_payments_and_summary(
        &report,
        policy,
        &coverage.effective_ranges,
        &coverage.effective_ranges_display,
        effective_min_conf,
        &mut legacy_exemptions,
    )?;

    Ok((report, actual_fp, policy, legacy_exemptions))
}

/// Verifies a signed JSON audit report string cryptographically and semantically.
/// Rejects empty `csv_sha256`; use `verify_report_file` with `VerifyOptions { json_only: true, .. }`
/// when explicitly verifying JSON standalone without a companion CSV.
#[cfg(test)]
pub fn verify_report_json(json_text: &str) -> Result<SignedAuditReport, ReportError> {
    verify_report_json_inner(json_text, false).map(|(report, _, _, _)| report)
}

/// Opens a regular file for reading without blocking on FIFOs/devices (`O_NONBLOCK | O_CLOEXEC`
/// is set on Linux and macOS; other Unix targets rely on the pre-open `is_file()` check and
/// post-open `fstat`, so the swap-to-FIFO-after-check no-hang guarantee is Linux/macOS only).
pub(crate) fn open_regular_file_read_nonblocking_with_hook<F, E>(
    path: &Path,
    map_io_err: E,
    before_open: F,
) -> Result<(File, fs::Metadata), ReportError>
where
    F: FnOnce(),
    E: Fn(std::io::Error) -> ReportError,
{
    if let Ok(meta) = fs::metadata(path)
        && !meta.is_file()
    {
        return Err(ReportError::NotRegularFile(path.display().to_string()));
    }
    before_open();
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o4000 | 0o2000000); // O_NONBLOCK | O_CLOEXEC
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0004 | 0x1000000); // O_NONBLOCK | O_CLOEXEC
    }
    let file = opts.open(path).map_err(&map_io_err)?;
    let meta = file.metadata().map_err(&map_io_err)?;
    if !meta.is_file() {
        return Err(ReportError::NotRegularFile(path.display().to_string()));
    }
    Ok((file, meta))
}

fn open_regular_file_read_nonblocking<E>(
    path: &Path,
    map_io_err: E,
) -> Result<(File, fs::Metadata), ReportError>
where
    E: Fn(std::io::Error) -> ReportError,
{
    open_regular_file_read_nonblocking_with_hook(path, map_io_err, || {})
}

/// Reads an audit report JSON file with non-blocking regular-file validation and a strict byte limit.
pub(crate) fn read_report_json_bounded(path: &Path, max_bytes: u64) -> Result<String, ReportError> {
    let (file, _) =
        open_regular_file_read_nonblocking(path, |e| ReportError::ReadReportFailed(e.to_string()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ReportError::ReadReportFailed(e.to_string()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(ReportError::ReportFileTooLarge { max_bytes });
    }
    String::from_utf8(buf).map_err(|e| ReportError::ReadReportFailed(e.to_string()))
}

/// Reads an `--expected-pubkey` file with non-blocking regular-file validation and a strict byte limit.
pub(crate) fn read_expected_pubkey_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<String, ReportError> {
    let (file, _) =
        open_regular_file_read_nonblocking(path, |_| ReportError::InvalidExpectedPublicKey)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    if (buf.len() as u64) > max_bytes {
        return Err(ReportError::KeyFileTooLarge { max_bytes });
    }
    String::from_utf8(buf).map_err(|_| ReportError::InvalidExpectedPublicKey)
}

fn hash_open_file_sha256_streaming(file: &mut File, max_bytes: u64) -> Result<String, ReportError> {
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
        total_bytes = total_bytes
            .checked_add(n as u64)
            .ok_or(ReportError::CsvFileTooLarge { max_bytes })?;
        if total_bytes > max_bytes {
            return Err(ReportError::CsvFileTooLarge { max_bytes });
        }
        hasher.update(&buf[..n]);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Streams a file in fixed-size chunks to compute lowercase hex SHA-256 with O(1) memory,
/// rejecting non-regular files and streams exceeding `max_bytes`.
#[cfg(test)]
pub(crate) fn hash_file_sha256_streaming(
    path: &Path,
    max_bytes: u64,
) -> Result<String, ReportError> {
    let (mut file, _) =
        open_regular_file_read_nonblocking(path, |e| ReportError::ReadCsvFailed(e.to_string()))?;
    hash_open_file_sha256_streaming(&mut file, max_bytes)
}

const LEGACY_CSV_COLUMNS: &[&str] = &[
    "network",
    "block_height",
    "txid",
    "pool",
    "output_index",
    "amount_zat",
    "amount_zec",
    "detected",
    "sender_identified",
    "classification",
    "limitations",
    "memo_status",
];

const MODERN_EXTRA_CSV_COLUMNS: &[&str] =
    &["confirmations", "verification_status", "risk_assessment"];

fn open_file_matches_bytes(
    file: &mut File,
    expected: &[u8],
    max_bytes: u64,
) -> Result<bool, ReportError> {
    let mut buf = vec![0u8; CSV_HASH_CHUNK_BYTES];
    let mut offset = 0usize;
    let mut total_bytes: u64 = 0;

    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ReportError::ReadCsvFailed(e.to_string()))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes
            .checked_add(n as u64)
            .ok_or(ReportError::CsvFileTooLarge { max_bytes })?;
        if total_bytes > max_bytes {
            return Err(ReportError::CsvFileTooLarge { max_bytes });
        }
        let next_offset = offset.checked_add(n).ok_or(ReportError::AmountOverflow)?;
        if next_offset > expected.len() || expected[offset..next_offset] != buf[..n] {
            return Ok(false);
        }
        offset = next_offset;
    }

    Ok(offset == expected.len())
}

fn validate_csv_header_and_rows(
    file: &mut File,
    memos_included: bool,
    expected_row_count: usize,
    is_legacy: bool,
    max_bytes: u64,
) -> Result<(), ReportError> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(false)
        .from_reader(file.take(max_bytes));
    let headers = reader
        .headers()
        .map_err(|_| ReportError::CsvMemoPolicyViolation("malformed CSV header".to_string()))?;

    let mut seen_headers: HashSet<String> = HashSet::with_capacity(headers.len());
    let mut memo_col_idx: Option<usize> = None;
    let mut memo_status_col_idx: Option<usize> = None;

    for (idx, raw_header) in headers.iter().enumerate() {
        let normalized = raw_header.trim().to_ascii_lowercase();
        if (normalized == "memo" || normalized == "memo_text") && !memos_included {
            return Err(ReportError::CsvMemoPolicyViolation(
                "report has memos_included=false (redacted), but CSV contains a memo column"
                    .to_string(),
            ));
        }
        if !seen_headers.insert(normalized.clone()) {
            return Err(ReportError::CsvMemoPolicyViolation(
                "CSV contains duplicate column header".to_string(),
            ));
        }
        let allowed = LEGACY_CSV_COLUMNS.contains(&normalized.as_str())
            || (!is_legacy && MODERN_EXTRA_CSV_COLUMNS.contains(&normalized.as_str()))
            || (memos_included && normalized == "memo");
        if !allowed {
            return Err(ReportError::CsvMemoPolicyViolation(format!(
                "CSV contains unrecognized column header at index {idx}"
            )));
        }
        if normalized == "memo" {
            memo_col_idx = Some(idx);
        } else if normalized == "memo_status" {
            memo_status_col_idx = Some(idx);
        }
    }

    if is_legacy {
        for &required in LEGACY_CSV_COLUMNS {
            if !seen_headers.contains(required) {
                return Err(ReportError::CsvMemoPolicyViolation(format!(
                    "legacy CSV is missing required column '{required}'"
                )));
            }
        }
    }

    let status_idx = memo_status_col_idx.ok_or_else(|| {
        ReportError::CsvMemoPolicyViolation(
            "CSV is missing required memo_status column".to_string(),
        )
    })?;
    if memos_included && memo_col_idx.is_none() {
        return Err(ReportError::CsvMemoPolicyViolation(
            "report has memos_included=true, but CSV is missing a memo column".to_string(),
        ));
    }

    let mut record = csv::StringRecord::new();
    let mut row_count = 0usize;
    loop {
        let has_row = reader
            .read_record(&mut record)
            .map_err(|_| ReportError::CsvMemoPolicyViolation("malformed CSV row".to_string()))?;
        if !has_row {
            break;
        }
        row_count = row_count
            .checked_add(1)
            .ok_or(ReportError::AmountOverflow)?;
        let status = record.get(status_idx).unwrap_or("").trim();
        let parsed_status = MemoStatus::from_str_label(status).ok_or_else(|| {
            ReportError::CsvMemoPolicyViolation(format!(
                "CSV row {row_count} has unknown memo_status"
            ))
        })?;
        if let Some(m_idx) = memo_col_idx {
            let memo_cell = record.get(m_idx).unwrap_or("");
            if parsed_status == MemoStatus::Text {
                if memo_cell.is_empty() {
                    return Err(ReportError::CsvMemoPolicyViolation(format!(
                        "CSV row {row_count} has memo_status 'text' with empty memo cell"
                    )));
                }
            } else if !memo_cell.is_empty() {
                return Err(ReportError::CsvMemoPolicyViolation(format!(
                    "CSV row {row_count} has non-text memo_status with non-empty memo cell"
                )));
            }
        }
    }

    if row_count != expected_row_count {
        return Err(ReportError::CsvMemoPolicyViolation(format!(
            "CSV row count ({row_count}) does not match JSON payments count ({expected_row_count})"
        )));
    }

    Ok(())
}

fn verify_csv_file_integrity_and_semantics(
    path: &Path,
    report: &SignedAuditReport,
    policy: SchemaToolPolicy,
    max_bytes: u64,
) -> Result<(), ReportError> {
    let (mut file, meta) =
        open_regular_file_read_nonblocking(path, |e| ReportError::ReadCsvFailed(e.to_string()))?;

    let computed_csv_hash = hash_open_file_sha256_streaming(&mut file, max_bytes)?;
    if computed_csv_hash != report.csv_sha256 {
        return Err(ReportError::CsvHashMismatch);
    }
    if let Some(manifest) = &report.bundle_manifest
        && meta.len() != manifest.payload.csv_bytes
    {
        return Err(ReportError::BundleManifestMismatch(format!(
            "CSV byte length ({}) does not match bundle_manifest.payload.csv_bytes ({})",
            meta.len(),
            manifest.payload.csv_bytes
        )));
    }

    if !policy.allow_pre_0_2_0_omissions {
        let expected_csv =
            render_audit_report_csv(&report.payments, report.metadata.memos_included)?;
        let expected_csv_sha256 = sha256_hex(&expected_csv);
        file.seek(SeekFrom::Start(0))
            .map_err(|e| ReportError::ReadCsvFailed(e.to_string()))?;
        if computed_csv_hash == expected_csv_sha256
            && open_file_matches_bytes(&mut file, &expected_csv, max_bytes)?
        {
            return Ok(());
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|e| ReportError::ReadCsvFailed(e.to_string()))?;
        validate_csv_header_and_rows(
            &mut file,
            report.metadata.memos_included,
            report.payments.len(),
            false,
            max_bytes,
        )?;
        return Err(ReportError::CsvContentMismatch(
            "CSV rows or cells do not match verified JSON payments and metadata".to_string(),
        ));
    }

    file.seek(SeekFrom::Start(0))
        .map_err(|e| ReportError::ReadCsvFailed(e.to_string()))?;
    validate_csv_header_and_rows(
        &mut file,
        report.metadata.memos_included,
        report.payments.len(),
        true,
        max_bytes,
    )
}

fn resolve_expected_pubkey(spec: &str) -> Result<String, ReportError> {
    let looks_like_path = spec.contains('/')
        || spec.contains('\\')
        || spec.ends_with(".pub")
        || spec.ends_with(".hex")
        || spec.starts_with('.');
    let raw = match fs::metadata(spec) {
        Ok(m) if m.is_file() => {
            read_expected_pubkey_file_bounded(Path::new(spec), MAX_KEY_FILE_BYTES)?
        }
        Ok(_) => return Err(ReportError::NotRegularFile(spec.to_string())),
        Err(err)
            if looks_like_path
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
        {
            return Err(ReportError::KeyIoFailed);
        }
        Err(_) => spec.to_string(),
    };
    let trimmed = raw.trim();
    let pk_vec = hex::decode(trimmed).map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    let pk_bytes: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    VerifyingKey::from_bytes(&pk_bytes).map_err(|_| ReportError::InvalidExpectedPublicKey)?;
    Ok(hex::encode(pk_bytes))
}

fn verify_pdf_file_integrity(
    path: &Path,
    manifest: &SignedBundleManifest,
    max_bytes: u64,
) -> Result<(), ReportError> {
    let (mut file, _) =
        open_regular_file_read_nonblocking(path, |e| ReportError::ReadPdfFailed(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CSV_HASH_CHUNK_BYTES];
    let mut total_bytes: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ReportError::ReadPdfFailed(e.to_string()))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes
            .checked_add(n as u64)
            .ok_or(ReportError::PdfFileTooLarge { max_bytes })?;
        if total_bytes > max_bytes {
            return Err(ReportError::PdfFileTooLarge { max_bytes });
        }
        hasher.update(&buf[..n]);
    }
    let computed_hash = hex::encode(hasher.finalize());
    if total_bytes != manifest.payload.pdf_bytes || computed_hash != manifest.payload.pdf_sha256 {
        return Err(ReportError::PdfHashMismatch);
    }
    Ok(())
}

/// Reads and verifies a signed JSON audit report from disk (cryptographically and semantically).
/// - If `options.expected_pubkey` is supplied (as hex or file path), pins `public_key_hex`,
///   rejects mismatches with `ReportError::PublicKeyMismatch`, and returns
///   `VerifyVerdict::ValidPinned`. Otherwise returns `VerifyVerdict::ValidUnpinned` with the
///   embedded key's fingerprint so callers can surface `VerificationResult::unpinned_warning()`
///   only after all cryptographic and semantic checks succeed.
/// - Rejects empty `csv_sha256` unless `options.json_only` is explicitly `true` (and no
///   `--csv` override is supplied).
/// - Whenever CSV verification runs, verifies SHA-256 integrity, exact semantic match (for modern
///   reports), and strict header/memo policy (for legacy reports) against the same open handle.
/// - Whenever `options.pdf_override` is supplied, OR when sibling `audit_report.pdf` is present
///   for a schema 1.1.0 report with `bundle_manifest` (and `!options.json_only`), verifies the
///   PDF byte length and SHA-256 digest against the signed `bundle_manifest`.
pub fn verify_report_file(
    report_path: &Path,
    options: VerifyOptions<'_>,
) -> Result<VerificationResult, ReportError> {
    let json_text = read_report_json_bounded(report_path, MAX_REPORT_JSON_BYTES)?;
    let (report, actual_fingerprint, policy, mut legacy_exemptions) =
        verify_report_json_inner(&json_text, true)?;

    let pinned_key = match options.expected_pubkey {
        Some(spec) => {
            let expected_hex = resolve_expected_pubkey(spec)?;
            let actual_hex = report.signature.public_key_hex.to_ascii_lowercase();
            if expected_hex != actual_hex {
                return Err(ReportError::PublicKeyMismatch {
                    expected: expected_hex,
                    actual: report.signature.public_key_hex,
                });
            }
            true
        }
        None => false,
    };
    let scan_integrity_warnings = collect_scan_integrity_warnings(&report.metadata);
    let has_scan_warnings = !scan_integrity_warnings.is_empty();
    let verdict = match (pinned_key, has_scan_warnings) {
        (true, false) => VerifyVerdict::ValidPinned,
        (true, true) => VerifyVerdict::ValidPinnedWithScanWarnings,
        (false, false) => VerifyVerdict::ValidUnpinned,
        (false, true) => VerifyVerdict::ValidUnpinnedWithScanWarnings,
    };

    let csv_to_verify: Option<PathBuf> = if let Some(path) = options.csv_override {
        if report.csv_sha256.is_empty() {
            return Err(ReportError::EmptyCsvSha256);
        }
        Some(path.to_path_buf())
    } else if options.json_only {
        None
    } else {
        if report.csv_sha256.is_empty() {
            return Err(ReportError::EmptyCsvSha256);
        }
        let sibling = report_path.with_file_name("audit_report.csv");
        match fs::symlink_metadata(&sibling) {
            Ok(_) => Some(sibling),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ReportError::CsvFileMissing(sibling.display().to_string()));
            }
            Err(err) => return Err(ReportError::ReadCsvFailed(err.to_string())),
        }
    };

    let verified_csv = csv_to_verify.is_some();
    if let Some(csv_path) = csv_to_verify {
        verify_csv_file_integrity_and_semantics(&csv_path, &report, policy, MAX_REPORT_CSV_BYTES)?;
        if policy.allow_pre_0_2_0_omissions && verified_csv {
            legacy_exemptions.push("legacy_csv_column_layout".to_string());
        }
    } else if let Some(manifest) = &report.bundle_manifest
        && !policy.allow_pre_0_2_0_omissions
    {
        let expected_csv =
            render_audit_report_csv(&report.payments, report.metadata.memos_included)?;
        if (expected_csv.len() as u64) != manifest.payload.csv_bytes {
            return Err(ReportError::BundleManifestMismatch(format!(
                "regenerated CSV byte length ({}) does not match bundle_manifest.payload.csv_bytes ({})",
                expected_csv.len(),
                manifest.payload.csv_bytes
            )));
        }
    }

    let sibling_pdf = report_path.with_file_name("audit_report.pdf");
    let mut pdf_verified = false;
    let mut pdf_warnings = Vec::new();
    if let Some(pdf_path) = options.pdf_override {
        let manifest = report
            .bundle_manifest
            .as_ref()
            .ok_or(ReportError::MissingBundleManifest)?;
        verify_pdf_file_integrity(pdf_path, manifest, MAX_REPORT_PDF_BYTES)?;
        pdf_verified = true;
    } else if let Some(manifest) = report.bundle_manifest.as_ref() {
        if options.json_only {
            match fs::symlink_metadata(&sibling_pdf) {
                Ok(_) => pdf_warnings.push(format!(
                    "warning: --json-only skipped verification of sibling '{}' which IS present on disk; it was NOT checked against bundle_manifest and may be stale or tampered",
                    sibling_pdf.display()
                )),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => pdf_warnings.push(format!(
                    "warning: schema {} report verified WITHOUT audit_report.pdf (--json-only); PDF integrity against bundle_manifest was NOT verified",
                    report.metadata.report_schema_version
                )),
                Err(err) => return Err(ReportError::ReadPdfFailed(err.to_string())),
            }
        } else {
            match fs::symlink_metadata(&sibling_pdf) {
                Ok(_) => {
                    verify_pdf_file_integrity(&sibling_pdf, manifest, MAX_REPORT_PDF_BYTES)?;
                    pdf_verified = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => pdf_warnings.push(format!(
                    "warning: schema {} report verified WITHOUT sibling '{}' (file not found); PDF integrity against bundle_manifest was NOT verified",
                    report.metadata.report_schema_version,
                    sibling_pdf.display()
                )),
                Err(err) => return Err(ReportError::ReadPdfFailed(err.to_string())),
            }
        }
    } else {
        match fs::symlink_metadata(&sibling_pdf) {
            Ok(_) => pdf_warnings.push(format!(
                "warning: sibling '{}' is present on disk, but schema 1.0.0 does not contain a bundle_manifest and does NOT cryptographically cover audit_report.pdf",
                sibling_pdf.display()
            )),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(ReportError::ReadPdfFailed(err.to_string())),
        }
    }

    Ok(VerificationResult {
        verdict,
        signing_key_fingerprint: actual_fingerprint,
        legacy_exemptions,
        scan_integrity_warnings,
        pdf_verified,
        pdf_warnings,
        report,
    })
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
    if let Some(ov) = &report.metadata.missing_prev_hash_override {
        let unrec = ov.unrecorded_scan_runs.unwrap_or(0);
        if ov.used {
            let warning = if unrec > 0 {
                format!(
                    "WARNING - --allow-missing-prev-hash override accepted {} block(s) omitting prev_hash across {} recorded scan run(s) ({} contributing run(s) unrecorded); chain-continuity proof weakened",
                    ov.missing_prev_hash_blocks, ov.affected_scan_runs, unrec
                )
            } else {
                format!(
                    "WARNING - --allow-missing-prev-hash override accepted {} block(s) omitting prev_hash across {} recorded scan run(s); chain-continuity proof weakened",
                    ov.missing_prev_hash_blocks, ov.affected_scan_runs
                )
            };
            for (idx, line) in wrap_words(&warning, 66).iter().enumerate() {
                layout.ensure_space(15.0);
                if idx == 0 {
                    layout.draw_text_at(
                        MARGIN_X,
                        layout.y,
                        PdfFont::Bold,
                        9.5,
                        "Chain Continuity:",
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
        } else if unrec > 0 {
            let warning = format!(
                "Strict prev_hash continuity enforced across recorded runs, but {unrec} contributing scan run(s) lacked recorded override metadata"
            );
            for (idx, line) in wrap_words(&warning, 66).iter().enumerate() {
                layout.ensure_space(15.0);
                if idx == 0 {
                    layout.draw_text_at(
                        MARGIN_X,
                        layout.y,
                        PdfFont::Bold,
                        9.5,
                        "Chain Continuity:",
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
        } else {
            layout.add_labeled_value(
                "Chain Continuity:",
                "Strict prev_hash continuity enforced across all recorded runs",
                false,
            );
        }
    } else if report.metadata.report_schema_version != REPORT_SCHEMA_VERSION_1_0_0 {
        layout.add_labeled_value(
            "Chain Continuity:",
            "Override usage not recorded (absence does not mean unused)",
            false,
        );
    }
    if let Some(si) = &report.metadata.scan_integrity {
        let q = &si.quarantine;
        let ov = &si.sapling_activation_override;
        let unrec = si.unrecorded_scan_runs.unwrap_or(0);
        let mut parts = Vec::new();
        if q.quarantined_txs > 0 {
            parts.push(format!(
                "WARNING - {} quarantined transparent tx(s) across {} run(s) ({})",
                q.quarantined_txs,
                q.affected_scan_runs,
                q.affected_height_ranges.join(", ")
            ));
        }
        if ov.used {
            let exp = ov.expected_height.unwrap_or(0);
            let rep: Vec<String> = ov.reported_heights.iter().map(u64::to_string).collect();
            parts.push(format!(
                "WARNING - Sapling activation override used across {} run(s) (expected {}, reported {})",
                ov.affected_scan_runs,
                exp,
                rep.join(", ")
            ));
        }
        if unrec > 0 {
            parts.push(format!(
                "WARNING - {unrec} contributing run(s) lacked recorded scan integrity metadata"
            ));
        }
        if parts.is_empty() {
            layout.add_labeled_value(
                "Scan Integrity:",
                "No quarantined transparent txs or Sapling activation overrides recorded",
                false,
            );
        } else {
            let warning = parts.join("; ");
            for (idx, line) in wrap_words(&warning, 66).iter().enumerate() {
                layout.ensure_space(15.0);
                if idx == 0 {
                    layout.draw_text_at(
                        MARGIN_X,
                        layout.y,
                        PdfFont::Bold,
                        9.5,
                        "Scan Integrity:",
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
        }
    } else if report.metadata.report_schema_version == REPORT_SCHEMA_VERSION_1_2_0 {
        let warning = "WARNING - Scan integrity metadata not recorded (absence does not mean no quarantine or Sapling override)";
        for (idx, line) in wrap_words(warning, 66).iter().enumerate() {
            layout.ensure_space(15.0);
            if idx == 0 {
                layout.draw_text_at(
                    MARGIN_X,
                    layout.y,
                    PdfFont::Bold,
                    9.5,
                    "Scan Integrity:",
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
    }
    if let Some(pc) = &report.metadata.pool_coverage {
        let label = |status: PoolCoverageStatus| match status {
            PoolCoverageStatus::Scanned => "scanned",
            PoolCoverageStatus::Partial => "partial",
            PoolCoverageStatus::NotScanned => "not_scanned",
            PoolCoverageStatus::NotRecorded => "not_recorded",
        };
        let summary_text = format!(
            "T:{} S:{} O:{} I:{}",
            label(pc.transparent.status),
            label(pc.sapling.status),
            label(pc.orchard.status),
            label(pc.ironwood.status),
        );
        layout.add_labeled_value("Pool Coverage:", &summary_text, false);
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
                let risk = payment.risk_assessment.map_or("", RiskAssessment::as_str);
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
            verification_status: Some(VerificationStatus::ShieldedUnverifiable),
            risk_assessment: Some(RiskAssessment::NoFlags),
            classification: PaymentClassification::Unverifiable,
            limitations: "Synthetic shielded test payment.".to_string(),
            memo_status: MemoStatus::Empty,
            memo: None,
        };

        let metadata = ReportMetadata {
            tool_name: "zecaudit".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            report_schema_version: REPORT_SCHEMA_VERSION_1_0_0.to_string(),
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
            pool_coverage: None,
            missing_prev_hash_override: None,
            scan_integrity: None,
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
            methodology_and_limitations: default_methodology_for_schema(
                REPORT_SCHEMA_VERSION_1_0_0,
                &[],
            ),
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
            bundle_manifest: None,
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .expect("set isolated temp dir mode 0700");
        }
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
        let make_signed_json = |tool_version: &str, fp: Option<String>| {
            let is_pre_0_2_0 = tool_version == "0.1.0";
            let metadata = ReportMetadata {
                tool_name: "zecaudit".to_string(),
                tool_version: tool_version.to_string(),
                report_schema_version: REPORT_SCHEMA_VERSION_1_0_0.to_string(),
                report_id: if is_pre_0_2_0 {
                    None
                } else {
                    Some("zecaudit-00000000-0000-4000-8000-0000000000f5".to_string())
                },
                signing_key_fingerprint: fp,
                issuer: None,
                network: "regtest".to_string(),
                start_height: 1,
                end_height: 10,
                scanned_height_range: "1..=10".to_string(),
                scanned_ranges: if is_pre_0_2_0 {
                    Vec::new()
                } else {
                    vec!["1..=10".to_string()]
                },
                unscanned_gaps: if is_pre_0_2_0 { None } else { Some(Vec::new()) },
                coverage_complete: if is_pre_0_2_0 { None } else { Some(true) },
                min_confirmations_applied: if is_pre_0_2_0 { None } else { Some(1) },
                excluded_unconfirmed_count: if is_pre_0_2_0 { None } else { Some(0) },
                end_block_hash: "00".repeat(32),
                transparent_gap_limit: 20,
                latest_scan_run_id: 1,
                latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
                total_scan_runs: 1,
                memos_included: false,
                generated_at_utc: "2026-01-01T00:00:00Z".to_string(),
                pool_coverage: None,
                missing_prev_hash_override: None,
                scan_integrity: None,
            };
            let methodology_and_limitations =
                default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_0_0, &[]);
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
                bundle_manifest: None,
            };
            serde_json::to_string(&report).expect("serialize report")
        };

        let spoofed_json = make_signed_json(
            env!("CARGO_PKG_VERSION"),
            Some("deadbeefdeadbeef".to_string()),
        );
        let err =
            verify_report_json(&spoofed_json).expect_err("spoofed fingerprint must be rejected");
        assert!(matches!(
            err,
            ReportError::KeyFingerprintMismatch { expected, claimed }
            if expected == signing_key_fingerprint(&vk) && claimed == "deadbeefdeadbeef"
        ));

        let legacy_json = make_signed_json("0.1.0", None);
        assert!(verify_report_json(&legacy_json).is_ok());

        let modern_missing_fp = make_signed_json(env!("CARGO_PKG_VERSION"), None);
        assert!(matches!(
            verify_report_json(&modern_missing_fp),
            Err(ReportError::MissingSigningKeyFingerprint)
        ));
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
            classification: PaymentClassification::Unverifiable,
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
        let make_signed = |tool_version: &str,
                           report_id: Option<String>,
                           fp: Option<String>,
                           end_hash: String| {
            let is_pre_0_1_2 = tool_version == "0.1.0";
            let metadata = ReportMetadata {
                tool_name: "zecaudit".to_string(),
                tool_version: tool_version.to_string(),
                report_schema_version: REPORT_SCHEMA_VERSION_1_0_0.to_string(),
                report_id,
                signing_key_fingerprint: fp,
                issuer: None,
                network: "regtest".to_string(),
                start_height: 1,
                end_height: 10,
                scanned_height_range: "1..=10".to_string(),
                scanned_ranges: if is_pre_0_1_2 {
                    Vec::new()
                } else {
                    vec!["1..=10".to_string()]
                },
                unscanned_gaps: if is_pre_0_1_2 { None } else { Some(Vec::new()) },
                coverage_complete: if is_pre_0_1_2 { None } else { Some(true) },
                min_confirmations_applied: if is_pre_0_1_2 { None } else { Some(1) },
                excluded_unconfirmed_count: if is_pre_0_1_2 { None } else { Some(0) },
                end_block_hash: end_hash,
                transparent_gap_limit: 20,
                latest_scan_run_id: 1,
                latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
                total_scan_runs: 1,
                memos_included: false,
                generated_at_utc: "2026-01-01T00:00:00Z".to_string(),
                pool_coverage: None,
                missing_prev_hash_override: None,
                scan_integrity: None,
            };
            let methodology_and_limitations =
                default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_0_0, &[]);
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
                bundle_manifest: None,
            };
            serde_json::to_string(&report).expect("serialize report")
        };

        let non_legacy_empty = make_signed(
            env!("CARGO_PKG_VERSION"),
            Some("zecaudit-00000000-0000-4000-8000-000000000020".to_string()),
            Some(signing_key_fingerprint(&vk)),
            String::new(),
        );
        assert!(matches!(
            verify_report_json(&non_legacy_empty),
            Err(ReportError::InvalidEndBlockHash { end_height: 10 })
        ));

        let non_legacy_bad_hex = make_signed(
            env!("CARGO_PKG_VERSION"),
            Some("zecaudit-00000000-0000-4000-8000-000000000020".to_string()),
            Some(signing_key_fingerprint(&vk)),
            "not-a-valid-hash".to_string(),
        );
        assert!(matches!(
            verify_report_json(&non_legacy_bad_hex),
            Err(ReportError::InvalidEndBlockHash { end_height: 10 })
        ));

        let modern_stripped_empty =
            make_signed(env!("CARGO_PKG_VERSION"), None, None, String::new());
        assert!(
            matches!(
                verify_report_json(&modern_stripped_empty),
                Err(ReportError::InvalidEndBlockHash { end_height: 10 })
            ),
            "stripping report_id and signing_key_fingerprint from a modern report must not downgrade it to legacy"
        );

        let legacy_empty = make_signed("0.1.0", None, None, String::new());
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
            classification: PaymentClassification::Unverifiable,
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
            classification: PaymentClassification::Unverifiable,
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
            classification: PaymentClassification::Unverifiable,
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

        const MIN_CYCLES: usize = 20;
        const MAX_CYCLES: usize = 400;
        const MIN_READS_PER_STATE: usize = 5;
        const LEGAL_STATE_DWELL: std::time::Duration = std::time::Duration::from_millis(8);
        const READER_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(2);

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

        struct StopOnPanic(Arc<AtomicBool>);
        impl Drop for StopOnPanic {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    self.0.store(true, Ordering::Release);
                }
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
            let writer_stop_check = Arc::clone(&writer_stop);
            let _stop_guard = StopOnDrop(writer_stop);
            let mut store = AuditStore::open(&writer_db).expect("writer open db");
            writer_barrier.wait();
            let mut cycles = 0usize;
            while !writer_stop_check.load(Ordering::Acquire)
                && (cycles < MIN_CYCLES
                    || (cycles < MAX_CYCLES
                        && (writer_a.load(Ordering::Acquire) < MIN_READS_PER_STATE
                            || writer_c.load(Ordering::Acquire) < MIN_READS_PER_STATE)))
            {
                // State B: rollback from 100 (pending_rollback_height = Some(100)).
                // No artificial dwell in pending state so readers are not starved of legal states.
                store
                    .rollback_from_height("regtest", 100)
                    .expect("rollback to 100");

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
                std::thread::sleep(LEGAL_STATE_DWELL);

                // State B: rollback from 100.
                store
                    .rollback_from_height("regtest", 100)
                    .expect("rollback to 100 again");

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
                std::thread::sleep(LEGAL_STATE_DWELL);
                cycles += 1;
            }
            cycles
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
                let _panic_guard = StopOnPanic(Arc::clone(&r_stop));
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
                                r_a.fetch_add(1, Ordering::Release);
                            } else if report.metadata.end_height == 115
                                && report.metadata.end_block_hash == r_hash_b_115
                                && txids == expected_c
                            {
                                r_c.fetch_add(1, Ordering::Release);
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
                            // Back off so cheap pending rejections do not starve full Ok exports.
                            std::thread::sleep(READER_RETRY_BACKOFF);
                        }
                        Err(ReportError::Store(StoreError::Sqlite(_))) => {
                            r_sq.fetch_add(1, Ordering::Relaxed);
                            // Back off on transient SQLite contention so readers do not starve the writer.
                            std::thread::sleep(READER_RETRY_BACKOFF);
                        }
                        Err(other) => {
                            panic!("unexpected error during export-vs-rollback race: {other}");
                        }
                    }
                }
            }));
        }

        let cycles = writer.join().expect("writer thread completed cleanly");
        for reader in readers {
            reader.join().expect("reader thread completed cleanly");
        }
        let total = total_reads.load(Ordering::Relaxed);
        let a = state_a_reads.load(Ordering::Relaxed);
        let c = state_c_reads.load(Ordering::Relaxed);
        let pending = pending_err_reads.load(Ordering::Relaxed);
        let sqlite_errs = sqlite_err_reads.load(Ordering::Relaxed);
        let diag = format!(
            "state_a={a}, state_c={c}, pending={pending}, sqlite_errs={sqlite_errs}, total={total}, cycles={cycles}"
        );
        assert!(
            total > 0,
            "readers must execute at least one snapshot export during race ({diag})"
        );
        // The timing-ratio checks (ok_reads * 10 >= total and sqlite_errs * 2 <= total) were
        // removed because fast PendingRollbackRecovery rejections and expensive sign+verify Ok
        // exports have mismatched costs, making any ratio against total flaky on slow or loaded
        // runners. Persistent SQLite failures still cannot pass silently because they prevent
        // reaching the deterministic per-state Ok floor within MAX_CYCLES, and READER_RETRY_BACKOFF
        // bounds retries while sqlite_errs is surfaced directly in every failure diagnostic.
        assert!(
            a >= MIN_READS_PER_STATE && c >= MIN_READS_PER_STATE,
            "readers must observe at least {MIN_READS_PER_STATE} verified exports per legal state within {MAX_CYCLES} cycles ({diag})"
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
            classification: PaymentClassification::Unverifiable,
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
            classification: PaymentClassification::Unverifiable,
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

    fn sign_report_fixture_with_csv_len(
        sk: &SigningKey,
        metadata: ReportMetadata,
        methodology_and_limitations: MethodologyAndLimitations,
        summary: ReportSummary,
        payments: Vec<ReportPayment>,
        csv_sha256: String,
        csv_bytes_len: u64,
    ) -> SignedAuditReport {
        let vk = sk.verifying_key();
        let canonical = canonical_payload_bytes(
            &metadata,
            &methodology_and_limitations,
            &summary,
            &payments,
            &csv_sha256,
        )
        .expect("canonical payload bytes");
        let payload_sha256 = sha256_hex(&canonical);
        let signature = sk.sign(&canonical);
        let signature_hex = hex::encode(signature.to_bytes());
        let bundle_manifest = if matches!(
            metadata.report_schema_version.as_str(),
            REPORT_SCHEMA_VERSION_1_1_0 | REPORT_SCHEMA_VERSION_1_2_0
        ) {
            let synthetic_pdf = b"%PDF-1.7\n%%EOF\n";
            let pdf_sha256 = sha256_hex(synthetic_pdf);
            let report_id = metadata
                .report_id
                .clone()
                .unwrap_or_else(|| "zecaudit-00000000-0000-4000-8000-000000000099".to_string());
            let fp = metadata
                .signing_key_fingerprint
                .clone()
                .unwrap_or_else(|| signing_key_fingerprint(&vk));
            Some(
                sign_bundle_manifest(
                    sk,
                    BundleManifestPayload {
                        bundle_schema_version: metadata.report_schema_version.clone(),
                        report_id,
                        signing_key_fingerprint: fp,
                        report_payload_sha256: payload_sha256.clone(),
                        report_signature_hex: signature_hex.clone(),
                        csv_sha256: csv_sha256.clone(),
                        csv_bytes: csv_bytes_len,
                        pdf_sha256,
                        pdf_bytes: synthetic_pdf.len() as u64,
                    },
                )
                .expect("sign synthetic bundle manifest"),
            )
        } else {
            None
        };
        SignedAuditReport {
            metadata,
            methodology_and_limitations,
            summary,
            payments,
            csv_sha256,
            signature: ReportSignature {
                algorithm: SIGNATURE_ALGORITHM.to_string(),
                public_key_hex: hex::encode(vk.to_bytes()),
                payload_sha256,
                signature_hex,
            },
            bundle_manifest,
        }
    }

    fn sign_report_fixture(
        sk: &SigningKey,
        metadata: ReportMetadata,
        methodology_and_limitations: MethodologyAndLimitations,
        summary: ReportSummary,
        payments: Vec<ReportPayment>,
        csv_sha256: String,
    ) -> SignedAuditReport {
        let csv_bytes_len = render_audit_report_csv(&payments, metadata.memos_included)
            .map(|b| b.len() as u64)
            .unwrap_or(1)
            .max(1);
        sign_report_fixture_with_csv_len(
            sk,
            metadata,
            methodology_and_limitations,
            summary,
            payments,
            csv_sha256,
            csv_bytes_len,
        )
    }

    fn sample_modern_metadata(sk: &SigningKey) -> ReportMetadata {
        ReportMetadata {
            tool_name: "zecaudit".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            report_schema_version: REPORT_SCHEMA_VERSION.to_string(),
            report_id: Some("zecaudit-00000000-0000-4000-8000-000000000099".to_string()),
            signing_key_fingerprint: Some(signing_key_fingerprint(&sk.verifying_key())),
            issuer: None,
            network: "regtest".to_string(),
            start_height: 100,
            end_height: 200,
            scanned_height_range: "100..=200".to_string(),
            scanned_ranges: vec!["100..=200".to_string()],
            unscanned_gaps: Some(Vec::new()),
            coverage_complete: Some(true),
            min_confirmations_applied: Some(1),
            excluded_unconfirmed_count: Some(0),
            end_block_hash: "ab".repeat(32),
            transparent_gap_limit: 20,
            latest_scan_run_id: 1,
            latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
            total_scan_runs: 1,
            memos_included: false,
            generated_at_utc: "2026-01-01T00:01:00Z".to_string(),
            pool_coverage: None,
            missing_prev_hash_override: None,
            scan_integrity: None,
        }
    }

    fn clean_scan_integrity() -> ScanIntegrity {
        ScanIntegrity {
            quarantine: TransparentQuarantineSummary {
                transparent_stream_incomplete: false,
                quarantined_txs: 0,
                affected_scan_runs: 0,
                affected_height_ranges: Vec::new(),
            },
            sapling_activation_override: SaplingActivationOverrideSummary {
                used: false,
                affected_scan_runs: 0,
                expected_height: None,
                reported_heights: Vec::new(),
            },
            unrecorded_scan_runs: None,
        }
    }

    fn sample_report_payment(
        txid_byte: &str,
        pool: DetectedPool,
        output_index: u32,
        amount_zat: u64,
        block_height: u64,
        end_height: u64,
    ) -> ReportPayment {
        let memo_status = if pool == DetectedPool::Transparent {
            MemoStatus::NotApplicable
        } else {
            MemoStatus::Empty
        };
        let verification_status = if pool == DetectedPool::Transparent {
            VerificationStatus::ShieldedFundedTransparent
        } else {
            VerificationStatus::ShieldedUnverifiable
        };
        ReportPayment {
            network: "regtest".to_string(),
            txid: txid_byte.repeat(32),
            pool,
            output_index,
            amount_zat,
            amount_zec: format_zat_as_zec(amount_zat),
            block_height,
            confirmations: Some(end_height - block_height + 1),
            detected: true,
            sender_identified: false,
            verification_status: Some(verification_status),
            risk_assessment: Some(RiskAssessment::InsufficientVisibility),
            classification: PaymentClassification::Unverifiable,
            limitations: "Synthetic test payment.".to_string(),
            memo_status,
            memo: None,
        }
    }

    #[test]
    fn issue9_semantic_verify_rejects_tampered_summary_and_overflow() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let payments = vec![
            sample_report_payment("11", DetectedPool::Transparent, 0, 25_000_000, 120, 200),
            sample_report_payment("22", DetectedPool::Sapling, 0, 75_000_000, 150, 200),
        ];
        let valid_summary = summarize_report_payments(&payments).expect("summary");
        let csv_hash = sha256_hex(b"header\n");

        // Baseline valid report passes.
        let valid_report = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            valid_summary.clone(),
            payments.clone(),
            csv_hash.clone(),
        );
        verify_report_json(&serde_json::to_string(&valid_report).unwrap())
            .expect("baseline report must verify");

        // Tampered pool count.
        let mut bad_count = valid_summary.clone();
        bad_count.transparent.count = 2;
        let r = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            bad_count,
            payments.clone(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::SummaryMismatch { .. })
        ));

        // Tampered pool total_zat.
        let mut bad_zat = valid_summary.clone();
        bad_zat.sapling.total_zat += 1;
        let r = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            bad_zat,
            payments.clone(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::SummaryMismatch { .. })
        ));

        // Tampered grand total_zec.
        let mut bad_zec = valid_summary;
        bad_zec.total.total_zec = "9.99999999".to_string();
        let r = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            bad_zec,
            payments,
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::SummaryMismatch { .. })
        ));

        // Single payment above MAX_ZCASH_SUPPLY_ZAT is rejected before summation.
        let over_supply = vec![sample_report_payment(
            "33",
            DetectedPool::Orchard,
            0,
            u64::MAX,
            110,
            200,
        )];
        let over_supply_summary = summarize_report_payments(&over_supply).expect("summary");
        let r = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            over_supply_summary,
            over_supply,
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::InvalidPaymentAmount { .. })
        ));

        // Many valid-per-payment MAX_ZCASH_SUPPLY_ZAT entries must return AmountOverflow, never saturate.
        let overflow_payments: Vec<ReportPayment> = (0u32..8_785)
            .map(|idx| {
                sample_report_payment(
                    "44",
                    DetectedPool::Orchard,
                    idx,
                    MAX_ZCASH_SUPPLY_ZAT,
                    110,
                    200,
                )
            })
            .collect();
        let fake_summary = ReportSummary {
            transparent: PoolSummary {
                count: 0,
                total_zat: 0,
                total_zec: "0.00000000".to_string(),
            },
            sapling: PoolSummary {
                count: 0,
                total_zat: 0,
                total_zec: "0.00000000".to_string(),
            },
            orchard: PoolSummary {
                count: overflow_payments.len(),
                total_zat: u64::MAX,
                total_zec: format_zat_as_zec(u64::MAX),
            },
            ironwood: PoolSummary {
                count: 0,
                total_zat: 0,
                total_zec: "0.00000000".to_string(),
            },
            total: PoolSummary {
                count: overflow_payments.len(),
                total_zat: u64::MAX,
                total_zec: format_zat_as_zec(u64::MAX),
            },
        };
        let r = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            fake_summary,
            overflow_payments,
            csv_hash,
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::AmountOverflow)
        ));
    }

    #[test]
    fn issue9_semantic_verify_validates_payments_amounts_duplicates_network_height_confirmations() {
        let sk = SigningKey::from_bytes(&[12u8; 32]);
        let csv_hash = sha256_hex(b"header\n");
        let sign_payments = |payments: Vec<ReportPayment>| {
            let summary = summarize_report_payments(&payments).expect("summary");
            let report = sign_report_fixture(
                &sk,
                sample_modern_metadata(&sk),
                default_methodology(&[]),
                summary,
                payments,
                csv_hash.clone(),
            );
            serde_json::to_string(&report).unwrap()
        };

        // 0. Closed network set: mainnet, testnet, regtest accepted; others rejected.
        for ok_net in ["mainnet", "testnet", "regtest"] {
            let mut meta = sample_modern_metadata(&sk);
            meta.network = ok_net.to_string();
            let mut p = sample_report_payment("12", DetectedPool::Sapling, 0, 10_000, 120, 200);
            p.network = ok_net.to_string();
            let report = sign_report_fixture(
                &sk,
                meta,
                default_methodology(&[]),
                summarize_report_payments(std::slice::from_ref(&p)).unwrap(),
                vec![p],
                csv_hash.clone(),
            );
            verify_report_json(&serde_json::to_string(&report).unwrap())
                .expect("supported network must verify");
        }
        for bad_net in ["devnet", "MAINNET", ""] {
            let mut meta = sample_modern_metadata(&sk);
            meta.network = bad_net.to_string();
            let report = sign_report_fixture(
                &sk,
                meta,
                default_methodology(&[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                csv_hash.clone(),
            );
            assert!(matches!(
                verify_report_json(&serde_json::to_string(&report).unwrap()),
                Err(ReportError::UnsupportedNetwork(n)) if n == bad_net
            ));
        }

        // 1. Valid multi-pool tx sharing (txid, output_index = 0) across Sapling and Orchard succeeds.
        let multi_pool = vec![
            sample_report_payment("aa", DetectedPool::Sapling, 0, 10_000, 120, 200),
            sample_report_payment("aa", DetectedPool::Orchard, 0, 20_000, 120, 200),
        ];
        verify_report_json(&sign_payments(multi_pool))
            .expect("multi-pool tx sharing output_index=0 across pools must verify");

        // 2. Duplicate (txid, pool, output_index) fails closed (including case-insensitive txid).
        let dup_exact = vec![
            sample_report_payment("aa", DetectedPool::Sapling, 0, 10_000, 120, 200),
            sample_report_payment("aa", DetectedPool::Sapling, 0, 10_000, 120, 200),
        ];
        assert!(matches!(
            verify_report_json(&sign_payments(dup_exact)),
            Err(ReportError::DuplicatePayment {
                output_index: 0,
                ..
            })
        ));
        let mut dup_upper_second =
            sample_report_payment("aa", DetectedPool::Sapling, 0, 10_000, 120, 200);
        dup_upper_second.txid = dup_upper_second.txid.to_ascii_uppercase();
        let dup_case = vec![
            sample_report_payment("aa", DetectedPool::Sapling, 0, 10_000, 120, 200),
            dup_upper_second,
        ];
        assert!(matches!(
            verify_report_json(&sign_payments(dup_case)),
            Err(ReportError::DuplicatePayment { .. })
        ));

        // 3. Zero amount, above-max-supply amount, detected=false, and wrong amount_zec fail closed; exact max supply succeeds.
        let zero_amt = sample_report_payment("b0", DetectedPool::Ironwood, 0, 0, 120, 200);
        assert!(matches!(
            verify_report_json(&sign_payments(vec![zero_amt])),
            Err(ReportError::InvalidPaymentAmount { amount_zat: 0, .. })
        ));
        let max_amt = sample_report_payment(
            "b1",
            DetectedPool::Ironwood,
            0,
            MAX_ZCASH_SUPPLY_ZAT,
            120,
            200,
        );
        verify_report_json(&sign_payments(vec![max_amt]))
            .expect("exact max supply amount must verify");
        let over_amt = sample_report_payment(
            "b2",
            DetectedPool::Ironwood,
            0,
            MAX_ZCASH_SUPPLY_ZAT + 1,
            120,
            200,
        );
        assert!(matches!(
            verify_report_json(&sign_payments(vec![over_amt])),
            Err(ReportError::InvalidPaymentAmount { .. })
        ));
        let mut undetected =
            sample_report_payment("b3", DetectedPool::Sapling, 0, 10_000, 120, 200);
        undetected.detected = false;
        assert!(matches!(
            verify_report_json(&sign_payments(vec![undetected])),
            Err(ReportError::UndetectedPayment { .. })
        ));

        let mut bad_zec =
            sample_report_payment("bb", DetectedPool::Ironwood, 0, 100_000_000, 120, 200);
        bad_zec.amount_zec = "1.00000001".to_string();
        assert!(matches!(
            verify_report_json(&sign_payments(vec![bad_zec])),
            Err(ReportError::AmountFormatMismatch {
                amount_zat: 100_000_000,
                ..
            })
        ));

        // 4. Payment network mismatch fails closed.
        let mut bad_net = sample_report_payment("cc", DetectedPool::Sapling, 0, 5_000, 120, 200);
        bad_net.network = "mainnet".to_string();
        assert!(matches!(
            verify_report_json(&sign_payments(vec![bad_net])),
            Err(ReportError::PaymentNetworkMismatch { .. })
        ));

        // 5. Out-of-coverage block heights (before start, above end, zero).
        let mut before_start =
            sample_report_payment("dd", DetectedPool::Sapling, 0, 5_000, 99, 200);
        before_start.confirmations = Some(102);
        assert!(matches!(
            verify_report_json(&sign_payments(vec![before_start])),
            Err(ReportError::PaymentOutsideCoverage {
                block_height: 99,
                ..
            })
        ));

        let mut above_end = sample_report_payment("ee", DetectedPool::Sapling, 0, 5_000, 200, 200);
        above_end.block_height = 205;
        above_end.confirmations = Some(1);
        assert!(matches!(
            verify_report_json(&sign_payments(vec![above_end])),
            Err(ReportError::PaymentOutsideCoverage {
                block_height: 205,
                ..
            })
        ));

        let mut zero_height = sample_report_payment("10", DetectedPool::Sapling, 0, 5_000, 0, 200);
        zero_height.confirmations = Some(201);
        assert!(matches!(
            verify_report_json(&sign_payments(vec![zero_height])),
            Err(ReportError::PaymentOutsideCoverage {
                block_height: 0,
                ..
            })
        ));

        // 6. Wrong confirmations fails closed.
        let mut bad_conf = sample_report_payment("20", DetectedPool::Sapling, 0, 5_000, 150, 200);
        bad_conf.confirmations = Some(50); // expected 51
        assert!(matches!(
            verify_report_json(&sign_payments(vec![bad_conf])),
            Err(ReportError::ConfirmationsMismatch {
                claimed: 50,
                expected: 51,
                ..
            })
        ));

        // 7. Missing confirmations on modern report fails closed.
        let mut missing_conf =
            sample_report_payment("30", DetectedPool::Sapling, 0, 5_000, 150, 200);
        missing_conf.confirmations = None;
        assert!(matches!(
            verify_report_json(&sign_payments(vec![missing_conf])),
            Err(ReportError::MissingConfirmations { .. })
        ));
    }

    #[test]
    fn issue9_semantic_verify_rejects_empty_csv_sha256_unless_json_only() {
        let dir = make_isolated_temp_dir("issue9_empty_csv_sha256");
        let sk = SigningKey::from_bytes(&[13u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let other_pk_hex = hex::encode(
            SigningKey::from_bytes(&[99u8; 32])
                .verifying_key()
                .to_bytes(),
        );

        let mut empty_meta = sample_modern_metadata(&sk);
        empty_meta.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        let report_empty = sign_report_fixture(
            &sk,
            empty_meta,
            default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_0_0, &[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            String::new(),
        );
        let json_empty = serde_json::to_string_pretty(&report_empty).unwrap();
        let report_path = dir.join("audit_report.json");
        fs::write(&report_path, &json_empty).unwrap();

        // Direct JSON verify rejects empty csv_sha256.
        assert!(matches!(
            verify_report_json(&json_empty),
            Err(ReportError::EmptyCsvSha256)
        ));

        // File verify without --json-only rejects empty csv_sha256.
        assert!(matches!(
            verify_report_file(
                &report_path,
                VerifyOptions {
                    expected_pubkey: Some(&pk_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::EmptyCsvSha256)
        ));

        // File verify with --csv override still rejects empty csv_sha256.
        let csv_path = dir.join("audit_report.csv");
        fs::write(&csv_path, b"network,block_height\n").unwrap();
        assert!(matches!(
            verify_report_file(
                &report_path,
                VerifyOptions {
                    csv_override: Some(&csv_path),
                    expected_pubkey: Some(&pk_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::EmptyCsvSha256)
        ));

        // Pinned key mismatch must take precedence over empty csv_sha256.
        assert!(matches!(
            verify_report_file(
                &report_path,
                VerifyOptions {
                    expected_pubkey: Some(&other_pk_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::PublicKeyMismatch { .. })
        ));

        // Explicit --json-only accepts empty csv_sha256.
        let res = verify_report_file(
            &report_path,
            VerifyOptions {
                json_only: true,
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("--json-only must permit empty csv_sha256");
        assert_eq!(res.verdict, VerifyVerdict::ValidPinned);

        // Non-empty malformed csv_sha256 is always rejected.
        for bad in ["not-hex", &"AA".repeat(32), &"a".repeat(63)] {
            let report_bad = sign_report_fixture(
                &sk,
                sample_modern_metadata(&sk),
                default_methodology(&[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                bad.to_string(),
            );
            assert!(matches!(
                verify_report_json(&serde_json::to_string(&report_bad).unwrap()),
                Err(ReportError::InvalidCsvSha256)
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue9_semantic_verify_rejects_unknown_schema_version() {
        let sk = SigningKey::from_bytes(&[14u8; 32]);
        let csv_hash = sha256_hex(b"header\n");
        for version in ["2.0.0", "1.3.0", "0.9.0", ""] {
            let mut meta = sample_modern_metadata(&sk);
            meta.report_schema_version = version.to_string();
            let report = sign_report_fixture(
                &sk,
                meta,
                default_methodology(&[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                csv_hash.clone(),
            );
            assert!(matches!(
                verify_report_json(&serde_json::to_string(&report).unwrap()),
                Err(ReportError::UnsupportedSchemaVersion(v)) if v == version
            ));
        }
    }

    #[test]
    fn issue25_semantic_verify_blocks_field_deletion_legacy_downgrade_and_accepts_v01x_fixtures() {
        let dir = make_isolated_temp_dir("issue25_legacy_bounds");
        let sk = SigningKey::from_bytes(&[15u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let csv_hash = sha256_hex(b"header\n");

        // 1. Modern report with report_id + signing_key_fingerprint stripped and empty end_block_hash -> rejected.
        let mut stripped_empty_hash = sample_modern_metadata(&sk);
        stripped_empty_hash.report_id = None;
        stripped_empty_hash.signing_key_fingerprint = None;
        stripped_empty_hash.end_block_hash = String::new();
        let r1 = sign_report_fixture(
            &sk,
            stripped_empty_hash,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r1).unwrap()),
            Err(ReportError::InvalidEndBlockHash { end_height: 200 })
        ));

        // 2. Modern report with valid end_block_hash but missing signing_key_fingerprint -> rejected.
        let mut stripped_fp = sample_modern_metadata(&sk);
        stripped_fp.report_id = None;
        stripped_fp.signing_key_fingerprint = None;
        let r2 = sign_report_fixture(
            &sk,
            stripped_fp,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r2).unwrap()),
            Err(ReportError::MissingSigningKeyFingerprint)
        ));

        // 3. Modern report missing only report_id -> rejected.
        let mut stripped_id = sample_modern_metadata(&sk);
        stripped_id.report_id = None;
        let r3 = sign_report_fixture(
            &sk,
            stripped_id,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r3).unwrap()),
            Err(ReportError::MissingReportId)
        ));

        // 4. Unparseable, never-released, or leading-zero tool_version never passes (neither legacy nor modern shape).
        for bad_ver in [
            "",
            "legacy",
            "0.1.0-fake",
            "0.0.1",
            "0.01.0",
            "0.1.3",
            "00.1.0",
            "0.1.00",
        ] {
            let mut legacy_meta = sample_modern_metadata(&sk);
            legacy_meta.tool_version = bad_ver.to_string();
            legacy_meta.report_id = None;
            legacy_meta.signing_key_fingerprint = None;
            legacy_meta.end_block_hash = String::new();
            let r = sign_report_fixture(
                &sk,
                legacy_meta,
                default_methodology(&[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                csv_hash.clone(),
            );
            assert!(
                matches!(
                    verify_report_json(&serde_json::to_string(&r).unwrap()),
                    Err(ReportError::InvalidToolVersion(v)) if v == bad_ver
                ),
                "expected InvalidToolVersion for legacy-shaped '{bad_ver}'"
            );

            let mut modern_meta = sample_modern_metadata(&sk);
            modern_meta.tool_version = bad_ver.to_string();
            let r_mod = sign_report_fixture(
                &sk,
                modern_meta,
                default_methodology(&[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                csv_hash.clone(),
            );
            assert!(
                matches!(
                    verify_report_json(&serde_json::to_string(&r_mod).unwrap()),
                    Err(ReportError::InvalidToolVersion(v)) if v == bad_ver
                ),
                "expected InvalidToolVersion for modern-shaped '{bad_ver}'"
            );
        }

        // 5. Genuine v0.1.0 and v0.1.1 fixtures pass and surface exact legacy exemptions & warning.
        let legacy_header = "network,block_height,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,classification,limitations,memo_status\n";
        for legacy_ver in ["0.1.0", "0.1.1"] {
            let mut meta = sample_modern_metadata(&sk);
            meta.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
            meta.tool_version = legacy_ver.to_string();
            meta.report_id = None;
            meta.signing_key_fingerprint = None;
            meta.scanned_ranges.clear();
            meta.unscanned_gaps = None;
            meta.coverage_complete = None;
            meta.min_confirmations_applied = None;
            meta.excluded_unconfirmed_count = None;
            meta.end_block_hash = String::new();
            let mut p = sample_report_payment("55", DetectedPool::Sapling, 0, 50_000, 120, 200);
            p.confirmations = None;
            p.verification_status = None;
            p.risk_assessment = None;
            let legacy_csv = format!(
                "{legacy_header}regtest,120,{},sapling,0,50000,0.00050000,true,false,Insufficient information / Unverifiable,Synthetic test payment.,empty\n",
                p.txid
            );
            let r = sign_report_fixture(
                &sk,
                meta,
                default_methodology(&[]),
                summarize_report_payments(std::slice::from_ref(&p)).unwrap(),
                vec![p],
                sha256_hex(legacy_csv.as_bytes()),
            );
            let sub = dir.join(format!("legacy_{legacy_ver}"));
            fs::create_dir_all(&sub).unwrap();
            let json_path = sub.join("audit_report.json");
            let csv_path = sub.join("audit_report.csv");
            fs::write(&json_path, serde_json::to_string_pretty(&r).unwrap()).unwrap();
            fs::write(&csv_path, legacy_csv.as_bytes()).unwrap();
            let verified = verify_report_file(
                &json_path,
                VerifyOptions {
                    expected_pubkey: Some(&pk_hex),
                    ..Default::default()
                },
            )
            .expect("genuine v0.1.0/v0.1.1 report must verify");
            for expected_exemption in [
                "empty_end_block_hash",
                "missing_signing_key_fingerprint",
                "missing_report_id",
                "missing_min_confirmations_applied",
                "missing_scanned_ranges",
                "legacy_methodology_exemption",
                "missing_payment_confirmations",
                "legacy_classification_consistency_exemption",
                "legacy_csv_column_layout",
            ] {
                assert!(
                    verified
                        .legacy_exemptions
                        .iter()
                        .any(|e| e == expected_exemption),
                    "missing exemption '{expected_exemption}' in {:?}",
                    verified.legacy_exemptions
                );
            }
            let warn = verified
                .legacy_warning()
                .expect("legacy report must emit exemption warning");
            assert!(warn.contains(legacy_ver));
            assert!(warn.contains("empty_end_block_hash"));
            assert!(warn.contains("legacy_csv_column_layout"));
        }

        // 6. Genuine v0.1.2 fixture (has coverage fields, no report_id/fp/confirmations) passes; empty scanned_ranges fails.
        let mut v012_meta = sample_modern_metadata(&sk);
        v012_meta.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        v012_meta.tool_version = "0.1.2".to_string();
        v012_meta.report_id = None;
        v012_meta.signing_key_fingerprint = None;
        v012_meta.min_confirmations_applied = None;
        v012_meta.excluded_unconfirmed_count = None;
        let r_012 = sign_report_fixture(
            &sk,
            v012_meta.clone(),
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            sha256_hex(legacy_header.as_bytes()),
        );
        let sub_012 = dir.join("legacy_012");
        fs::create_dir_all(&sub_012).unwrap();
        let json_012 = sub_012.join("audit_report.json");
        fs::write(&json_012, serde_json::to_string_pretty(&r_012).unwrap()).unwrap();
        fs::write(sub_012.join("audit_report.csv"), legacy_header.as_bytes()).unwrap();
        let verified_012 = verify_report_file(
            &json_012,
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("genuine v0.1.2 report must verify");
        assert!(
            verified_012
                .legacy_exemptions
                .iter()
                .any(|e| e == "missing_min_confirmations_applied")
        );
        assert!(
            !verified_012
                .legacy_exemptions
                .iter()
                .any(|e| e == "missing_scanned_ranges")
        );
        assert!(verified_012.legacy_warning().is_some());

        v012_meta.scanned_ranges.clear();
        v012_meta.unscanned_gaps = None;
        v012_meta.coverage_complete = None;
        let r_012_missing_cov = sign_report_fixture(
            &sk,
            v012_meta,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash,
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_012_missing_cov).unwrap()),
            Err(ReportError::InvalidCoverageMetadata(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue9_semantic_verify_enforces_memo_policy_in_json_and_csv() {
        let dir = make_isolated_temp_dir("issue9_memo_policy");
        let sk = SigningKey::from_bytes(&[16u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let secret = "SECRET_MEMO_SENTINEL_DO_NOT_LEAK_991";

        let write_pair = |label: &str,
                          memos_included: bool,
                          payments: Vec<ReportPayment>,
                          csv_bytes: &[u8]|
         -> PathBuf {
            let sub = dir.join(label);
            fs::create_dir_all(&sub).unwrap();
            let mut meta = sample_modern_metadata(&sk);
            meta.memos_included = memos_included;
            meta.scan_integrity = Some(clean_scan_integrity());
            let report = sign_report_fixture_with_csv_len(
                &sk,
                meta,
                default_methodology(&[]),
                summarize_report_payments(&payments).unwrap(),
                payments,
                sha256_hex(csv_bytes),
                csv_bytes.len() as u64,
            );
            let json_path = sub.join("audit_report.json");
            let csv_path = sub.join("audit_report.csv");
            fs::write(&json_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
            fs::write(&csv_path, csv_bytes).unwrap();
            json_path
        };

        // 1. Redacted JSON carrying memo text -> rejected without echoing secret.
        let mut leaked_redacted =
            sample_report_payment("11", DetectedPool::Sapling, 0, 10_000, 120, 200);
        leaked_redacted.memo_status = MemoStatus::Text;
        leaked_redacted.memo = Some(secret.to_string());
        let redacted_csv =
            render_audit_report_csv(std::slice::from_ref(&leaked_redacted), false).unwrap();
        let p_err = verify_report_file(
            &write_pair(
                "redacted_json_leak",
                false,
                vec![leaked_redacted],
                &redacted_csv,
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("redacted JSON with memo must fail");
        assert!(matches!(p_err, ReportError::MemoPolicyViolation { .. }));
        assert!(!p_err.to_string().contains(secret));

        // 2. Included JSON with memo_status=text but missing memo -> rejected.
        let mut missing_memo =
            sample_report_payment("22", DetectedPool::Sapling, 0, 10_000, 120, 200);
        missing_memo.memo_status = MemoStatus::Text;
        missing_memo.memo = None;
        let p_err = verify_report_json(
            &serde_json::to_string(&sign_report_fixture(
                &sk,
                {
                    let mut m = sample_modern_metadata(&sk);
                    m.memos_included = true;
                    m
                },
                default_methodology(&[]),
                summarize_report_payments(std::slice::from_ref(&missing_memo)).unwrap(),
                vec![missing_memo],
                sha256_hex(b"h\n"),
            ))
            .unwrap(),
        )
        .expect_err("included text status with None memo must fail");
        assert!(matches!(p_err, ReportError::MemoPolicyViolation { .. }));

        // 3. Included JSON with memo_status=empty carrying memo -> rejected without echoing secret.
        let mut empty_with_memo =
            sample_report_payment("33", DetectedPool::Orchard, 0, 10_000, 120, 200);
        empty_with_memo.memo_status = MemoStatus::Empty;
        empty_with_memo.memo = Some(secret.to_string());
        let p_err = verify_report_json(
            &serde_json::to_string(&sign_report_fixture(
                &sk,
                {
                    let mut m = sample_modern_metadata(&sk);
                    m.memos_included = true;
                    m
                },
                default_methodology(&[]),
                summarize_report_payments(std::slice::from_ref(&empty_with_memo)).unwrap(),
                vec![empty_with_memo],
                sha256_hex(b"h\n"),
            ))
            .unwrap(),
        )
        .expect_err("empty memo_status with memo must fail");
        assert!(matches!(p_err, ReportError::MemoPolicyViolation { .. }));
        assert!(!p_err.to_string().contains(secret));

        // 4. Transparent with non-not_applicable or shielded with not_applicable -> rejected.
        let mut bad_t = sample_report_payment("44", DetectedPool::Transparent, 0, 10_000, 120, 200);
        bad_t.memo_status = MemoStatus::Empty;
        assert!(matches!(
            verify_report_json(
                &serde_json::to_string(&sign_report_fixture(
                    &sk,
                    sample_modern_metadata(&sk),
                    default_methodology(&[]),
                    summarize_report_payments(std::slice::from_ref(&bad_t)).unwrap(),
                    vec![bad_t],
                    sha256_hex(b"h\n"),
                ))
                .unwrap(),
            ),
            Err(ReportError::MemoPolicyViolation { .. })
        ));
        let mut bad_s = sample_report_payment("55", DetectedPool::Ironwood, 0, 10_000, 120, 200);
        bad_s.memo_status = MemoStatus::NotApplicable;
        assert!(matches!(
            verify_report_json(
                &serde_json::to_string(&sign_report_fixture(
                    &sk,
                    sample_modern_metadata(&sk),
                    default_methodology(&[]),
                    summarize_report_payments(std::slice::from_ref(&bad_s)).unwrap(),
                    vec![bad_s],
                    sha256_hex(b"h\n"),
                ))
                .unwrap(),
            ),
            Err(ReportError::MemoPolicyViolation { .. })
        ));

        // 5. Redacted CSV carrying a memo column -> rejected.
        let clean_redacted_pay =
            sample_report_payment("66", DetectedPool::Sapling, 0, 10_000, 120, 200);
        let csv_with_memo_col =
            format!("network,block_height,memo_status,memo\nregtest,120,text,{secret}\n");
        let csv_err = verify_report_file(
            &write_pair(
                "redacted_csv_memo_col",
                false,
                vec![clean_redacted_pay],
                csv_with_memo_col.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("redacted CSV with memo column must fail");
        assert!(matches!(csv_err, ReportError::CsvMemoPolicyViolation(_)));
        assert!(!csv_err.to_string().contains(secret));

        // 6. Included CSV missing memo column -> rejected.
        let mut text_pay = sample_report_payment("77", DetectedPool::Sapling, 0, 10_000, 120, 200);
        text_pay.memo_status = MemoStatus::Text;
        text_pay.memo = Some(format!("={secret}"));
        let csv_missing_memo =
            render_audit_report_csv(std::slice::from_ref(&text_pay), false).unwrap();
        let csv_err = verify_report_file(
            &write_pair(
                "included_csv_missing_col",
                true,
                vec![text_pay.clone()],
                &csv_missing_memo,
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("included CSV missing memo column must fail");
        assert!(matches!(csv_err, ReportError::CsvMemoPolicyViolation(_)));

        // 7. Included CSV with inconsistent memo_status vs memo cell -> rejected without leaking secret.
        let csv_text_empty_cell = "network,block_height,memo_status,memo\nregtest,120,text,\n";
        let csv_err = verify_report_file(
            &write_pair(
                "included_csv_text_empty",
                true,
                vec![text_pay.clone()],
                csv_text_empty_cell.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("CSV text status with empty cell must fail");
        assert!(matches!(csv_err, ReportError::CsvMemoPolicyViolation(_)));

        let csv_empty_nonempty_cell =
            format!("network,block_height,memo_status,memo\nregtest,120,empty,{secret}\n");
        let csv_err = verify_report_file(
            &write_pair(
                "included_csv_empty_nonempty",
                true,
                vec![text_pay.clone()],
                csv_empty_nonempty_cell.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("CSV empty status with non-empty cell must fail");
        assert!(matches!(csv_err, ReportError::CsvMemoPolicyViolation(_)));
        assert!(!csv_err.to_string().contains(secret));

        // 8. Included CSV with mismatched row count -> rejected.
        let csv_wrong_count = "network,block_height,memo_status,memo\n";
        let csv_err = verify_report_file(
            &write_pair(
                "included_csv_row_count",
                true,
                vec![text_pay.clone()],
                csv_wrong_count.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("CSV row count mismatch must fail");
        assert!(matches!(csv_err, ReportError::CsvMemoPolicyViolation(_)));

        // 9. Valid included JSON+CSV with formula-prefixed memo verifies cleanly.
        let valid_included_csv =
            render_audit_report_csv(std::slice::from_ref(&text_pay), true).unwrap();
        let res = verify_report_file(
            &write_pair("valid_included", true, vec![text_pay], &valid_included_csv),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("valid included JSON+CSV must verify");
        assert_eq!(res.verdict, VerifyVerdict::ValidPinned);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue28_semantic_verify_rejects_corrupt_coverage_and_in_gap_payments_and_matches_methodology()
     {
        let sk = SigningKey::from_bytes(&[17u8; 32]);
        let csv_hash = sha256_hex(b"header\n");

        // 1. Inverted coverage (start_height > end_height).
        let mut inverted = sample_modern_metadata(&sk);
        inverted.start_height = 250;
        inverted.end_height = 200;
        let r = sign_report_fixture(
            &sk,
            inverted,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::CorruptCoverage {
                start_height: 250,
                end_height: 200,
            })
        ));

        // 2. Zero start_height.
        let mut zero_start = sample_modern_metadata(&sk);
        zero_start.start_height = 0;
        let r = sign_report_fixture(
            &sk,
            zero_start,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::CorruptCoverage {
                start_height: 0,
                end_height: 200,
            })
        ));

        // 3. Malformed scanned_ranges entries.
        for bad in ["100-200", "0..=100", "01..=100", "200..=100", "1..=2..=3"] {
            let mut meta = sample_modern_metadata(&sk);
            meta.scanned_ranges = vec![bad.to_string()];
            let r = sign_report_fixture(
                &sk,
                meta,
                default_methodology(&[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                csv_hash.clone(),
            );
            assert!(
                matches!(
                    verify_report_json(&serde_json::to_string(&r).unwrap()),
                    Err(ReportError::MalformedCoverageRange {
                        field: "scanned_ranges",
                        ..
                    })
                ),
                "expected MalformedCoverageRange for '{bad}'"
            );
        }

        // 4. Overlapping, unsorted, and unmerged adjacent scanned_ranges.
        for bad_ranges in [
            vec!["100..=160".to_string(), "150..=200".to_string()],
            vec!["160..=200".to_string(), "100..=150".to_string()],
            vec!["100..=150".to_string(), "151..=200".to_string()],
        ] {
            let mut meta = sample_modern_metadata(&sk);
            meta.scanned_ranges = bad_ranges;
            let r = sign_report_fixture(
                &sk,
                meta,
                default_methodology(&[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                csv_hash.clone(),
            );
            assert!(matches!(
                verify_report_json(&serde_json::to_string(&r).unwrap()),
                Err(ReportError::InvalidCoverageMetadata(_))
            ));
        }

        // 5. coverage_complete=true contradicting a gap.
        let gap_meta_base = |sk: &SigningKey| {
            let mut m = sample_modern_metadata(sk);
            m.start_height = 100;
            m.end_height = 300;
            m.scanned_ranges = vec!["100..=150".to_string(), "250..=300".to_string()];
            m.unscanned_gaps = Some(vec!["151..=249".to_string()]);
            m.coverage_complete = Some(false);
            m.scanned_height_range = "100..=150, 250..=300 (GAPS: 151..=249)".to_string();
            m
        };
        let mut contradictory_complete = gap_meta_base(&sk);
        contradictory_complete.coverage_complete = Some(true);
        let r = sign_report_fixture(
            &sk,
            contradictory_complete,
            default_methodology(&["151..=249".to_string()]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::InvalidCoverageMetadata(_))
        ));

        // 6. coverage_complete=false contradicting contiguous range.
        let mut contradictory_incomplete = sample_modern_metadata(&sk);
        contradictory_incomplete.coverage_complete = Some(false);
        let r = sign_report_fixture(
            &sk,
            contradictory_incomplete,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::InvalidCoverageMetadata(_))
        ));

        // 7. Mismatched unscanned_gaps, scanned_height_range, and outer bounds.
        let mut bad_gaps = gap_meta_base(&sk);
        bad_gaps.unscanned_gaps = Some(vec!["151..=248".to_string()]);
        let r = sign_report_fixture(
            &sk,
            bad_gaps,
            default_methodology(&["151..=249".to_string()]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::InvalidCoverageMetadata(_))
        ));

        let mut bad_range_label = gap_meta_base(&sk);
        bad_range_label.scanned_height_range = "100..=300".to_string();
        let r = sign_report_fixture(
            &sk,
            bad_range_label,
            default_methodology(&["151..=249".to_string()]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::InvalidCoverageMetadata(_))
        ));

        let mut bad_outer_bound = sample_modern_metadata(&sk);
        bad_outer_bound.start_height = 99;
        let r = sign_report_fixture(
            &sk,
            bad_outer_bound,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::InvalidCoverageMetadata(_))
        ));

        // 8. Methodology text claims gap donations are NOT included and verify proves none are.
        let gap_methodology = default_methodology(&["151..=249".to_string()]);
        assert!(
            gap_methodology
                .data_completeness
                .contains("not included in this report"),
            "methodology must state gap donations are not included"
        );
        assert!(
            gap_methodology
                .data_completeness
                .contains("outside metadata.scanned_ranges"),
            "methodology must state coverage boundary rule"
        );

        let in_gap_pay = sample_report_payment("88", DetectedPool::Sapling, 0, 25_000, 200, 300);
        let r_gap_pay = sign_report_fixture(
            &sk,
            gap_meta_base(&sk),
            gap_methodology.clone(),
            summarize_report_payments(std::slice::from_ref(&in_gap_pay)).unwrap(),
            vec![in_gap_pay],
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_gap_pay).unwrap()),
            Err(ReportError::PaymentOutsideCoverage {
                block_height: 200,
                ..
            })
        ));

        // Valid payments strictly outside the gap verify cleanly.
        let ok_payments = vec![
            sample_report_payment("11", DetectedPool::Sapling, 0, 10_000, 120, 300),
            sample_report_payment("22", DetectedPool::Ironwood, 0, 20_000, 275, 300),
        ];
        let r_ok_gap = sign_report_fixture(
            &sk,
            gap_meta_base(&sk),
            gap_methodology,
            summarize_report_payments(&ok_payments).unwrap(),
            ok_payments,
            csv_hash,
        );
        verify_report_json(&serde_json::to_string(&r_ok_gap).unwrap())
            .expect("valid gap report with only in-range payments must verify");
    }

    #[test]
    fn issue28_semantic_verify_rejects_contradictory_methodology() {
        let sk = SigningKey::from_bytes(&[18u8; 32]);
        let csv_hash = sha256_hex(b"header\n");

        let gap_meta = |tool_version: &str| {
            let mut m = sample_modern_metadata(&sk);
            m.tool_version = tool_version.to_string();
            m.start_height = 100;
            m.end_height = 300;
            m.scanned_ranges = vec!["100..=150".to_string(), "250..=300".to_string()];
            m.unscanned_gaps = Some(vec!["151..=249".to_string()]);
            m.coverage_complete = Some(false);
            m.scanned_height_range = "100..=150, 250..=300 (GAPS: 151..=249)".to_string();
            m
        };

        // 1. Modern gap report claiming complete data_completeness -> rejected.
        let r = sign_report_fixture(
            &sk,
            gap_meta(env!("CARGO_PKG_VERSION")),
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::MethodologyMismatch { .. })
        ));

        // 2. Modern gap report with wrong gap bounds or contradicted exclusion text -> rejected.
        let r = sign_report_fixture(
            &sk,
            gap_meta(env!("CARGO_PKG_VERSION")),
            default_methodology(&["151..=248".to_string()]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::MethodologyMismatch { .. })
        ));
        let mut bad_excl = default_methodology(&["151..=249".to_string()]);
        bad_excl.data_completeness = bad_excl
            .data_completeness
            .replace("not included in this report", "included in this report");
        let r = sign_report_fixture(
            &sk,
            gap_meta(env!("CARGO_PKG_VERSION")),
            bad_excl,
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::MethodologyMismatch { .. })
        ));

        // 3. Modern complete report claiming incomplete gap data_completeness -> rejected.
        let r = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&["151..=249".to_string()]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::MethodologyMismatch { .. })
        ));

        // 4. Tampered shielded_pool_limitations or classification_definitions -> rejected.
        let mut bad_lim = default_methodology(&[]);
        bad_lim.shielded_pool_limitations = "tampered".to_string();
        let r = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            bad_lim,
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::MethodologyMismatch { .. })
        ));
        let mut bad_defs = default_methodology(&[]);
        bad_defs.classification_definitions.pop();
        let r = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            bad_defs,
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r).unwrap()),
            Err(ReportError::MethodologyMismatch { .. })
        ));

        // 5. Released v0.2.0..v0.2.7 wording accepted when consistent, rejected when contradictory.
        let mut v026_meta_ok = gap_meta("0.2.6");
        v026_meta_ok.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        let mut v026_method =
            default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_0_0, &["151..=249".to_string()]);
        v026_method.data_completeness = v0_2_data_completeness(&["151..=249".to_string()]);
        let r_ok = sign_report_fixture(
            &sk,
            v026_meta_ok.clone(),
            v026_method,
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        verify_report_json(&serde_json::to_string(&r_ok).unwrap())
            .expect("released v0.2.6 methodology wording matching gaps must verify");
        let mut v026_bad = default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_0_0, &[]);
        v026_bad.data_completeness = v0_2_data_completeness(&[]);
        let r_bad = sign_report_fixture(
            &sk,
            v026_meta_ok,
            v026_bad,
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_bad).unwrap()),
            Err(ReportError::MethodologyMismatch { .. })
        ));

        // 6. Legacy v0.1.0 report stays exempted.
        let mut legacy_meta = sample_modern_metadata(&sk);
        legacy_meta.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        legacy_meta.tool_version = "0.1.0".to_string();
        legacy_meta.report_id = None;
        legacy_meta.signing_key_fingerprint = None;
        legacy_meta.scanned_ranges.clear();
        legacy_meta.unscanned_gaps = None;
        legacy_meta.coverage_complete = None;
        legacy_meta.min_confirmations_applied = None;
        legacy_meta.excluded_unconfirmed_count = None;
        legacy_meta.end_block_hash = String::new();
        let mut legacy_method = default_methodology(&[]);
        legacy_method.data_completeness = "historical v0.1.0 wording".to_string();
        let r_leg = sign_report_fixture(
            &sk,
            legacy_meta,
            legacy_method,
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash,
        );
        verify_report_json(&serde_json::to_string(&r_leg).unwrap())
            .expect("legacy v0.1.0 report methodology must remain exempted");
    }

    #[test]
    fn issue9_semantic_verify_enforces_min_confirmations_applied() {
        let sk = SigningKey::from_bytes(&[19u8; 32]);
        let csv_hash = sha256_hex(b"header\n");

        // 1. Payment below min_confirmations_applied -> rejected.
        let p_low = sample_report_payment("11", DetectedPool::Sapling, 0, 10_000, 195, 200); // 6 confirmations
        let mut meta = sample_modern_metadata(&sk);
        meta.min_confirmations_applied = Some(10);
        let r_low = sign_report_fixture(
            &sk,
            meta,
            default_methodology(&[]),
            summarize_report_payments(std::slice::from_ref(&p_low)).unwrap(),
            vec![p_low],
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_low).unwrap()),
            Err(ReportError::PaymentBelowMinConfirmations {
                confirmations: 6,
                min_confirmations_applied: 10,
                ..
            })
        ));

        // 2. Payment at exact threshold == min_confirmations_applied -> accepted.
        let p_exact = sample_report_payment("22", DetectedPool::Sapling, 0, 10_000, 191, 200); // 10 confirmations
        let mut meta_ok = sample_modern_metadata(&sk);
        meta_ok.min_confirmations_applied = Some(10);
        let r_ok = sign_report_fixture(
            &sk,
            meta_ok,
            default_methodology(&[]),
            summarize_report_payments(std::slice::from_ref(&p_exact)).unwrap(),
            vec![p_exact],
            csv_hash.clone(),
        );
        verify_report_json(&serde_json::to_string(&r_ok).unwrap())
            .expect("payment at exact min_confirmations_applied threshold must verify");

        // 3. Modern report with min_confirmations_applied = Some(0) -> rejected.
        let mut meta_zero = sample_modern_metadata(&sk);
        meta_zero.min_confirmations_applied = Some(0);
        let r_zero = sign_report_fixture(
            &sk,
            meta_zero,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_zero).unwrap()),
            Err(ReportError::InvalidMinConfirmationsApplied(0))
        ));

        // 4. Modern report with missing min_confirmations_applied -> rejected.
        let mut meta_none = sample_modern_metadata(&sk);
        meta_none.min_confirmations_applied = None;
        let r_none = sign_report_fixture(
            &sk,
            meta_none,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_none).unwrap()),
            Err(ReportError::MissingMinConfirmationsApplied)
        ));

        // 5. Legacy 0.1.2 with None -> accepted; with Some(0) -> rejected; with Some(10) and low payment -> rejected.
        let mut leg_none = sample_modern_metadata(&sk);
        leg_none.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        leg_none.tool_version = "0.1.2".to_string();
        leg_none.report_id = None;
        leg_none.signing_key_fingerprint = None;
        leg_none.min_confirmations_applied = None;
        leg_none.excluded_unconfirmed_count = None;
        let r_leg_none = sign_report_fixture(
            &sk,
            leg_none.clone(),
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        verify_report_json(&serde_json::to_string(&r_leg_none).unwrap())
            .expect("legacy 0.1.2 missing min_confirmations_applied must verify");

        let mut leg_zero = leg_none.clone();
        leg_zero.min_confirmations_applied = Some(0);
        let r_leg_zero = sign_report_fixture(
            &sk,
            leg_zero,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_leg_zero).unwrap()),
            Err(ReportError::InvalidMinConfirmationsApplied(0))
        ));

        let mut leg_low_pay =
            sample_report_payment("33", DetectedPool::Sapling, 0, 10_000, 198, 200); // 3 confirmations
        leg_low_pay.confirmations = None;
        let mut leg_ten = leg_none;
        leg_ten.min_confirmations_applied = Some(10);
        let r_leg_low = sign_report_fixture(
            &sk,
            leg_ten,
            default_methodology(&[]),
            summarize_report_payments(std::slice::from_ref(&leg_low_pay)).unwrap(),
            vec![leg_low_pay],
            csv_hash,
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_leg_low).unwrap()),
            Err(ReportError::PaymentBelowMinConfirmations {
                confirmations: 3,
                min_confirmations_applied: 10,
                ..
            })
        ));
    }

    #[test]
    fn issue9_semantic_verify_validates_payment_txid_format() {
        let sk = SigningKey::from_bytes(&[20u8; 32]);
        let csv_hash = sha256_hex(b"header\n");
        let sign_payments = |payments: Vec<ReportPayment>| {
            let report = sign_report_fixture(
                &sk,
                sample_modern_metadata(&sk),
                default_methodology(&[]),
                summarize_report_payments(&payments).unwrap(),
                payments,
                csv_hash.clone(),
            );
            serde_json::to_string(&report).unwrap()
        };

        // Short txid, leading whitespace, trailing whitespace, non-hex 64-char txid.
        for bad_txid in [
            "aa".repeat(31),
            format!(" {}", "aa".repeat(32)),
            format!("{} ", "aa".repeat(32)),
            "zz".repeat(32),
        ] {
            let mut p = sample_report_payment("aa", DetectedPool::Sapling, 0, 10_000, 120, 200);
            p.txid = bad_txid;
            assert!(matches!(
                verify_report_json(&sign_payments(vec![p])),
                Err(ReportError::InvalidPaymentTxid { .. })
            ));
        }

        // 0x-prefixed duplicate of the same output fails closed.
        let p_valid = sample_report_payment("ab", DetectedPool::Sapling, 0, 10_000, 120, 200);
        let mut p_0x = sample_report_payment("ab", DetectedPool::Sapling, 0, 10_000, 120, 200);
        p_0x.txid = format!("0x{}", "ab".repeat(32));
        assert!(matches!(
            verify_report_json(&sign_payments(vec![p_valid, p_0x])),
            Err(ReportError::InvalidPaymentTxid { .. })
        ));

        // Mixed-case valid 64-hex txid succeeds.
        let mut p_mixed = sample_report_payment("aB", DetectedPool::Sapling, 0, 10_000, 120, 200);
        p_mixed.txid = format!("{}Ab", "cD".repeat(31));
        verify_report_json(&sign_payments(vec![p_mixed]))
            .expect("mixed-case 64-hex txid must verify");
    }

    #[test]
    fn issue9_semantic_verify_enforces_csv_semantic_match_and_strict_columns() {
        let dir = make_isolated_temp_dir("issue9_csv_semantic");
        let sk = SigningKey::from_bytes(&[21u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());

        let write_signed_pair = |label: &str,
                                 meta: ReportMetadata,
                                 payments: Vec<ReportPayment>,
                                 csv_bytes: &[u8]|
         -> PathBuf {
            let sub = dir.join(label);
            fs::create_dir_all(&sub).unwrap();
            let report = sign_report_fixture_with_csv_len(
                &sk,
                meta,
                default_methodology(&[]),
                summarize_report_payments(&payments).unwrap(),
                payments,
                sha256_hex(csv_bytes),
                csv_bytes.len() as u64,
            );
            let json_path = sub.join("audit_report.json");
            let csv_path = sub.join("audit_report.csv");
            fs::write(&json_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
            fs::write(&csv_path, csv_bytes).unwrap();
            json_path
        };

        let p = sample_report_payment("11", DetectedPool::Sapling, 0, 10_000, 120, 200);
        let good_csv =
            String::from_utf8(render_audit_report_csv(std::slice::from_ref(&p), false).unwrap())
                .unwrap();

        // 1. Tampered amount in CSV with matching csv_sha256 -> CsvContentMismatch.
        let tampered_amt_csv = good_csv.replace("10000,0.00010000", "99999,0.00099999");
        assert_ne!(tampered_amt_csv, good_csv);
        let err = verify_report_file(
            &write_signed_pair(
                "modern_tampered_amt",
                sample_modern_metadata(&sk),
                vec![p.clone()],
                tampered_amt_csv.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("tampered CSV amount with valid csv_sha256 must fail");
        assert!(matches!(err, ReportError::CsvContentMismatch(_)));

        // 2. Tampered txid in CSV with matching csv_sha256 -> CsvContentMismatch.
        let tampered_txid_csv = good_csv.replace(&"11".repeat(32), &"22".repeat(32));
        let err = verify_report_file(
            &write_signed_pair(
                "modern_tampered_txid",
                sample_modern_metadata(&sk),
                vec![p.clone()],
                tampered_txid_csv.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("tampered CSV txid with valid csv_sha256 must fail");
        assert!(matches!(err, ReportError::CsvContentMismatch(_)));

        // 3. Modern CSV with unknown column, duplicated column, and unknown memo_status -> CsvMemoPolicyViolation.
        let unknown_col_csv = good_csv
            .replace("memo_status\n", "memo_status,extra_col\n")
            .replace(",empty\n", ",empty,val\n");
        let err = verify_report_file(
            &write_signed_pair(
                "modern_unknown_col",
                sample_modern_metadata(&sk),
                vec![p.clone()],
                unknown_col_csv.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("modern CSV with unknown column must fail");
        assert!(matches!(err, ReportError::CsvMemoPolicyViolation(_)));

        let dup_col_csv = good_csv
            .replace("memo_status\n", "memo_status,network\n")
            .replace(",empty\n", ",empty,regtest\n");
        let err = verify_report_file(
            &write_signed_pair(
                "modern_dup_col",
                sample_modern_metadata(&sk),
                vec![p.clone()],
                dup_col_csv.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("modern CSV with duplicate column must fail");
        assert!(matches!(err, ReportError::CsvMemoPolicyViolation(_)));

        let bad_status_csv = good_csv.replace(",empty\n", ",bogus_status\n");
        let err = verify_report_file(
            &write_signed_pair(
                "modern_bad_status",
                sample_modern_metadata(&sk),
                vec![p],
                bad_status_csv.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect_err("modern CSV with unknown memo_status must fail");
        assert!(matches!(err, ReportError::CsvMemoPolicyViolation(_)));

        // 4. Legacy 0.1.0 CSV: valid 12-col redacted and 13-col included succeed; unknown/dup col and bad memo_status fail.
        let mut legacy_meta = sample_modern_metadata(&sk);
        legacy_meta.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        legacy_meta.tool_version = "0.1.0".to_string();
        legacy_meta.report_id = None;
        legacy_meta.signing_key_fingerprint = None;
        legacy_meta.scanned_ranges.clear();
        legacy_meta.unscanned_gaps = None;
        legacy_meta.coverage_complete = None;
        legacy_meta.min_confirmations_applied = None;
        legacy_meta.excluded_unconfirmed_count = None;
        legacy_meta.end_block_hash = String::new();
        let mut legacy_p = sample_report_payment("33", DetectedPool::Sapling, 0, 50_000, 120, 200);
        legacy_p.confirmations = None;
        legacy_p.verification_status = None;
        legacy_p.risk_assessment = None;

        let leg_hdr = "network,block_height,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,classification,limitations,memo_status";
        let leg_row = format!(
            "regtest,120,{},sapling,0,50000,0.00050000,true,false,Insufficient information / Unverifiable,Synthetic test payment.,empty",
            legacy_p.txid
        );
        let leg_ok = format!("{leg_hdr}\n{leg_row}\n");
        let verified = verify_report_file(
            &write_signed_pair(
                "legacy_ok_12",
                legacy_meta.clone(),
                vec![legacy_p.clone()],
                leg_ok.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("valid legacy 12-col CSV must verify");
        assert!(
            verified
                .legacy_exemptions
                .iter()
                .any(|e| e == "legacy_csv_column_layout")
        );

        let mut leg_meta_memo = legacy_meta.clone();
        leg_meta_memo.memos_included = true;
        let mut leg_p_memo = legacy_p.clone();
        leg_p_memo.memo_status = MemoStatus::Text;
        leg_p_memo.memo = Some("synthetic memo".to_string());
        let leg_ok_13 = format!(
            "{leg_hdr},memo\nregtest,120,{},sapling,0,50000,0.00050000,true,false,Insufficient information / Unverifiable,Synthetic test payment.,text,synthetic memo\n",
            leg_p_memo.txid
        );
        verify_report_file(
            &write_signed_pair(
                "legacy_ok_13",
                leg_meta_memo,
                vec![leg_p_memo],
                leg_ok_13.as_bytes(),
            ),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("valid legacy 13-col CSV must verify");

        let leg_unknown = format!("{leg_hdr},unexpected\n{leg_row},foo\n");
        assert!(matches!(
            verify_report_file(
                &write_signed_pair(
                    "legacy_unknown_col",
                    legacy_meta.clone(),
                    vec![legacy_p.clone()],
                    leg_unknown.as_bytes(),
                ),
                VerifyOptions {
                    expected_pubkey: Some(&pk_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::CsvMemoPolicyViolation(_))
        ));

        let leg_dup = format!("{leg_hdr},memo_status\n{leg_row},empty\n");
        assert!(matches!(
            verify_report_file(
                &write_signed_pair(
                    "legacy_dup_col",
                    legacy_meta.clone(),
                    vec![legacy_p.clone()],
                    leg_dup.as_bytes(),
                ),
                VerifyOptions {
                    expected_pubkey: Some(&pk_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::CsvMemoPolicyViolation(_))
        ));

        let leg_bad_status = leg_ok.replace(",empty\n", ",unknown_status\n");
        assert!(matches!(
            verify_report_file(
                &write_signed_pair(
                    "legacy_bad_status",
                    legacy_meta,
                    vec![legacy_p],
                    leg_bad_status.as_bytes(),
                ),
                VerifyOptions {
                    expected_pubkey: Some(&pk_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::CsvMemoPolicyViolation(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue11_export_fails_closed_when_signing_key_missing_without_explicit_flag() {
        let dir = make_isolated_temp_dir("issue11_missing_key");
        let db_path = dir.join("audit.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_dir = dir.join("bundle");

        let mut store = AuditStore::open(&db_path).expect("open db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"ab".repeat(32),
                20,
                &[],
            )
            .expect("seed scan run");
        drop(store);

        let err = export_reports(&db_path, &key_path, &out_dir, false, None, 1, None, false)
            .expect_err("export without key and without --generate-signing-key must fail");
        let msg = err.to_string();
        assert!(matches!(err, ReportError::SigningKeyNotFound(_)));
        assert!(msg.contains("init-signing-key"), "got: {msg}");
        assert!(msg.contains("--generate-signing-key"), "got: {msg}");
        assert!(!key_path.exists(), "key file must not be created");
        assert!(
            !key_path.parent().unwrap().exists(),
            "key parent dir must not be created"
        );
        assert!(!out_dir.exists(), "out_dir must not be created");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue11_init_signing_key_creates_0600_key_and_rejects_overwrite() {
        let dir = make_isolated_temp_dir("issue11_init_key");
        let key_path = dir.join("keys").join("signing.key");

        let init = init_signing_key(&key_path).expect("init signing key");
        assert_eq!(init.algorithm, SIGNATURE_ALGORITHM);
        assert_eq!(init.public_key_hex.len(), 64);
        assert_eq!(init.signing_key_fingerprint.len(), 16);

        let raw = fs::read_to_string(&key_path).expect("read key");
        assert!(
            !init.public_key_hex.contains(raw.trim()),
            "init result must never echo private key"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(key_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }

        let err = init_signing_key(&key_path).expect_err("re-init must refuse overwrite");
        assert!(matches!(err, ReportError::SigningKeyAlreadyExists(_)));
        assert_eq!(fs::read_to_string(&key_path).unwrap(), raw);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue11_failed_export_has_zero_side_effects_even_with_generate_flag() {
        let dir = make_isolated_temp_dir("issue11_zero_side_effects");
        let end_hash = "cd".repeat(32);

        // 1. Ambiguous network DB
        let amb_db = dir.join("amb.db");
        let amb_key = dir.join("amb_keys").join("signing.key");
        let amb_out = dir.join("amb_out");
        let mut s_amb = AuditStore::open(&amb_db).unwrap();
        s_amb
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &end_hash,
                20,
                &[],
            )
            .unwrap();
        s_amb
            .record_scan_run(
                "mainnet",
                "https://zec.rocks:443",
                1,
                10,
                &end_hash,
                20,
                &[],
            )
            .unwrap();
        drop(s_amb);

        let err_amb = export_reports(&amb_db, &amb_key, &amb_out, false, None, 1, None, true)
            .expect_err("ambiguous network export must fail");
        assert!(matches!(
            err_amb,
            ReportError::Store(StoreError::AmbiguousNetwork { .. })
        ));
        assert!(!amb_key.exists());
        assert!(!amb_key.parent().unwrap().exists());
        assert!(!amb_out.exists());

        // 2. Pending rollback recovery
        let rb_db = dir.join("rb.db");
        let rb_key = dir.join("rb_keys").join("signing.key");
        let rb_out = dir.join("rb_out");
        let mut s_rb = AuditStore::open(&rb_db).unwrap();
        s_rb.record_scan_run(
            "regtest",
            "http://127.0.0.1:28137",
            1,
            20,
            &end_hash,
            20,
            &[],
        )
        .unwrap();
        s_rb.rollback_from_height("regtest", 15).unwrap();
        drop(s_rb);

        let err_rb = export_reports(
            &rb_db,
            &rb_key,
            &rb_out,
            false,
            None,
            1,
            Some("regtest"),
            true,
        )
        .expect_err("pending rollback export must fail");
        assert!(matches!(
            err_rb,
            ReportError::PendingRollbackRecovery { .. }
        ));
        assert!(!rb_key.exists());
        assert!(!rb_key.parent().unwrap().exists());
        assert!(!rb_out.exists());

        // 3. Invalid end_block_hash
        let eh_db = dir.join("eh.db");
        let eh_key = dir.join("eh_keys").join("signing.key");
        let eh_out = dir.join("eh_out");
        let mut s_eh = AuditStore::open(&eh_db).unwrap();
        s_eh.record_scan_run("regtest", "http://127.0.0.1:28137", 1, 20, "", 20, &[])
            .unwrap();
        drop(s_eh);

        let err_eh = export_reports(
            &eh_db,
            &eh_key,
            &eh_out,
            false,
            None,
            1,
            Some("regtest"),
            true,
        )
        .expect_err("invalid end_block_hash export must fail");
        assert!(matches!(err_eh, ReportError::InvalidEndBlockHash { .. }));
        assert!(!eh_key.exists());
        assert!(!eh_key.parent().unwrap().exists());
        assert!(!eh_out.exists());

        // 4. Donation outside coverage (gap)
        let gap_db = dir.join("gap.db");
        let gap_key = dir.join("gap_keys").join("signing.key");
        let gap_out = dir.join("gap_out");
        let mut s_gap = AuditStore::open(&gap_db).unwrap();
        let payment = crate::scanner::DetectedPayment {
            network: "regtest",
            txid: "aa".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000,
            block_height: 15,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Sapling shielded test payment.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };
        s_gap
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &end_hash,
                20,
                &[payment],
            )
            .unwrap();
        s_gap
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                30,
                40,
                &end_hash,
                20,
                &[],
            )
            .unwrap();
        drop(s_gap);
        // Move the payment into the gap (height 25) via direct SQLite update.
        let conn = rusqlite::Connection::open(&gap_db).unwrap();
        conn.execute("UPDATE donations SET block_height = 25", [])
            .unwrap();
        drop(conn);

        let err_gap = export_reports(
            &gap_db,
            &gap_key,
            &gap_out,
            false,
            None,
            1,
            Some("regtest"),
            true,
        )
        .expect_err("donation outside coverage export must fail");
        assert!(matches!(
            err_gap,
            ReportError::DonationOutsideCoverage { .. }
        ));
        assert!(!gap_key.exists());
        assert!(!gap_key.parent().unwrap().exists());
        assert!(!gap_out.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue11_concurrent_first_run_key_generation_single_winner_no_partial_reads() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let dir = make_isolated_temp_dir("issue11_concurrent_keygen");
        let key_path = Arc::new(dir.join("shared").join("signing.key"));
        let workers = 16usize;
        let readers = 4usize;
        let barrier = Arc::new(Barrier::new(workers + readers));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let mut handles = Vec::new();
        for _ in 0..workers {
            let kp = Arc::clone(&key_path);
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                bar.wait();
                load_or_generate_signing_key(&kp).expect("concurrent keygen must not error")
            }));
        }
        let mut reader_handles = Vec::new();
        for _ in 0..readers {
            let kp = Arc::clone(&key_path);
            let bar = Arc::clone(&barrier);
            let done_flag = Arc::clone(&done);
            reader_handles.push(thread::spawn(move || {
                bar.wait();
                while !done_flag.load(std::sync::atomic::Ordering::Acquire) {
                    match load_existing_signing_key(&kp) {
                        Ok(_) => {}
                        Err(ReportError::SigningKeyNotFound(_)) => {}
                        Err(other) => panic!("observed partial or corrupt key: {other}"),
                    }
                }
            }));
        }

        let mut winners = 0usize;
        let mut pubkeys = HashSet::new();
        for h in handles {
            let (sk, generated) = h.join().expect("worker thread panicked");
            if generated {
                winners += 1;
            }
            pubkeys.insert(hex::encode(sk.verifying_key().to_bytes()));
        }
        done.store(true, std::sync::atomic::Ordering::Release);
        for rh in reader_handles {
            rh.join().expect("reader thread panicked");
        }

        assert_eq!(winners, 1, "exactly one caller must win key creation");
        assert_eq!(pubkeys.len(), 1, "all callers must agree on the single key");
        let entries: Vec<String> = fs::read_dir(key_path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["signing.key".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue11_refuses_symlinked_key_and_symlinked_parent_directories() {
        use std::os::unix::fs::symlink;

        let dir = make_isolated_temp_dir("issue11_symlinks");
        let real_dir = dir.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sym_parent = dir.join("sym_parent");
        symlink(&real_dir, &sym_parent).unwrap();

        let key_via_sym_parent = sym_parent.join("signing.key");
        assert!(matches!(
            init_signing_key(&key_via_sym_parent),
            Err(ReportError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            load_or_generate_signing_key(&key_via_sym_parent),
            Err(ReportError::SymlinkNotAllowed(_))
        ));

        // Even if the key exists inside real_dir, loading it through sym_parent must fail.
        let real_key = real_dir.join("signing.key");
        init_signing_key(&real_key).unwrap();
        assert!(matches!(
            load_existing_signing_key(&key_via_sym_parent),
            Err(ReportError::SymlinkNotAllowed(_))
        ));

        // Deeper non-existent child under symlinked ancestor must also fail.
        let deep_via_sym = sym_parent.join("nested").join("deep.key");
        assert!(matches!(
            init_signing_key(&deep_via_sym),
            Err(ReportError::SymlinkNotAllowed(_))
        ));

        // Symlinked out_dir must fail before touching SQLite or generating key.
        let db_path = dir.join("db.sqlite");
        let mut store = AuditStore::open(&db_path).unwrap();
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"ab".repeat(32),
                20,
                &[],
            )
            .unwrap();
        drop(store);
        let sym_out = dir.join("sym_out");
        let real_out = dir.join("real_out");
        fs::create_dir_all(&real_out).unwrap();
        symlink(&real_out, &sym_out).unwrap();
        let fresh_key = dir.join("fresh.key");
        assert!(matches!(
            export_reports(&db_path, &fresh_key, &sym_out, false, None, 1, None, true),
            Err(ReportError::SymlinkNotAllowed(_))
        ));
        assert!(!fresh_key.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue11_key_permission_setting_failure_is_fatal() {
        let dir = make_isolated_temp_dir("issue11_perm_fatal");

        // 1. Failure setting file permissions (0600) is fatal and cleans up temp file.
        let key_path = dir.join("existing").join("signing.key");
        fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                key_path.parent().unwrap(),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        let err_file = write_signing_key_atomic_with_hooks(
            &key_path,
            &format!("{}\n", "11".repeat(32)),
            true,
            |_| Ok(()),
            |_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            fill_random_bytes,
        )
        .expect_err("file permission failure must be fatal");
        assert!(matches!(err_file, ReportError::KeyPermissionFailed));
        assert!(!key_path.exists());
        assert!(
            fs::read_dir(key_path.parent().unwrap())
                .unwrap()
                .next()
                .is_none()
        );

        // 2. Failure setting newly created parent directory permissions (0700) is fatal.
        let nested_key = dir.join("new_dir").join("signing.key");
        let err_dir = write_signing_key_atomic_with_hooks(
            &nested_key,
            &format!("{}\n", "22".repeat(32)),
            true,
            |_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            |_| Ok(()),
            fill_random_bytes,
        )
        .expect_err("dir permission failure must be fatal");
        assert!(matches!(err_dir, ReportError::KeyPermissionFailed));
        assert!(!nested_key.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue14_tampered_and_stale_pdf_detected_by_verify() {
        let dir = make_isolated_temp_dir("issue14_pdf_tamper");
        let db_path = dir.join("audit.db");
        let key_path = dir.join("signing.key");
        let out_v1 = dir.join("bundle_v1");
        let out_v2 = dir.join("bundle_v2");

        let mut store = AuditStore::open(&db_path).unwrap();
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"aa".repeat(32),
                20,
                &[],
            )
            .unwrap();
        drop(store);

        let exp1 = export_reports(
            &db_path,
            &key_path,
            &out_v1,
            false,
            Some("Org Gen 1"),
            1,
            None,
            true,
        )
        .unwrap();
        let exp2 = export_reports(
            &db_path,
            &key_path,
            &out_v2,
            false,
            Some("Org Gen 2"),
            1,
            None,
            false,
        )
        .unwrap();
        assert_ne!(exp1.pdf_sha256, exp2.pdf_sha256);

        let json2 = out_v2.join("audit_report.json");
        let pdf1 = out_v1.join("audit_report.pdf");
        let pdf2 = out_v2.join("audit_report.pdf");

        // Fresh v2 bundle passes.
        verify_report_file(
            &json2,
            VerifyOptions {
                expected_pubkey: Some(&exp2.public_key_hex),
                ..Default::default()
            },
        )
        .expect("valid 1.1.0 bundle must pass");

        // Explicit --pdf with stale v1 PDF fails.
        assert!(matches!(
            verify_report_file(
                &json2,
                VerifyOptions {
                    pdf_override: Some(&pdf1),
                    expected_pubkey: Some(&exp2.public_key_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::PdfHashMismatch)
        ));

        // Sibling stale v1 PDF beside valid v2 JSON+CSV fails automatically.
        let saved_pdf2 = fs::read(&pdf2).unwrap();
        fs::copy(&pdf1, &pdf2).unwrap();
        assert!(matches!(
            verify_report_file(
                &json2,
                VerifyOptions {
                    expected_pubkey: Some(&exp2.public_key_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::PdfHashMismatch)
        ));

        // Single-byte tampered PDF fails.
        let mut tampered_pdf = saved_pdf2.clone();
        tampered_pdf.push(b' ');
        fs::write(&pdf2, &tampered_pdf).unwrap();
        assert!(matches!(
            verify_report_file(
                &json2,
                VerifyOptions {
                    expected_pubkey: Some(&exp2.public_key_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::PdfHashMismatch)
        ));
        fs::write(&pdf2, &saved_pdf2).unwrap();

        // Stripped bundle_manifest from 1.1.0 JSON fails.
        let orig_json2 = fs::read_to_string(&json2).unwrap();
        let mut stripped: serde_json::Value = serde_json::from_str(&orig_json2).unwrap();
        stripped.as_object_mut().unwrap().remove("bundle_manifest");
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&stripped).unwrap()),
            Err(ReportError::MissingBundleManifest)
        ));

        // Transplanted valid bundle_manifest from v1 report (same signing key!) fails.
        let orig_json1 = fs::read_to_string(out_v1.join("audit_report.json")).unwrap();
        let val1: serde_json::Value = serde_json::from_str(&orig_json1).unwrap();
        let mut transplanted: serde_json::Value = serde_json::from_str(&orig_json2).unwrap();
        transplanted["bundle_manifest"] = val1["bundle_manifest"].clone();
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&transplanted).unwrap()),
            Err(ReportError::BundleManifestMismatch(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue14_bundle_publish_crash_simulation_never_leaves_mixed_bundle() {
        let dir = make_isolated_temp_dir("issue14_bundle_crash");
        let db_path = dir.join("audit.db");
        let key_path = dir.join("signing.key");
        let out_dir = dir.join("bundle");

        let mut store = AuditStore::open(&db_path).unwrap();
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"aa".repeat(32),
                20,
                &[],
            )
            .unwrap();
        let (sk, _) = load_or_generate_signing_key(&key_path).unwrap();
        let b1 = sign_prepared_report(
            prepare_unsigned_report(&store, false, Some("Gen 1"), 1, None).unwrap(),
            &sk,
        )
        .unwrap();
        let b2 = sign_prepared_report(
            prepare_unsigned_report(&store, false, Some("Gen 2"), 1, None).unwrap(),
            &sk,
        )
        .unwrap();
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        drop(store);

        // Publish Gen 1 cleanly.
        publish_report_bundle(&out_dir, &b1.json_bytes, &b1.csv_bytes, &b1.pdf_bytes).unwrap();

        // Simulate crashes before publish -> Gen 1 MUST remain intact & valid!
        for cp in [
            BundleCrashPoint::CsvWrite,
            BundleCrashPoint::JsonWrite,
            BundleCrashPoint::PdfWrite,
            BundleCrashPoint::StagingFsync,
            BundleCrashPoint::BackupRenameRollback,
        ] {
            let err = publish_report_bundle_inner(
                &out_dir,
                &b2.json_bytes,
                &b2.csv_bytes,
                &b2.pdf_bytes,
                Some(cp),
            )
            .expect_err("crash point must fail");
            assert!(matches!(err, ReportError::WriteReportFailed(_)));
            let verified = verify_report_file(
                &out_dir.join("audit_report.json"),
                VerifyOptions {
                    expected_pubkey: Some(&pk_hex),
                    ..Default::default()
                },
            )
            .expect("Gen 1 bundle must remain completely intact");
            assert_eq!(verified.report.metadata.issuer.as_deref(), Some("Gen 1"));
        }

        // Simulate crash after publish before backup cleanup -> Gen 2 MUST be complete & valid!
        let err_post = publish_report_bundle_inner(
            &out_dir,
            &b2.json_bytes,
            &b2.csv_bytes,
            &b2.pdf_bytes,
            Some(BundleCrashPoint::PublishBeforeCleanup),
        )
        .expect_err("post-publish crash must return error");
        assert!(matches!(err_post, ReportError::WriteReportFailed(_)));
        let verified2 = verify_report_file(
            &out_dir.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("Gen 2 bundle must be completely intact");
        assert_eq!(verified2.report.metadata.issuer.as_deref(), Some("Gen 2"));

        // Non-dedicated out_dir with unrelated file must be refused.
        let non_ded = dir.join("non_dedicated");
        fs::create_dir_all(&non_ded).unwrap();
        fs::write(non_ded.join("keep_me.txt"), b"important").unwrap();
        assert!(matches!(
            publish_report_bundle(&non_ded, &b2.json_bytes, &b2.csv_bytes, &b2.pdf_bytes),
            Err(ReportError::OutDirNotDedicatedBundleDir(_))
        ));
        assert!(non_ded.join("keep_me.txt").exists());

        // Hard crash after backup rename leaves out_dir absent (no mixed files) and backup valid.
        let hard_dir = dir.join("hard_crash_bundle");
        publish_report_bundle(&hard_dir, &b1.json_bytes, &b1.csv_bytes, &b1.pdf_bytes).unwrap();
        let _ = publish_report_bundle_inner(
            &hard_dir,
            &b2.json_bytes,
            &b2.csv_bytes,
            &b2.pdf_bytes,
            Some(BundleCrashPoint::BackupRenameHardCrash),
        )
        .unwrap_err();
        assert!(!hard_dir.exists(), "no mixed bundle left at final path");
        let backup = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with(".zecaudit_bundle_backup.hard_crash_bundle."))
            })
            .expect("backup dir exists for recovery");
        let recovered = verify_report_file(
            &backup.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("backup bundle must still be complete Gen 1");
        assert_eq!(recovered.report.metadata.issuer.as_deref(), Some("Gen 1"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue14_schema_1_1_0_contract_and_1_0_0_backward_compat() {
        let dir = make_isolated_temp_dir("issue14_schema_110");
        let sk = SigningKey::from_bytes(&[31u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let csv_bytes = render_audit_report_csv(&[], false).unwrap();
        let csv_hash = sha256_hex(&csv_bytes);

        // 1. Valid 1.0.0 fixture still verifies even with an unverified sibling PDF present.
        let mut m100 = sample_modern_metadata(&sk);
        m100.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        let r100 = sign_report_fixture(
            &sk,
            m100.clone(),
            default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_0_0, &[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        let d100 = dir.join("v100");
        fs::create_dir_all(&d100).unwrap();
        fs::write(
            d100.join("audit_report.json"),
            serde_json::to_string_pretty(&r100).unwrap(),
        )
        .unwrap();
        fs::write(d100.join("audit_report.csv"), &csv_bytes).unwrap();
        fs::write(d100.join("audit_report.pdf"), b"%PDF-1.7\nlegacy\n%%EOF\n").unwrap();
        verify_report_file(
            &d100.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("1.0.0 bundle with sibling PDF must still verify");

        // 2. 1.0.0 rejects 1.1.0-only fields.
        let mut m100_pc = m100.clone();
        m100_pc.pool_coverage = Some(PoolCoverage {
            transparent: PoolCoverageEntry {
                status: PoolCoverageStatus::Scanned,
                scanned_ranges: vec!["100..=200".to_string()],
            },
            sapling: PoolCoverageEntry {
                status: PoolCoverageStatus::NotScanned,
                scanned_ranges: Vec::new(),
            },
            orchard: PoolCoverageEntry {
                status: PoolCoverageStatus::NotRecorded,
                scanned_ranges: Vec::new(),
            },
            ironwood: PoolCoverageEntry {
                status: PoolCoverageStatus::Partial,
                scanned_ranges: vec!["100..=150".to_string()],
            },
        });
        let r100_pc = sign_report_fixture(
            &sk,
            m100_pc,
            default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_0_0, &[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r100_pc).unwrap()),
            Err(ReportError::UnsupportedFieldForSchemaVersion {
                field: "metadata.pool_coverage",
                ..
            })
        ));

        // 3. Valid 1.1.0 with frozen pool_coverage and missing_prev_hash_override passes.
        let mut m110 = sample_modern_metadata(&sk);
        m110.pool_coverage = Some(PoolCoverage {
            transparent: PoolCoverageEntry {
                status: PoolCoverageStatus::Scanned,
                scanned_ranges: vec!["100..=200".to_string()],
            },
            sapling: PoolCoverageEntry {
                status: PoolCoverageStatus::NotScanned,
                scanned_ranges: Vec::new(),
            },
            orchard: PoolCoverageEntry {
                status: PoolCoverageStatus::NotRecorded,
                scanned_ranges: Vec::new(),
            },
            ironwood: PoolCoverageEntry {
                status: PoolCoverageStatus::Partial,
                scanned_ranges: vec!["100..=120".to_string(), "150..=200".to_string()],
            },
        });
        m110.missing_prev_hash_override = Some(MissingPrevHashOverride {
            used: true,
            affected_scan_runs: 1,
            missing_prev_hash_blocks: 3,
            unrecorded_scan_runs: None,
        });
        let r110 = sign_report_fixture_with_csv_len(
            &sk,
            m110.clone(),
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
            csv_bytes.len() as u64,
        );
        verify_report_json(&serde_json::to_string(&r110).unwrap())
            .expect("valid 1.1.0 with frozen optional fields must verify");

        // 4. Invalid pool_coverage (not_scanned with ranges) fails closed.
        let mut bad_pc = m110.clone();
        bad_pc
            .pool_coverage
            .as_mut()
            .unwrap()
            .sapling
            .scanned_ranges = vec!["100..=110".to_string()];
        let r_bad_pc = sign_report_fixture(
            &sk,
            bad_pc,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_bad_pc).unwrap()),
            Err(ReportError::InvalidPoolCoverage(_))
        ));

        // 5. Invalid missing_prev_hash_override (used=false with nonzero blocks) fails closed.
        let mut bad_ov = m110;
        bad_ov.missing_prev_hash_override = Some(MissingPrevHashOverride {
            used: false,
            affected_scan_runs: 0,
            missing_prev_hash_blocks: 1,
            unrecorded_scan_runs: None,
        });
        let r_bad_ov = sign_report_fixture(
            &sk,
            bad_ov,
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash,
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_bad_ov).unwrap()),
            Err(ReportError::InvalidMissingPrevHashOverride(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue14_missing_prev_hash_override_persisted_to_db_and_signed_in_1_1_0_report() {
        let dir = make_isolated_temp_dir("issue14_prev_hash_db");
        let end_hash = "ef".repeat(32);
        let sk = SigningKey::from_bytes(&[33u8; 32]);

        // Case A: Strict scan -> used: false
        let mut s_strict = AuditStore::open_in_memory().unwrap();
        s_strict
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                Some((false, 0)),
            )
            .unwrap();
        let (r_strict, _) = build_signed_report(&s_strict, &sk, false, None, 1, None).unwrap();
        assert_eq!(
            r_strict.metadata.missing_prev_hash_override,
            Some(MissingPrevHashOverride {
                used: false,
                affected_scan_runs: 0,
                missing_prev_hash_blocks: 0,
                unrecorded_scan_runs: None,
            })
        );

        // Case B: Legacy unrecorded (NULL) -> None (not recorded, never claims used: false)
        let mut s_null = AuditStore::open_in_memory().unwrap();
        s_null
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                None,
            )
            .unwrap();
        let (r_null, _) = build_signed_report(&s_null, &sk, false, None, 1, None).unwrap();
        assert_eq!(r_null.metadata.missing_prev_hash_override, None);
        let pdf_null = String::from_utf8_lossy(&render_audit_report_pdf(&r_null)).into_owned();
        assert!(pdf_null.contains("not recorded"));

        // Case C: Mixed legacy NULL + override run -> MUST report used: true!
        s_null
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                11,
                20,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                Some((true, 4)),
            )
            .unwrap();
        let (r_mixed, _) = build_signed_report(&s_null, &sk, false, None, 1, None).unwrap();
        assert_eq!(
            r_mixed.metadata.missing_prev_hash_override,
            Some(MissingPrevHashOverride {
                used: true,
                affected_scan_runs: 1,
                missing_prev_hash_blocks: 4,
                unrecorded_scan_runs: Some(1),
            })
        );
        let pdf_used = String::from_utf8_lossy(&render_audit_report_pdf(&r_mixed)).into_owned();
        assert!(pdf_used.contains("--allow-missing-prev-hash override accepted"));
        assert!(pdf_used.contains("4 block\\(s\\)") || pdf_used.contains("4 block(s)"));
        assert!(pdf_used.contains("unrecorded"));

        // Case D: Pre-migration read-only SQLite DB (columns absent) -> None (not recorded)
        let old_db = dir.join("old.db");
        let conn = rusqlite::Connection::open(&old_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                start_height INTEGER NOT NULL,
                end_height INTEGER NOT NULL,
                end_block_hash TEXT NOT NULL DEFAULT '',
                transparent_gap_limit INTEGER NOT NULL,
                detected_count INTEGER NOT NULL,
                newly_inserted INTEGER NOT NULL,
                already_recorded INTEGER NOT NULL,
                scanned_at_unix INTEGER NOT NULL
            );
            CREATE TABLE donations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT NOT NULL,
                txid TEXT NOT NULL,
                pool TEXT NOT NULL,
                output_index INTEGER NOT NULL,
                amount_zat INTEGER NOT NULL,
                block_height INTEGER NOT NULL,
                detected INTEGER NOT NULL,
                sender_identified INTEGER NOT NULL,
                classification TEXT NOT NULL,
                limitations TEXT NOT NULL,
                memo_status TEXT NOT NULL DEFAULT 'not_fetched',
                memo_text TEXT,
                first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
                UNIQUE(network, txid, pool, output_index)
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix)
             VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, ?1, 20, 0, 0, 0, 1700000000)",
            rusqlite::params![end_hash],
        )
        .unwrap();
        drop(conn);

        let ro_err = AuditStore::open_read_only(&old_db)
            .err()
            .expect("unmigrated pre-1.1.0 DB must be rejected in read-only mode");
        assert!(
            matches!(&ro_err, StoreError::InvalidSchema(msg) if msg.contains("open the database read-write first to migrate")),
            "unexpected error: {ro_err}"
        );
        // After read-write migration, read-only open succeeds and preserves unrecorded=None.
        let rw_old = AuditStore::open(&old_db).expect("migrate old_db read-write");
        drop(rw_old);
        let ro_old = AuditStore::open_read_only(&old_db).unwrap();
        let (r_old, _) = build_signed_report(&ro_old, &sk, false, None, 1, None).unwrap();
        assert_eq!(r_old.metadata.missing_prev_hash_override, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue14_override_zero_blocks_and_contradictory_verify_combinations() {
        let end_hash = "ab".repeat(32);
        let sk = SigningKey::from_bytes(&[41u8; 32]);
        let csv_bytes = render_audit_report_csv(&[], false).unwrap();
        let csv_hash = sha256_hex(&csv_bytes);

        // 1. CLI override flag passed, but 0 blocks omitted prev_hash -> used=false, affected=0, blocks=0.
        let mut s_zero = AuditStore::open_in_memory().unwrap();
        s_zero
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                Some((true, 0)),
            )
            .unwrap();
        let (r_zero, _) = build_signed_report(&s_zero, &sk, false, None, 1, None).unwrap();
        assert_eq!(
            r_zero.metadata.missing_prev_hash_override,
            Some(MissingPrevHashOverride {
                used: false,
                affected_scan_runs: 0,
                missing_prev_hash_blocks: 0,
                unrecorded_scan_runs: None,
            })
        );
        verify_report_json(&serde_json::to_string(&r_zero).unwrap())
            .expect("zero-block override report must verify");

        // 2. Rollback deletes an override run -> only surviving strict run contributes to coverage.
        s_zero
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                11,
                20,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                Some((true, 3)),
            )
            .unwrap();
        s_zero.rollback_from_height("regtest", 11).unwrap();
        let snap_after_rb = s_zero
            .load_report_snapshot(Some("regtest"))
            .unwrap()
            .unwrap();
        assert_eq!(
            snap_after_rb.missing_prev_hash_override,
            Some(crate::store::StoredPrevHashOverrideSummary {
                used: false,
                affected_scan_runs: 0,
                missing_prev_hash_blocks: 0,
                unrecorded_scan_runs: 0,
            })
        );

        // 3. Mixed NULL + strict run -> used=false with unrecorded_scan_runs=Some(1).
        let mut s_mixed_strict = AuditStore::open_in_memory().unwrap();
        s_mixed_strict
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                None,
            )
            .unwrap();
        s_mixed_strict
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                11,
                20,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                Some((false, 0)),
            )
            .unwrap();
        let (r_ms, _) = build_signed_report(&s_mixed_strict, &sk, false, None, 1, None).unwrap();
        assert_eq!(
            r_ms.metadata.missing_prev_hash_override,
            Some(MissingPrevHashOverride {
                used: false,
                affected_scan_runs: 0,
                missing_prev_hash_blocks: 0,
                unrecorded_scan_runs: Some(1),
            })
        );
        verify_report_json(&serde_json::to_string(&r_ms).unwrap())
            .expect("mixed NULL+strict report must verify");

        let pdf_ms = String::from_utf8_lossy(&render_audit_report_pdf(&r_ms)).into_owned();
        assert!(
            pdf_ms.contains("but 1")
                && pdf_ms.contains("contributing")
                && pdf_ms.contains("lacked recorded"),
            "pdf_ms missing unrecorded warning"
        );

        // 4. Verify rejects contradictory override combinations.
        let bad_cases = vec![
            (
                "used=true zero blocks zero runs",
                MissingPrevHashOverride {
                    used: true,
                    affected_scan_runs: 0,
                    missing_prev_hash_blocks: 0,
                    unrecorded_scan_runs: None,
                },
            ),
            (
                "used=true zero blocks nonzero runs",
                MissingPrevHashOverride {
                    used: true,
                    affected_scan_runs: 1,
                    missing_prev_hash_blocks: 0,
                    unrecorded_scan_runs: None,
                },
            ),
            (
                "used=true zero runs nonzero blocks",
                MissingPrevHashOverride {
                    used: true,
                    affected_scan_runs: 0,
                    missing_prev_hash_blocks: 2,
                    unrecorded_scan_runs: None,
                },
            ),
            (
                "used=true affected > blocks",
                MissingPrevHashOverride {
                    used: true,
                    affected_scan_runs: 3,
                    missing_prev_hash_blocks: 2,
                    unrecorded_scan_runs: None,
                },
            ),
            (
                "used=false nonzero affected",
                MissingPrevHashOverride {
                    used: false,
                    affected_scan_runs: 1,
                    missing_prev_hash_blocks: 0,
                    unrecorded_scan_runs: None,
                },
            ),
            (
                "used=false nonzero blocks",
                MissingPrevHashOverride {
                    used: false,
                    affected_scan_runs: 0,
                    missing_prev_hash_blocks: 1,
                    unrecorded_scan_runs: None,
                },
            ),
            (
                "all runs unrecorded while override object present",
                MissingPrevHashOverride {
                    used: false,
                    affected_scan_runs: 0,
                    missing_prev_hash_blocks: 0,
                    unrecorded_scan_runs: Some(3),
                },
            ),
            (
                "affected + unrecorded exceeds total_scan_runs",
                MissingPrevHashOverride {
                    used: true,
                    affected_scan_runs: 2,
                    missing_prev_hash_blocks: 2,
                    unrecorded_scan_runs: Some(2),
                },
            ),
        ];

        for (label, ov) in bad_cases {
            let mut m = sample_modern_metadata(&sk);
            m.total_scan_runs = 3;
            m.missing_prev_hash_override = Some(ov);
            let r = sign_report_fixture(
                &sk,
                m,
                default_methodology(&[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                csv_hash.clone(),
            );
            let err = verify_report_json(&serde_json::to_string(&r).unwrap())
                .expect_err(&format!("{label} must fail"));
            assert!(
                matches!(err, ReportError::InvalidMissingPrevHashOverride(_)),
                "{label}: unexpected error {err}"
            );
        }
    }

    #[test]
    fn issue14_pool_coverage_strict_semantic_consistency() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let csv_bytes = render_audit_report_csv(&[], false).unwrap();
        let csv_hash = sha256_hex(&csv_bytes);

        let gapped_meta = || {
            let mut m = sample_modern_metadata(&sk);
            m.start_height = 100;
            m.end_height = 300;
            m.scanned_ranges = vec!["100..=150".to_string(), "250..=300".to_string()];
            m.unscanned_gaps = Some(vec!["151..=249".to_string()]);
            m.coverage_complete = Some(false);
            m.scanned_height_range = "100..=150, 250..=300 (GAPS: 151..=249)".to_string();
            m
        };
        let gapped_gaps = vec!["151..=249".to_string()];

        let check_entry = |entry: PoolCoverageEntry, gapped: bool| -> Result<(), ReportError> {
            let mut m = if gapped {
                gapped_meta()
            } else {
                sample_modern_metadata(&sk)
            };
            m.pool_coverage = Some(PoolCoverage {
                transparent: entry,
                sapling: PoolCoverageEntry {
                    status: PoolCoverageStatus::NotScanned,
                    scanned_ranges: Vec::new(),
                },
                orchard: PoolCoverageEntry {
                    status: PoolCoverageStatus::NotRecorded,
                    scanned_ranges: Vec::new(),
                },
                ironwood: PoolCoverageEntry {
                    status: PoolCoverageStatus::Scanned,
                    scanned_ranges: m.scanned_ranges.clone(),
                },
            });
            let meth = if gapped {
                default_methodology(&gapped_gaps)
            } else {
                default_methodology(&[])
            };
            let r = sign_report_fixture(
                &sk,
                m,
                meth,
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                csv_hash.clone(),
            );
            verify_report_json(&serde_json::to_string(&r).unwrap()).map(|_| ())
        };

        // Valid cases
        check_entry(
            PoolCoverageEntry {
                status: PoolCoverageStatus::Scanned,
                scanned_ranges: vec!["100..=200".to_string()],
            },
            false,
        )
        .expect("valid contiguous scanned");
        check_entry(
            PoolCoverageEntry {
                status: PoolCoverageStatus::Scanned,
                scanned_ranges: vec!["100..=150".to_string(), "250..=300".to_string()],
            },
            true,
        )
        .expect("valid gapped scanned");
        check_entry(
            PoolCoverageEntry {
                status: PoolCoverageStatus::Partial,
                scanned_ranges: vec!["100..=120".to_string(), "260..=300".to_string()],
            },
            true,
        )
        .expect("valid gapped partial");
        check_entry(
            PoolCoverageEntry {
                status: PoolCoverageStatus::NotScanned,
                scanned_ranges: Vec::new(),
            },
            false,
        )
        .expect("valid not_scanned");
        check_entry(
            PoolCoverageEntry {
                status: PoolCoverageStatus::NotRecorded,
                scanned_ranges: Vec::new(),
            },
            false,
        )
        .expect("valid not_recorded");

        // Invalid cases
        let bad_cases = vec![
            (
                "scanned with empty ranges",
                false,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::Scanned,
                    scanned_ranges: Vec::new(),
                },
            ),
            (
                "scanned with mismatched partial ranges",
                false,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::Scanned,
                    scanned_ranges: vec!["100..=150".to_string()],
                },
            ),
            (
                "partial with empty ranges",
                false,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::Partial,
                    scanned_ranges: Vec::new(),
                },
            ),
            (
                "partial covering full ranges",
                false,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::Partial,
                    scanned_ranges: vec!["100..=200".to_string()],
                },
            ),
            (
                "partial outside report bounds",
                false,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::Partial,
                    scanned_ranges: vec!["99..=150".to_string()],
                },
            ),
            (
                "partial bridging across unscanned gap",
                true,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::Partial,
                    scanned_ranges: vec!["140..=260".to_string()],
                },
            ),
            (
                "partial with unmerged adjacent ranges",
                false,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::Partial,
                    scanned_ranges: vec!["100..=120".to_string(), "121..=140".to_string()],
                },
            ),
            (
                "not_scanned with non-empty ranges",
                false,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::NotScanned,
                    scanned_ranges: vec!["100..=110".to_string()],
                },
            ),
            (
                "not_recorded with non-empty ranges",
                false,
                PoolCoverageEntry {
                    status: PoolCoverageStatus::NotRecorded,
                    scanned_ranges: vec!["100..=110".to_string()],
                },
            ),
        ];

        for (label, gapped, entry) in bad_cases {
            let err = check_entry(entry, gapped).expect_err(&format!("{label} must fail"));
            assert!(
                matches!(err, ReportError::InvalidPoolCoverage(_)),
                "{label}: unexpected error {err}"
            );
        }
    }

    #[test]
    fn issue14_startup_recovery_orphan_backup_stale_staging_and_post_publish_warnings() {
        let dir = make_isolated_temp_dir("issue14_bundle_recovery");
        let db_path = dir.join("audit.db");
        let key_path = dir.join("signing.key");
        let out_dir = dir.join("bundle");

        let mut store = AuditStore::open(&db_path).unwrap();
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"aa".repeat(32),
                20,
                &[],
            )
            .unwrap();
        let (sk, _) = load_or_generate_signing_key(&key_path).unwrap();
        let b1 = sign_prepared_report(
            prepare_unsigned_report(&store, false, Some("Gen 1"), 1, None).unwrap(),
            &sk,
        )
        .unwrap();
        let b2 = sign_prepared_report(
            prepare_unsigned_report(&store, false, Some("Gen 2"), 1, None).unwrap(),
            &sk,
        )
        .unwrap();
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        drop(store);

        // 1. Hard crash after backup rename leaves out_dir missing and scoped backup present.
        publish_report_bundle(&out_dir, &b1.json_bytes, &b1.csv_bytes, &b1.pdf_bytes).unwrap();
        let _ = publish_report_bundle_inner(
            &out_dir,
            &b2.json_bytes,
            &b2.csv_bytes,
            &b2.pdf_bytes,
            Some(BundleCrashPoint::BackupRenameHardCrash),
        )
        .unwrap_err();
        assert!(!out_dir.exists());

        // Unrelated sibling backup/staging for a DIFFERENT out_dir must NOT be touched.
        let other_backup = dir.join(format!(
            ".zecaudit_bundle_backup.bundle_other.999999.{}",
            "11".repeat(16)
        ));
        fs::create_dir(&other_backup).unwrap();
        fs::write(other_backup.join("audit_report.json"), b"{}").unwrap();

        // Next export crashes during staging, yet MUST recover the orphan backup back to out_dir!
        let _ = publish_report_bundle_inner(
            &out_dir,
            &b2.json_bytes,
            &b2.csv_bytes,
            &b2.pdf_bytes,
            Some(BundleCrashPoint::CsvWrite),
        )
        .unwrap_err();
        assert!(
            out_dir.exists(),
            "orphan backup must be restored to out_dir"
        );
        assert!(
            other_backup.exists(),
            "unrelated sibling backup must remain untouched"
        );
        let recovered = verify_report_file(
            &out_dir.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("recovered Gen 1 bundle must verify");
        assert_eq!(recovered.report.metadata.issuer.as_deref(), Some("Gen 1"));

        // 2. Stale staging directory with strictly bundle files is cleaned up with a warning.
        let stale_ok = dir.join(format!(
            ".zecaudit_bundle_staging.bundle.999998.{}",
            "22".repeat(16)
        ));
        fs::create_dir(&stale_ok).unwrap();
        fs::write(stale_ok.join("audit_report.csv"), b"old").unwrap();
        let pub_ok =
            publish_report_bundle(&out_dir, &b2.json_bytes, &b2.csv_bytes, &b2.pdf_bytes).unwrap();
        assert!(!stale_ok.exists());
        assert!(
            pub_ok
                .warnings
                .iter()
                .any(|w| w.contains("removed stale staging directory"))
        );

        // 3. Stale staging with foreign file is REFUSED without deleting the foreign file.
        let stale_bad = dir.join(format!(
            ".zecaudit_bundle_staging.bundle.999997.{}",
            "33".repeat(16)
        ));
        fs::create_dir(&stale_bad).unwrap();
        let foreign_file = stale_bad.join("keep_me.txt");
        fs::write(&foreign_file, b"important").unwrap();
        let err_stale =
            publish_report_bundle(&out_dir, &b1.json_bytes, &b1.csv_bytes, &b1.pdf_bytes)
                .expect_err("stale staging with foreign file must be refused");
        assert!(matches!(
            err_stale,
            ReportError::OutDirNotDedicatedBundleDir(_)
        ));
        assert!(foreign_file.exists(), "foreign file must NOT be deleted");
        fs::remove_file(&foreign_file).unwrap();
        fs::remove_dir(&stale_bad).unwrap();

        // 4. Orphan backup with foreign file when out_dir is missing is REFUSED safely.
        let bad_out = dir.join("orphan_bad");
        let bad_orphan = dir.join(format!(
            ".zecaudit_bundle_backup.orphan_bad.999996.{}",
            "44".repeat(16)
        ));
        fs::create_dir(&bad_orphan).unwrap();
        let bad_orphan_file = bad_orphan.join("evil.txt");
        fs::write(&bad_orphan_file, b"preserve").unwrap();
        let err_orphan =
            publish_report_bundle(&bad_out, &b1.json_bytes, &b1.csv_bytes, &b1.pdf_bytes)
                .expect_err("orphan backup with foreign file must fail closed");
        assert!(matches!(
            err_orphan,
            ReportError::OutDirNotDedicatedBundleDir(_)
        ));
        assert!(!bad_out.exists());
        assert!(bad_orphan_file.exists());

        // 5. Post-publish fsync failure surfaces explicit warning while bundle IS live.
        let pub_fsync = publish_report_bundle_inner(
            &out_dir,
            &b1.json_bytes,
            &b1.csv_bytes,
            &b1.pdf_bytes,
            Some(BundleCrashPoint::PostPublishFsyncFailure),
        )
        .expect("post-publish fsync failure must return Ok with warning");
        assert!(
            pub_fsync
                .warnings
                .iter()
                .any(|w| w.contains("IS LIVE") && w.contains("fsync failed"))
        );

        // 6. Foreign file injected into backup before cleanup: new bundle IS live, backup kept, warning emitted.
        let pub_foreign = publish_report_bundle_inner(
            &out_dir,
            &b2.json_bytes,
            &b2.csv_bytes,
            &b2.pdf_bytes,
            Some(BundleCrashPoint::InjectForeignFileInBackup),
        )
        .expect("post-publish cleanup failure must return Ok with warning");
        assert!(
            pub_foreign
                .warnings
                .iter()
                .any(|w| w.contains("IS LIVE") && w.contains(".zecaudit_bundle_backup.bundle."))
        );
        let leftover = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with(".zecaudit_bundle_backup.bundle."))
            })
            .expect("leftover backup dir must remain when foreign file is present");
        assert!(leftover.join("foreign_keep.txt").exists());
        let live = verify_report_file(
            &out_dir.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("new Gen 2 bundle must be live and valid");
        assert_eq!(live.report.metadata.issuer.as_deref(), Some("Gen 2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue14_pdf_absence_never_silent_in_verify() {
        let dir = make_isolated_temp_dir("issue14_pdf_warnings");
        let db_path = dir.join("audit.db");
        let key_path = dir.join("signing.key");
        let out_110 = dir.join("b110");

        let mut store = AuditStore::open(&db_path).unwrap();
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"aa".repeat(32),
                20,
                &[],
            )
            .unwrap();
        drop(store);

        let exp =
            export_reports(&db_path, &key_path, &out_110, false, None, 1, None, true).unwrap();
        let json_110 = out_110.join("audit_report.json");
        let pdf_110 = out_110.join("audit_report.pdf");

        // 1. Intact 1.1.0 bundle -> pdf_verified=true, no warnings.
        let ok = verify_report_file(
            &json_110,
            VerifyOptions {
                expected_pubkey: Some(&exp.public_key_hex),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(ok.pdf_verified);
        assert!(ok.pdf_warnings.is_empty());

        // 2. --json-only while sibling PDF IS present -> explicit warning.
        let json_only_present = verify_report_file(
            &json_110,
            VerifyOptions {
                json_only: true,
                expected_pubkey: Some(&exp.public_key_hex),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!json_only_present.pdf_verified);
        assert!(
            json_only_present
                .pdf_warnings
                .iter()
                .any(|w| w.contains("present on disk") && w.contains("stale or tampered"))
        );

        // 3. Missing sibling PDF (no --json-only) -> explicit warning.
        fs::remove_file(&pdf_110).unwrap();
        let missing_pdf = verify_report_file(
            &json_110,
            VerifyOptions {
                expected_pubkey: Some(&exp.public_key_hex),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!missing_pdf.pdf_verified);
        assert!(
            missing_pdf
                .pdf_warnings
                .iter()
                .any(|w| w.contains("NOT verified") && w.contains("audit_report.pdf"))
        );

        // 4. Missing sibling PDF with --json-only -> explicit warning.
        let json_only_absent = verify_report_file(
            &json_110,
            VerifyOptions {
                json_only: true,
                expected_pubkey: Some(&exp.public_key_hex),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!json_only_absent.pdf_verified);
        assert!(
            json_only_absent
                .pdf_warnings
                .iter()
                .any(|w| w.contains("WITHOUT audit_report.pdf"))
        );

        // 5. Schema 1.0.0 with sibling PDF present -> explicit warning that 1.0.0 does not cover PDF.
        let sk = SigningKey::from_bytes(&[43u8; 32]);
        let pk100 = hex::encode(sk.verifying_key().to_bytes());
        let csv_bytes = render_audit_report_csv(&[], false).unwrap();
        let mut m100 = sample_modern_metadata(&sk);
        m100.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        let r100 = sign_report_fixture(
            &sk,
            m100,
            default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_0_0, &[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            sha256_hex(&csv_bytes),
        );
        let out_100 = dir.join("b100");
        fs::create_dir_all(&out_100).unwrap();
        let json_100 = out_100.join("audit_report.json");
        fs::write(&json_100, serde_json::to_string_pretty(&r100).unwrap()).unwrap();
        fs::write(out_100.join("audit_report.csv"), &csv_bytes).unwrap();
        let v100_no_pdf = verify_report_file(
            &json_100,
            VerifyOptions {
                expected_pubkey: Some(&pk100),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!v100_no_pdf.pdf_verified);
        assert!(v100_no_pdf.pdf_warnings.is_empty());

        fs::write(
            out_100.join("audit_report.pdf"),
            b"%PDF-1.7\nlegacy\n%%EOF\n",
        )
        .unwrap();
        let v100_with_pdf = verify_report_file(
            &json_100,
            VerifyOptions {
                expected_pubkey: Some(&pk100),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!v100_with_pdf.pdf_verified);
        assert!(
            v100_with_pdf
                .pdf_warnings
                .iter()
                .any(|w| w.contains("schema 1.0.0")
                    && w.contains("does NOT cryptographically cover"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue14_manifest_csv_bytes_enforced_under_json_only_and_nonzero() {
        let dir = make_isolated_temp_dir("issue14_manifest_csv_bytes");
        let sk = SigningKey::from_bytes(&[44u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let csv_bytes = render_audit_report_csv(&[], false).unwrap();
        let csv_hash = sha256_hex(&csv_bytes);

        // 1. csv_bytes == 0 rejected.
        let r_zero_csv = sign_report_fixture_with_csv_len(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash.clone(),
            0,
        );
        assert!(matches!(
            verify_report_json(&serde_json::to_string(&r_zero_csv).unwrap()),
            Err(ReportError::BundleManifestMismatch(_))
        ));

        // 2. Mismatched non-zero csv_bytes rejected even under --json-only.
        let r_wrong_csv_len = sign_report_fixture_with_csv_len(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            summarize_report_payments(&[]).unwrap(),
            Vec::new(),
            csv_hash,
            (csv_bytes.len() as u64) + 17,
        );
        let p = dir.join("audit_report.json");
        fs::write(&p, serde_json::to_string_pretty(&r_wrong_csv_len).unwrap()).unwrap();
        assert!(matches!(
            verify_report_file(
                &p,
                VerifyOptions {
                    json_only: true,
                    expected_pubkey: Some(&pk_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::BundleManifestMismatch(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue11_publish_failure_after_generate_signing_key_leaves_key_on_disk() {
        let dir = make_isolated_temp_dir("issue11_publish_fail_after_keygen");
        let db_path = dir.join("audit.db");
        let key_path = dir.join("keys").join("signing.key");
        let out_dir = dir.join("bundle");

        let mut store = AuditStore::open(&db_path).unwrap();
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"aa".repeat(32),
                20,
                &[],
            )
            .unwrap();
        drop(store);

        let err = export_reports_inner(
            &db_path,
            &key_path,
            &out_dir,
            false,
            None,
            1,
            None,
            true,
            false,
            None,
            Some(BundleCrashPoint::CsvWrite),
        )
        .expect_err("simulated publish failure must return error");
        assert!(matches!(err, ReportError::WriteReportFailed(_)));
        assert!(
            key_path.exists(),
            "documents narrowed guarantee: generated key may remain if publishing fails"
        );
        assert!(!out_dir.exists(), "failed publish must not create out_dir");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue11_parent_dir_0700_retry_and_stale_key_temp_warning() {
        let dir = make_isolated_temp_dir("issue11_dir_retry_stale_tmp");
        let key_path = dir.join("new_parent").join("signing.key");

        // 1. First attempt fails setting 0700 -> unwinds newly created dir.
        let err = write_signing_key_atomic_with_hooks(
            &key_path,
            &format!("{}\n", "11".repeat(32)),
            true,
            |_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            |_| Ok(()),
            fill_random_bytes,
        )
        .expect_err("dir permission failure must fail closed");
        assert!(matches!(err, ReportError::KeyPermissionFailed));
        assert!(!key_path.parent().unwrap().exists());

        // 2. Retry succeeds and imposes 0700 on Unix.
        let (created, warnings) = write_signing_key_atomic_with_hooks(
            &key_path,
            &format!("{}\n", "11".repeat(32)),
            true,
            apply_dir_mode_0700,
            apply_file_mode_0600,
            fill_random_bytes,
        )
        .expect("retry with 0700 must succeed");
        assert!(created);
        assert!(warnings.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(key_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }

        // 3. Stale signing-key temp file left by another PID triggers warning without deleting it.
        let stale_dir = dir.join("stale_dir");
        fs::create_dir_all(&stale_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stale_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stale_key = stale_dir.join("signing.key");
        let stale_tmp = stale_dir.join(format!(".signing.key.tmp.999999.{}", "ab".repeat(16)));
        fs::write(&stale_tmp, b"stale").unwrap();
        let init = init_signing_key(&stale_key).expect("init with stale temp must succeed");
        assert!(
            init.warnings
                .iter()
                .any(|w| w.contains("stale signing-key temp") && w.contains("999999"))
        );
        assert!(stale_tmp.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue14_writable_migration_from_pre_1_1_0_db_preserves_unrecorded_and_records_new_run() {
        let dir = make_isolated_temp_dir("issue14_writable_migration");
        let db_path = dir.join("legacy.db");
        let end_hash = "de".repeat(32);
        let sk = SigningKey::from_bytes(&[45u8; 32]);

        // Create pre-1.1.0 DB without allow_missing_prev_hash / missing_prev_hash_blocks columns.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                start_height INTEGER NOT NULL,
                end_height INTEGER NOT NULL,
                end_block_hash TEXT NOT NULL DEFAULT '',
                transparent_gap_limit INTEGER NOT NULL,
                detected_count INTEGER NOT NULL,
                newly_inserted INTEGER NOT NULL,
                already_recorded INTEGER NOT NULL,
                scanned_at_unix INTEGER NOT NULL
            );
            CREATE TABLE donations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT NOT NULL,
                txid TEXT NOT NULL,
                pool TEXT NOT NULL,
                output_index INTEGER NOT NULL,
                amount_zat INTEGER NOT NULL,
                block_height INTEGER NOT NULL,
                detected INTEGER NOT NULL,
                sender_identified INTEGER NOT NULL,
                classification TEXT NOT NULL,
                limitations TEXT NOT NULL,
                memo_status TEXT NOT NULL DEFAULT 'not_fetched',
                memo_text TEXT,
                first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
                UNIQUE(network, txid, pool, output_index)
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix)
             VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, ?1, 20, 0, 0, 0, 1700000000)",
            rusqlite::params![end_hash],
        )
        .unwrap();
        drop(conn);

        // Open writable -> migrates columns safely, existing row stays NULL.
        let mut store = AuditStore::open(&db_path).expect("writable migration must succeed");
        let (r0, _) = build_signed_report(&store, &sk, false, None, 1, None).unwrap();
        assert_eq!(r0.metadata.missing_prev_hash_override, None);

        // Add strict recorded run -> used=false, unrecorded_scan_runs=Some(1).
        store
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                11,
                20,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                Some((false, 0)),
            )
            .unwrap();
        let (r1, _) = build_signed_report(&store, &sk, false, None, 1, None).unwrap();
        assert_eq!(
            r1.metadata.missing_prev_hash_override,
            Some(MissingPrevHashOverride {
                used: false,
                affected_scan_runs: 0,
                missing_prev_hash_blocks: 0,
                unrecorded_scan_runs: Some(1),
            })
        );
        verify_report_json(&serde_json::to_string(&r1).unwrap())
            .expect("migrated strict+NULL report must verify");

        // Add override run accepting 2 missing-prev-hash blocks -> used=true, affected=1, blocks=2, unrecorded=Some(1).
        store
            .record_scan_run_with_prev_hash_state(
                "regtest",
                "http://127.0.0.1:28137",
                21,
                30,
                &end_hash,
                20,
                &[],
                &[],
                None,
                None,
                Some((true, 2)),
            )
            .unwrap();
        let (r2, _) = build_signed_report(&store, &sk, false, None, 1, None).unwrap();
        assert_eq!(
            r2.metadata.missing_prev_hash_override,
            Some(MissingPrevHashOverride {
                used: true,
                affected_scan_runs: 1,
                missing_prev_hash_blocks: 2,
                unrecorded_scan_runs: Some(1),
            })
        );
        verify_report_json(&serde_json::to_string(&r2).unwrap())
            .expect("migrated override+strict+NULL report must verify");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue11_world_writable_key_directory_refused_non_sticky_and_warned_sticky() {
        use std::os::unix::fs::PermissionsExt;

        let dir = make_isolated_temp_dir("issue11_ww_keydir");
        let db_path = dir.join("audit.db");
        let out_dir = dir.join("bundle");
        let mut store = AuditStore::open(&db_path).unwrap();
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"aa".repeat(32),
                20,
                &[],
            )
            .unwrap();
        drop(store);

        // 1. World-writable non-sticky directory (0777) -> refused on create, generate, load, export-pubkey.
        let ww_dir = dir.join("world_writable_0777");
        fs::create_dir_all(&ww_dir).unwrap();
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o0777)).unwrap();
        let ww_key = ww_dir.join("signing.key");
        assert!(matches!(
            init_signing_key(&ww_key).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        assert!(!ww_key.exists());

        assert!(matches!(
            export_reports(&db_path, &ww_key, &out_dir, false, None, 1, None, true).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        assert!(!ww_key.exists());

        // Nested new subdirectory under a 0777 ancestor is also refused before creating child dir.
        let nested_ww_key = ww_dir.join("sub").join("signing.key");
        assert!(matches!(
            init_signing_key(&nested_ww_key).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        assert!(!ww_dir.join("sub").exists());

        // Existing key placed inside a 0777 directory is refused on load and export-pubkey.
        let priv_dir = dir.join("priv_0700");
        fs::create_dir_all(&priv_dir).unwrap();
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o0700)).unwrap();
        let good_key = priv_dir.join("signing.key");
        init_signing_key(&good_key).expect("init in private dir");
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o0777)).unwrap();
        assert!(matches!(
            load_existing_signing_key(&good_key).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        assert!(matches!(
            export_public_key(&good_key, &dir.join("pub.hex")).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        assert!(!dir.join("pub.hex").exists());
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o0700)).unwrap();

        // 2. World-writable sticky directory (1777) -> allowed with explicit warning on create and read.
        let sticky_dir = dir.join("sticky_1777");
        fs::create_dir_all(&sticky_dir).unwrap();
        fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o1777)).unwrap();
        let sticky_key = sticky_dir.join("signing.key");
        let init_sticky = init_signing_key(&sticky_key).expect("init in sticky dir must warn");
        assert!(
            init_sticky
                .warnings
                .iter()
                .any(|w| w.contains("sticky bit")),
            "expected sticky-bit warning on init, got: {:?}",
            init_sticky.warnings
        );
        let exp_sticky =
            export_reports(&db_path, &sticky_key, &out_dir, false, None, 1, None, false)
                .expect("export reading key from sticky dir must succeed with warning");
        assert!(
            exp_sticky.warnings.iter().any(|w| w.contains("sticky bit")),
            "expected sticky-bit warning on export, got: {:?}",
            exp_sticky.warnings
        );

        // 3. Private 0700 subdirectory inside a 1777 sticky directory emits NO sticky-bit warning.
        let child_key = sticky_dir.join("private_sub").join("signing.key");
        let init_child = init_signing_key(&child_key).expect("init in 0700 child of 1777");
        assert!(
            !init_child.warnings.iter().any(|w| w.contains("sticky bit")),
            "private 0700 child under sticky dir must not warn: {:?}",
            init_child.warnings
        );

        // 4. Private 0700 subdirectory inside a 0777 non-sticky ancestor MUST be refused on create and read.
        let nested_priv_under_ww = ww_dir.join("priv_under_0777");
        fs::create_dir_all(&nested_priv_under_ww).unwrap();
        fs::set_permissions(&nested_priv_under_ww, fs::Permissions::from_mode(0o0700)).unwrap();
        let nested_key = nested_priv_under_ww.join("signing.key");
        assert!(matches!(
            init_signing_key(&nested_key).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        assert!(matches!(
            export_reports(&db_path, &nested_key, &out_dir, false, None, 1, None, true).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        // Seed a key while ancestor is temporarily 0700, then restore ancestor to 0777 and verify read refuses.
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o0700)).unwrap();
        init_signing_key(&nested_key).expect("init while ancestor is 0700");
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o0777)).unwrap();
        assert!(matches!(
            load_existing_signing_key(&nested_key).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        assert!(matches!(
            export_public_key(&nested_key, &dir.join("pub_nested.hex")).err(),
            Some(ReportError::InsecureKeyDirectory(_))
        ));
        assert!(!dir.join("pub_nested.hex").exists());

        let _ = fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue11_dirfd_openat_rejects_symlinked_key_and_parent_components() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = make_isolated_temp_dir("issue11_dirfd_key");
        let real_dir = dir.join("real");
        fs::create_dir_all(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let real_key = real_dir.join("signing.key");
        init_signing_key(&real_key).expect("init real key");

        // Symlinked key file rejected via openat(O_NOFOLLOW).
        let key_link = dir.join("key_link.key");
        symlink(&real_key, &key_link).unwrap();
        assert!(matches!(
            read_secret_file_bounded(&key_link, MAX_KEY_FILE_BYTES).err(),
            Some(ReportError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            init_signing_key(&key_link).err(),
            Some(ReportError::SymlinkNotAllowed(_))
        ));

        // Dangling symlink rejected on create and read.
        let dangling_link = dir.join("dangling.key");
        symlink(dir.join("missing.key"), &dangling_link).unwrap();
        assert!(matches!(
            init_signing_key(&dangling_link).err(),
            Some(ReportError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            read_secret_file_bounded(&dangling_link, MAX_KEY_FILE_BYTES).err(),
            Some(ReportError::SymlinkNotAllowed(_))
        ));

        // Symlinked parent dir rejected on create and read.
        let sym_parent = dir.join("sym_parent");
        symlink(&real_dir, &sym_parent).unwrap();
        assert!(matches!(
            load_existing_signing_key(&sym_parent.join("signing.key")).err(),
            Some(ReportError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            init_signing_key(&sym_parent.join("new.key")).err(),
            Some(ReportError::SymlinkNotAllowed(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue14_dirfd_bundle_publish_anchors_operations_and_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = make_isolated_temp_dir("issue14_dirfd_bundle");
        let out_dir = dir.join("bundle");

        // First publish + replace via dirfd/renameat/unlinkat succeeds.
        let pub1 = publish_report_bundle(&out_dir, b"{\"v\":1}", b"c1", b"%PDF-1")
            .expect("initial dirfd bundle publish");
        assert!(pub1.warnings.is_empty());
        assert_eq!(
            fs::read(out_dir.join("audit_report.json")).unwrap(),
            b"{\"v\":1}"
        );

        let pub2 = publish_report_bundle(&out_dir, b"{\"v\":2}", b"c2", b"%PDF-2")
            .expect("replacement dirfd bundle publish");
        assert!(pub2.warnings.is_empty());
        assert_eq!(
            fs::read(out_dir.join("audit_report.json")).unwrap(),
            b"{\"v\":2}"
        );

        // Symlinked bundle file inside out_dir is rejected.
        let target_file = dir.join("target.json");
        fs::write(&target_file, b"outside").unwrap();
        fs::remove_file(out_dir.join("audit_report.json")).unwrap();
        symlink(&target_file, out_dir.join("audit_report.json")).unwrap();
        assert!(matches!(
            publish_report_bundle(&out_dir, b"{\"v\":3}", b"c3", b"%PDF-3").err(),
            Some(ReportError::SymlinkNotAllowed(_))
        ));

        // Symlinked out_dir is rejected.
        let real_out = dir.join("real_out");
        fs::create_dir_all(&real_out).unwrap();
        let sym_out = dir.join("sym_out");
        symlink(&real_out, &sym_out).unwrap();
        assert!(matches!(
            publish_report_bundle(&sym_out, b"{\"v\":3}", b"c3", b"%PDF-3").err(),
            Some(ReportError::SymlinkNotAllowed(_))
        ));

        // Foreign file injected into backup prevents AT_REMOVEDIR cleanup and preserves the file.
        let safe_out = dir.join("safe_out");
        publish_report_bundle(&safe_out, b"{\"a\":1}", b"c1", b"%PDF-1").unwrap();
        let res = publish_report_bundle_inner(
            &safe_out,
            b"{\"a\":2}",
            b"c2",
            b"%PDF-2",
            Some(BundleCrashPoint::InjectForeignFileInBackup),
        )
        .expect("live bundle remains valid with warning");
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("could not be removed")),
            "expected backup cleanup warning when foreign file present: {:?}",
            res.warnings
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue19_signing_key_and_report_paths_fifo_device_and_swap_fail_promptly() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = make_isolated_temp_dir("issue19_fifo");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 dir");

        let make_fifo = |name: &str| {
            let p = dir.join(name);
            let status = Command::new("mkfifo")
                .arg(&p)
                .status()
                .expect("create fifo");
            assert!(status.success(), "mkfifo {name} must succeed");
            p
        };

        let assert_not_regular_fast =
            |label: &'static str, f: Box<dyn FnOnce() -> ReportError + Send>| {
                let (tx, rx) = mpsc::channel();
                std::thread::spawn(move || {
                    let err = f();
                    let _ = tx.send(err);
                });
                let err = rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_else(|_| panic!("{label} hung instead of failing fast"));
                assert!(
                    matches!(err, ReportError::NotRegularFile(_)),
                    "{label}: expected NotRegularFile, got {err}"
                );
            };

        let key_fifo = make_fifo("key.fifo");
        let report_fifo = make_fifo("report.fifo");
        let csv_fifo = make_fifo("report_csv.fifo");
        let pdf_fifo = make_fifo("report_pdf.fifo");
        let pubkey_fifo = make_fifo("pubkey.fifo");

        // Signing key: FIFO and /dev/null.
        let kf = key_fifo.clone();
        assert_not_regular_fast(
            "signing key fifo",
            Box::new(move || load_existing_signing_key(&kf).unwrap_err()),
        );
        assert_not_regular_fast(
            "signing key /dev/null",
            Box::new(|| load_existing_signing_key(Path::new("/dev/null")).unwrap_err()),
        );

        // Signing key: regular file swapped to FIFO after pre-check.
        let key_swap = dir.join("swap.key");
        fs::write(&key_swap, b"00".repeat(32)).expect("write dummy key file");
        fs::set_permissions(&key_swap, fs::Permissions::from_mode(0o600)).expect("chmod 0600 key");
        let key_swap_hook = key_swap.clone();
        let key_fifo_swap = make_fifo("key_swap.fifo");
        assert_not_regular_fast(
            "signing key swap-to-fifo-after-check",
            Box::new(move || {
                read_secret_file_bounded_with_warnings_and_hook(
                    &key_swap_hook,
                    MAX_KEY_FILE_BYTES,
                    || {
                        let _ = fs::remove_file(&key_swap_hook);
                        fs::rename(&key_fifo_swap, &key_swap_hook)
                            .expect("swap key regular file to fifo");
                    },
                )
                .unwrap_err()
            }),
        );

        // Report JSON: FIFO and /dev/null.
        let rf = report_fifo.clone();
        assert_not_regular_fast(
            "report json fifo",
            Box::new(move || verify_report_file(&rf, VerifyOptions::default()).unwrap_err()),
        );
        assert_not_regular_fast(
            "report json /dev/null",
            Box::new(|| {
                verify_report_file(Path::new("/dev/null"), VerifyOptions::default()).unwrap_err()
            }),
        );

        // Generic report/CSV/PDF non-blocking helper: swap-after-check to FIFO.
        let report_swap = dir.join("swap.json");
        fs::write(&report_swap, b"{}").expect("write regular report file");
        let report_swap_hook = report_swap.clone();
        let swap_fifo = make_fifo("report_swap.fifo");
        assert_not_regular_fast(
            "report swap-to-fifo-after-check",
            Box::new(move || {
                open_regular_file_read_nonblocking_with_hook(
                    &report_swap_hook,
                    |e| ReportError::ReadReportFailed(e.to_string()),
                    || {
                        let _ = fs::remove_file(&report_swap_hook);
                        fs::rename(&swap_fifo, &report_swap_hook)
                            .expect("swap report regular file to fifo");
                    },
                )
                .unwrap_err()
            }),
        );

        // Build a valid signed 1.1.0 report bundle to test sibling CSV, PDF, and --expected-pubkey FIFOs.
        let valid_dir = dir.join("bundle");
        fs::create_dir_all(&valid_dir).unwrap();
        let key_path = dir.join("valid.key");
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        fs::write(&key_path, format!("{}\n", hex::encode(sk.to_bytes()))).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let db_path = dir.join("bundle.db");
        let mut store = AuditStore::open(&db_path).expect("open temp db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"ab".repeat(32),
                20,
                &[],
            )
            .expect("record empty scan run");
        drop(store);
        let export = export_reports(
            &db_path,
            &key_path,
            &valid_dir,
            false,
            None,
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            false,
        )
        .expect("export valid bundle");
        let valid_json = valid_dir.join("audit_report.json");

        // --csv FIFO
        let vj1 = valid_json.clone();
        let cf = csv_fifo.clone();
        assert_not_regular_fast(
            "csv override fifo",
            Box::new(move || {
                verify_report_file(
                    &vj1,
                    VerifyOptions {
                        csv_override: Some(&cf),
                        ..Default::default()
                    },
                )
                .unwrap_err()
            }),
        );

        // --pdf FIFO
        let vj2 = valid_json.clone();
        let pf = pdf_fifo.clone();
        assert_not_regular_fast(
            "pdf override fifo",
            Box::new(move || {
                verify_report_file(
                    &vj2,
                    VerifyOptions {
                        pdf_override: Some(&pf),
                        ..Default::default()
                    },
                )
                .unwrap_err()
            }),
        );

        // --expected-pubkey FIFO
        let vj3 = valid_json.clone();
        let pkf = pubkey_fifo.to_string_lossy().into_owned();
        assert_not_regular_fast(
            "expected pubkey fifo",
            Box::new(move || {
                verify_report_file(
                    &vj3,
                    VerifyOptions {
                        expected_pubkey: Some(&pkf),
                        ..Default::default()
                    },
                )
                .unwrap_err()
            }),
        );

        // Sibling audit_report.csv FIFO
        let csv_sibling_dir = dir.join("csv_sib");
        fs::create_dir_all(&csv_sibling_dir).unwrap();
        fs::copy(&valid_json, csv_sibling_dir.join("audit_report.json")).unwrap();
        fs::rename(&csv_fifo, csv_sibling_dir.join("audit_report.csv")).unwrap();
        let csj = csv_sibling_dir.join("audit_report.json");
        assert_not_regular_fast(
            "sibling csv fifo",
            Box::new(move || verify_report_file(&csj, VerifyOptions::default()).unwrap_err()),
        );

        // Sibling audit_report.pdf FIFO
        let pdf_sibling_dir = dir.join("pdf_sib");
        fs::create_dir_all(&pdf_sibling_dir).unwrap();
        fs::copy(&valid_json, pdf_sibling_dir.join("audit_report.json")).unwrap();
        fs::copy(
            valid_dir.join("audit_report.csv"),
            pdf_sibling_dir.join("audit_report.csv"),
        )
        .unwrap();
        fs::rename(&pdf_fifo, pdf_sibling_dir.join("audit_report.pdf")).unwrap();
        let psj = pdf_sibling_dir.join("audit_report.json");
        let epk = export.public_key_hex;
        assert_not_regular_fast(
            "sibling pdf fifo",
            Box::new(move || {
                verify_report_file(
                    &psj,
                    VerifyOptions {
                        expected_pubkey: Some(&epk),
                        ..Default::default()
                    },
                )
                .unwrap_err()
            }),
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue5_unknown_classification_and_risk_in_report_fail_closed() {
        let sk = SigningKey::from_bytes(&[31u8; 32]);
        let payment = sample_report_payment("11", DetectedPool::Sapling, 0, 50_000, 120, 200);
        let base_report = sign_report_fixture(
            &sk,
            sample_modern_metadata(&sk),
            default_methodology(&[]),
            summarize_report_payments(std::slice::from_ref(&payment)).unwrap(),
            vec![payment],
            sha256_hex(b"header\n"),
        );

        let base_value = serde_json::to_value(&base_report).expect("to value");
        for (field, bad_val) in [
            ("classification", "No known risk indicators detected"),
            ("classification", "Unknown custom label"),
            ("verification_status", "Unknown status"),
            ("risk_assessment", "No known risk indicators detected"),
            ("risk_assessment", "Unknown risk"),
        ] {
            let mut tampered = base_value.clone();
            tampered["payments"][0][field] = serde_json::Value::String(bad_val.to_string());
            let json_str = serde_json::to_string(&tampered).unwrap();
            let err = verify_report_json(&json_str)
                .expect_err(&format!("unknown {field}='{bad_val}' must fail closed"));
            assert!(
                matches!(err, ReportError::InvalidReportJson(_)),
                "expected InvalidReportJson for {field}='{bad_val}', got {err}"
            );
        }
    }

    #[test]
    fn issue5_verify_classification_consistency_modern_rejects_and_legacy_exempts() {
        let sk = SigningKey::from_bytes(&[37u8; 32]);
        let csv_hash = sha256_hex(b"header\n");

        let sign_with = |schema: &str, tool_version: &str, payments: Vec<ReportPayment>| {
            let mut meta = sample_modern_metadata(&sk);
            meta.report_schema_version = schema.to_string();
            meta.tool_version = tool_version.to_string();
            let meth = default_methodology_for_schema(schema, &[]);
            let summary = summarize_report_payments(&payments).unwrap();
            if matches!(
                schema,
                REPORT_SCHEMA_VERSION_1_1_0 | REPORT_SCHEMA_VERSION_1_2_0
            ) {
                let mut r =
                    sign_report_fixture(&sk, meta, meth, summary, payments, csv_hash.clone());
                let payload = BundleManifestPayload {
                    bundle_schema_version: schema.to_string(),
                    report_id: r.metadata.report_id.clone().unwrap(),
                    signing_key_fingerprint: r.metadata.signing_key_fingerprint.clone().unwrap(),
                    report_payload_sha256: r.signature.payload_sha256.clone(),
                    report_signature_hex: r.signature.signature_hex.clone(),
                    csv_sha256: csv_hash.clone(),
                    csv_bytes: 7,
                    pdf_sha256: sha256_hex(b"%PDF-1.7\n"),
                    pdf_bytes: 9,
                };
                let m_bytes = serde_json::to_vec(&payload).unwrap();
                let sig = ReportSignature {
                    algorithm: SIGNATURE_ALGORITHM.to_string(),
                    public_key_hex: r.signature.public_key_hex.clone(),
                    payload_sha256: sha256_hex(&m_bytes),
                    signature_hex: hex::encode(sk.sign(&m_bytes).to_bytes()),
                };
                r.bundle_manifest = Some(SignedBundleManifest {
                    payload,
                    signature: sig,
                });
                r
            } else {
                sign_report_fixture(&sk, meta, meth, summary, payments, csv_hash.clone())
            }
        };

        // Valid baseline across all pools and transparent variants.
        let mut p_t_inspected =
            sample_report_payment("01", DetectedPool::Transparent, 0, 10_000, 120, 200);
        p_t_inspected.sender_identified = true;
        p_t_inspected.classification = PaymentClassification::NoRiskIndicators;
        p_t_inspected.verification_status = Some(VerificationStatus::TransparentInputsInspected);
        p_t_inspected.risk_assessment = Some(RiskAssessment::NoFlags);
        p_t_inspected.limitations = "Transparent inputs are observable on-chain.".to_string();

        let mut p_t_coinbase =
            sample_report_payment("02", DetectedPool::Transparent, 0, 10_000, 120, 200);
        p_t_coinbase.sender_identified = false;
        p_t_coinbase.classification = PaymentClassification::NoRiskIndicators;
        p_t_coinbase.verification_status = Some(VerificationStatus::TransparentInputsInspected);
        p_t_coinbase.risk_assessment = Some(RiskAssessment::NoFlags);
        p_t_coinbase.limitations = "Coinbase reward output.".to_string();

        let mut p_t_pot =
            sample_report_payment("03", DetectedPool::Transparent, 0, 10_000, 120, 200);
        p_t_pot.sender_identified = true;
        p_t_pot.classification = PaymentClassification::PotentialRisk;
        p_t_pot.verification_status = Some(VerificationStatus::TransparentInputsInspected);
        p_t_pot.risk_assessment = Some(RiskAssessment::PotentialFlags);

        let mut p_t_high =
            sample_report_payment("04", DetectedPool::Transparent, 0, 10_000, 120, 200);
        p_t_high.sender_identified = true;
        p_t_high.classification = PaymentClassification::HighRisk;
        p_t_high.verification_status = Some(VerificationStatus::TransparentInputsInspected);
        p_t_high.risk_assessment = Some(RiskAssessment::HighRisk);

        let p_t_mixed = sample_report_payment("05", DetectedPool::Transparent, 0, 10_000, 120, 200);
        let p_s = sample_report_payment("06", DetectedPool::Sapling, 0, 10_000, 120, 200);
        let p_o = sample_report_payment("07", DetectedPool::Orchard, 0, 10_000, 120, 200);
        let p_i = sample_report_payment("08", DetectedPool::Ironwood, 0, 10_000, 120, 200);

        let valid_all = vec![
            p_t_inspected,
            p_t_coinbase,
            p_t_pot,
            p_t_high,
            p_t_mixed,
            p_s,
            p_o,
            p_i,
        ];
        for (schema, ver) in [
            (REPORT_SCHEMA_VERSION_1_1_0, "0.2.7"),
            (REPORT_SCHEMA_VERSION_1_0_0, "0.2.7"),
            (REPORT_SCHEMA_VERSION_1_0_0, "0.2.0"),
        ] {
            let r = sign_with(schema, ver, valid_all.clone());
            verify_report_json(&serde_json::to_string(&r).unwrap())
                .unwrap_or_else(|e| panic!("valid baseline must pass on {schema}/{ver}: {e}"));
        }

        // Contradictory cases rejected on BOTH schema 1.1.0 and modern 1.0.0.
        let mut contradictions: Vec<(&str, ReportPayment)> = Vec::new();
        for (name, pool) in [
            ("sapling", DetectedPool::Sapling),
            ("orchard", DetectedPool::Orchard),
            ("ironwood", DetectedPool::Ironwood),
        ] {
            let mut s_sender = sample_report_payment("a1", pool, 0, 10_000, 120, 200);
            s_sender.sender_identified = true;
            contradictions.push((name, s_sender));

            let mut s_norisk = sample_report_payment("a2", pool, 0, 10_000, 120, 200);
            s_norisk.classification = PaymentClassification::NoRiskIndicators;
            s_norisk.risk_assessment = Some(RiskAssessment::NoFlags);
            contradictions.push((name, s_norisk));

            let mut s_risk_mismatch = sample_report_payment("a3", pool, 0, 10_000, 120, 200);
            s_risk_mismatch.risk_assessment = Some(RiskAssessment::NoFlags);
            contradictions.push((name, s_risk_mismatch));

            let mut s_vs = sample_report_payment("a4", pool, 0, 10_000, 120, 200);
            s_vs.verification_status = Some(VerificationStatus::TransparentInputsInspected);
            contradictions.push((name, s_vs));
        }

        // Mixed/shielded-funded transparent contradictions.
        let mut m_sender =
            sample_report_payment("b1", DetectedPool::Transparent, 0, 10_000, 120, 200);
        m_sender.sender_identified = true;
        contradictions.push(("mixed_sender_true", m_sender));

        let mut m_norisk =
            sample_report_payment("b2", DetectedPool::Transparent, 0, 10_000, 120, 200);
        m_norisk.classification = PaymentClassification::NoRiskIndicators;
        m_norisk.risk_assessment = Some(RiskAssessment::NoFlags);
        contradictions.push(("mixed_no_risk", m_norisk));

        let mut m_risk_only =
            sample_report_payment("b3", DetectedPool::Transparent, 0, 10_000, 120, 200);
        m_risk_only.risk_assessment = Some(RiskAssessment::NoFlags);
        contradictions.push(("mixed_risk_no_flags", m_risk_only));

        let mut m_blank_lim =
            sample_report_payment("b4", DetectedPool::Transparent, 0, 10_000, 120, 200);
        m_blank_lim.limitations = "   ".to_string();
        contradictions.push(("unverifiable_t_blank_lim", m_blank_lim));

        // Transparent-only claiming unverifiable or shielded verification status.
        let mut t_unv = sample_report_payment("c1", DetectedPool::Transparent, 0, 10_000, 120, 200);
        t_unv.sender_identified = true;
        t_unv.verification_status = Some(VerificationStatus::TransparentInputsInspected);
        t_unv.classification = PaymentClassification::Unverifiable;
        t_unv.risk_assessment = Some(RiskAssessment::InsufficientVisibility);
        contradictions.push(("t_inspected_unverifiable", t_unv));

        let mut t_shielded_vs =
            sample_report_payment("c2", DetectedPool::Transparent, 0, 10_000, 120, 200);
        t_shielded_vs.verification_status = Some(VerificationStatus::ShieldedUnverifiable);
        contradictions.push(("t_shielded_vs", t_shielded_vs));

        // Missing verification_status / risk_assessment on modern report.
        let mut no_vs = sample_report_payment("d1", DetectedPool::Sapling, 0, 10_000, 120, 200);
        no_vs.verification_status = None;
        contradictions.push(("missing_vs", no_vs));

        let mut no_ra = sample_report_payment("d2", DetectedPool::Sapling, 0, 10_000, 120, 200);
        no_ra.risk_assessment = None;
        contradictions.push(("missing_ra", no_ra));

        for (schema, ver) in [
            (REPORT_SCHEMA_VERSION_1_1_0, "0.2.7"),
            (REPORT_SCHEMA_VERSION_1_0_0, "0.2.7"),
            (REPORT_SCHEMA_VERSION_1_0_0, "0.2.0"),
        ] {
            for (label, bad_p) in &contradictions {
                let r = sign_with(schema, ver, vec![bad_p.clone()]);
                let err = verify_report_json(&serde_json::to_string(&r).unwrap())
                    .expect_err(&format!("{label} must fail on {schema}/{ver}"));
                assert!(
                    matches!(err, ReportError::ClassificationConsistencyViolation { .. }),
                    "expected ClassificationConsistencyViolation for {label} on {schema}/{ver}, got {err}"
                );
            }
        }

        // True legacy v0.1.0 report (even with contradictory shielded sender_identified=true)
        // still verifies with named legacy_classification_consistency_exemption warning.
        let mut legacy_meta = sample_modern_metadata(&sk);
        legacy_meta.report_schema_version = REPORT_SCHEMA_VERSION_1_0_0.to_string();
        legacy_meta.tool_version = "0.1.0".to_string();
        legacy_meta.report_id = None;
        legacy_meta.signing_key_fingerprint = None;
        legacy_meta.scanned_ranges.clear();
        legacy_meta.unscanned_gaps = None;
        legacy_meta.coverage_complete = None;
        legacy_meta.min_confirmations_applied = None;
        legacy_meta.excluded_unconfirmed_count = None;
        legacy_meta.end_block_hash = String::new();
        let mut legacy_p = sample_report_payment("e1", DetectedPool::Sapling, 0, 10_000, 120, 200);
        legacy_p.confirmations = None;
        legacy_p.verification_status = None;
        legacy_p.risk_assessment = None;
        legacy_p.sender_identified = true;
        let legacy_r = sign_report_fixture(
            &sk,
            legacy_meta,
            default_methodology(&[]),
            summarize_report_payments(std::slice::from_ref(&legacy_p)).unwrap(),
            vec![legacy_p],
            csv_hash,
        );
        let dir = make_isolated_temp_dir("issue5_legacy_exempt");
        let json_path = dir.join("audit_report.json");
        fs::write(&json_path, serde_json::to_string_pretty(&legacy_r).unwrap()).unwrap();
        let verified_legacy = verify_report_file(
            &json_path,
            VerifyOptions {
                json_only: true,
                expected_pubkey: Some(&hex::encode(sk.verifying_key().to_bytes())),
                ..Default::default()
            },
        )
        .expect("true legacy v0.1.0 report must verify with exemption");
        assert!(
            verified_legacy
                .legacy_exemptions
                .iter()
                .any(|e| e == "legacy_classification_consistency_exemption")
        );
        assert!(
            verified_legacy
                .legacy_warning()
                .unwrap()
                .contains("legacy_classification_consistency_exemption")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue15_pool_coverage_populated_at_export_and_min_confirmations_bounds() {
        use crate::store::ScannedPools;

        // 1. --min-confirmations bounds enforced (default 1 unchanged).
        assert_eq!(
            validate_min_confirmations(DEFAULT_MIN_CONFIRMATIONS).unwrap(),
            1
        );
        assert_eq!(
            validate_min_confirmations(MAX_MIN_CONFIRMATIONS).unwrap(),
            MAX_MIN_CONFIRMATIONS
        );
        let err_zero = validate_min_confirmations(0).unwrap_err();
        assert!(matches!(
            err_zero,
            ReportError::InvalidMinConfirmations { value: 0, .. }
        ));
        assert!(err_zero.to_string().contains("--min-confirmations"));
        let err_hi = validate_min_confirmations(MAX_MIN_CONFIRMATIONS + 1).unwrap_err();
        assert!(matches!(
            err_hi,
            ReportError::InvalidMinConfirmations { .. }
        ));
        assert!(err_hi.to_string().contains("--min-confirmations"));

        // 2. Export populates metadata.pool_coverage and verify-report accepts it.
        let mut store = AuditStore::open_in_memory().expect("open mem db");
        let run1_payment = crate::scanner::DetectedPayment {
            network: "regtest",
            txid: "11".repeat(32),
            pool: crate::scanner::DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 75_000_000,
            block_height: 25,
            detected: true,
            sender_identified: false,
            classification: crate::scanner::PaymentClassification::Unverifiable,
            limitations: "Sapling shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.",
            memo_status: crate::scanner::MemoStatus::Empty,
            memo_text: None,
        };
        store
            .record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                50,
                &"aa".repeat(32),
                20,
                &[run1_payment],
                &[],
                None,
                None,
                Some((false, 0)),
                Some(ScannedPools {
                    transparent: true,
                    sapling: true,
                    orchard: false,
                    ironwood: false,
                }),
                Some(crate::store::ScanRunIntegrity::default()),
            )
            .expect("record run 1");
        store
            .record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                51,
                100,
                &"bb".repeat(32),
                20,
                &[],
                &[],
                None,
                None,
                Some((false, 0)),
                Some(ScannedPools {
                    transparent: true,
                    sapling: false,
                    orchard: false,
                    ironwood: false,
                }),
                Some(crate::store::ScanRunIntegrity::default()),
            )
            .expect("record run 2");

        let sk = SigningKey::from_bytes(&[77u8; 32]);
        let (report, csv_bytes) = build_signed_report(&store, &sk, false, None, 1, Some("regtest"))
            .expect("build signed report with pool_coverage");
        let pc = report
            .metadata
            .pool_coverage
            .as_ref()
            .expect("export must populate metadata.pool_coverage");
        assert_eq!(pc.transparent.status, PoolCoverageStatus::Scanned);
        assert_eq!(pc.transparent.scanned_ranges, vec!["1..=100".to_string()]);
        assert_eq!(pc.sapling.status, PoolCoverageStatus::Partial);
        assert_eq!(pc.sapling.scanned_ranges, vec!["1..=50".to_string()]);
        assert_eq!(pc.orchard.status, PoolCoverageStatus::NotScanned);
        assert!(pc.orchard.scanned_ranges.is_empty());
        assert_eq!(pc.ironwood.status, PoolCoverageStatus::NotScanned);
        assert!(pc.ironwood.scanned_ranges.is_empty());

        let dir = make_isolated_temp_dir("issue15_pool_cov_export");
        let json_path = dir.join("audit_report.json");
        let csv_path = dir.join("audit_report.csv");
        let pdf_path = dir.join("audit_report.pdf");
        let json_out = serde_json::to_string_pretty(&report).unwrap();
        let pdf_bytes = render_audit_report_pdf(&report);
        fs::write(&json_path, &json_out).unwrap();
        fs::write(&csv_path, &csv_bytes).unwrap();
        fs::write(&pdf_path, &pdf_bytes).unwrap();
        let verified = verify_report_file(
            &json_path,
            VerifyOptions {
                expected_pubkey: Some(&hex::encode(sk.verifying_key().to_bytes())),
                ..Default::default()
            },
        )
        .expect("exported report with populated pool_coverage must verify");
        assert_eq!(verified.verdict, VerifyVerdict::ValidPinned);
        assert_eq!(
            verified.report.metadata.pool_coverage,
            report.metadata.pool_coverage
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue8_issue22_schema120_export_verify_quarantine_sapling_absent_and_inconsistencies() {
        let sk = SigningKey::from_bytes(&[91u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let dir = make_isolated_temp_dir("issue8_22_schema120");

        let write_bundle = |label: &str, report: &SignedAuditReport, csv_bytes: &[u8]| -> PathBuf {
            let sub = dir.join(label);
            fs::create_dir_all(&sub).unwrap();
            let json_path = sub.join("audit_report.json");
            let pdf_bytes = render_audit_report_pdf(report);
            let mut r = report.clone();
            if r.metadata.report_schema_version == REPORT_SCHEMA_VERSION_1_2_0
                || r.metadata.report_schema_version == REPORT_SCHEMA_VERSION_1_1_0
            {
                r.bundle_manifest = Some(
                    sign_bundle_manifest(
                        &sk,
                        BundleManifestPayload {
                            bundle_schema_version: r.metadata.report_schema_version.clone(),
                            report_id: r.metadata.report_id.clone().unwrap(),
                            signing_key_fingerprint: r
                                .metadata
                                .signing_key_fingerprint
                                .clone()
                                .unwrap(),
                            report_payload_sha256: r.signature.payload_sha256.clone(),
                            report_signature_hex: r.signature.signature_hex.clone(),
                            csv_sha256: r.csv_sha256.clone(),
                            csv_bytes: csv_bytes.len() as u64,
                            pdf_sha256: sha256_hex(&pdf_bytes),
                            pdf_bytes: pdf_bytes.len() as u64,
                        },
                    )
                    .unwrap(),
                );
            }
            fs::write(&json_path, serde_json::to_string_pretty(&r).unwrap()).unwrap();
            fs::write(sub.join("audit_report.csv"), csv_bytes).unwrap();
            fs::write(sub.join("audit_report.pdf"), &pdf_bytes).unwrap();
            json_path
        };

        let make_120_report =
            |meta_si: Option<ScanIntegrity>, total_runs: usize| -> (SignedAuditReport, Vec<u8>) {
                let mut meta = sample_modern_metadata(&sk);
                meta.report_schema_version = REPORT_SCHEMA_VERSION_1_2_0.to_string();
                meta.total_scan_runs = total_runs;
                meta.scan_integrity = meta_si;
                let csv_bytes = render_audit_report_csv(&[], false).unwrap();
                let r = sign_report_fixture_with_csv_len(
                    &sk,
                    meta,
                    default_methodology_for_schema(REPORT_SCHEMA_VERSION_1_2_0, &[]),
                    summarize_report_payments(&[]).unwrap(),
                    Vec::new(),
                    sha256_hex(&csv_bytes),
                    csv_bytes.len() as u64,
                );
                (r, csv_bytes)
            };

        // 1. Clean recorded 1.2.0 bundle -> ValidPinned (pinned) / ValidUnpinned (unpinned).
        let (clean_r, clean_csv) = make_120_report(Some(clean_scan_integrity()), 1);
        let clean_path = write_bundle("clean", &clean_r, &clean_csv);
        let res_clean = verify_report_file(
            &clean_path,
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("clean 1.2.0 verifies");
        assert_eq!(res_clean.verdict, VerifyVerdict::ValidPinned);
        assert!(res_clean.scan_integrity_warnings.is_empty());
        assert!(res_clean.pdf_verified);

        let res_clean_unpinned =
            verify_report_file(&clean_path, VerifyOptions::default()).expect("unpinned clean ok");
        assert_eq!(res_clean_unpinned.verdict, VerifyVerdict::ValidUnpinned);

        // 2. Quarantined 1.2.0 bundle -> ValidPinnedWithScanWarnings / ValidUnpinnedWithScanWarnings.
        let quarantined_si = ScanIntegrity {
            quarantine: TransparentQuarantineSummary {
                transparent_stream_incomplete: true,
                quarantined_txs: 2,
                affected_scan_runs: 1,
                affected_height_ranges: vec!["100..=150".to_string()],
            },
            sapling_activation_override: SaplingActivationOverrideSummary {
                used: false,
                affected_scan_runs: 0,
                expected_height: None,
                reported_heights: Vec::new(),
            },
            unrecorded_scan_runs: None,
        };
        let (q_r, q_csv) = make_120_report(Some(quarantined_si), 1);
        let q_path = write_bundle("quarantined", &q_r, &q_csv);
        let res_q = verify_report_file(
            &q_path,
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("quarantined 1.2.0 verifies with scan warning");
        assert_eq!(res_q.verdict, VerifyVerdict::ValidPinnedWithScanWarnings);
        assert!(
            res_q
                .scan_integrity_warnings
                .iter()
                .any(|w| w.contains("quarantined"))
        );
        let res_q_unpinned = verify_report_file(&q_path, VerifyOptions::default()).unwrap();
        assert_eq!(
            res_q_unpinned.verdict,
            VerifyVerdict::ValidUnpinnedWithScanWarnings
        );
        assert!(res_q_unpinned.unpinned_warning().is_some());

        // Tampering scan_integrity without re-signing fails with HashMismatch.
        let q_raw = fs::read_to_string(&q_path).unwrap();
        let q_tampered = q_raw.replace("\"quarantined_txs\": 2", "\"quarantined_txs\": 0");
        assert_ne!(q_raw, q_tampered);
        assert!(matches!(
            verify_report_json(&q_tampered),
            Err(ReportError::HashMismatch)
        ));

        // 3. Sapling override 1.2.0 bundle -> ValidPinnedWithScanWarnings with heights.
        let ov_si = ScanIntegrity {
            quarantine: TransparentQuarantineSummary {
                transparent_stream_incomplete: false,
                quarantined_txs: 0,
                affected_scan_runs: 0,
                affected_height_ranges: Vec::new(),
            },
            sapling_activation_override: SaplingActivationOverrideSummary {
                used: true,
                affected_scan_runs: 1,
                expected_height: Some(280_000),
                reported_heights: vec![123],
            },
            unrecorded_scan_runs: None,
        };
        let (ov_r, ov_csv) = make_120_report(Some(ov_si), 1);
        let ov_path = write_bundle("sapling_ov", &ov_r, &ov_csv);
        let res_ov = verify_report_file(
            &ov_path,
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("sapling override 1.2.0 verifies with scan warning");
        assert_eq!(res_ov.verdict, VerifyVerdict::ValidPinnedWithScanWarnings);
        assert!(
            res_ov
                .scan_integrity_warnings
                .iter()
                .any(|w| w.contains("280000") && w.contains("123"))
        );

        // 4. Absent scan_integrity on 1.2.0 -> warns distinctly (silence is not cleanliness).
        let (abs_r, abs_csv) = make_120_report(None, 1);
        let abs_path = write_bundle("absent", &abs_r, &abs_csv);
        let res_abs = verify_report_file(
            &abs_path,
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .expect("absent scan_integrity 1.2.0 warns");
        assert_eq!(res_abs.verdict, VerifyVerdict::ValidPinnedWithScanWarnings);
        assert!(
            res_abs
                .scan_integrity_warnings
                .iter()
                .any(|w| w.contains("omits metadata.scan_integrity"))
        );

        // 5. Partial unrecorded_scan_runs > 0 -> warns distinctly.
        let mut unrec_si = clean_scan_integrity();
        unrec_si.unrecorded_scan_runs = Some(1);
        let (unrec_r, unrec_csv) = make_120_report(Some(unrec_si), 2);
        let unrec_path = write_bundle("unrecorded", &unrec_r, &unrec_csv);
        let res_unrec = verify_report_file(
            &unrec_path,
            VerifyOptions {
                expected_pubkey: Some(&pk_hex),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            res_unrec.verdict,
            VerifyVerdict::ValidPinnedWithScanWarnings
        );

        // 6. Contradictory scan_integrity rejected EVEN WHEN re-signed.
        let bad_cases: Vec<(&str, ScanIntegrity, usize)> = vec![
            (
                "flag_mismatch_true_zero",
                ScanIntegrity {
                    quarantine: TransparentQuarantineSummary {
                        transparent_stream_incomplete: true,
                        quarantined_txs: 0,
                        affected_scan_runs: 0,
                        affected_height_ranges: Vec::new(),
                    },
                    ..clean_scan_integrity()
                },
                1,
            ),
            (
                "flag_mismatch_false_nonzero",
                ScanIntegrity {
                    quarantine: TransparentQuarantineSummary {
                        transparent_stream_incomplete: false,
                        quarantined_txs: 1,
                        affected_scan_runs: 1,
                        affected_height_ranges: vec!["100..=110".to_string()],
                    },
                    ..clean_scan_integrity()
                },
                1,
            ),
            (
                "missing_ranges_with_quarantine",
                ScanIntegrity {
                    quarantine: TransparentQuarantineSummary {
                        transparent_stream_incomplete: true,
                        quarantined_txs: 1,
                        affected_scan_runs: 1,
                        affected_height_ranges: Vec::new(),
                    },
                    ..clean_scan_integrity()
                },
                1,
            ),
            (
                "range_outside_coverage",
                ScanIntegrity {
                    quarantine: TransparentQuarantineSummary {
                        transparent_stream_incomplete: true,
                        quarantined_txs: 1,
                        affected_scan_runs: 1,
                        affected_height_ranges: vec!["50..=120".to_string()],
                    },
                    ..clean_scan_integrity()
                },
                1,
            ),
            (
                "adjacent_unmerged_ranges",
                ScanIntegrity {
                    quarantine: TransparentQuarantineSummary {
                        transparent_stream_incomplete: true,
                        quarantined_txs: 2,
                        affected_scan_runs: 2,
                        affected_height_ranges: vec![
                            "100..=110".to_string(),
                            "111..=120".to_string(),
                        ],
                    },
                    ..clean_scan_integrity()
                },
                2,
            ),
            (
                "sapling_used_missing_heights",
                ScanIntegrity {
                    sapling_activation_override: SaplingActivationOverrideSummary {
                        used: true,
                        affected_scan_runs: 1,
                        expected_height: None,
                        reported_heights: Vec::new(),
                    },
                    ..clean_scan_integrity()
                },
                1,
            ),
            (
                "sapling_used_equal_heights",
                ScanIntegrity {
                    sapling_activation_override: SaplingActivationOverrideSummary {
                        used: true,
                        affected_scan_runs: 1,
                        expected_height: Some(280_000),
                        reported_heights: vec![280_000],
                    },
                    ..clean_scan_integrity()
                },
                1,
            ),
            (
                "sapling_used_unsorted_reported",
                ScanIntegrity {
                    sapling_activation_override: SaplingActivationOverrideSummary {
                        used: true,
                        affected_scan_runs: 2,
                        expected_height: Some(280_000),
                        reported_heights: vec![200, 100],
                    },
                    ..clean_scan_integrity()
                },
                2,
            ),
            (
                "sapling_unused_with_height",
                ScanIntegrity {
                    sapling_activation_override: SaplingActivationOverrideSummary {
                        used: false,
                        affected_scan_runs: 0,
                        expected_height: Some(280_000),
                        reported_heights: Vec::new(),
                    },
                    ..clean_scan_integrity()
                },
                1,
            ),
            (
                "unrecorded_exceeds_total",
                ScanIntegrity {
                    quarantine: TransparentQuarantineSummary {
                        transparent_stream_incomplete: true,
                        quarantined_txs: 1,
                        affected_scan_runs: 1,
                        affected_height_ranges: vec!["100..=110".to_string()],
                    },
                    unrecorded_scan_runs: Some(1),
                    ..clean_scan_integrity()
                },
                1,
            ),
        ];
        for (label, bad_si, runs) in bad_cases {
            let (bad_r, _) = make_120_report(Some(bad_si), runs);
            let err = verify_report_json(&serde_json::to_string(&bad_r).unwrap())
                .expect_err(&format!("{label} must fail even when re-signed"));
            assert!(
                matches!(err, ReportError::InvalidScanIntegrity(_)),
                "expected InvalidScanIntegrity for {label}, got {err}"
            );
        }

        // 7. scan_integrity injected into 1.0.0 and 1.1.0 is rejected.
        for schema in [REPORT_SCHEMA_VERSION_1_0_0, REPORT_SCHEMA_VERSION_1_1_0] {
            let mut meta = sample_modern_metadata(&sk);
            meta.report_schema_version = schema.to_string();
            meta.scan_integrity = Some(clean_scan_integrity());
            let r = sign_report_fixture(
                &sk,
                meta,
                default_methodology_for_schema(schema, &[]),
                summarize_report_payments(&[]).unwrap(),
                Vec::new(),
                sha256_hex(b"h\n"),
            );
            let err = verify_report_json(&serde_json::to_string(&r).unwrap())
                .expect_err(&format!("scan_integrity must be forbidden on {schema}"));
            assert!(
                matches!(
                    err,
                    ReportError::UnsupportedFieldForSchemaVersion {
                        field: "metadata.scan_integrity",
                        ..
                    }
                ),
                "unexpected error for {schema}: {err}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dependency_rand_init_signing_key_failing_source_creates_nothing() {
        let dir = make_isolated_temp_dir("dep_rand_init_fail");

        // 1. Fail on seed fill with non-existent parent directory.
        let nested_parent = dir.join("missing_parent");
        let nested_key = nested_parent.join("signing.key");
        let err = init_signing_key_with_rng(&nested_key, |_| Err(ReportError::RandomSourceFailed))
            .expect_err("failing RNG must fail init_signing_key");
        assert!(matches!(err, ReportError::RandomSourceFailed));
        assert_eq!(
            err.to_string(),
            "system random source unavailable; retry on a healthy OS entropy source"
        );
        assert!(!nested_key.exists());
        assert!(!nested_parent.exists());

        // 2. Fail on seed fill with existing private parent directory.
        let existing_parent = dir.join("existing_parent");
        fs::create_dir_all(&existing_parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let existing_key = existing_parent.join("signing.key");
        let err =
            init_signing_key_with_rng(&existing_key, |_| Err(ReportError::RandomSourceFailed))
                .expect_err("failing RNG must fail init_signing_key in existing dir");
        assert!(matches!(err, ReportError::RandomSourceFailed));
        assert!(!existing_key.exists());
        assert!(fs::read_dir(&existing_parent).unwrap().next().is_none());

        // 3. Seed fill succeeds, temp-suffix fill fails -> nothing created.
        let suffix_parent = dir.join("suffix_parent");
        let suffix_key = suffix_parent.join("signing.key");
        let mut calls = 0usize;
        let err = init_signing_key_with_rng(&suffix_key, |buf| {
            calls += 1;
            if calls == 1 {
                buf.fill(0x42);
                Ok(())
            } else {
                Err(ReportError::RandomSourceFailed)
            }
        })
        .expect_err("failing temp-suffix RNG must fail init_signing_key");
        assert!(matches!(err, ReportError::RandomSourceFailed));
        assert_eq!(calls, 2);
        assert!(!suffix_key.exists());
        assert!(!suffix_parent.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dependency_rand_load_or_generate_failing_source_creates_nothing() {
        let dir = make_isolated_temp_dir("dep_rand_load_gen_fail");

        // 1. Fail on seed fill with non-existent parent directory.
        let nested_parent = dir.join("missing_parent");
        let nested_key = nested_parent.join("signing.key");
        let err = load_or_generate_signing_key_with_warnings_and_rng(&nested_key, |_| {
            Err(ReportError::RandomSourceFailed)
        })
        .expect_err("failing RNG must fail load_or_generate");
        assert!(matches!(err, ReportError::RandomSourceFailed));
        assert!(!nested_key.exists());
        assert!(!nested_parent.exists());

        // 2. Fail on seed fill with existing private parent directory.
        let existing_parent = dir.join("existing_parent");
        fs::create_dir_all(&existing_parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let existing_key = existing_parent.join("signing.key");
        let err = load_or_generate_signing_key_with_warnings_and_rng(&existing_key, |_| {
            Err(ReportError::RandomSourceFailed)
        })
        .expect_err("failing RNG must fail load_or_generate in existing dir");
        assert!(matches!(err, ReportError::RandomSourceFailed));
        assert!(!existing_key.exists());
        assert!(fs::read_dir(&existing_parent).unwrap().next().is_none());

        // 3. Seed fill succeeds, temp-suffix fill fails -> nothing created.
        let suffix_parent = dir.join("suffix_parent");
        let suffix_key = suffix_parent.join("signing.key");
        let mut calls = 0usize;
        let err = load_or_generate_signing_key_with_warnings_and_rng(&suffix_key, |buf| {
            calls += 1;
            if calls == 1 {
                buf.fill(0x24);
                Ok(())
            } else {
                Err(ReportError::RandomSourceFailed)
            }
        })
        .expect_err("failing temp-suffix RNG must fail load_or_generate");
        assert!(matches!(err, ReportError::RandomSourceFailed));
        assert_eq!(calls, 2);
        assert!(!suffix_key.exists());
        assert!(!suffix_parent.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dependency_rand_report_id_and_hex_suffix_propagate_error() {
        let id_err = generate_report_id_with_rng(|_| Err(ReportError::RandomSourceFailed))
            .expect_err("generate_report_id must propagate RNG failure");
        assert!(matches!(id_err, ReportError::RandomSourceFailed));

        let hex_err = random_hex_16_with_rng(|_| Err(ReportError::RandomSourceFailed))
            .expect_err("random_hex_16 must propagate RNG failure");
        assert!(matches!(hex_err, ReportError::RandomSourceFailed));
    }

    #[test]
    fn dependency_rand_success_path_shapes_and_uniqueness() {
        let dir = make_isolated_temp_dir("dep_rand_success");
        let key_path = dir.join("keys").join("signing.key");

        let init = init_signing_key(&key_path).expect("init signing key");
        assert_eq!(init.public_key_hex.len(), 64);
        assert_eq!(init.signing_key_fingerprint.len(), 16);

        let loaded = load_existing_signing_key(&key_path).expect("reload signing key");
        assert_eq!(
            hex::encode(loaded.verifying_key().to_bytes()),
            init.public_key_hex
        );
        assert_eq!(
            signing_key_fingerprint(&loaded.verifying_key()),
            init.signing_key_fingerprint
        );
        let message = b"zecaudit rand 0.10 round-trip";
        let sig = loaded.sign(message);
        loaded
            .verifying_key()
            .verify_strict(message, &sig)
            .expect("signature must verify");

        let id1 = generate_report_id().expect("first report id");
        let id2 = generate_report_id().expect("second report id");
        assert_ne!(id1, id2);
        for id in [&id1, &id2] {
            let uuid = id.strip_prefix("zecaudit-").expect("zecaudit- prefix");
            let parts: Vec<&str> = uuid.split('-').collect();
            assert_eq!(parts.len(), 5, "canonical UUID segments");
            assert_eq!(parts[0].len(), 8);
            assert_eq!(parts[1].len(), 4);
            assert_eq!(parts[2].len(), 4);
            assert_eq!(parts[3].len(), 4);
            assert_eq!(parts[4].len(), 12);
            assert!(parts[2].starts_with('4'), "UUIDv4 version nibble");
            let variant = parts[3].chars().next().expect("variant nibble");
            assert!(
                matches!(variant, '8' | '9' | 'a' | 'b'),
                "UUIDv4 variant nibble"
            );
            assert!(
                parts.iter().all(|p| p
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
                "lowercase hex only"
            );
        }

        let h1 = random_hex_16().expect("first hex suffix");
        let h2 = random_hex_16().expect("second hex suffix");
        assert_ne!(h1, h2);
        for h in [&h1, &h2] {
            assert_eq!(h.len(), 32);
            assert!(
                h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "lowercase hex only"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue13_init_memo_key_lifecycle_0600_no_overwrite_symlink_insecure_dir_and_failing_rng() {
        let dir = make_isolated_temp_dir("issue13_memo_key_life");
        let memo_key_path = dir.join("private_keys").join("memo.key");

        // 1. Failing RNG on key fill creates neither file nor parent dir.
        let err_rng =
            init_memo_key_with_rng(&memo_key_path, |_| Err(ReportError::RandomSourceFailed))
                .expect_err("failing RNG must fail init_memo_key");
        assert!(matches!(err_rng, ReportError::RandomSourceFailed));
        assert!(!memo_key_path.exists());
        assert!(!memo_key_path.parent().unwrap().exists());

        // 2. Failing RNG on temp-suffix fill creates nothing.
        let mut calls = 0usize;
        let err_suffix = init_memo_key_with_rng(&memo_key_path, |buf| {
            calls += 1;
            if calls == 1 {
                buf.fill(0x31);
                Ok(())
            } else {
                Err(ReportError::RandomSourceFailed)
            }
        })
        .expect_err("failing temp-suffix RNG must fail init_memo_key");
        assert!(matches!(err_suffix, ReportError::RandomSourceFailed));
        assert_eq!(calls, 2);
        assert!(!memo_key_path.exists());
        assert!(!memo_key_path.parent().unwrap().exists());

        // 3. Normal init creates 0600 file in 0700 parent dir and never echoes raw key bytes.
        let init = init_memo_key(&memo_key_path).expect("init memo key");
        assert_eq!(init.algorithm, MEMO_AEAD_ALGORITHM);
        assert_eq!(init.key_fingerprint.len(), 16);
        let init_json = serde_json::to_string(&init).unwrap();
        let raw_hex = fs::read_to_string(&memo_key_path).unwrap();
        assert_eq!(raw_hex.trim().len(), 64);
        assert!(!init_json.contains(raw_hex.trim()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let f_mode = fs::metadata(&memo_key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(f_mode, 0o600);
            let d_mode = fs::metadata(memo_key_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(d_mode, 0o700);
        }

        // 4. Re-init refuses overwrite and preserves original key bytes.
        let dup_err = init_memo_key(&memo_key_path).expect_err("overwrite must fail");
        assert!(matches!(dup_err, ReportError::MemoKeyAlreadyExists(_)));
        assert_eq!(fs::read_to_string(&memo_key_path).unwrap(), raw_hex);

        // 5. Loading round-trips exact fingerprint; invalid length/hex/missing fail closed.
        let (loaded, warnings) =
            load_memo_key_with_warnings(&memo_key_path).expect("load memo key");
        assert_eq!(loaded.fingerprint(), init.key_fingerprint);
        assert!(warnings.is_empty());

        let missing = dir.join("missing.key");
        assert!(matches!(
            load_memo_key_with_warnings(&missing),
            Err(ReportError::MemoKeyNotFound(_))
        ));

        let bad_key = dir.join("bad.key");
        fs::write(&bad_key, "not-hex\n").unwrap();
        assert!(matches!(
            load_memo_key_with_warnings(&bad_key),
            Err(ReportError::InvalidMemoKey)
        ));
        let short_key = dir.join("short.key");
        fs::write(&short_key, "aabbccdd\n").unwrap();
        assert!(matches!(
            load_memo_key_with_warnings(&short_key),
            Err(ReportError::InvalidMemoKey)
        ));

        // 6. Unix symlink and directory-permission checks.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let sym_key = dir.join("sym_memo.key");
            symlink(&memo_key_path, &sym_key).unwrap();
            assert!(matches!(
                init_memo_key(&sym_key),
                Err(ReportError::SymlinkNotAllowed(_))
            ));
            assert!(matches!(
                load_memo_key_with_warnings(&sym_key),
                Err(ReportError::SymlinkNotAllowed(_))
            ));

            let dangling_sym = dir.join("dangling_memo.key");
            symlink(dir.join("never_created.key"), &dangling_sym).unwrap();
            assert!(matches!(
                init_memo_key(&dangling_sym),
                Err(ReportError::SymlinkNotAllowed(_))
            ));

            let sym_parent = dir.join("sym_parent");
            symlink(memo_key_path.parent().unwrap(), &sym_parent).unwrap();
            assert!(matches!(
                init_memo_key(&sym_parent.join("new.key")),
                Err(ReportError::SymlinkNotAllowed(_))
            ));

            // Permissive 0644 key file emits warning.
            let perm_key = dir.join("perm.key");
            fs::write(&perm_key, &raw_hex).unwrap();
            fs::set_permissions(&perm_key, fs::Permissions::from_mode(0o644)).unwrap();
            let (_k, perm_warns) = load_memo_key_with_warnings(&perm_key).expect("load 0644 key");
            assert!(
                perm_warns
                    .iter()
                    .any(|w| w.contains("memo encryption key") && w.contains("chmod 600")),
                "expected permissive warning, got: {perm_warns:?}"
            );

            // World-writable non-sticky dir refused.
            let ww_dir = dir.join("ww");
            fs::create_dir_all(&ww_dir).unwrap();
            fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(matches!(
                init_memo_key(&ww_dir.join("memo.key")),
                Err(ReportError::InsecureKeyDirectory(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue13_encrypted_vs_plaintext_exports_produce_identical_reports_and_verify() {
        let dir = make_isolated_temp_dir("issue13_parity_export");
        let plain_db = dir.join("plain.db");
        let enc_db = dir.join("enc.db");
        let sk_path = dir.join("keys").join("signing.key");
        let mk_path = dir.join("keys").join("memo.key");
        let wrong_mk_path = dir.join("keys").join("wrong_memo.key");
        let out_plain_inc = dir.join("out_plain_inc");
        let out_enc_inc = dir.join("out_enc_inc");
        let out_plain_red = dir.join("out_plain_red");
        let out_enc_red = dir.join("out_enc_red");
        let out_enc_fail = dir.join("out_enc_fail");

        let sk_init = init_signing_key(&sk_path).expect("init signing key");
        let _mk_init = init_memo_key(&mk_path).expect("init memo key");
        let _wrong_init = init_memo_key(&wrong_mk_path).expect("init wrong memo key");
        let (memo_key, _) = load_memo_key_with_warnings(&mk_path).unwrap();

        let memo_text = "DONOR_PARITY_SECRET_MEMO_2026";
        let payments = vec![
            crate::scanner::DetectedPayment {
                network: "regtest",
                txid: "aa".repeat(32),
                pool: DetectedPool::Sapling,
                output_index: 0,
                amount_zat: 75_000_000,
                block_height: 5,
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: crate::scanner::shielded_limitations(DetectedPool::Sapling, true),
                memo_status: MemoStatus::Text,
                memo_text: Some(memo_text.to_string()),
            },
            crate::scanner::DetectedPayment {
                network: "regtest",
                txid: "bb".repeat(32),
                pool: DetectedPool::Transparent,
                output_index: 1,
                amount_zat: 25_000_000,
                block_height: 6,
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: "Transparent output funded from a shielded pool.",
                memo_status: MemoStatus::NotApplicable,
                memo_text: None,
            },
        ];

        // Seed plaintext DB and encrypted DB with identical logical payments.
        {
            let mut s_plain = AuditStore::open(&plain_db).unwrap();
            s_plain
                .record_scan_run(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    10,
                    &"cc".repeat(32),
                    20,
                    &payments,
                )
                .unwrap();
        }
        {
            let mut s_enc = AuditStore::open(&enc_db).unwrap();
            s_enc.set_memo_key(memo_key);
            s_enc
                .record_scan_run(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    10,
                    &"cc".repeat(32),
                    20,
                    &payments,
                )
                .unwrap();
        }

        // Export --include-memos from both DBs.
        export_reports_with_options(
            &plain_db,
            &sk_path,
            &out_plain_inc,
            true,
            Some("Parity Org"),
            1,
            None,
            false,
            false,
            None,
        )
        .expect("export plain include-memos");
        export_reports_with_options(
            &enc_db,
            &sk_path,
            &out_enc_inc,
            true,
            Some("Parity Org"),
            1,
            None,
            false,
            false,
            Some(&mk_path),
        )
        .expect("export enc include-memos");

        // CSV bytes are strictly identical.
        let plain_csv = fs::read(out_plain_inc.join("audit_report.csv")).unwrap();
        let enc_csv = fs::read(out_enc_inc.join("audit_report.csv")).unwrap();
        assert_eq!(plain_csv, enc_csv);
        assert!(
            String::from_utf8_lossy(&enc_csv).contains(memo_text),
            "include-memos CSV must contain exact memo text"
        );

        // JSON payloads (excluding report_id, generated_at_utc, latest_scan_at_utc, signatures,
        // and bundle_manifest) are identical and stay on schema 1.2.0.
        let normalize = |path: &Path| -> serde_json::Value {
            let mut v: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
            assert_eq!(v["metadata"]["report_schema_version"], "1.2.0");
            let meta = v["metadata"].as_object_mut().unwrap();
            meta.remove("report_id");
            meta.remove("generated_at_utc");
            meta.remove("latest_scan_at_utc");
            let obj = v.as_object_mut().unwrap();
            obj.remove("signature");
            obj.remove("bundle_manifest");
            v
        };
        assert_eq!(
            normalize(&out_plain_inc.join("audit_report.json")),
            normalize(&out_enc_inc.join("audit_report.json"))
        );

        // Both exported bundles verify ValidPinned.
        for out in [&out_plain_inc, &out_enc_inc] {
            let v = verify_report_file(
                &out.join("audit_report.json"),
                VerifyOptions {
                    expected_pubkey: Some(&sk_init.public_key_hex),
                    ..Default::default()
                },
            )
            .expect("verify exported bundle");
            assert_eq!(v.verdict, VerifyVerdict::ValidPinned);
        }

        // Deterministic PDF parity: render from identical Stage-1 SignedAuditReport structs
        // (same report_id, timestamps, signature) built from plaintext vs encrypted snapshots.
        let sk = load_existing_signing_key(&sk_path).unwrap();
        let mut s_plain_ro = AuditStore::open_read_only(&plain_db).unwrap();
        let mut s_enc_ro = AuditStore::open_read_only(&enc_db).unwrap();
        let (mk2, _) = load_memo_key_with_warnings(&mk_path).unwrap();
        s_enc_ro.set_memo_key(mk2);
        let p_plain = prepare_unsigned_report(&s_plain_ro, true, Some("Parity Org"), 1, None)
            .expect("prepare plain");
        let mut p_enc = prepare_unsigned_report(&s_enc_ro, true, Some("Parity Org"), 1, None)
            .expect("prepare enc");
        p_enc.now_unix = p_plain.now_unix;
        p_enc.latest_scan_at_utc = p_plain.latest_scan_at_utc.clone();
        assert_eq!(p_plain.payments, p_enc.payments);
        assert_eq!(p_plain.csv_bytes, p_enc.csv_bytes);
        let make_stage1 = |p: PreparedUnsignedReport| -> SignedAuditReport {
            let meth = default_methodology_for_schema(REPORT_SCHEMA_VERSION, &p.unscanned_gaps);
            let meta = ReportMetadata {
                tool_name: env!("CARGO_PKG_NAME").to_string(),
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                report_schema_version: REPORT_SCHEMA_VERSION.to_string(),
                report_id: Some("zecaudit-00000000-0000-4000-8000-000000000099".to_string()),
                signing_key_fingerprint: Some(signing_key_fingerprint(&sk.verifying_key())),
                issuer: p.issuer,
                network: p.network,
                start_height: p.cum_start,
                end_height: p.cum_end,
                scanned_height_range: p.scanned_height_range,
                scanned_ranges: p.scanned_ranges,
                unscanned_gaps: Some(p.unscanned_gaps),
                coverage_complete: Some(p.coverage_complete),
                min_confirmations_applied: Some(p.effective_min_conf),
                excluded_unconfirmed_count: Some(p.excluded_unconfirmed_count),
                end_block_hash: p.end_block_hash,
                transparent_gap_limit: p.effective_transparent_gap_limit,
                latest_scan_run_id: p.latest_scan_run_id,
                latest_scan_at_utc: p.latest_scan_at_utc,
                total_scan_runs: p.total_scan_runs,
                memos_included: p.include_memos,
                generated_at_utc: format_unix_utc(p.now_unix),
                pool_coverage: Some(p.pool_coverage),
                missing_prev_hash_override: p.missing_prev_hash_override,
                scan_integrity: p.scan_integrity,
            };
            let canon =
                canonical_payload_bytes(&meta, &meth, &p.summary, &p.payments, &p.csv_sha256)
                    .unwrap();
            let sig = sk.sign(&canon);
            SignedAuditReport {
                metadata: meta,
                methodology_and_limitations: meth,
                summary: p.summary,
                payments: p.payments,
                csv_sha256: p.csv_sha256,
                signature: ReportSignature {
                    algorithm: SIGNATURE_ALGORITHM.to_string(),
                    public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
                    payload_sha256: sha256_hex(&canon),
                    signature_hex: hex::encode(sig.to_bytes()),
                },
                bundle_manifest: None,
            }
        };
        assert_eq!(
            render_audit_report_pdf(&make_stage1(p_plain)),
            render_audit_report_pdf(&make_stage1(p_enc))
        );
        s_plain_ro.clear_memo_key();
        s_enc_ro.clear_memo_key();

        // Redacted export works WITHOUT --memo-key and produces identical CSV/JSON.
        export_reports_with_options(
            &plain_db,
            &sk_path,
            &out_plain_red,
            false,
            Some("Parity Org"),
            1,
            None,
            false,
            false,
            None,
        )
        .expect("redacted plain export");
        export_reports_with_options(
            &enc_db,
            &sk_path,
            &out_enc_red,
            false,
            Some("Parity Org"),
            1,
            None,
            false,
            false,
            None,
        )
        .expect("redacted enc export without key");
        assert_eq!(
            fs::read(out_plain_red.join("audit_report.csv")).unwrap(),
            fs::read(out_enc_red.join("audit_report.csv")).unwrap()
        );
        assert_eq!(
            normalize(&out_plain_red.join("audit_report.json")),
            normalize(&out_enc_red.join("audit_report.json"))
        );
        assert!(
            !fs::read_to_string(out_enc_red.join("audit_report.json"))
                .unwrap()
                .contains(memo_text)
        );

        // Export --include-memos on encrypted DB without key or with wrong key fails closed
        // with zero partial output directory created and zero memo leakage.
        let no_key_err = export_reports_with_options(
            &enc_db,
            &sk_path,
            &out_enc_fail,
            true,
            Some("Parity Org"),
            1,
            None,
            false,
            false,
            None,
        )
        .expect_err("include-memos without key must fail");
        assert!(matches!(
            no_key_err,
            ReportError::Store(StoreError::MemoKeyRequired { .. })
        ));
        assert!(!no_key_err.to_string().contains(memo_text));
        assert!(!out_enc_fail.exists());

        let wrong_key_err = export_reports_with_options(
            &enc_db,
            &sk_path,
            &out_enc_fail,
            true,
            Some("Parity Org"),
            1,
            None,
            false,
            false,
            Some(&wrong_mk_path),
        )
        .expect_err("include-memos with wrong key must fail");
        assert!(matches!(
            wrong_key_err,
            ReportError::Store(StoreError::MemoDecryptionFailed { .. })
        ));
        assert!(!wrong_key_err.to_string().contains(memo_text));
        assert!(!out_enc_fail.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
