use std::collections::{BTreeSet, HashMap, HashSet};
use std::error::Error as _;
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use orchard::note_encryption::{
    CompactAction, IronwoodDomain, IronwoodVersion, NoteEncryptionDomain, OrchardDomain,
    OrchardVersion,
};
use sapling_crypto::note_encryption::{CompactOutputDescription, SaplingDomain};
use serde::{Deserialize, Serialize};
use tonic::Code;
use tonic::Request;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, ChainSpec, Empty, RawTransaction, TransparentAddressBlockFilter, TxFilter,
    compact_tx_streamer_client::CompactTxStreamerClient,
};
use zcash_keys::keys::UnifiedIncomingViewingKey;
use zcash_note_encryption::{try_compact_note_decryption, try_note_decryption};
use zcash_primitives::transaction::{Transaction, TxId, components::sapling::zip212_enforcement};
use zcash_protocol::consensus::{
    BlockHeight, BranchId, MAIN_NETWORK, NetworkUpgrade, Parameters, TEST_NETWORK,
};
use zcash_protocol::memo::Memo;
use zcash_transparent::address::TransparentAddress;

use crate::keys::{KeyError, MAX_GAP_LIMIT, derive_transparent_address_batch};
use crate::network::{CliNetwork, NetworkParams, RegtestActivationHeights};
use crate::store::{
    AuditStore, RollbackCounts, SaplingActivationOverrideRecord, ScanRunIntegrity, ScannedPools,
    StoreError,
};

pub const DEFAULT_TRANSPARENT_GAP_LIMIT: u32 = 20;
pub const DEFAULT_REORG_WINDOW: u64 = 10;
pub const MIN_REORG_WINDOW: u64 = 1;
pub const MAX_REORG_WINDOW: u64 = 100_000;
pub const DEFAULT_SCAN_CHUNK_SIZE: u64 = 1000;
pub const MIN_SCAN_CHUNK_SIZE: u64 = 1;
pub const MAX_SCAN_CHUNK_SIZE: u64 = 100_000;
pub const TESTNET_SAPLING_ACTIVATION_HEIGHT: u64 = 280_000;
pub const GRPC_MAX_COMPACT_BLOCK_DECODING_SIZE: usize = 8 * 1024 * 1024;
pub const GRPC_MAX_RAW_TX_DECODING_SIZE: usize = 16 * 1024 * 1024;
pub const GRPC_CONNECT_TIMEOUT_SECS: u64 = 15;
pub const GRPC_REQUEST_TIMEOUT_SECS: u64 = 60;
pub const GRPC_STREAM_MESSAGE_TIMEOUT_SECS: u64 = 30;
pub const GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS: u64 = 600;
pub const GRPC_TADDR_STREAM_TIMEOUT_SECS: u64 = 300;
pub const GRPC_TADDR_SCAN_TOTAL_TIMEOUT_SECS: u64 = 1_800;
pub const MIN_DEADLINE_SECS: u64 = 1;
pub const MAX_COMPACT_STREAM_TIMEOUT_SECS: u64 = 86_400;
pub const MAX_TADDR_STREAM_TIMEOUT_SECS: u64 = 86_400;
pub const MAX_TADDR_SCAN_TOTAL_TIMEOUT_SECS: u64 = 604_800;
pub const MAX_COMPACT_CHUNK_BYTES_MIN: usize = 16 * 1024 * 1024;
pub const MAX_COMPACT_CHUNK_BYTES_PER_BLOCK: usize = 2 * 1024 * 1024;
pub const MAX_COMPACT_CHUNK_BYTES_MAX: usize = 512 * 1024 * 1024;
pub const MAX_TADDR_STREAM_TXS_PER_ADDRESS: usize = 100_000;
pub const MAX_TADDR_STREAM_BYTES_PER_ADDRESS: usize = 512 * 1024 * 1024;
pub const MAX_TADDR_SCAN_TOTAL_TXS: usize = 500_000;
pub const MAX_TADDR_SCAN_TOTAL_PAYMENTS: usize = 500_000;
pub const MAX_TADDR_SCAN_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_TRANSPARENT_DERIVED_ADDRESSES: u32 = MAX_GAP_LIMIT;
pub const MAX_ANCESTOR_WALK_RPCS: usize = 128;
pub const ANCESTOR_WALK_TIMEOUT_SECS: u64 = 120;
const GRPC_MAX_ATTEMPTS: usize = 3;
const DEFAULT_RETRY_BACKOFF_BASE_MS: u64 = 200;

/// Configurable per-stream and aggregate scan deadlines (in seconds).
/// Deadlines are enforced between gRPC messages, not mid-decode; a single
/// oversized message decode is bounded by the gRPC decoding size cap instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanDeadlines {
    pub compact_stream_timeout_secs: u64,
    pub taddr_stream_timeout_secs: u64,
    pub taddr_total_timeout_secs: u64,
}

impl Default for ScanDeadlines {
    fn default() -> Self {
        Self {
            compact_stream_timeout_secs: GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS,
            taddr_stream_timeout_secs: GRPC_TADDR_STREAM_TIMEOUT_SECS,
            taddr_total_timeout_secs: GRPC_TADDR_SCAN_TOTAL_TIMEOUT_SECS,
        }
    }
}

impl ScanDeadlines {
    pub fn validate(&self) -> Result<(), ScanError> {
        let checks = [
            (
                "--compact-stream-timeout-secs",
                self.compact_stream_timeout_secs,
                MIN_DEADLINE_SECS,
                MAX_COMPACT_STREAM_TIMEOUT_SECS,
            ),
            (
                "--taddr-stream-timeout-secs",
                self.taddr_stream_timeout_secs,
                MIN_DEADLINE_SECS,
                MAX_TADDR_STREAM_TIMEOUT_SECS,
            ),
            (
                "--taddr-total-timeout-secs",
                self.taddr_total_timeout_secs,
                MIN_DEADLINE_SECS,
                MAX_TADDR_SCAN_TOTAL_TIMEOUT_SECS,
            ),
        ];
        for (flag, value, min, max) in checks {
            if !(min..=max).contains(&value) {
                return Err(ScanError::InvalidDeadline {
                    flag,
                    value,
                    min,
                    max,
                });
            }
        }
        Ok(())
    }
}

/// Runtime options for `scan_zaino_with_options`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScanRuntimeOptions {
    pub deadlines: ScanDeadlines,
    pub allow_missing_prev_hash: bool,
    pub sapling_activation_override: SaplingActivationOverrideRecord,
    pub regtest_activations: RegtestActivationHeights,
    #[cfg(test)]
    pub compact_chunk_byte_budget_override: Option<usize>,
    #[cfg(test)]
    pub max_taddr_total_txs_override: Option<usize>,
    #[cfg(test)]
    pub max_taddr_total_bytes_override: Option<u64>,
    #[cfg(test)]
    pub compact_stream_timeout_override: Option<Duration>,
    #[cfg(test)]
    pub taddr_stream_timeout_override: Option<Duration>,
    #[cfg(test)]
    pub max_taddr_total_payments_override: Option<usize>,
    #[cfg(test)]
    pub retry_backoff_base_ms_override: Option<u64>,
}

/// Result of validating `GetLightdInfo` against `--network`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightdInfoValidation {
    pub sapling_activation_override_used: bool,
    pub expected_sapling_activation_height: Option<u64>,
    pub reported_sapling_activation_height: u64,
    pub warning: Option<String>,
}

pub const CLASSIFICATION_UNVERIFIABLE: &str = "Insufficient information / Unverifiable";
pub const CLASSIFICATION_NO_RISK_INDICATORS: &str =
    "No automated risk flags triggered (not an AML/compliance clearance)";
pub const CLASSIFICATION_POTENTIAL_RISK: &str = "Potential risk indicators detected";
pub const CLASSIFICATION_HIGH_RISK: &str = "High-risk association detected";

pub const VERIFICATION_SHIELDED_UNVERIFIABLE: &str =
    "Cryptographically Verified Receipt (Shielded Unverifiable Origin)";
pub const VERIFICATION_SHIELDED_FUNDED_TRANSPARENT: &str =
    "Cryptographically Verified Receipt (Shielded-Funded Transparent Output)";
pub const VERIFICATION_TRANSPARENT_INSPECTED: &str =
    "Cryptographically Verified Receipt (Transparent Inputs Inspected)";
pub const RISK_ASSESSMENT_NO_FLAGS: &str = "No automated risk indicators triggered";
pub const RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY: &str =
    "Insufficient on-chain visibility for automated risk screening";
pub const RISK_ASSESSMENT_POTENTIAL_FLAGS: &str = "Potential risk indicators detected";
pub const RISK_ASSESSMENT_HIGH_RISK: &str = "High-risk association detected";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PaymentClassification {
    #[serde(rename = "Insufficient information / Unverifiable")]
    Unverifiable,
    #[serde(rename = "No automated risk flags triggered (not an AML/compliance clearance)")]
    NoRiskIndicators,
    #[serde(rename = "Potential risk indicators detected")]
    PotentialRisk,
    #[serde(rename = "High-risk association detected")]
    HighRisk,
}

impl PaymentClassification {
    pub fn as_str(self) -> &'static str {
        match self {
            PaymentClassification::Unverifiable => CLASSIFICATION_UNVERIFIABLE,
            PaymentClassification::NoRiskIndicators => CLASSIFICATION_NO_RISK_INDICATORS,
            PaymentClassification::PotentialRisk => CLASSIFICATION_POTENTIAL_RISK,
            PaymentClassification::HighRisk => CLASSIFICATION_HIGH_RISK,
        }
    }

    pub fn from_str_label(value: &str) -> Option<Self> {
        match value {
            CLASSIFICATION_UNVERIFIABLE => Some(PaymentClassification::Unverifiable),
            CLASSIFICATION_NO_RISK_INDICATORS => Some(PaymentClassification::NoRiskIndicators),
            CLASSIFICATION_POTENTIAL_RISK => Some(PaymentClassification::PotentialRisk),
            CLASSIFICATION_HIGH_RISK => Some(PaymentClassification::HighRisk),
            _ => None,
        }
    }
}

impl fmt::Display for PaymentClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VerificationStatus {
    #[serde(rename = "Cryptographically Verified Receipt (Shielded Unverifiable Origin)")]
    ShieldedUnverifiable,
    #[serde(rename = "Cryptographically Verified Receipt (Shielded-Funded Transparent Output)")]
    ShieldedFundedTransparent,
    #[serde(rename = "Cryptographically Verified Receipt (Transparent Inputs Inspected)")]
    TransparentInputsInspected,
}

impl VerificationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            VerificationStatus::ShieldedUnverifiable => VERIFICATION_SHIELDED_UNVERIFIABLE,
            VerificationStatus::ShieldedFundedTransparent => {
                VERIFICATION_SHIELDED_FUNDED_TRANSPARENT
            }
            VerificationStatus::TransparentInputsInspected => VERIFICATION_TRANSPARENT_INSPECTED,
        }
    }

    #[cfg(test)]
    pub fn from_str_label(value: &str) -> Option<Self> {
        match value {
            VERIFICATION_SHIELDED_UNVERIFIABLE => Some(VerificationStatus::ShieldedUnverifiable),
            VERIFICATION_SHIELDED_FUNDED_TRANSPARENT => {
                Some(VerificationStatus::ShieldedFundedTransparent)
            }
            VERIFICATION_TRANSPARENT_INSPECTED => {
                Some(VerificationStatus::TransparentInputsInspected)
            }
            _ => None,
        }
    }
}

impl fmt::Display for VerificationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskAssessment {
    #[serde(rename = "No automated risk indicators triggered")]
    NoFlags,
    #[serde(rename = "Insufficient on-chain visibility for automated risk screening")]
    InsufficientVisibility,
    #[serde(rename = "Potential risk indicators detected")]
    PotentialFlags,
    #[serde(rename = "High-risk association detected")]
    HighRisk,
}

impl RiskAssessment {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskAssessment::NoFlags => RISK_ASSESSMENT_NO_FLAGS,
            RiskAssessment::InsufficientVisibility => RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
            RiskAssessment::PotentialFlags => RISK_ASSESSMENT_POTENTIAL_FLAGS,
            RiskAssessment::HighRisk => RISK_ASSESSMENT_HIGH_RISK,
        }
    }

    #[cfg(test)]
    pub fn from_str_label(value: &str) -> Option<Self> {
        match value {
            RISK_ASSESSMENT_NO_FLAGS => Some(RiskAssessment::NoFlags),
            RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY => Some(RiskAssessment::InsufficientVisibility),
            RISK_ASSESSMENT_POTENTIAL_FLAGS => Some(RiskAssessment::PotentialFlags),
            RISK_ASSESSMENT_HIGH_RISK => Some(RiskAssessment::HighRisk),
            _ => None,
        }
    }
}

impl fmt::Display for RiskAssessment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Derives the orthogonal `risk_assessment` directly from the closed `PaymentClassification`
/// enum with exhaustive matching (no substring matching).
pub fn derive_risk_assessment(classification: PaymentClassification) -> RiskAssessment {
    match classification {
        PaymentClassification::NoRiskIndicators => RiskAssessment::NoFlags,
        PaymentClassification::PotentialRisk => RiskAssessment::PotentialFlags,
        PaymentClassification::HighRisk => RiskAssessment::HighRisk,
        PaymentClassification::Unverifiable => RiskAssessment::InsufficientVisibility,
    }
}

/// Derives the orthogonal `verification_status` (what was cryptographically verified on-chain)
/// and `risk_assessment` (automated risk flag outcome) from a payment's pool and closed
/// `PaymentClassification` enum without substring matching.
pub fn derive_verification_and_risk(
    pool: DetectedPool,
    sender_identified: bool,
    classification: PaymentClassification,
) -> (VerificationStatus, RiskAssessment) {
    let verification_status = match pool {
        DetectedPool::Sapling | DetectedPool::Orchard | DetectedPool::Ironwood => {
            VerificationStatus::ShieldedUnverifiable
        }
        DetectedPool::Transparent => match classification {
            PaymentClassification::Unverifiable if !sender_identified => {
                VerificationStatus::ShieldedFundedTransparent
            }
            _ => VerificationStatus::TransparentInputsInspected,
        },
    };
    (verification_status, derive_risk_assessment(classification))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectedPool {
    Transparent,
    Sapling,
    Orchard,
    Ironwood,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoStatus {
    NotFetched,
    Empty,
    Text,
    BinaryOrNonUtf8,
    NotApplicable,
}

impl MemoStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            MemoStatus::NotFetched => "not_fetched",
            MemoStatus::Empty => "empty",
            MemoStatus::Text => "text",
            MemoStatus::BinaryOrNonUtf8 => "binary_or_non_utf8",
            MemoStatus::NotApplicable => "not_applicable",
        }
    }

    pub fn from_str_label(value: &str) -> Option<Self> {
        match value {
            "not_fetched" => Some(MemoStatus::NotFetched),
            "empty" => Some(MemoStatus::Empty),
            "text" => Some(MemoStatus::Text),
            "binary_or_non_utf8" => Some(MemoStatus::BinaryOrNonUtf8),
            "not_applicable" => Some(MemoStatus::NotApplicable),
            _ => None,
        }
    }
}

/// Parses a decrypted 512-byte Zcash memo field per ZIP-302 into a sanitized status and optional text.
/// Non-printable control characters are stripped or normalized, and raw binary/non-UTF-8 bytes are never stored.
pub fn parse_decrypted_memo(raw_memo: &[u8; 512]) -> (MemoStatus, Option<String>) {
    match Memo::from_bytes(raw_memo) {
        Ok(Memo::Empty) => (MemoStatus::Empty, None),
        Ok(Memo::Text(text_memo)) => {
            let cleaned = sanitize_memo_text(&text_memo);
            if cleaned.is_empty() {
                (MemoStatus::Empty, None)
            } else {
                (MemoStatus::Text, Some(cleaned))
            }
        }
        Ok(Memo::Arbitrary(_)) | Ok(Memo::Future(_)) | Err(_) => {
            (MemoStatus::BinaryOrNonUtf8, None)
        }
    }
}

/// Returns `true` for invisible Unicode format, BOM, zero-width, soft-hyphen, and Bidi control
/// characters that can spoof displayed text or bypass naive CSV formula-injection checks.
pub(crate) fn is_invisible_format_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{FEFF}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{061C}'
            | '\u{00AD}'
    )
}

fn sanitize_memo_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\n' | '\r' | '\t') {
            out.push(' ');
        } else if !ch.is_control() && !is_invisible_format_or_bidi(ch) {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

pub(crate) fn shielded_limitations(pool: DetectedPool, has_text_memo: bool) -> &'static str {
    match (pool, has_text_memo) {
        (DetectedPool::Sapling, false) => {
            "Sapling shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key."
        }
        (DetectedPool::Sapling, true) => {
            "Sapling shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key. Decrypted memo is self-declared free text from the sender and is not cryptographic proof of sender identity."
        }
        (DetectedPool::Orchard, false) => {
            "Orchard shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key."
        }
        (DetectedPool::Orchard, true) => {
            "Orchard shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key. Decrypted memo is self-declared free text from the sender and is not cryptographic proof of sender identity."
        }
        (DetectedPool::Ironwood, false) => {
            "Ironwood (NU6.3) shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key."
        }
        (DetectedPool::Ironwood, true) => {
            "Ironwood (NU6.3) shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key. Decrypted memo is self-declared free text from the sender and is not cryptographic proof of sender identity."
        }
        (DetectedPool::Transparent, _) => "Transparent output: memo field is not applicable.",
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DetectedPayment {
    pub network: &'static str,
    pub txid: String,
    pub pool: DetectedPool,
    pub output_index: u32,
    pub amount_zat: u64,
    pub block_height: u64,
    pub detected: bool,
    pub sender_identified: bool,
    pub classification: PaymentClassification,
    pub limitations: &'static str,
    pub memo_status: MemoStatus,
    pub memo_text: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PoolSummary {
    pub count: usize,
    pub total_zat: u64,
    pub total_zec: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScanSummary {
    pub transparent: PoolSummary,
    pub sapling: PoolSummary,
    pub orchard: PoolSummary,
    pub ironwood: PoolSummary,
    pub total: PoolSummary,
    pub newly_inserted: usize,
    pub already_recorded: usize,
    pub grpc_requests: u64,
    pub allow_missing_prev_hash_used: bool,
    pub missing_prev_hash_blocks: u64,
    pub invalid_transparent_heights: u64,
    pub quarantined_transparent_txs: u64,
    pub transparent_stream_incomplete: bool,
    pub compact_chunk_splits: u64,
    pub sapling_activation_override_used: bool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ScanPoolPresence {
    pub transparent: bool,
    pub sapling: bool,
    pub orchard: bool,
    pub ironwood: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScanOutput {
    pub network: &'static str,
    pub endpoint: String,
    pub db_path: String,
    pub start_height: u64,
    pub end_height: u64,
    pub end_block_hash: String,
    pub transparent_gap_limit: u32,
    pub transparent_addresses_scanned: u32,
    pub fetch_memos: bool,
    pub reorg_detected: bool,
    pub reorg_rollback_height: Option<u64>,
    pub pools: ScanPoolPresence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub summary: ScanSummary,
    #[serde(skip)]
    pub block_checkpoints: Vec<(u64, String)>,
    #[serde(skip)]
    pub max_used_transparent_index: Option<u32>,
}

#[derive(Debug)]
pub enum ScanError {
    Key(KeyError),
    Store(StoreError),
    MissingStartHeight {
        network: &'static str,
    },
    InvalidStartHeight {
        value: u64,
    },
    ConflictingStartHeightAndFullHistory,
    InvalidGapLimit(u32),
    InvalidChunkSize {
        value: u64,
        min: u64,
        max: u64,
    },
    InvalidReorgWindow {
        value: u64,
        min: u64,
        max: u64,
    },
    InvalidRegtestActivations(String),
    InvalidDeadline {
        flag: &'static str,
        value: u64,
        min: u64,
        max: u64,
    },
    AmountOverflow,
    InvalidEndpoint(String),
    InsecureRemoteEndpoint {
        network: &'static str,
    },
    TlsConfigFailed(String),
    ConnectFailed(String),
    ChainMismatch {
        expected: &'static str,
        actual: String,
    },
    StartHeightExceedsTip {
        start_height: u64,
        tip_height: u64,
    },
    EndHeightExceedsTip {
        requested_end_height: u64,
        tip_height: u64,
    },
    NoCommonAncestor {
        network: String,
        search_start_height: u64,
    },
    AncestorWalkBudgetExceeded {
        network: String,
        search_start_height: u64,
        detail: String,
    },
    BlockHashMismatch {
        height: u64,
        expected_hash: String,
        actual_hash: String,
    },
    ScanRangeGap {
        prior_end_height: u64,
        requested_start_height: u64,
    },
    GrpcFailed(String),
    StreamProtocolViolation {
        chunk_start: u64,
        chunk_end: u64,
        detail: String,
    },
    StreamByteBudgetExceeded {
        chunk_start: u64,
        chunk_end: u64,
        bytes_received: usize,
        max_bytes: usize,
    },
    InvalidBlockHeight(u64),
    InvalidTransparentHeight {
        height: u64,
        end_height: u64,
        invalid_height_count: u64,
    },
    MalformedBlockHash(u64),
    MalformedCompactData {
        block_height: u64,
        pool: &'static str,
    },
    MalformedRawTransaction {
        block_height: u64,
        detail: String,
    },
    TransactionMismatch {
        expected_txid: String,
        actual_txid: String,
    },
    TransactionHeightMismatch {
        txid: String,
        expected_height: u64,
        actual_height: u64,
    },
    MemoValueMismatch {
        block_height: u64,
        txid: String,
        pool: &'static str,
        output_index: u32,
        expected_zat: u64,
        actual_zat: u64,
    },
    MemoRecipientMismatch {
        block_height: u64,
        txid: String,
        pool: &'static str,
        output_index: u32,
    },
    MemoDecryptionFailed {
        block_height: u64,
        txid: String,
        pool: &'static str,
        output_index: u32,
    },
    TaddrStreamLimitExceeded {
        detail: String,
    },
    TransparentGapLimitExceeded {
        max_addresses: u32,
    },
    VerifyEndpointSameAsPrimary,
    VerifyEndpointIncompatibleWithMissingPrevHash,
    VerifyEndpointChainMismatch {
        expected: &'static str,
        actual: String,
    },
    IndependentChainMismatch {
        height: u64,
        primary_hash: String,
        verify_hash: String,
    },
    VerifyEndpointTipBehind {
        height: u64,
        verify_tip: u64,
    },
    VerifyEndpointUnreachable {
        detail: String,
    },
    VerifyEndpointProtocolError {
        detail: String,
    },
    SerializeFailed,
}

impl From<KeyError> for ScanError {
    fn from(value: KeyError) -> Self {
        ScanError::Key(value)
    }
}

impl From<StoreError> for ScanError {
    fn from(value: StoreError) -> Self {
        ScanError::Store(value)
    }
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Key(e) => write!(f, "{e}"),
            ScanError::Store(e) => write!(f, "{e}"),
            ScanError::MissingStartHeight { network } => write!(
                f,
                "--start-height is required on {network}: pass your wallet birthday height with --start-height <HEIGHT> (1 or higher), or pass --full-history explicitly to scan from block 1"
            ),
            ScanError::InvalidStartHeight { value } => write!(
                f,
                "--start-height must be between 1 and {}, got {value}",
                u32::MAX
            ),
            ScanError::ConflictingStartHeightAndFullHistory => write!(
                f,
                "--start-height and --full-history cannot be used together"
            ),
            ScanError::InvalidGapLimit(g) => {
                write!(
                    f,
                    "transparent gap limit must be between {DEFAULT_TRANSPARENT_GAP_LIMIT} and {MAX_GAP_LIMIT}, got {g}"
                )
            }
            ScanError::InvalidChunkSize { value, min, max } => {
                write!(
                    f,
                    "--chunk-size must be between {min} and {max}, got {value}"
                )
            }
            ScanError::InvalidReorgWindow { value, min, max } => {
                write!(
                    f,
                    "--reorg-window must be between {min} and {max}, got {value}"
                )
            }
            ScanError::InvalidRegtestActivations(msg) => {
                write!(f, "invalid regtest activation height configuration: {msg}")
            }
            ScanError::InvalidDeadline {
                flag,
                value,
                min,
                max,
            } => write!(
                f,
                "{flag} must be between {min} and {max} seconds, got {value}"
            ),
            ScanError::AmountOverflow => {
                write!(f, "integer overflow while accumulating scan totals")
            }
            ScanError::InvalidEndpoint(msg) => write!(f, "invalid Zaino gRPC endpoint: {msg}"),
            ScanError::InsecureRemoteEndpoint { network } => write!(
                f,
                "refusing unencrypted remote http:// endpoint on {network}: plaintext http:// exposes transparent addresses, scan height ranges, and --fetch-memos shielded txids and permits MITM omissions; use https:// (TLS) instead, or pass --allow-insecure-remote explicitly to override"
            ),
            ScanError::TlsConfigFailed(msg) => {
                write!(f, "failed to configure TLS for Zaino gRPC endpoint: {msg}")
            }
            ScanError::ConnectFailed(msg) => {
                write!(f, "failed to connect to Zaino gRPC endpoint: {msg}")
            }
            ScanError::ChainMismatch { expected, actual } => {
                write!(
                    f,
                    "server network mismatch: expected '{expected}', but Zaino/Lightwalletd reported chain_name '{actual}'"
                )
            }
            ScanError::StartHeightExceedsTip {
                start_height,
                tip_height,
            } => {
                write!(
                    f,
                    "requested --start-height ({start_height}) exceeds current chain tip height ({tip_height})"
                )
            }
            ScanError::EndHeightExceedsTip {
                requested_end_height,
                tip_height,
            } => {
                write!(
                    f,
                    "requested end height ({requested_end_height}) exceeds current chain tip height ({tip_height})"
                )
            }
            ScanError::NoCommonAncestor {
                network,
                search_start_height,
            } => {
                write!(
                    f,
                    "cannot roll back {network} from height {search_start_height}: no matching common ancestor checkpoint could be proven"
                )
            }
            ScanError::AncestorWalkBudgetExceeded {
                network,
                search_start_height,
                detail,
            } => {
                write!(
                    f,
                    "common-ancestor walk aborted on {network} from height {search_start_height}: {detail}; raise --reorg-window to enlarge the walk step, or rescan into a fresh database after a full reset"
                )
            }
            ScanError::BlockHashMismatch {
                height,
                expected_hash,
                actual_hash,
            } => {
                write!(
                    f,
                    "block hash mismatch at height {height}: GetBlock returned '{expected_hash}', but GetBlockRange stream returned '{actual_hash}'"
                )
            }
            ScanError::ScanRangeGap {
                prior_end_height,
                requested_start_height,
            } => {
                write!(
                    f,
                    "scan height gap detected: previous scan ended at height {prior_end_height}, but --start-height is {requested_start_height} (blocks {}..={} would be skipped); set --start-height <= {} or pass --allow-gap explicitly",
                    prior_end_height.saturating_add(1),
                    requested_start_height.saturating_sub(1),
                    prior_end_height.saturating_add(1),
                )
            }
            ScanError::GrpcFailed(msg) => write!(f, "Zaino gRPC request failed: {msg}"),
            ScanError::StreamProtocolViolation {
                chunk_start,
                chunk_end,
                detail,
            } => {
                write!(
                    f,
                    "GetBlockRange stream protocol violation for chunk {chunk_start}..={chunk_end}: {detail}"
                )
            }
            ScanError::StreamByteBudgetExceeded {
                chunk_start,
                chunk_end,
                bytes_received,
                max_bytes,
            } => {
                write!(
                    f,
                    "GetBlockRange stream exceeded cumulative byte budget for chunk {chunk_start}..={chunk_end}: {bytes_received} bytes > {max_bytes} byte limit"
                )
            }
            ScanError::InvalidBlockHeight(h) => {
                write!(f, "block height {h} exceeds supported u32 range")
            }
            ScanError::InvalidTransparentHeight {
                height,
                end_height,
                invalid_height_count,
            } => {
                write!(
                    f,
                    "transparent stream protocol violation: invalid transaction block height {height} (must be in 1..={end_height}; invalid_transparent_heights={invalid_height_count})"
                )
            }
            ScanError::MalformedBlockHash(h) => {
                write!(
                    f,
                    "malformed block hash returned by Zaino at block height {h}"
                )
            }
            ScanError::MalformedCompactData { block_height, pool } => {
                write!(
                    f,
                    "malformed compact {pool} output at block height {block_height}"
                )
            }
            ScanError::MalformedRawTransaction {
                block_height,
                detail,
            } => {
                write!(
                    f,
                    "failed to decode raw transaction returned at block height {block_height}: {detail}"
                )
            }
            ScanError::TransactionMismatch {
                expected_txid,
                actual_txid,
            } => {
                write!(
                    f,
                    "GetTransaction integrity violation: expected txid '{expected_txid}', but server returned '{actual_txid}'"
                )
            }
            ScanError::TransactionHeightMismatch {
                txid,
                expected_height,
                actual_height,
            } => {
                write!(
                    f,
                    "GetTransaction height mismatch for txid '{txid}': expected block height {expected_height}, but server reported {actual_height}"
                )
            }
            ScanError::MemoValueMismatch {
                block_height,
                txid,
                pool,
                output_index,
                expected_zat,
                actual_zat,
            } => {
                write!(
                    f,
                    "GetTransaction integrity violation: {pool} note value mismatch for txid '{txid}' output {output_index} at block height {block_height} (expected {expected_zat} zat, decrypted {actual_zat} zat)"
                )
            }
            ScanError::MemoRecipientMismatch {
                block_height,
                txid,
                pool,
                output_index,
            } => {
                write!(
                    f,
                    "GetTransaction integrity violation: {pool} note recipient mismatch for txid '{txid}' output {output_index} at block height {block_height}"
                )
            }
            ScanError::MemoDecryptionFailed {
                block_height,
                txid,
                pool,
                output_index,
            } => {
                write!(
                    f,
                    "failed to decrypt full {pool} note memo for txid '{txid}' output {output_index} at block height {block_height}"
                )
            }
            ScanError::TaddrStreamLimitExceeded { detail } => {
                write!(f, "transparent address stream limit exceeded: {detail}")
            }
            ScanError::TransparentGapLimitExceeded { max_addresses } => {
                write!(
                    f,
                    "transparent dynamic gap expansion exceeded maximum limit of {max_addresses} derived addresses"
                )
            }
            ScanError::VerifyEndpointSameAsPrimary => write!(
                f,
                "refusing --verify-endpoint: verify endpoint resolves to the same server as --endpoint; pass an independent second Zaino/Lightwalletd server"
            ),
            ScanError::VerifyEndpointIncompatibleWithMissingPrevHash => write!(
                f,
                "--verify-endpoint cannot be combined with --allow-missing-prev-hash: independent verification anchors range endpoints and relies on continuous prev_hash linkage across interior blocks"
            ),
            ScanError::VerifyEndpointChainMismatch { expected, actual } => write!(
                f,
                "verify endpoint (--verify-endpoint) network mismatch: expected '{expected}', but verify server reported chain_name '{actual}'"
            ),
            ScanError::IndependentChainMismatch {
                height,
                primary_hash,
                verify_hash,
            } => write!(
                f,
                "independent chain verification FAILED at block height {height}: primary endpoint (--endpoint) returned block hash '{primary_hash}', but verify endpoint (--verify-endpoint) returned '{verify_hash}'; the two servers disagree on the chain and the scan was aborted before writing to the database"
            ),
            ScanError::VerifyEndpointTipBehind { height, verify_tip } => write!(
                f,
                "verify endpoint (--verify-endpoint) has not reached block height {height} yet (verify server tip is {verify_tip}); this is common when a local node is slightly ahead of a public server -- wait for the verify server to catch up and rerun the scan"
            ),
            ScanError::VerifyEndpointUnreachable { detail } => write!(
                f,
                "verify endpoint (--verify-endpoint) is unreachable ({detail}); independent verification cannot be skipped -- wait for the verify server to become available (or specify another independent server) and rerun the scan"
            ),
            ScanError::VerifyEndpointProtocolError { detail } => write!(
                f,
                "verify endpoint (--verify-endpoint) protocol error: {detail}; scan aborted before writing to the database"
            ),
            ScanError::SerializeFailed => write!(f, "failed to serialize scan output"),
        }
    }
}

/// Sanitizes and bounds an internal `Transaction::read` error string so diagnostic
/// context (such as an unrecognized consensus branch ID) is surfaced without ever leaking
/// control characters, raw transaction bytes, memos, or key material.
pub fn sanitize_decode_error_detail(err: &dyn fmt::Display) -> String {
    const MAX_DETAIL_CHARS: usize = 160;
    let raw = err.to_string();
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                ' '
            }
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return "unknown decode error".to_string();
    }
    if collapsed.len() > MAX_DETAIL_CHARS {
        let mut truncated = collapsed[..MAX_DETAIL_CHARS].trim_end().to_string();
        truncated.push_str("...");
        truncated
    } else {
        collapsed
    }
}

pub fn format_zat_as_zec(zat: u64) -> String {
    let whole = zat / 100_000_000;
    let frac = zat % 100_000_000;
    format!("{whole}.{frac:08}")
}

#[derive(Debug, Clone, Default)]
struct ScanSummaryAccumulator {
    transparent: (usize, u64),
    sapling: (usize, u64),
    orchard: (usize, u64),
    ironwood: (usize, u64),
}

impl ScanSummaryAccumulator {
    fn record_payment(&mut self, payment: &DetectedPayment) -> Result<(), ScanError> {
        let bucket = match payment.pool {
            DetectedPool::Transparent => &mut self.transparent,
            DetectedPool::Sapling => &mut self.sapling,
            DetectedPool::Orchard => &mut self.orchard,
            DetectedPool::Ironwood => &mut self.ironwood,
        };
        bucket.0 = bucket.0.checked_add(1).ok_or(ScanError::AmountOverflow)?;
        bucket.1 = bucket
            .1
            .checked_add(payment.amount_zat)
            .ok_or(ScanError::AmountOverflow)?;
        Ok(())
    }

    fn finish(self) -> Result<ScanSummary, ScanError> {
        let total_count = self
            .transparent
            .0
            .checked_add(self.sapling.0)
            .and_then(|v| v.checked_add(self.orchard.0))
            .and_then(|v| v.checked_add(self.ironwood.0))
            .ok_or(ScanError::AmountOverflow)?;
        let total_zat = self
            .transparent
            .1
            .checked_add(self.sapling.1)
            .and_then(|v| v.checked_add(self.orchard.1))
            .and_then(|v| v.checked_add(self.ironwood.1))
            .ok_or(ScanError::AmountOverflow)?;

        let make = |(count, zat)| PoolSummary {
            count,
            total_zat: zat,
            total_zec: format_zat_as_zec(zat),
        };

        Ok(ScanSummary {
            transparent: make(self.transparent),
            sapling: make(self.sapling),
            orchard: make(self.orchard),
            ironwood: make(self.ironwood),
            total: make((total_count, total_zat)),
            newly_inserted: 0,
            already_recorded: 0,
            grpc_requests: 0,
            allow_missing_prev_hash_used: false,
            missing_prev_hash_blocks: 0,
            invalid_transparent_heights: 0,
            quarantined_transparent_txs: 0,
            transparent_stream_incomplete: false,
            compact_chunk_splits: 0,
            sapling_activation_override_used: false,
        })
    }
}

#[cfg(test)]
pub fn summarize_payments(payments: &[DetectedPayment]) -> Result<ScanSummary, ScanError> {
    let mut acc = ScanSummaryAccumulator::default();
    for p in payments {
        acc.record_payment(p)?;
    }
    acc.finish()
}

/// Computes the inclusive block height from which a reorg rollback should begin.
pub fn compute_reorg_rollback_height(prior_end_height: u64, reorg_window: u64) -> u64 {
    prior_end_height.saturating_sub(reorg_window).max(1)
}

/// Checks whether the highest prior scan watermark diverged, whether a previous rollback was
/// interrupted (`pending_rollback_height` or empty `end_block_hash`), or whether the chain tip is
/// shorter than the stored `end_height`.
///
/// `requested_end_height` and `chain_tip` are validated separately so historical rescans
/// (`requested_end_height < prior_end_height <= chain_tip`) never trigger destructive rollbacks.
///
/// When a rollback is needed, walks backwards verifying stored ancestor block checkpoints until a
/// matching common ancestor is cryptographically proven, failing closed with
/// `ScanError::NoCommonAncestor` if no common ancestor can be proven or
/// `ScanError::AncestorWalkBudgetExceeded` if the RPC count or total walk deadline is exceeded.
pub async fn resolve_reorg_and_recovery<F, Fut>(
    store: &mut AuditStore,
    network: &str,
    requested_end_height: u64,
    chain_tip: u64,
    reorg_window: u64,
    fetch_chain_hash: F,
) -> Result<Option<(u64, RollbackCounts)>, ScanError>
where
    F: FnMut(u64) -> Fut,
    Fut: Future<Output = Result<Option<String>, ScanError>>,
{
    resolve_reorg_and_recovery_with_budget(
        store,
        network,
        requested_end_height,
        chain_tip,
        reorg_window,
        MAX_ANCESTOR_WALK_RPCS,
        Duration::from_secs(ANCESTOR_WALK_TIMEOUT_SECS),
        fetch_chain_hash,
    )
    .await
}

/// Same as `resolve_reorg_and_recovery` with explicit ancestor-walk RPC count and total deadline
/// budgets so deep or adversarial reorgs cannot issue unbounded `GetBlock` queries.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_reorg_and_recovery_with_budget<F, Fut>(
    store: &mut AuditStore,
    network: &str,
    requested_end_height: u64,
    chain_tip: u64,
    reorg_window: u64,
    max_walk_rpcs: usize,
    walk_timeout: Duration,
    mut fetch_chain_hash: F,
) -> Result<Option<(u64, RollbackCounts)>, ScanError>
where
    F: FnMut(u64) -> Fut,
    Fut: Future<Output = Result<Option<String>, ScanError>>,
{
    if requested_end_height == 0 {
        return Err(ScanError::InvalidBlockHeight(0));
    }
    if chain_tip == 0 {
        return Err(ScanError::InvalidBlockHeight(0));
    }
    if u32::try_from(requested_end_height).is_err() {
        return Err(ScanError::InvalidBlockHeight(requested_end_height));
    }
    if u32::try_from(chain_tip).is_err() {
        return Err(ScanError::InvalidBlockHeight(chain_tip));
    }
    if requested_end_height > chain_tip {
        return Err(ScanError::EndHeightExceedsTip {
            requested_end_height,
            tip_height: chain_tip,
        });
    }

    let net_state = store.get_network_state(network)?;
    let prior_run = store.highest_scan_run_for_network(network)?;

    let mut candidate_rollback: Option<u64> = None;

    // 1. Recover from an interrupted rollback (`pending_rollback_height` set or truncated `end_block_hash`).
    if let Some(pending_h) = net_state.pending_rollback_height {
        if pending_h == 0 {
            return Err(ScanError::InvalidBlockHeight(0));
        }
        candidate_rollback = Some(pending_h.min(chain_tip));
    } else if let Some(prior) = &prior_run {
        if prior.end_block_hash.is_empty() {
            let resume_h = prior.end_height.saturating_add(1).max(1);
            candidate_rollback = Some(resume_h.min(chain_tip));
        } else if prior.end_height > chain_tip {
            // Chain tip is shorter than stored watermark (chain reset or deep reorg).
            candidate_rollback = Some(compute_reorg_rollback_height(chain_tip, reorg_window));
        } else {
            let stored_hash = store.stored_block_hash_at(network, prior.end_height)?;
            let expected_hash = stored_hash
                .as_deref()
                .unwrap_or(prior.end_block_hash.as_str());
            let chain_hash = fetch_chain_hash(prior.end_height).await?;
            if chain_hash.as_deref() != Some(expected_hash) {
                candidate_rollback = Some(compute_reorg_rollback_height(
                    prior.end_height,
                    reorg_window,
                ));
            }
        }
    }

    let Some(initial_rollback) = candidate_rollback else {
        return Ok(None);
    };

    // If an interrupted rollback already cleared everything down to height 1 with no stored
    // checkpoints remaining, allow resuming from height 1 directly.
    if net_state.pending_rollback_height == Some(1)
        && store
            .latest_block_checkpoint_at_or_below(network, u64::MAX)?
            .is_none()
    {
        let counts = store.rollback_from_height(network, 1)?;
        return Ok(Some((1, counts)));
    }

    // 2. Walk backwards until a matching common ancestor checkpoint is proven.
    // Never assume an unchecked height is safe when no stored checkpoint exists.
    let mut rollback_height = if initial_rollback > 1 {
        initial_rollback
    } else {
        prior_run.as_ref().map_or(1, |r| r.end_height)
    };
    let step = reorg_window.max(1);
    let mut proven_ancestor: Option<u64> = None;
    let walk_deadline = tokio::time::Instant::now() + walk_timeout;
    let timeout_label = if walk_timeout.as_secs() > 0 {
        format!("{}s", walk_timeout.as_secs())
    } else {
        format!("{}ms", walk_timeout.as_millis())
    };
    let mut walk_rpcs = 0usize;

    while rollback_height > 1 {
        let anchor = rollback_height - 1;
        if let Some(stored_anchor_hash) = store.stored_block_hash_at(network, anchor)? {
            if walk_rpcs >= max_walk_rpcs {
                return Err(ScanError::AncestorWalkBudgetExceeded {
                    network: network.to_string(),
                    search_start_height: initial_rollback,
                    detail: format!(
                        "exceeded maximum of {max_walk_rpcs} ancestor-walk RPCs (excluding the initial watermark check)"
                    ),
                });
            }
            let remaining = walk_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ScanError::AncestorWalkBudgetExceeded {
                    network: network.to_string(),
                    search_start_height: initial_rollback,
                    detail: format!("exceeded total ancestor walk deadline of {timeout_label}"),
                });
            }
            walk_rpcs += 1;
            let chain_anchor_hash = tokio::time::timeout(remaining, fetch_chain_hash(anchor))
                .await
                .map_err(|_| ScanError::AncestorWalkBudgetExceeded {
                    network: network.to_string(),
                    search_start_height: initial_rollback,
                    detail: format!("exceeded total ancestor walk deadline of {timeout_label}"),
                })??;
            if chain_anchor_hash.as_deref() == Some(stored_anchor_hash.as_str()) {
                proven_ancestor = Some(anchor);
                break;
            }
            if anchor <= 1 {
                break;
            }
            let stepped = anchor.saturating_sub(step);
            if stepped > 1
                && store
                    .latest_block_checkpoint_at_or_below(network, stepped - 1)?
                    .is_some()
            {
                rollback_height = stepped;
            } else {
                rollback_height = anchor;
            }
        } else if let Some((cp_height, cp_hash)) =
            store.latest_block_checkpoint_at_or_below(network, anchor)?
        {
            if walk_rpcs >= max_walk_rpcs {
                return Err(ScanError::AncestorWalkBudgetExceeded {
                    network: network.to_string(),
                    search_start_height: initial_rollback,
                    detail: format!(
                        "exceeded maximum of {max_walk_rpcs} ancestor-walk RPCs (excluding the initial watermark check)"
                    ),
                });
            }
            let remaining = walk_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ScanError::AncestorWalkBudgetExceeded {
                    network: network.to_string(),
                    search_start_height: initial_rollback,
                    detail: format!("exceeded total ancestor walk deadline of {timeout_label}"),
                });
            }
            walk_rpcs += 1;
            let chain_cp_hash = tokio::time::timeout(remaining, fetch_chain_hash(cp_height))
                .await
                .map_err(|_| ScanError::AncestorWalkBudgetExceeded {
                    network: network.to_string(),
                    search_start_height: initial_rollback,
                    detail: format!("exceeded total ancestor walk deadline of {timeout_label}"),
                })??;
            if chain_cp_hash.as_deref() == Some(cp_hash.as_str()) {
                proven_ancestor = Some(cp_height);
                break;
            }
            if cp_height <= 1 {
                break;
            }
            let stepped = cp_height.saturating_sub(step);
            if stepped > 1
                && store
                    .latest_block_checkpoint_at_or_below(network, stepped - 1)?
                    .is_some()
            {
                rollback_height = stepped;
            } else {
                rollback_height = cp_height;
            }
        } else {
            break;
        }
    }

    let Some(ancestor_height) = proven_ancestor else {
        return Err(ScanError::NoCommonAncestor {
            network: network.to_string(),
            search_start_height: initial_rollback,
        });
    };

    let rollback_height = ancestor_height
        .checked_add(1)
        .ok_or(ScanError::InvalidBlockHeight(ancestor_height))?
        .min(chain_tip);
    let counts = store.rollback_from_height(network, rollback_height)?;
    Ok(Some((rollback_height, counts)))
}

/// Validates that `requested_start_height` does not leave an unscanned gap after `prior_end_height`
/// unless `allow_gap` is explicitly enabled.
pub fn validate_no_scan_gap(
    prior_end_height: Option<u64>,
    requested_start_height: u64,
    allow_gap: bool,
) -> Result<(), ScanError> {
    if allow_gap {
        return Ok(());
    }
    if let Some(prior_end) = prior_end_height
        && requested_start_height > prior_end.saturating_add(1)
    {
        return Err(ScanError::ScanRangeGap {
            prior_end_height: prior_end,
            requested_start_height,
        });
    }
    Ok(())
}

/// Drives dynamic gap-limit batch expansion with an optional high-water floor
/// (`prior_max_used_index`) so incremental scans never stop before covering
/// `prior_max_used_index + 1 + gap_limit` and advance whenever full-history activity is observed.
#[cfg(test)]
pub fn run_dynamic_gap_batches_with_floor<F, E>(
    gap_limit: u32,
    prior_max_used_index: Option<u32>,
    mut scan_batch: F,
) -> Result<u32, E>
where
    F: FnMut(u32, u32) -> Result<(u32, bool), E>,
{
    let min_required_end =
        prior_max_used_index.map_or(0, |idx| idx.saturating_add(1).saturating_add(gap_limit));
    let mut batch_start = 0u32;
    let mut total_scanned = 0u32;
    loop {
        let (scanned_in_batch, had_activity) = scan_batch(batch_start, gap_limit)?;
        total_scanned = total_scanned.saturating_add(scanned_in_batch);
        let next_start = batch_start.saturating_add(gap_limit);
        if scanned_in_batch == 0 || (!had_activity && next_start >= min_required_end) {
            break;
        }
        batch_start = next_start;
    }
    Ok(total_scanned)
}

#[cfg(test)]
pub fn run_dynamic_gap_batches<F, E>(gap_limit: u32, scan_batch: F) -> Result<u32, E>
where
    F: FnMut(u32, u32) -> Result<(u32, bool), E>,
{
    run_dynamic_gap_batches_with_floor(gap_limit, None, scan_batch)
}

/// Returns `true` if `host` refers strictly to a loopback host (`localhost`, `*.localhost`,
/// `127.0.0.0/8`, or `::1`). Fail-closed for `0.0.0.0`, `localhost.`, `::ffff:127.0.0.1`,
/// private LAN IPs, and public hostnames/IPs.
pub fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() {
        return false;
    }
    let lower = bare.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

/// Returns `true` if `host` refers to a non-loopback RFC 1918 / ULA private or link-local IP
/// (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fc00::/7`, or `fe80::/10`).
pub fn is_private_or_link_local_host(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() {
        return false;
    }
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => !v4.is_loopback() && (v4.is_private() || v4.is_link_local()),
        Ok(IpAddr::V6(v6)) => {
            !v6.is_loopback()
                && (((v6.segments()[0] & 0xfe00) == 0xfc00)
                    || ((v6.segments()[0] & 0xffc0) == 0xfe80))
        }
        Err(_) => false,
    }
}

/// Returns `true` if `host` refers to a loopback, link-local, RFC 1918 / ULA private address,
/// or `localhost`. Public hostnames and public IP addresses return `false`.
#[cfg(test)]
pub fn is_local_host(host: &str) -> bool {
    is_loopback_host(host) || is_private_or_link_local_host(host)
}

/// Policy classification for plaintext `http://` Zaino endpoints on a target network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaintextHttpPolicy {
    Allowed,
    WarnPrivateLan,
    RejectRemote,
}

/// Enforcement outcome returned after evaluating `PlaintextHttpPolicy` with
/// `--allow-insecure-remote`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaintextHttpOutcome {
    AllowSilently,
    WarnPrivateLan,
    WarnRemoteAllowed,
}

/// Identifies which configured endpoint a plaintext HTTP warning refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointRole {
    Primary,
    Verify,
}

/// Formats the plaintext `http://` warning message naming the specific endpoint role.
pub fn format_plaintext_http_warning(
    role: EndpointRole,
    outcome: PlaintextHttpOutcome,
    network: CliNetwork,
) -> Option<String> {
    match (role, outcome) {
        (_, PlaintextHttpOutcome::AllowSilently) => None,
        (EndpointRole::Primary, PlaintextHttpOutcome::WarnPrivateLan) => Some(format!(
            "warning: connecting over unencrypted http:// to a private/link-local LAN {} primary endpoint; plaintext http:// exposes transparent addresses and (with --fetch-memos) shielded txids to LAN eavesdroppers or MITM attackers -- prefer https:// (TLS) or an encrypted tunnel",
            network.as_str()
        )),
        (EndpointRole::Primary, PlaintextHttpOutcome::WarnRemoteAllowed) => Some(format!(
            "warning: --allow-insecure-remote is enabled; connecting over unencrypted http:// to a remote {} primary endpoint exposes transparent addresses, scan height ranges, and (with --fetch-memos) shielded txids and permits MITM omissions -- strongly prefer https:// (TLS)",
            network.as_str()
        )),
        (EndpointRole::Verify, PlaintextHttpOutcome::WarnPrivateLan) => Some(format!(
            "warning: connecting over unencrypted http:// to a private/link-local LAN {} verify (--verify-endpoint) endpoint; plaintext http:// exposes queried block heights and permits MITM tampering with block-hash cross-checks -- prefer https:// (TLS) or an encrypted tunnel",
            network.as_str()
        )),
        (EndpointRole::Verify, PlaintextHttpOutcome::WarnRemoteAllowed) => Some(format!(
            "warning: --allow-insecure-remote is enabled; connecting over unencrypted http:// to a remote {} verify (--verify-endpoint) endpoint exposes queried block heights and permits MITM tampering with block-hash cross-checks -- strongly prefer https:// (TLS)",
            network.as_str()
        )),
    }
}

/// Classifies a plaintext `http://` endpoint according to network and host locality:
/// - `regtest` and `https://` return `Allowed`.
/// - `mainnet` / `testnet` loopback `http://` returns `Allowed`.
/// - `mainnet` / `testnet` private/link-local LAN `http://` returns `WarnPrivateLan`.
/// - `mainnet` / `testnet` remote/public or unrecognized `http://` returns `RejectRemote`.
pub fn classify_plaintext_http_policy(endpoint: &str, network: CliNetwork) -> PlaintextHttpPolicy {
    if !matches!(network, CliNetwork::Mainnet | CliNetwork::Testnet) {
        return PlaintextHttpPolicy::Allowed;
    }
    let Ok(uri) = endpoint.parse::<Uri>() else {
        return PlaintextHttpPolicy::RejectRemote;
    };
    let Some(scheme) = uri.scheme_str() else {
        return PlaintextHttpPolicy::RejectRemote;
    };
    if scheme.eq_ignore_ascii_case("https") {
        return if uri.host().is_some_and(|h| !h.is_empty()) {
            PlaintextHttpPolicy::Allowed
        } else {
            PlaintextHttpPolicy::RejectRemote
        };
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return PlaintextHttpPolicy::RejectRemote;
    }
    let Some(host) = uri.host() else {
        return PlaintextHttpPolicy::RejectRemote;
    };
    if is_loopback_host(host) {
        PlaintextHttpPolicy::Allowed
    } else if is_private_or_link_local_host(host) {
        PlaintextHttpPolicy::WarnPrivateLan
    } else {
        PlaintextHttpPolicy::RejectRemote
    }
}

/// Enforces the plaintext `http://` policy before any TCP/gRPC connection or DB write occurs.
pub fn enforce_plaintext_http_policy(
    endpoint: &str,
    network: CliNetwork,
    allow_insecure_remote: bool,
) -> Result<PlaintextHttpOutcome, ScanError> {
    match classify_plaintext_http_policy(endpoint, network) {
        PlaintextHttpPolicy::Allowed => Ok(PlaintextHttpOutcome::AllowSilently),
        PlaintextHttpPolicy::WarnPrivateLan => Ok(PlaintextHttpOutcome::WarnPrivateLan),
        PlaintextHttpPolicy::RejectRemote => {
            if allow_insecure_remote {
                Ok(PlaintextHttpOutcome::WarnRemoteAllowed)
            } else {
                Err(ScanError::InsecureRemoteEndpoint {
                    network: network.as_str(),
                })
            }
        }
    }
}

/// Returns `true` when `endpoint` uses plaintext `http://` to a non-local host on
/// `mainnet` or `testnet`.
#[cfg(test)]
pub fn is_insecure_remote_endpoint(endpoint: &str, network: CliNetwork) -> bool {
    classify_plaintext_http_policy(endpoint, network) == PlaintextHttpPolicy::RejectRemote
}

/// Fixed marker replacing any non-root path component in stored or displayed endpoint URLs.
pub const REDACTED_ENDPOINT_PATH_MARKER: &str = "/[redacted]";

fn validate_endpoint_uri(endpoint: &str) -> Result<(Uri, bool), ScanError> {
    if endpoint.contains('?') {
        return Err(ScanError::InvalidEndpoint(
            "endpoint URL must not contain query parameters or embedded tokens".to_string(),
        ));
    }
    if endpoint.contains('#') {
        return Err(ScanError::InvalidEndpoint(
            "endpoint URL must not contain URL fragments".to_string(),
        ));
    }
    if let Some((_scheme, rest)) = endpoint.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.contains('@') {
            return Err(ScanError::InvalidEndpoint(
                "endpoint URL must not contain embedded userinfo/credentials".to_string(),
            ));
        }
    }
    let parsed_uri: Uri = endpoint
        .parse()
        .map_err(|_| ScanError::InvalidEndpoint("malformed URL".to_string()))?;
    if parsed_uri.query().is_some() {
        return Err(ScanError::InvalidEndpoint(
            "endpoint URL must not contain query parameters or embedded tokens".to_string(),
        ));
    }
    if parsed_uri
        .authority()
        .is_some_and(|auth| auth.as_str().contains('@'))
    {
        return Err(ScanError::InvalidEndpoint(
            "endpoint URL must not contain embedded userinfo/credentials".to_string(),
        ));
    }
    let scheme = parsed_uri.scheme_str().ok_or_else(|| {
        ScanError::InvalidEndpoint("missing URL scheme (expected http:// or https://)".to_string())
    })?;
    if parsed_uri.host().is_none_or(str::is_empty) {
        return Err(ScanError::InvalidEndpoint(
            "missing host in endpoint URL".to_string(),
        ));
    }

    let uses_tls = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(ScanError::InvalidEndpoint(
            "unsupported URL scheme (expected http:// or https://)".to_string(),
        ));
    };

    Ok((parsed_uri, uses_tls))
}

fn format_endpoint_origin(parsed_uri: &Uri) -> Result<String, ScanError> {
    let scheme = parsed_uri.scheme_str().ok_or_else(|| {
        ScanError::InvalidEndpoint("missing URL scheme (expected http:// or https://)".to_string())
    })?;
    let host = parsed_uri
        .host()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ScanError::InvalidEndpoint("missing host in endpoint URL".to_string()))?;
    let mut out = format!("{scheme}://{host}");
    if let Some(port) = parsed_uri.port_u16() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    Ok(out)
}

/// Validates an endpoint URL and returns its redacted form for storage and display.
///
/// Endpoints with no path or a root path (`/`) are returned byte-for-byte unchanged.
/// Any non-root path is replaced with `/[redacted]`. Already-redacted strings of the
/// form `scheme://host[:port]/[redacted]` are naturally idempotent through
/// `validate_endpoint_uri`, while URLs containing userinfo, query parameters, fragments,
/// or invalid schemes/hosts fail closed with a static sanitized `ScanError::InvalidEndpoint`.
pub fn redact_endpoint_for_display(endpoint: &str) -> Result<String, ScanError> {
    let (parsed_uri, _uses_tls) = validate_endpoint_uri(endpoint)?;
    let mut out = format_endpoint_origin(&parsed_uri)?;
    let has_slash_after_authority = endpoint
        .split_once("://")
        .is_some_and(|(_, rest)| rest.contains('/'));
    if has_slash_after_authority {
        if parsed_uri.path() == "/" {
            out.push('/');
        } else {
            out.push_str(REDACTED_ENDPOINT_PATH_MARKER);
        }
    }
    Ok(out)
}

fn redact_endpoint_in_error_text(text: &str, endpoint: &str) -> String {
    if let Ok((parsed_uri, _)) = validate_endpoint_uri(endpoint)
        && let Ok(redacted) = redact_endpoint_for_display(endpoint)
        && redacted != endpoint
    {
        let mut scrubbed = text.replace(endpoint, &redacted);
        let raw_path = parsed_uri.path();
        if !raw_path.is_empty() && raw_path != "/" {
            scrubbed = scrubbed.replace(raw_path, REDACTED_ENDPOINT_PATH_MARKER);
        }
        return scrubbed;
    }
    text.to_string()
}

/// Validates the gRPC endpoint URL and configures WebPKI TLS (`ClientTlsConfig::with_webpki_roots`)
/// automatically for `https://` endpoints while preserving plaintext `http://` for local endpoints.
/// The returned `Endpoint` keeps any non-root reverse-proxy path prefix for the connection itself.
/// Returns `(endpoint, uses_tls)`.
pub fn build_grpc_endpoint(endpoint: &str) -> Result<(Endpoint, bool), ScanError> {
    let (_parsed_uri, uses_tls) = validate_endpoint_uri(endpoint)?;

    let mut grpc_endpoint = Endpoint::from_shared(endpoint.to_string())
        .map_err(|_| ScanError::InvalidEndpoint("invalid gRPC endpoint URI".to_string()))?
        .connect_timeout(Duration::from_secs(GRPC_CONNECT_TIMEOUT_SECS));

    if uses_tls {
        let tls_config = ClientTlsConfig::new().with_webpki_roots();
        grpc_endpoint = grpc_endpoint.tls_config(tls_config).map_err(|e| {
            ScanError::TlsConfigFailed(redact_endpoint_in_error_text(&e.to_string(), endpoint))
        })?;
    }

    Ok((grpc_endpoint, uses_tls))
}

fn build_verify_grpc_endpoint(verify_endpoint: &str) -> Result<(Endpoint, bool), ScanError> {
    build_grpc_endpoint(verify_endpoint).map_err(|err| match err {
        ScanError::TlsConfigFailed(msg) => ScanError::VerifyEndpointUnreachable {
            detail: format!(
                "TLS configuration failed: {}",
                sanitize_decode_error_detail(&msg)
            ),
        },
        other => other,
    })
}

/// Canonicalized endpoint identity used solely to reject configuring `--verify-endpoint`
/// to the same server as `--endpoint`.
///
/// Honest limit: two different hostnames or IP addresses that secretly route to the same
/// operator cannot be detected locally by URL normalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEndpoint {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parses POSIX `inet_aton`-style IPv4 literals (1 to 4 dot-separated decimal, octal `0...`,
/// or hexadecimal `0x...` parts) into a canonical `Ipv4Addr`.
fn parse_inet_aton_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if !(1..=4).contains(&parts.len()) {
        return None;
    }
    let mut values = Vec::with_capacity(parts.len());
    for part in parts {
        if part.is_empty() {
            return None;
        }
        let val =
            if let Some(hex_digits) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                if hex_digits.is_empty() || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                u64::from_str_radix(hex_digits, 16).ok()?
            } else if part.len() > 1 && part.starts_with('0') {
                if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                    return None;
                }
                u64::from_str_radix(part, 8).ok()?
            } else {
                if !part.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                part.parse::<u64>().ok()?
            };
        values.push(val);
    }

    let addr_u32 = match values.as_slice() {
        [a] if *a <= u64::from(u32::MAX) => *a as u32,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => ((*a as u32) << 24) | (*b as u32),
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => {
            ((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32)
        }
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            ((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32)
        }
        _ => return None,
    };
    Some(std::net::Ipv4Addr::from(addr_u32))
}

fn normalize_ip_for_identity(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_unspecified() {
                "<loopback>".to_string()
            } else {
                v4.to_string()
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                "<loopback>".to_string()
            } else if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                if mapped_v4.is_loopback() || mapped_v4.is_unspecified() {
                    "<loopback>".to_string()
                } else {
                    mapped_v4.to_string()
                }
            } else {
                v6.to_string()
            }
        }
    }
}

/// Validates and normalizes an endpoint URL for same-server comparison.
/// Normalization covers:
/// - scheme and host ASCII case-insensitivity,
/// - a single trailing dot on hostnames (FQDN form),
/// - explicit default port vs omitted port (`443` for `https`, `80` for `http`),
/// - a single trailing slash on the path (`""` == `"/"`, `"/rpc/"` == `"/rpc"`),
/// - loopback aliases (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`), unspecified
///   addresses (`0.0.0.0`, `::`), IPv4-mapped IPv6 loopback (`::ffff:127.0.0.0/8`),
///   and `inet_aton`-style IPv4 shorthands/octal/hex forms as the same host,
/// - canonical IPv6 text formatting.
///
/// Honest limit: two different hostnames or IP addresses that secretly reach the same
/// operator cannot be detected by URL normalization.
pub fn normalize_endpoint_identity(endpoint: &str) -> Result<NormalizedEndpoint, ScanError> {
    let (_grpc_endpoint, uses_tls) = build_grpc_endpoint(endpoint)?;
    let parsed_uri: Uri = endpoint
        .parse()
        .map_err(|_| ScanError::InvalidEndpoint("malformed URL".to_string()))?;
    let scheme = if uses_tls {
        "https".to_string()
    } else {
        "http".to_string()
    };
    let default_port = if uses_tls { 443 } else { 80 };
    let port = parsed_uri.port_u16().unwrap_or(default_port);
    let raw_host = parsed_uri
        .host()
        .ok_or_else(|| ScanError::InvalidEndpoint("missing host in endpoint URL".to_string()))?;
    let bare = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let host_no_dot = bare.strip_suffix('.').unwrap_or(bare);
    if host_no_dot.is_empty() {
        return Err(ScanError::InvalidEndpoint(
            "missing host in endpoint URL".to_string(),
        ));
    }
    let host = if is_loopback_host(host_no_dot) {
        "<loopback>".to_string()
    } else if let Ok(ip) = host_no_dot.parse::<IpAddr>() {
        normalize_ip_for_identity(ip)
    } else if let Some(v4) = parse_inet_aton_ipv4(host_no_dot) {
        normalize_ip_for_identity(IpAddr::V4(v4))
    } else {
        host_no_dot.to_ascii_lowercase()
    };
    let raw_path = parsed_uri.path();
    let path = raw_path.strip_suffix('/').unwrap_or(raw_path).to_string();
    Ok(NormalizedEndpoint {
        scheme,
        host,
        port,
        path,
    })
}

/// Performs pre-connection, pre-DB validation for `--verify-endpoint`:
/// 1. Rejects combining `--verify-endpoint` with `--allow-missing-prev-hash`.
/// 2. Validates both URLs with `build_grpc_endpoint` (query/fragment/userinfo/scheme/host).
/// 3. Rejects identical primary and verify endpoints after URL normalization.
/// 4. Enforces the same plaintext `http://` policy on the verify endpoint for `network`.
pub fn preflight_verify_endpoint(
    primary_endpoint: &str,
    verify_endpoint: &str,
    network: CliNetwork,
    allow_insecure_remote: bool,
    allow_missing_prev_hash: bool,
) -> Result<(), ScanError> {
    if allow_missing_prev_hash {
        return Err(ScanError::VerifyEndpointIncompatibleWithMissingPrevHash);
    }
    let _ = build_grpc_endpoint(primary_endpoint)?;
    let (_verify_ep, verify_uses_tls) = build_verify_grpc_endpoint(verify_endpoint)?;
    let primary_norm = normalize_endpoint_identity(primary_endpoint)?;
    let verify_norm = normalize_endpoint_identity(verify_endpoint)?;
    if primary_norm == verify_norm {
        return Err(ScanError::VerifyEndpointSameAsPrimary);
    }
    if !verify_uses_tls {
        let _ = enforce_plaintext_http_policy(verify_endpoint, network, allow_insecure_remote)?;
    }
    Ok(())
}

fn sanitize_chain_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "<empty>".to_string()
    } else {
        cleaned
    }
}

/// Validates the `chain_name` reported by `GetLightdInfo` against the CLI `--network` flag.
pub fn validate_lightd_chain_name(
    expected: CliNetwork,
    server_chain_name: &str,
) -> Result<(), ScanError> {
    let normalized = server_chain_name.trim().to_ascii_lowercase();
    let matched = match expected {
        CliNetwork::Mainnet => matches!(normalized.as_str(), "main" | "mainnet"),
        CliNetwork::Testnet => matches!(normalized.as_str(), "test" | "testnet"),
        CliNetwork::Regtest => normalized == "regtest",
    };

    if matched {
        Ok(())
    } else {
        Err(ScanError::ChainMismatch {
            expected: expected.as_str(),
            actual: sanitize_chain_name(server_chain_name),
        })
    }
}

fn expected_sapling_activation_height(network: CliNetwork) -> Option<u64> {
    match network {
        CliNetwork::Mainnet => MAIN_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .map(|h| u64::from(u32::from(h))),
        CliNetwork::Testnet => TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .map(|h| u64::from(u32::from(h))),
        CliNetwork::Regtest => None,
    }
}

/// Validates `GetLightdInfo` (`chain_name` and `sapling_activation_height`) against `--network`.
/// - Mainnet and Testnet require a matching `chain_name` (always fail-closed) and, unless
///   `allow_sapling_activation_mismatch` is `true`, the exact `zcash_protocol` Sapling activation
///   height (preventing Regtest servers reporting `chain_name = "test"` with height `1` from being
///   accepted as public Testnet).
/// - When `allow_sapling_activation_mismatch` is `true`, a Mainnet/Testnet Sapling activation
///   height mismatch returns `Ok` with `sapling_activation_override_used = true` and a loud
///   warning naming both reported and expected heights; this provenance is persisted in SQLite
///   and included in signed schema 1.2.0 audit reports (pre-1.2.0 reports do not record it).
/// - Zebra + Zaino Regtest servers report `chain_name = "test"` with a custom Sapling activation
///   height below public Testnet's height, so `regtest` accepts `"test"`/`"testnet"` only when
///   `sapling_activation_height < testnet_sapling_height` while still rejecting Testnet/Mainnet.
pub fn validate_lightd_info_for_params(
    params: NetworkParams,
    server_chain_name: &str,
    sapling_activation_height: u64,
    consensus_branch_id: &str,
    tip_height: u64,
    allow_sapling_activation_mismatch: bool,
) -> Result<LightdInfoValidation, ScanError> {
    validate_lightd_info_inner(
        params,
        server_chain_name,
        sapling_activation_height,
        consensus_branch_id,
        tip_height,
        allow_sapling_activation_mismatch,
        false,
    )
}

fn chain_mismatch_err(
    is_verify_endpoint: bool,
    expected: &'static str,
    actual: String,
) -> ScanError {
    if is_verify_endpoint {
        ScanError::VerifyEndpointChainMismatch { expected, actual }
    } else {
        ScanError::ChainMismatch { expected, actual }
    }
}

fn validate_lightd_info_inner(
    params: NetworkParams,
    server_chain_name: &str,
    sapling_activation_height: u64,
    consensus_branch_id: &str,
    tip_height: u64,
    allow_sapling_activation_mismatch: bool,
    is_verify_endpoint: bool,
) -> Result<LightdInfoValidation, ScanError> {
    params
        .regtest_activations
        .validate()
        .map_err(ScanError::InvalidRegtestActivations)?;
    let allow_sapling_override = !is_verify_endpoint && allow_sapling_activation_mismatch;
    let expected = params.network;
    let normalized = server_chain_name.trim().to_ascii_lowercase();
    match expected {
        CliNetwork::Mainnet | CliNetwork::Testnet => {
            if validate_lightd_chain_name(expected, server_chain_name).is_err() {
                return Err(chain_mismatch_err(
                    is_verify_endpoint,
                    expected.as_str(),
                    sanitize_chain_name(server_chain_name),
                ));
            }
            let expected_sapling = expected_sapling_activation_height(expected);
            if let Some(expected_h) = expected_sapling
                && sapling_activation_height != expected_h
            {
                if !allow_sapling_override {
                    let hint = if is_verify_endpoint {
                        "--allow-sapling-activation-mismatch applies to --endpoint only and does not override --verify-endpoint"
                    } else {
                        "pass --allow-sapling-activation-mismatch to override"
                    };
                    return Err(chain_mismatch_err(
                        is_verify_endpoint,
                        expected.as_str(),
                        format!(
                            "{} (sapling_activation_height={}, expected {}; {hint})",
                            sanitize_chain_name(server_chain_name),
                            sapling_activation_height,
                            expected_h
                        ),
                    ));
                }
                let warning = format!(
                    "warning: --allow-sapling-activation-mismatch is enabled on {} (chain_name='{}'); server reported sapling_activation_height={}, expected {}. Proceeding with override (recorded in SQLite and signed schema 1.2.0 audit reports; pre-1.2.0 reports do not record this override).",
                    expected.as_str(),
                    sanitize_chain_name(server_chain_name),
                    sapling_activation_height,
                    expected_h
                );
                return Ok(LightdInfoValidation {
                    sapling_activation_override_used: true,
                    expected_sapling_activation_height: Some(expected_h),
                    reported_sapling_activation_height: sapling_activation_height,
                    warning: Some(warning),
                });
            }
            Ok(LightdInfoValidation {
                sapling_activation_override_used: false,
                expected_sapling_activation_height: expected_sapling,
                reported_sapling_activation_height: sapling_activation_height,
                warning: None,
            })
        }
        CliNetwork::Regtest => {
            let testnet_sapling = expected_sapling_activation_height(CliNetwork::Testnet)
                .unwrap_or(TESTNET_SAPLING_ACTIVATION_HEIGHT);
            let chain_ok = validate_lightd_chain_name(expected, server_chain_name).is_ok()
                || (matches!(normalized.as_str(), "test" | "testnet")
                    && sapling_activation_height < testnet_sapling);
            if !chain_ok {
                return Err(chain_mismatch_err(
                    is_verify_endpoint,
                    expected.as_str(),
                    sanitize_chain_name(server_chain_name),
                ));
            }
            let expected_sapling = u64::from(params.regtest_activations.sapling);
            if sapling_activation_height != expected_sapling {
                return Err(chain_mismatch_err(
                    is_verify_endpoint,
                    expected.as_str(),
                    format!(
                        "{} (sapling_activation_height={}, expected {}; pass --regtest-sapling-activation-height {} to match the local node)",
                        sanitize_chain_name(server_chain_name),
                        sapling_activation_height,
                        expected_sapling,
                        sapling_activation_height
                    ),
                ));
            }
            let trimmed_branch = consensus_branch_id.trim();
            if !trimmed_branch.is_empty() && tip_height >= 1 {
                let hex_str = trimmed_branch
                    .strip_prefix("0x")
                    .or_else(|| trimmed_branch.strip_prefix("0X"))
                    .unwrap_or(trimmed_branch);
                let parsed_id = u32::from_str_radix(hex_str, 16).map_err(|_| {
                    chain_mismatch_err(
                        is_verify_endpoint,
                        expected.as_str(),
                        format!(
                            "{} (invalid consensus_branch_id '{}')",
                            sanitize_chain_name(server_chain_name),
                            sanitize_chain_name(trimmed_branch)
                        ),
                    )
                })?;
                if let Ok(tip_u32) = u32::try_from(tip_height) {
                    let expected_branch =
                        BranchId::for_height(&params, BlockHeight::from_u32(tip_u32));
                    let expected_id = u32::from(expected_branch);
                    if parsed_id != expected_id {
                        return Err(chain_mismatch_err(
                            is_verify_endpoint,
                            expected.as_str(),
                            format!(
                                "{} (consensus_branch_id=0x{parsed_id:08x} at tip {tip_height}, expected 0x{expected_id:08x} [{expected_branch:?}]; adjust --regtest-sapling/canopy/nu5/nu6-3-activation-height flags to match your local node)",
                                sanitize_chain_name(server_chain_name),
                            ),
                        ));
                    }
                }
            }
            Ok(LightdInfoValidation {
                sapling_activation_override_used: false,
                expected_sapling_activation_height: Some(expected_sapling),
                reported_sapling_activation_height: sapling_activation_height,
                warning: None,
            })
        }
    }
}

#[cfg(test)]
pub fn validate_lightd_info_with_override(
    expected: CliNetwork,
    server_chain_name: &str,
    sapling_activation_height: u64,
    allow_sapling_activation_mismatch: bool,
) -> Result<LightdInfoValidation, ScanError> {
    validate_lightd_info_for_params(
        NetworkParams::default_for(expected),
        server_chain_name,
        sapling_activation_height,
        "",
        0,
        allow_sapling_activation_mismatch,
    )
}

#[cfg(test)]
pub fn validate_lightd_info(
    expected: CliNetwork,
    server_chain_name: &str,
    sapling_activation_height: u64,
) -> Result<(), ScanError> {
    validate_lightd_info_with_override(
        expected,
        server_chain_name,
        sapling_activation_height,
        false,
    )
    .map(|_| ())
}

/// Computes the starting block height for a transparent address query during Dynamic Gap Limit
/// scanning. For child indices already known to be active from prior scans (`<= prior_max_used_tidx`),
/// incremental scans (`effective_start_height > 1`) query only `effective_start_height..=end_height`
/// to avoid re-fetching historical transactions, while indices beyond the high-water mark query
/// `1..=end_height` to discover newly active batches.
pub fn transparent_query_start_height(
    effective_start_height: u64,
    child_index: u32,
    prior_max_used_tidx: Option<u32>,
) -> u64 {
    match prior_max_used_tidx {
        Some(max_idx) if child_index <= max_idx && effective_start_height > 1 => {
            effective_start_height
        }
        _ => 1,
    }
}

fn unary_request<T>(payload: T) -> Request<T> {
    let mut req = Request::new(payload);
    req.set_timeout(Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS));
    req
}

async fn connect_and_validate_inner(
    client: &mut CompactTxStreamerClient<Channel>,
    params: NetworkParams,
    start_height: u64,
    allow_sapling_activation_mismatch: bool,
) -> Result<(u64, u64, SaplingActivationOverrideRecord), ScanError> {
    if start_height == 0 || u32::try_from(start_height).is_err() {
        return Err(ScanError::InvalidStartHeight {
            value: start_height,
        });
    }
    let req_timeout = Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS);
    let info = tokio::time::timeout(req_timeout, client.get_lightd_info(unary_request(Empty {})))
        .await
        .map_err(|_| {
            ScanError::GrpcFailed(format!(
                "GetLightdInfo: timed out after {GRPC_REQUEST_TIMEOUT_SECS}s"
            ))
        })?
        .map_err(|e| ScanError::GrpcFailed(format!("GetLightdInfo: {}", e.message())))?
        .into_inner();
    let validation = validate_lightd_info_for_params(
        params,
        &info.chain_name,
        info.sapling_activation_height,
        &info.consensus_branch_id,
        info.block_height,
        allow_sapling_activation_mismatch,
    )?;
    if let Some(warning) = validation.warning {
        eprintln!("{warning}");
    }

    let latest_block = tokio::time::timeout(
        req_timeout,
        client.get_latest_block(unary_request(ChainSpec {})),
    )
    .await
    .map_err(|_| {
        ScanError::GrpcFailed(format!(
            "GetLatestBlock: timed out after {GRPC_REQUEST_TIMEOUT_SECS}s"
        ))
    })?
    .map_err(|e| ScanError::GrpcFailed(format!("GetLatestBlock: {}", e.message())))?
    .into_inner();
    let tip_height = latest_block.height;
    if start_height > tip_height {
        return Err(ScanError::StartHeightExceedsTip {
            start_height,
            tip_height,
        });
    }

    let sapling_override = if validation.sapling_activation_override_used {
        SaplingActivationOverrideRecord {
            used: true,
            expected_height: validation.expected_sapling_activation_height,
            reported_height: Some(validation.reported_sapling_activation_height),
        }
    } else {
        SaplingActivationOverrideRecord::NOT_USED
    };
    Ok((tip_height, 2, sapling_override))
}

/// Connects to the Zaino / Lightwalletd gRPC endpoint (with automatic WebPKI TLS for `https://`,
/// bounded decoding limits, and connect/request timeouts), enforces plaintext `http://` policy on
/// Testnet/Mainnet (rejecting remote plaintext `http://` unless `allow_insecure_remote` is true,
/// and warning on private/link-local LAN `http://`), verifies `GetLightdInfo` (with optional
/// loudly-warned Sapling activation height override), and validates that
/// `start_height <= chain_tip_height` before any database access occurs.
/// Returns `(client, tip_height, grpc_requests_made, sapling_activation_override)`.
#[cfg(test)]
pub async fn connect_and_validate_zaino_with_options(
    endpoint: &str,
    network: CliNetwork,
    start_height: u64,
    allow_insecure_remote: bool,
    allow_sapling_activation_mismatch: bool,
) -> Result<
    (
        CompactTxStreamerClient<Channel>,
        u64,
        u64,
        SaplingActivationOverrideRecord,
    ),
    ScanError,
> {
    connect_and_validate_zaino_with_params(
        endpoint,
        NetworkParams::default_for(network),
        start_height,
        allow_insecure_remote,
        allow_sapling_activation_mismatch,
    )
    .await
}

pub async fn connect_and_validate_zaino_with_params(
    endpoint: &str,
    params: NetworkParams,
    start_height: u64,
    allow_insecure_remote: bool,
    allow_sapling_activation_mismatch: bool,
) -> Result<
    (
        CompactTxStreamerClient<Channel>,
        u64,
        u64,
        SaplingActivationOverrideRecord,
    ),
    ScanError,
> {
    let network = params.network;
    let (grpc_endpoint, uses_tls) = build_grpc_endpoint(endpoint)?;

    if !uses_tls {
        let outcome = enforce_plaintext_http_policy(endpoint, network, allow_insecure_remote)?;
        if let Some(warning) =
            format_plaintext_http_warning(EndpointRole::Primary, outcome, network)
        {
            eprintln!("{warning}");
        }
    }

    let channel = grpc_endpoint.connect().await.map_err(|e| {
        ScanError::ConnectFailed(redact_endpoint_in_error_text(&e.to_string(), endpoint))
    })?;

    let mut client = CompactTxStreamerClient::new(channel)
        .max_decoding_message_size(GRPC_MAX_RAW_TX_DECODING_SIZE);
    let (tip_height, init_rpcs, sapling_override_used) = connect_and_validate_inner(
        &mut client,
        params,
        start_height,
        allow_sapling_activation_mismatch,
    )
    .await
    .map_err(|err| match err {
        ScanError::GrpcFailed(msg) => {
            ScanError::GrpcFailed(redact_endpoint_in_error_text(&msg, endpoint))
        }
        other => other,
    })?;

    Ok((client, tip_height, init_rpcs, sapling_override_used))
}

#[cfg(test)]
pub async fn connect_and_validate_zaino(
    endpoint: &str,
    network: CliNetwork,
    start_height: u64,
    allow_insecure_remote: bool,
) -> Result<(CompactTxStreamerClient<Channel>, u64, u64), ScanError> {
    connect_and_validate_zaino_with_options(
        endpoint,
        network,
        start_height,
        allow_insecure_remote,
        false,
    )
    .await
    .map(|(client, tip, init_rpcs, _)| (client, tip, init_rpcs))
}

fn block_hash_bytes_to_hex(raw: &[u8; 32]) -> String {
    let mut display = *raw;
    display.reverse();
    hex::encode(display)
}

fn extract_compact_block_hash_hex(block: &CompactBlock) -> Result<String, ScanError> {
    if let Some(header) = block.header() {
        let header_hash = header.hash().to_string();
        if !block.hash.is_empty() {
            let raw: [u8; 32] = block
                .hash
                .as_slice()
                .try_into()
                .map_err(|_| ScanError::MalformedBlockHash(block.height))?;
            let field_hash = block_hash_bytes_to_hex(&raw);
            if field_hash != header_hash {
                return Err(ScanError::BlockHashMismatch {
                    height: block.height,
                    expected_hash: header_hash,
                    actual_hash: field_hash,
                });
            }
        }
        Ok(header_hash)
    } else if block.hash.len() == 32 {
        Ok(block.hash().to_string())
    } else {
        Err(ScanError::MalformedBlockHash(block.height))
    }
}

fn extract_compact_block_prev_hash_hex(
    block: &CompactBlock,
    chunk_start: u64,
    chunk_end: u64,
) -> Result<Option<String>, ScanError> {
    if let Some(header) = block.header() {
        let header_prev = header.prev_block.to_string();
        if !block.prev_hash.is_empty() {
            let raw: [u8; 32] = block.prev_hash.as_slice().try_into().map_err(|_| {
                ScanError::StreamProtocolViolation {
                    chunk_start,
                    chunk_end,
                    detail: format!(
                        "malformed prev_hash length {} at height {}",
                        block.prev_hash.len(),
                        block.height
                    ),
                }
            })?;
            let field_prev = block_hash_bytes_to_hex(&raw);
            if field_prev != header_prev {
                return Err(ScanError::StreamProtocolViolation {
                    chunk_start,
                    chunk_end,
                    detail: format!(
                        "header prev_hash mismatch at height {}: header '{header_prev}', prev_hash field '{field_prev}'",
                        block.height
                    ),
                });
            }
        }
        Ok(Some(header_prev))
    } else if block.prev_hash.len() == 32 {
        let raw: [u8; 32] = block.prev_hash.as_slice().try_into().map_err(|_| {
            ScanError::StreamProtocolViolation {
                chunk_start,
                chunk_end,
                detail: format!("malformed prev_hash at height {}", block.height),
            }
        })?;
        Ok(Some(block_hash_bytes_to_hex(&raw)))
    } else if block.prev_hash.is_empty() && block.header.len() >= 36 {
        let raw: [u8; 32] =
            block.header[4..36]
                .try_into()
                .map_err(|_| ScanError::StreamProtocolViolation {
                    chunk_start,
                    chunk_end,
                    detail: format!("malformed header prev_hash at height {}", block.height),
                })?;
        Ok(Some(block_hash_bytes_to_hex(&raw)))
    } else if block.prev_hash.is_empty() {
        Ok(None)
    } else {
        Err(ScanError::StreamProtocolViolation {
            chunk_start,
            chunk_end,
            detail: format!(
                "malformed prev_hash length {} at height {}",
                block.prev_hash.len(),
                block.height
            ),
        })
    }
}

async fn fetch_block_hash_hex(
    client: &mut CompactTxStreamerClient<Channel>,
    height: u64,
) -> Result<String, ScanError> {
    let req_timeout = Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS);
    let block = tokio::time::timeout(
        req_timeout,
        client.get_block(unary_request(BlockId {
            height,
            hash: Vec::new(),
        })),
    )
    .await
    .map_err(|_| {
        ScanError::GrpcFailed(format!(
            "GetBlock({height}): timed out after {GRPC_REQUEST_TIMEOUT_SECS}s"
        ))
    })?
    .map_err(|e| ScanError::GrpcFailed(format!("GetBlock({height}): {}", e.message())))?
    .into_inner();
    if block.height != height {
        return Err(ScanError::GrpcFailed(format!(
            "GetBlock({height}): server returned unexpected block height {}",
            block.height
        )));
    }
    extract_compact_block_hash_hex(&block)
}

fn format_timeout_label(timeout: Duration) -> String {
    if timeout.as_secs() > 0 && timeout.subsec_nanos() == 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    }
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn classify_verify_grpc_status(
    rpc_name: &str,
    height: Option<u64>,
    verify_tip: Option<u64>,
    status: tonic::Status,
) -> ScanError {
    let target = match height {
        Some(h) => format!("{rpc_name}({h})"),
        None => rpc_name.to_string(),
    };
    let msg = sanitize_decode_error_detail(&status.message());
    match status.code() {
        Code::Unavailable | Code::DeadlineExceeded => ScanError::VerifyEndpointUnreachable {
            detail: format!("{target}: {} ({msg})", status.code()),
        },
        // In tonic 0.14, client-side `Request::set_timeout` expiration surfaces as
        // `Code::Cancelled` with message "Timeout expired" (or a timeout source error).
        Code::Cancelled
            if status.message().eq_ignore_ascii_case("timeout expired")
                || status.source().is_some() =>
        {
            ScanError::VerifyEndpointUnreachable {
                detail: format!("{target}: timed out ({msg})"),
            }
        }
        Code::Unknown if status.source().is_some() => ScanError::VerifyEndpointUnreachable {
            detail: format!("{target}: transport error ({msg})"),
        },
        Code::NotFound => match (height, verify_tip) {
            (Some(h), Some(tip)) => ScanError::VerifyEndpointProtocolError {
                detail: format!(
                    "{target}: server returned NOT_FOUND at height {h}, which is at or below its reported tip {tip} ({msg})"
                ),
            },
            _ => ScanError::VerifyEndpointProtocolError {
                detail: format!("{target}: server returned NOT_FOUND ({msg})"),
            },
        },
        code => ScanError::VerifyEndpointProtocolError {
            detail: format!("{target}: unexpected gRPC status {code} ({msg})"),
        },
    }
}

/// Validated connection handle to an independent second Zaino/Lightwalletd server used only
/// for `GetLightdInfo` and anchored `GetBlock` hash cross-checks.
pub struct VerifiedPeerConnection {
    client: CompactTxStreamerClient<Channel>,
    verify_tip_height: u64,
    verify_rpcs: u64,
}

impl VerifiedPeerConnection {
    pub fn verify_tip_height(&self) -> u64 {
        self.verify_tip_height
    }
}

/// Summary of a completed scan-time independent chain verification cross-check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentVerificationSummary {
    pub checked_heights: Vec<u64>,
    pub verify_tip_height: u64,
    pub primary_rpcs: u64,
    pub verify_rpcs: u64,
}

impl IndependentVerificationSummary {
    /// Formats a conservative single-line stderr confirmation containing only checked heights
    /// (never endpoint URLs).
    pub fn format_stderr_line(&self) -> String {
        let heights_csv = self
            .checked_heights
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "independent chain verification passed: primary and verify endpoints agree on block hash(es) at height(s) [{heights_csv}]"
        )
    }
}

/// Connects to the independent `--verify-endpoint`, enforces the same URL and plaintext HTTP
/// security rules, issues a single `GetLightdInfo` (60s timeout, no retries), validates
/// `chain_name` and exact Sapling activation height (never extending the primary's
/// `--allow-sapling-activation-mismatch`), and records the verify server tip height.
pub async fn connect_and_validate_verify_endpoint(
    verify_endpoint: &str,
    params: NetworkParams,
    allow_insecure_remote: bool,
) -> Result<VerifiedPeerConnection, ScanError> {
    connect_and_validate_verify_endpoint_with_timeouts(
        verify_endpoint,
        params,
        allow_insecure_remote,
        Duration::from_secs(GRPC_CONNECT_TIMEOUT_SECS),
        Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS),
    )
    .await
}

async fn connect_and_validate_verify_endpoint_with_timeouts(
    verify_endpoint: &str,
    params: NetworkParams,
    allow_insecure_remote: bool,
    connect_timeout: Duration,
    rpc_timeout: Duration,
) -> Result<VerifiedPeerConnection, ScanError> {
    let (grpc_endpoint, uses_tls) = build_verify_grpc_endpoint(verify_endpoint)?;
    let grpc_endpoint = grpc_endpoint.connect_timeout(connect_timeout);

    if !uses_tls {
        let outcome =
            enforce_plaintext_http_policy(verify_endpoint, params.network, allow_insecure_remote)?;
        if let Some(warning) =
            format_plaintext_http_warning(EndpointRole::Verify, outcome, params.network)
        {
            eprintln!("{warning}");
        }
    }

    let channel = tokio::time::timeout(connect_timeout, grpc_endpoint.connect())
        .await
        .map_err(|_| ScanError::VerifyEndpointUnreachable {
            detail: format!(
                "connection timed out after {}",
                format_timeout_label(connect_timeout)
            ),
        })?
        .map_err(|e| ScanError::VerifyEndpointUnreachable {
            detail: format!(
                "connection failed: {}",
                sanitize_decode_error_detail(&redact_endpoint_in_error_text(
                    &e.to_string(),
                    verify_endpoint
                ))
            ),
        })?;

    let mut client = CompactTxStreamerClient::new(channel)
        .max_decoding_message_size(GRPC_MAX_COMPACT_BLOCK_DECODING_SIZE);

    let mut req = Request::new(Empty {});
    req.set_timeout(rpc_timeout);
    let info = tokio::time::timeout(rpc_timeout, client.get_lightd_info(req))
        .await
        .map_err(|_| ScanError::VerifyEndpointUnreachable {
            detail: format!(
                "GetLightdInfo timed out after {}",
                format_timeout_label(rpc_timeout)
            ),
        })?
        .map_err(
            |status| match classify_verify_grpc_status("GetLightdInfo", None, None, status) {
                ScanError::VerifyEndpointUnreachable { detail } => {
                    ScanError::VerifyEndpointUnreachable {
                        detail: redact_endpoint_in_error_text(&detail, verify_endpoint),
                    }
                }
                ScanError::VerifyEndpointProtocolError { detail } => {
                    ScanError::VerifyEndpointProtocolError {
                        detail: redact_endpoint_in_error_text(&detail, verify_endpoint),
                    }
                }
                other => other,
            },
        )?
        .into_inner();

    let _ = validate_lightd_info_inner(
        params,
        &info.chain_name,
        info.sapling_activation_height,
        &info.consensus_branch_id,
        info.block_height,
        false,
        true,
    )?;

    if u32::try_from(info.block_height).is_err() {
        return Err(ScanError::VerifyEndpointProtocolError {
            detail: format!(
                "GetLightdInfo reported block_height {} exceeding supported u32 range",
                info.block_height
            ),
        });
    }

    Ok(VerifiedPeerConnection {
        client,
        verify_tip_height: info.block_height,
        verify_rpcs: 1,
    })
}

/// Computes the minimal sorted, deduplicated set of 1 to 3 anchored block heights to cross-check
/// against the independent verify endpoint:
/// - `start_height` (first block of the requested scan range),
/// - `end_height` (last block / primary tip),
/// - `latest_checkpoint_height` (latest stored block checkpoint for the network `<= end_height`).
///
/// Rationale: `CompactChunkStreamValidator` enforces continuous `prev_hash` linkage across every
/// interior block of the primary scan (and `--verify-endpoint` cannot be combined with
/// `--allow-missing-prev-hash`), so anchoring both range ends plus the checkpoint trusted by reorg
/// logic binds the entire scanned range while minimizing height/timing metadata leaked to the
/// second server.
pub fn compute_independent_verification_heights(
    start_height: u64,
    end_height: u64,
    latest_checkpoint_height: Option<u64>,
) -> Result<Vec<u64>, ScanError> {
    if start_height == 0 || u32::try_from(start_height).is_err() {
        return Err(ScanError::InvalidStartHeight {
            value: start_height,
        });
    }
    if end_height == 0 || u32::try_from(end_height).is_err() {
        return Err(ScanError::InvalidBlockHeight(end_height));
    }
    if start_height > end_height {
        return Err(ScanError::StartHeightExceedsTip {
            start_height,
            tip_height: end_height,
        });
    }

    let mut heights = BTreeSet::new();
    heights.insert(start_height);
    heights.insert(end_height);
    if let Some(cp_height) = latest_checkpoint_height {
        if cp_height == 0 || u32::try_from(cp_height).is_err() {
            return Err(ScanError::InvalidBlockHeight(cp_height));
        }
        if cp_height <= end_height {
            heights.insert(cp_height);
        }
    }
    Ok(heights.into_iter().collect())
}

async fn fetch_verify_block_hash_hex(
    client: &mut CompactTxStreamerClient<Channel>,
    height: u64,
    verify_tip: u64,
    rpc_timeout: Duration,
) -> Result<String, ScanError> {
    let mut req = Request::new(BlockId {
        height,
        hash: Vec::new(),
    });
    req.set_timeout(rpc_timeout);
    let block = tokio::time::timeout(rpc_timeout, client.get_block(req))
        .await
        .map_err(|_| ScanError::VerifyEndpointUnreachable {
            detail: format!(
                "GetBlock({height}) timed out after {}",
                format_timeout_label(rpc_timeout)
            ),
        })?
        .map_err(|status| {
            classify_verify_grpc_status("GetBlock", Some(height), Some(verify_tip), status)
        })?
        .into_inner();

    if block.height != height {
        return Err(ScanError::VerifyEndpointProtocolError {
            detail: format!(
                "GetBlock({height}) returned unexpected block height {}",
                block.height
            ),
        });
    }
    if !block.header.is_empty() && block.header().is_none() {
        return Err(ScanError::VerifyEndpointProtocolError {
            detail: format!("GetBlock({height}) returned malformed block header"),
        });
    }
    let hash_hex = extract_compact_block_hash_hex(&block).map_err(|err| match err {
        ScanError::MalformedBlockHash(_) => ScanError::VerifyEndpointProtocolError {
            detail: format!("GetBlock({height}) returned malformed block hash"),
        },
        ScanError::BlockHashMismatch {
            expected_hash,
            actual_hash,
            ..
        } => ScanError::VerifyEndpointProtocolError {
            detail: format!(
                "GetBlock({height}) header hash '{expected_hash}' disagrees with hash field '{actual_hash}'"
            ),
        },
        other => ScanError::VerifyEndpointProtocolError {
            detail: format!(
                "GetBlock({height}) returned invalid block data: {}",
                sanitize_decode_error_detail(&other)
            ),
        },
    })?;
    if !is_lower_hex_64(&hash_hex) {
        return Err(ScanError::VerifyEndpointProtocolError {
            detail: format!("GetBlock({height}) returned non-canonical block hash format"),
        });
    }
    Ok(hash_hex)
}

/// Cross-checks exact lowercase block hashes at `checked_heights` (1..=3 strictly ascending
/// heights) between the primary client and the already-validated independent verify peer.
///
/// Fails closed without issuing any `GetBlock` request if any requested height exceeds the
/// verify server's reported tip height (`VerifyEndpointTipBehind`). Total verify-endpoint RPCs
/// across the session are strictly `1` (`GetLightdInfo`) plus at most `3` (`GetBlock`).
pub async fn cross_check_anchored_block_hashes(
    primary_client: &mut CompactTxStreamerClient<Channel>,
    verify_peer: &mut VerifiedPeerConnection,
    checked_heights: &[u64],
) -> Result<IndependentVerificationSummary, ScanError> {
    cross_check_anchored_block_hashes_with_timeout(
        primary_client,
        verify_peer,
        checked_heights,
        Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS),
    )
    .await
}

async fn cross_check_anchored_block_hashes_with_timeout(
    primary_client: &mut CompactTxStreamerClient<Channel>,
    verify_peer: &mut VerifiedPeerConnection,
    checked_heights: &[u64],
    rpc_timeout: Duration,
) -> Result<IndependentVerificationSummary, ScanError> {
    if checked_heights.is_empty() || checked_heights.len() > 3 {
        return Err(ScanError::VerifyEndpointProtocolError {
            detail: format!(
                "internal error: expected 1..=3 anchored verification heights, got {}",
                checked_heights.len()
            ),
        });
    }
    let mut prev: Option<u64> = None;
    for &height in checked_heights {
        if height == 0 || u32::try_from(height).is_err() {
            return Err(ScanError::InvalidBlockHeight(height));
        }
        if let Some(p) = prev
            && height <= p
        {
            return Err(ScanError::VerifyEndpointProtocolError {
                detail: "internal error: anchored verification heights must be strictly ascending"
                    .to_string(),
            });
        }
        prev = Some(height);
    }

    if let Some(&highest) = checked_heights.last()
        && highest > verify_peer.verify_tip_height
    {
        return Err(ScanError::VerifyEndpointTipBehind {
            height: highest,
            verify_tip: verify_peer.verify_tip_height,
        });
    }

    let mut primary_rpcs = 0u64;
    for &height in checked_heights {
        let primary_hash = fetch_block_hash_hex(primary_client, height).await?;
        primary_rpcs = primary_rpcs
            .checked_add(1)
            .ok_or(ScanError::AmountOverflow)?;

        let verify_hash = fetch_verify_block_hash_hex(
            &mut verify_peer.client,
            height,
            verify_peer.verify_tip_height,
            rpc_timeout,
        )
        .await?;
        verify_peer.verify_rpcs = verify_peer
            .verify_rpcs
            .checked_add(1)
            .ok_or(ScanError::AmountOverflow)?;

        if primary_hash != verify_hash {
            return Err(ScanError::IndependentChainMismatch {
                height,
                primary_hash,
                verify_hash,
            });
        }
    }

    Ok(IndependentVerificationSummary {
        checked_heights: checked_heights.to_vec(),
        verify_tip_height: verify_peer.verify_tip_height,
        primary_rpcs,
        verify_rpcs: verify_peer.verify_rpcs,
    })
}

fn is_transient_grpc_code(code: Code) -> bool {
    matches!(
        code,
        Code::Unavailable
            | Code::DeadlineExceeded
            | Code::ResourceExhausted
            | Code::Aborted
            | Code::Internal
            | Code::Unknown
    )
}

async fn get_transaction_with_retry(
    client: &mut CompactTxStreamerClient<Channel>,
    raw_txid: [u8; 32],
    grpc_counter: &AtomicU64,
) -> Result<RawTransaction, ScanError> {
    let req_timeout = Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS);
    let mut backoff_ms = 200u64;
    for attempt in 1..=GRPC_MAX_ATTEMPTS {
        grpc_counter.fetch_add(1, Ordering::Relaxed);
        let req = unary_request(TxFilter {
            block: None,
            index: 0,
            hash: raw_txid.to_vec(),
        });
        match tokio::time::timeout(req_timeout, client.get_transaction(req)).await {
            Ok(Ok(resp)) => return Ok(resp.into_inner()),
            Ok(Err(status))
                if attempt < GRPC_MAX_ATTEMPTS && is_transient_grpc_code(status.code()) =>
            {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = backoff_ms.saturating_mul(3);
            }
            Ok(Err(status)) => {
                return Err(ScanError::GrpcFailed(format!(
                    "GetTransaction: {}",
                    status.message()
                )));
            }
            Err(_) if attempt < GRPC_MAX_ATTEMPTS => {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = backoff_ms.saturating_mul(3);
            }
            Err(_) => {
                return Err(ScanError::GrpcFailed(format!(
                    "GetTransaction: timed out after {GRPC_REQUEST_TIMEOUT_SECS}s"
                )));
            }
        }
    }
    unreachable!("retry loop always returns on final attempt")
}

/// Computes a conservative cumulative byte size estimate for a decoded `CompactBlock`
/// across all variable-length protobuf fields and scalar overhead.
pub(crate) fn estimate_compact_block_bytes(block: &CompactBlock) -> usize {
    let mut total = 32usize
        .saturating_add(block.hash.len())
        .saturating_add(block.prev_hash.len())
        .saturating_add(block.header.len());

    for tx in &block.vtx {
        total = total.saturating_add(16).saturating_add(tx.txid.len());
        for spend in &tx.spends {
            total = total.saturating_add(8).saturating_add(spend.nf.len());
        }
        for output in &tx.outputs {
            total = total
                .saturating_add(16)
                .saturating_add(output.cmu.len())
                .saturating_add(output.ephemeral_key.len())
                .saturating_add(output.ciphertext.len());
        }
        for action in &tx.actions {
            total = total
                .saturating_add(16)
                .saturating_add(action.nullifier.len())
                .saturating_add(action.cmx.len())
                .saturating_add(action.ephemeral_key.len())
                .saturating_add(action.ciphertext.len());
        }
        for action in &tx.ironwood_actions {
            total = total
                .saturating_add(16)
                .saturating_add(action.nullifier.len())
                .saturating_add(action.cmx.len())
                .saturating_add(action.ephemeral_key.len())
                .saturating_add(action.ciphertext.len());
        }
        for input in &tx.vin {
            total = total
                .saturating_add(8)
                .saturating_add(input.prevout_txid.len());
        }
        for output in &tx.vout {
            total = total
                .saturating_add(16)
                .saturating_add(output.script_pub_key.len());
        }
        for input in &tx.pq_vin {
            total = total
                .saturating_add(8)
                .saturating_add(input.prevout_txid.len());
        }
        for output in &tx.pq_vout {
            total = total
                .saturating_add(24)
                .saturating_add(output.commitment.len());
        }
    }

    total
}

/// Computes the cumulative byte budget for a compact block chunk of `expected_count` blocks.
pub(crate) fn max_compact_chunk_bytes(expected_count: u64) -> usize {
    usize::try_from(expected_count)
        .unwrap_or(usize::MAX)
        .saturating_mul(MAX_COMPACT_CHUNK_BYTES_PER_BLOCK)
        .clamp(MAX_COMPACT_CHUNK_BYTES_MIN, MAX_COMPACT_CHUNK_BYTES_MAX)
}

/// Pure state machine enforcing strict protocol guardrails on an inclusive `GetBlockRange`
/// chunk stream `[chunk_start, chunk_end]`.
///
/// Standard lightwalletd / Zaino `GetBlockRange` streams must return every block height
/// inclusively and monotonically in `[start, end]` without gaps, duplicates, or excess items.
/// Rejecting count, continuity, or cumulative-byte violations immediately prevents OOM DoS
/// and silent block-omission attacks from misbehaving servers.
#[derive(Debug, Clone)]
pub(crate) struct CompactChunkStreamValidator {
    chunk_start: u64,
    chunk_end: u64,
    expected_count: u64,
    expected_next_height: u64,
    blocks_seen: u64,
    cumulative_bytes: usize,
    max_bytes: usize,
    expected_prev_hash: Option<String>,
    last_block_hash: Option<String>,
    allow_missing_prev_hash: bool,
    missing_prev_hash_blocks: u64,
}

impl CompactChunkStreamValidator {
    #[cfg(test)]
    pub(crate) fn new(
        chunk_start: u64,
        chunk_end: u64,
        max_bytes: usize,
        expected_prev_hash: Option<String>,
    ) -> Result<Self, ScanError> {
        Self::with_allow_missing_prev_hash(
            chunk_start,
            chunk_end,
            max_bytes,
            expected_prev_hash,
            false,
        )
    }

    pub(crate) fn with_allow_missing_prev_hash(
        chunk_start: u64,
        chunk_end: u64,
        max_bytes: usize,
        expected_prev_hash: Option<String>,
        allow_missing_prev_hash: bool,
    ) -> Result<Self, ScanError> {
        let Some(expected_count) = chunk_end
            .checked_sub(chunk_start)
            .and_then(|diff| diff.checked_add(1))
        else {
            return Err(ScanError::StreamProtocolViolation {
                chunk_start,
                chunk_end,
                detail: "invalid chunk height range".to_string(),
            });
        };

        Ok(Self {
            chunk_start,
            chunk_end,
            expected_count,
            expected_next_height: chunk_start,
            blocks_seen: 0,
            cumulative_bytes: 0,
            max_bytes,
            expected_prev_hash,
            last_block_hash: None,
            allow_missing_prev_hash,
            missing_prev_hash_blocks: 0,
        })
    }

    pub(crate) fn missing_prev_hash_blocks(&self) -> u64 {
        self.missing_prev_hash_blocks
    }

    pub(crate) fn validate_block(&mut self, block: &CompactBlock) -> Result<usize, ScanError> {
        if self.blocks_seen >= self.expected_count {
            return Err(ScanError::StreamProtocolViolation {
                chunk_start: self.chunk_start,
                chunk_end: self.chunk_end,
                detail: format!(
                    "excess block received at height {} (expected at most {} blocks)",
                    block.height, self.expected_count
                ),
            });
        }

        if block.height != self.expected_next_height {
            return Err(ScanError::StreamProtocolViolation {
                chunk_start: self.chunk_start,
                chunk_end: self.chunk_end,
                detail: format!(
                    "unexpected block height {} (expected {})",
                    block.height, self.expected_next_height
                ),
            });
        }

        let block_hash_hex = extract_compact_block_hash_hex(block)?;
        let prev_hash_hex =
            extract_compact_block_prev_hash_hex(block, self.chunk_start, self.chunk_end)?;
        match (self.expected_prev_hash.as_deref(), prev_hash_hex) {
            (Some(expected_prev), Some(actual_prev)) if actual_prev != expected_prev => {
                return Err(ScanError::StreamProtocolViolation {
                    chunk_start: self.chunk_start,
                    chunk_end: self.chunk_end,
                    detail: format!(
                        "broken prev_hash chain at height {}: expected '{expected_prev}', got '{actual_prev}'",
                        block.height
                    ),
                });
            }
            (_, Some(_)) => {}
            (expected_opt, None) => {
                if self.allow_missing_prev_hash {
                    self.missing_prev_hash_blocks = self
                        .missing_prev_hash_blocks
                        .checked_add(1)
                        .ok_or_else(|| ScanError::StreamProtocolViolation {
                            chunk_start: self.chunk_start,
                            chunk_end: self.chunk_end,
                            detail: "missing_prev_hash_blocks counter overflow".to_string(),
                        })?;
                } else {
                    let detail = match expected_opt {
                        Some(expected_prev) => format!(
                            "missing prev_hash at height {} (expected '{expected_prev}')",
                            block.height
                        ),
                        None => format!(
                            "missing prev_hash at height {} (pass --allow-missing-prev-hash to override)",
                            block.height
                        ),
                    };
                    return Err(ScanError::StreamProtocolViolation {
                        chunk_start: self.chunk_start,
                        chunk_end: self.chunk_end,
                        detail,
                    });
                }
            }
        }

        let block_bytes = estimate_compact_block_bytes(block);
        let next_total = self.cumulative_bytes.saturating_add(block_bytes);
        if next_total > self.max_bytes {
            return Err(ScanError::StreamByteBudgetExceeded {
                chunk_start: self.chunk_start,
                chunk_end: self.chunk_end,
                bytes_received: next_total,
                max_bytes: self.max_bytes,
            });
        }

        self.cumulative_bytes = next_total;
        self.blocks_seen = self.blocks_seen.saturating_add(1);
        self.expected_next_height = self.expected_next_height.saturating_add(1);
        self.expected_prev_hash = Some(block_hash_hex.clone());
        self.last_block_hash = Some(block_hash_hex);
        Ok(block_bytes)
    }

    pub(crate) fn finish(&self) -> Result<(u64, usize), ScanError> {
        if self.blocks_seen != self.expected_count {
            return Err(ScanError::StreamProtocolViolation {
                chunk_start: self.chunk_start,
                chunk_end: self.chunk_end,
                detail: format!(
                    "truncated block stream: received {} of {} expected blocks",
                    self.blocks_seen, self.expected_count
                ),
            });
        }
        Ok((self.blocks_seen, self.cumulative_bytes))
    }
}

/// Pure state machine enforcing per-address transaction count and cumulative raw-byte limits
/// on `GetTaddressTransactions` / `GetTaddressTxids` streams to prevent unbounded memory growth
/// or infinite streams from misbehaving servers.
#[derive(Debug, Clone)]
pub(crate) struct TransparentAddressStreamValidator {
    txs_seen: usize,
    cumulative_bytes: usize,
    max_txs: usize,
    max_bytes: usize,
}

impl TransparentAddressStreamValidator {
    pub(crate) fn new(max_txs: usize, max_bytes: usize) -> Self {
        Self {
            txs_seen: 0,
            cumulative_bytes: 0,
            max_txs,
            max_bytes,
        }
    }

    pub(crate) fn validate_tx(&mut self, raw_tx: &RawTransaction) -> Result<(), ScanError> {
        let next_txs = self.txs_seen.saturating_add(1);
        if next_txs > self.max_txs {
            return Err(ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "received more than {} transactions for a single transparent address",
                    self.max_txs
                ),
            });
        }
        let next_bytes = self.cumulative_bytes.saturating_add(raw_tx.data.len());
        if next_bytes > self.max_bytes {
            return Err(ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "cumulative payload size exceeded {} byte budget ({} bytes received)",
                    self.max_bytes, next_bytes
                ),
            });
        }
        self.txs_seen = next_txs;
        self.cumulative_bytes = next_bytes;
        Ok(())
    }
}

/// Aggregate resource budget enforced across the entire transparent scan phase (all derived
/// addresses combined) to bound total transactions, total detected payments, total raw bytes,
/// and wall-clock duration.
#[derive(Debug, Clone)]
pub(crate) struct TransparentScanAggregateValidator {
    txs_seen: usize,
    payments_seen: usize,
    cumulative_bytes: u64,
    max_total_txs: usize,
    max_total_payments: usize,
    max_total_bytes: u64,
    deadline: tokio::time::Instant,
    timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TransparentScanAggregateSnapshot {
    txs_seen: usize,
    payments_seen: usize,
    cumulative_bytes: u64,
}

impl TransparentScanAggregateValidator {
    #[cfg(test)]
    pub(crate) fn new(max_total_txs: usize, max_total_bytes: u64, timeout_secs: u64) -> Self {
        Self::with_limits(
            max_total_txs,
            MAX_TADDR_SCAN_TOTAL_PAYMENTS,
            max_total_bytes,
            timeout_secs,
        )
    }

    pub(crate) fn with_limits(
        max_total_txs: usize,
        max_total_payments: usize,
        max_total_bytes: u64,
        timeout_secs: u64,
    ) -> Self {
        Self::with_deadline_and_payments(
            max_total_txs,
            max_total_payments,
            max_total_bytes,
            tokio::time::Instant::now() + Duration::from_secs(timeout_secs),
            timeout_secs,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_deadline(
        max_total_txs: usize,
        max_total_bytes: u64,
        deadline: tokio::time::Instant,
        timeout_secs: u64,
    ) -> Self {
        Self::with_deadline_and_payments(
            max_total_txs,
            MAX_TADDR_SCAN_TOTAL_PAYMENTS,
            max_total_bytes,
            deadline,
            timeout_secs,
        )
    }

    pub(crate) fn with_deadline_and_payments(
        max_total_txs: usize,
        max_total_payments: usize,
        max_total_bytes: u64,
        deadline: tokio::time::Instant,
        timeout_secs: u64,
    ) -> Self {
        Self {
            txs_seen: 0,
            payments_seen: 0,
            cumulative_bytes: 0,
            max_total_txs,
            max_total_payments,
            max_total_bytes,
            deadline,
            timeout_secs,
        }
    }

    pub(crate) fn snapshot(&self) -> TransparentScanAggregateSnapshot {
        TransparentScanAggregateSnapshot {
            txs_seen: self.txs_seen,
            payments_seen: self.payments_seen,
            cumulative_bytes: self.cumulative_bytes,
        }
    }

    pub(crate) fn restore(&mut self, snapshot: TransparentScanAggregateSnapshot) {
        self.txs_seen = snapshot.txs_seen;
        self.payments_seen = snapshot.payments_seen;
        self.cumulative_bytes = snapshot.cumulative_bytes;
    }

    pub(crate) fn remaining_time(&self) -> Result<Duration, ScanError> {
        let remaining = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "aggregate transparent scan exceeded total deadline of {}s (raise --taddr-total-timeout-secs)",
                    self.timeout_secs
                ),
            });
        }
        Ok(remaining)
    }

    pub(crate) fn validate_tx(&mut self, raw_tx: &RawTransaction) -> Result<(), ScanError> {
        self.remaining_time()?;
        let next_txs = self
            .txs_seen
            .checked_add(1)
            .ok_or_else(|| ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "aggregate transparent scan received more than {} transactions across all addresses",
                    self.max_total_txs
                ),
            })?;
        if next_txs > self.max_total_txs {
            return Err(ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "aggregate transparent scan received more than {} transactions across all addresses",
                    self.max_total_txs
                ),
            });
        }
        let next_bytes = self
            .cumulative_bytes
            .checked_add(raw_tx.data.len() as u64)
            .ok_or_else(|| ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "aggregate transparent scan exceeded {} byte budget",
                    self.max_total_bytes
                ),
            })?;
        if next_bytes > self.max_total_bytes {
            return Err(ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "aggregate transparent scan exceeded {} byte budget ({} bytes received)",
                    self.max_total_bytes, next_bytes
                ),
            });
        }
        self.txs_seen = next_txs;
        self.cumulative_bytes = next_bytes;
        Ok(())
    }

    pub(crate) fn record_payment(&mut self) -> Result<(), ScanError> {
        self.remaining_time()?;
        let next_payments = self.payments_seen.checked_add(1).ok_or_else(|| {
            ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "aggregate transparent scan exceeded {} payment budget across all addresses",
                    self.max_total_payments
                ),
            }
        })?;
        if next_payments > self.max_total_payments {
            return Err(ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "aggregate transparent scan exceeded {} payment budget across all addresses",
                    self.max_total_payments
                ),
            });
        }
        self.payments_seen = next_payments;
        Ok(())
    }
}

/// Classifies the funding provenance of a transparent output from transaction input flags.
/// Mixed transactions combining transparent inputs with shielded spends are treated as
/// unverifiable because the shielded funding origin cannot be inspected on-chain.
pub(crate) fn classify_transparent_funding(
    is_coinbase: bool,
    has_transparent_inputs: bool,
    has_shielded_spends: bool,
) -> (bool, PaymentClassification, &'static str) {
    if has_transparent_inputs && has_shielded_spends {
        (
            false,
            PaymentClassification::Unverifiable,
            "Transparent output in a mixed transaction combining transparent inputs with shielded spends: shielded funding origin is cryptographically hidden on-chain and full provenance cannot be verified.",
        )
    } else if has_transparent_inputs {
        (
            true,
            PaymentClassification::NoRiskIndicators,
            "Transparent inputs are observable on-chain as UTXO outpoints; real-world sender identity cannot be established from on-chain data alone.",
        )
    } else if is_coinbase {
        (
            false,
            PaymentClassification::NoRiskIndicators,
            "Coinbase reward output: generated by block mining with no sender address.",
        )
    } else if has_shielded_spends {
        (
            false,
            PaymentClassification::Unverifiable,
            "Transparent output funded from a shielded pool (no transparent inputs): sender address and origin are cryptographically hidden on-chain and cannot be verified.",
        )
    } else {
        (
            false,
            PaymentClassification::Unverifiable,
            "No transparent inputs observed; funding origin could not be verified from on-chain data.",
        )
    }
}

/// Computes the clamped minimum required end index for dynamic gap-limit scanning so rescans
/// near `max_addresses` never require expanding past index `max_addresses - 1`.
pub(crate) fn compute_min_required_transparent_end(
    prior_max_used_tidx: Option<u32>,
    gap_limit: u32,
    max_addresses: u32,
) -> u32 {
    prior_max_used_tidx
        .map_or(0, |idx| idx.saturating_add(1).saturating_add(gap_limit))
        .min(max_addresses)
}

/// Computes the clamped batch size for the current `batch_start` so derived indices never reach
/// or exceed `max_addresses`.
pub(crate) fn compute_transparent_batch_size(
    batch_start: u32,
    gap_limit: u32,
    max_addresses: u32,
) -> Option<u32> {
    if batch_start >= max_addresses || gap_limit == 0 {
        return None;
    }
    Some(gap_limit.min(max_addresses - batch_start))
}

/// Determines whether dynamic gap expansion should continue, exit cleanly, or fail because
/// active usage genuinely requires expanding past `max_addresses - 1`.
/// When the final batch reaches `max_addresses`, completion accounts for the empty tail inside
/// that final batch (e.g., `gap_limit = 10_000` with activity only at index `0` has an empty tail
/// of `9_999` derived addresses and completes cleanly).
pub(crate) fn should_continue_transparent_gap_scan(
    batch_max_active_index: Option<u32>,
    gap_limit: u32,
    next_start: u32,
    min_required_end: u32,
    max_addresses: u32,
) -> Result<bool, ScanError> {
    if batch_max_active_index.is_none() && next_start >= min_required_end {
        return Ok(false);
    }
    if next_start >= max_addresses {
        if let Some(last_active) = batch_max_active_index {
            let max_last_index = max_addresses.saturating_sub(1);
            let empty_tail = max_last_index.saturating_sub(last_active);
            let required_empty_tail = gap_limit.min(max_last_index);
            if empty_tail >= required_empty_tail {
                return Ok(false);
            }
            return Err(ScanError::TransparentGapLimitExceeded { max_addresses });
        }
        return Ok(false);
    }
    Ok(true)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MemoTarget {
    pub(crate) payment_idx: usize,
    pub(crate) expected_recipient_bytes: Option<[u8; 43]>,
}

#[derive(Default)]
pub(crate) struct CompactChunkOutcome {
    pub(crate) payments: Vec<DetectedPayment>,
    pub(crate) memo_targets: HashMap<[u8; 32], Vec<MemoTarget>>,
    pub(crate) checkpoints: Vec<(u64, String)>,
    pub(crate) chunk_end_hash: Option<String>,
    pub(crate) newly_seen_outputs: HashSet<(String, DetectedPool, u32)>,
    pub(crate) missing_prev_hash_blocks: u64,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn process_compact_block(
    block: &CompactBlock,
    network: CliNetwork,
    chunk_start: u64,
    chunk_end: u64,
    end_height: u64,
    prepared_sapling: Option<&sapling_crypto::note_encryption::PreparedIncomingViewingKey>,
    prepared_orchard: Option<&orchard::keys::PreparedIncomingViewingKey>,
    fetch_memos: bool,
    prior_seen_outputs: &HashSet<(String, DetectedPool, u32)>,
    outcome: &mut CompactChunkOutcome,
) -> Result<(), ScanError> {
    process_compact_block_for_params(
        block,
        NetworkParams::default_for(network),
        chunk_start,
        chunk_end,
        end_height,
        prepared_sapling,
        prepared_orchard,
        fetch_memos,
        prior_seen_outputs,
        outcome,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn process_compact_block_for_params(
    block: &CompactBlock,
    params: NetworkParams,
    chunk_start: u64,
    chunk_end: u64,
    end_height: u64,
    prepared_sapling: Option<&sapling_crypto::note_encryption::PreparedIncomingViewingKey>,
    prepared_orchard: Option<&orchard::keys::PreparedIncomingViewingKey>,
    fetch_memos: bool,
    prior_seen_outputs: &HashSet<(String, DetectedPool, u32)>,
    outcome: &mut CompactChunkOutcome,
) -> Result<(), ScanError> {
    let network = params.network;
    let block_height = block.height;
    let height_u32 =
        u32::try_from(block_height).map_err(|_| ScanError::InvalidBlockHeight(block_height))?;
    let consensus_height = BlockHeight::from_u32(height_u32);
    let zip212 = zip212_enforcement(&params, consensus_height);
    let payments_before_block = outcome.payments.len();

    for tx in &block.vtx {
        let raw_txid: [u8; 32] =
            tx.txid
                .as_slice()
                .try_into()
                .map_err(|_| ScanError::MalformedCompactData {
                    block_height,
                    pool: "compact_tx",
                })?;
        let txid = tx.txid().to_string();

        if let Some(sapling_ivk) = prepared_sapling {
            let domain = SaplingDomain::new(zip212);
            for (output_idx, output) in tx.outputs.iter().enumerate() {
                let compact = CompactOutputDescription::try_from(output).map_err(|_| {
                    ScanError::MalformedCompactData {
                        block_height,
                        pool: "sapling",
                    }
                })?;
                if let Some((note, recipient)) =
                    try_compact_note_decryption(&domain, sapling_ivk, &compact)
                {
                    let amount_zat = note.value().inner();
                    let output_index = output_idx as u32;
                    let key = (txid.clone(), DetectedPool::Sapling, output_index);
                    if amount_zat > 0
                        && !prior_seen_outputs.contains(&key)
                        && outcome.newly_seen_outputs.insert(key)
                    {
                        let payment_idx = outcome.payments.len();
                        outcome.payments.push(DetectedPayment {
                            network: network.as_str(),
                            txid: txid.clone(),
                            pool: DetectedPool::Sapling,
                            output_index,
                            amount_zat,
                            block_height,
                            detected: true,
                            sender_identified: false,
                            classification: PaymentClassification::Unverifiable,
                            limitations: shielded_limitations(DetectedPool::Sapling, false),
                            memo_status: MemoStatus::NotFetched,
                            memo_text: None,
                        });
                        if fetch_memos {
                            outcome
                                .memo_targets
                                .entry(raw_txid)
                                .or_default()
                                .push(MemoTarget {
                                    payment_idx,
                                    expected_recipient_bytes: Some(recipient.to_bytes()),
                                });
                        }
                    }
                }
            }
        }

        if let Some(orchard_ivk) = prepared_orchard {
            for (action_idx, action) in tx.actions.iter().enumerate() {
                let compact = CompactAction::try_from(action).map_err(|_| {
                    ScanError::MalformedCompactData {
                        block_height,
                        pool: "orchard",
                    }
                })?;
                let domain = OrchardDomain::for_compact_action(&compact);
                if let Some((note, recipient)) =
                    try_compact_note_decryption(&domain, orchard_ivk, &compact)
                {
                    let amount_zat = note.value().inner();
                    let output_index = action_idx as u32;
                    let key = (txid.clone(), DetectedPool::Orchard, output_index);
                    if amount_zat > 0
                        && !prior_seen_outputs.contains(&key)
                        && outcome.newly_seen_outputs.insert(key)
                    {
                        let payment_idx = outcome.payments.len();
                        outcome.payments.push(DetectedPayment {
                            network: network.as_str(),
                            txid: txid.clone(),
                            pool: DetectedPool::Orchard,
                            output_index,
                            amount_zat,
                            block_height,
                            detected: true,
                            sender_identified: false,
                            classification: PaymentClassification::Unverifiable,
                            limitations: shielded_limitations(DetectedPool::Orchard, false),
                            memo_status: MemoStatus::NotFetched,
                            memo_text: None,
                        });
                        if fetch_memos {
                            outcome
                                .memo_targets
                                .entry(raw_txid)
                                .or_default()
                                .push(MemoTarget {
                                    payment_idx,
                                    expected_recipient_bytes: Some(
                                        recipient.to_raw_address_bytes(),
                                    ),
                                });
                        }
                    }
                }
            }

            for (action_idx, action) in tx.ironwood_actions.iter().enumerate() {
                let compact = CompactAction::try_from(action).map_err(|_| {
                    ScanError::MalformedCompactData {
                        block_height,
                        pool: "ironwood",
                    }
                })?;
                let domain = IronwoodDomain::for_compact_action(&compact);
                if let Some((note, recipient)) =
                    try_compact_note_decryption(&domain, orchard_ivk, &compact)
                {
                    let amount_zat = note.value().inner();
                    let output_index = action_idx as u32;
                    let key = (txid.clone(), DetectedPool::Ironwood, output_index);
                    if amount_zat > 0
                        && !prior_seen_outputs.contains(&key)
                        && outcome.newly_seen_outputs.insert(key)
                    {
                        let payment_idx = outcome.payments.len();
                        outcome.payments.push(DetectedPayment {
                            network: network.as_str(),
                            txid: txid.clone(),
                            pool: DetectedPool::Ironwood,
                            output_index,
                            amount_zat,
                            block_height,
                            detected: true,
                            sender_identified: false,
                            classification: PaymentClassification::Unverifiable,
                            limitations: shielded_limitations(DetectedPool::Ironwood, false),
                            memo_status: MemoStatus::NotFetched,
                            memo_text: None,
                        });
                        if fetch_memos {
                            outcome
                                .memo_targets
                                .entry(raw_txid)
                                .or_default()
                                .push(MemoTarget {
                                    payment_idx,
                                    expected_recipient_bytes: Some(
                                        recipient.to_raw_address_bytes(),
                                    ),
                                });
                        }
                    }
                }
            }
        }
    }

    let has_hash = block.hash.len() == 32 || block.header().is_some();
    if has_hash {
        let keep_checkpoint = block_height == chunk_start
            || block_height == chunk_end
            || block_height.saturating_add(128) >= end_height
            || block_height.is_multiple_of(100)
            || outcome.payments.len() > payments_before_block;
        if keep_checkpoint {
            let hash_hex = block.hash().to_string();
            if block_height == chunk_end {
                outcome.chunk_end_hash = Some(hash_hex.clone());
            }
            outcome.checkpoints.push((block_height, hash_hex));
        }
    }

    Ok(())
}

/// Streams `GetBlockRange` for `[chunk_start, chunk_end]` incrementally, validating and trial-
/// decrypting each `CompactBlock` immediately before dropping it (zero `Vec<CompactBlock>`
/// buffering). Retries transient gRPC errors and per-message stream timeouts up to
/// `GRPC_MAX_ATTEMPTS` with clean chunk-local state reset; protocol violations and cumulative
/// byte-budget errors fail immediately without retry.
#[allow(clippy::too_many_arguments)]
async fn stream_and_process_compact_chunk_with_retry(
    client: &CompactTxStreamerClient<Channel>,
    params: NetworkParams,
    chunk_start: u64,
    chunk_end: u64,
    end_height: u64,
    expected_prev_hash: Option<&str>,
    prepared_sapling: Option<&sapling_crypto::note_encryption::PreparedIncomingViewingKey>,
    prepared_orchard: Option<&orchard::keys::PreparedIncomingViewingKey>,
    fetch_memos: bool,
    prior_seen_outputs: &HashSet<(String, DetectedPool, u32)>,
    grpc_counter: &AtomicU64,
    allow_missing_prev_hash: bool,
    compact_stream_timeout_secs: u64,
    compact_stream_timeout: Duration,
    max_bytes_override: Option<usize>,
    backoff_base_ms: u64,
) -> Result<CompactChunkOutcome, ScanError> {
    let expected_count = chunk_end
        .checked_sub(chunk_start)
        .and_then(|diff| diff.checked_add(1))
        .ok_or_else(|| ScanError::StreamProtocolViolation {
            chunk_start,
            chunk_end,
            detail: "invalid chunk height range".to_string(),
        })?;
    let max_bytes = max_bytes_override.unwrap_or_else(|| max_compact_chunk_bytes(expected_count));

    // Clone the multiplexed HTTP/2 client handle (no new connection) with a tighter
    // per-message decoding cap tailored specifically to CompactBlock streams.
    let mut compact_client = client
        .clone()
        .max_decoding_message_size(GRPC_MAX_COMPACT_BLOCK_DECODING_SIZE);

    let req_timeout = Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS);
    let msg_timeout = Duration::from_secs(GRPC_STREAM_MESSAGE_TIMEOUT_SECS);
    // Pin the chunk deadline across all retry attempts so retries cannot multiply total wall time.
    let chunk_deadline = tokio::time::Instant::now() + compact_stream_timeout;
    let mut backoff_ms = backoff_base_ms;

    for attempt in 1..=GRPC_MAX_ATTEMPTS {
        let remaining_before_open =
            chunk_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining_before_open.is_zero() {
            return Err(ScanError::GrpcFailed(format!(
                "GetBlockRange stream: exceeded compact chunk stream deadline of {compact_stream_timeout_secs}s (raise --compact-stream-timeout-secs or lower --chunk-size)"
            )));
        }
        let open_timeout = req_timeout.min(remaining_before_open);
        let range_req = BlockRange {
            start: Some(BlockId {
                height: chunk_start,
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: chunk_end,
                hash: Vec::new(),
            }),
            pool_types: Vec::new(),
        };
        grpc_counter.fetch_add(1, Ordering::Relaxed);
        match tokio::time::timeout(open_timeout, compact_client.get_block_range(range_req)).await {
            Ok(Ok(resp)) => {
                let mut stream = resp.into_inner();
                let mut validator = CompactChunkStreamValidator::with_allow_missing_prev_hash(
                    chunk_start,
                    chunk_end,
                    max_bytes,
                    expected_prev_hash.map(ToString::to_string),
                    allow_missing_prev_hash,
                )?;
                let mut outcome = CompactChunkOutcome::default();

                loop {
                    let remaining =
                        chunk_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(ScanError::GrpcFailed(format!(
                            "GetBlockRange stream: exceeded compact chunk stream deadline of {compact_stream_timeout_secs}s (raise --compact-stream-timeout-secs or lower --chunk-size)"
                        )));
                    }
                    let step_timeout = msg_timeout.min(remaining);
                    match tokio::time::timeout(step_timeout, stream.message()).await {
                        Ok(Ok(Some(block))) => {
                            // Non-transient protocol/budget/malformed-compact errors return immediately.
                            validator.validate_block(&block)?;
                            process_compact_block_for_params(
                                &block,
                                params,
                                chunk_start,
                                chunk_end,
                                end_height,
                                prepared_sapling,
                                prepared_orchard,
                                fetch_memos,
                                prior_seen_outputs,
                                &mut outcome,
                            )?;
                            // `block` drops here before reading the next stream item.
                        }
                        Ok(Ok(None)) => {
                            validator.finish()?;
                            let missing = validator.missing_prev_hash_blocks();
                            outcome.missing_prev_hash_blocks = missing;
                            if missing > 0 {
                                eprintln!(
                                    "warning: --allow-missing-prev-hash accepted {missing} block(s) without prev_hash in chunk {chunk_start}..={chunk_end}; chain-continuity proof across those blocks is weakened"
                                );
                            }
                            return Ok(outcome);
                        }
                        Ok(Err(status)) => {
                            if attempt < GRPC_MAX_ATTEMPTS && is_transient_grpc_code(status.code())
                            {
                                break;
                            }
                            return Err(ScanError::GrpcFailed(format!(
                                "GetBlockRange stream: {}",
                                status.message()
                            )));
                        }
                        Err(_) if step_timeout == remaining => {
                            return Err(ScanError::GrpcFailed(format!(
                                "GetBlockRange stream: exceeded compact chunk stream deadline of {compact_stream_timeout_secs}s (raise --compact-stream-timeout-secs or lower --chunk-size)"
                            )));
                        }
                        Err(_) => {
                            if attempt < GRPC_MAX_ATTEMPTS {
                                break;
                            }
                            return Err(ScanError::GrpcFailed(format!(
                                "GetBlockRange stream: timed out after {GRPC_STREAM_MESSAGE_TIMEOUT_SECS}s waiting for next block"
                            )));
                        }
                    }
                }

                // Partial `outcome` is dropped cleanly before retrying the chunk.
                let remaining =
                    chunk_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(ScanError::GrpcFailed(format!(
                        "GetBlockRange stream: exceeded compact chunk stream deadline of {compact_stream_timeout_secs}s (raise --compact-stream-timeout-secs or lower --chunk-size)"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms).min(remaining)).await;
                backoff_ms = backoff_ms.saturating_mul(3);
            }
            Ok(Err(status))
                if attempt < GRPC_MAX_ATTEMPTS && is_transient_grpc_code(status.code()) =>
            {
                let remaining =
                    chunk_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(ScanError::GrpcFailed(format!(
                        "GetBlockRange stream: exceeded compact chunk stream deadline of {compact_stream_timeout_secs}s (raise --compact-stream-timeout-secs or lower --chunk-size)"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms).min(remaining)).await;
                backoff_ms = backoff_ms.saturating_mul(3);
            }
            Ok(Err(status)) => {
                return Err(ScanError::GrpcFailed(format!(
                    "GetBlockRange: {}",
                    status.message()
                )));
            }
            Err(_) if open_timeout == remaining_before_open => {
                return Err(ScanError::GrpcFailed(format!(
                    "GetBlockRange stream: exceeded compact chunk stream deadline of {compact_stream_timeout_secs}s (raise --compact-stream-timeout-secs or lower --chunk-size)"
                )));
            }
            Err(_) if attempt < GRPC_MAX_ATTEMPTS => {
                let remaining =
                    chunk_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(ScanError::GrpcFailed(format!(
                        "GetBlockRange stream: exceeded compact chunk stream deadline of {compact_stream_timeout_secs}s (raise --compact-stream-timeout-secs or lower --chunk-size)"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms).min(remaining)).await;
                backoff_ms = backoff_ms.saturating_mul(3);
            }
            Err(_) => {
                return Err(ScanError::GrpcFailed(format!(
                    "GetBlockRange: timed out after {GRPC_REQUEST_TIMEOUT_SECS}s opening stream"
                )));
            }
        }
    }
    unreachable!("retry loop always returns on final attempt")
}

/// Validates that a `GetTransaction` response matches the requested `txid` and exact detected
/// block height (height `0` is rejected), verifies output index bounds, verifies decrypted note
/// value and (when available) recipient match the detected payment, and decrypts full shielded
/// note memos for all targeted payments. Updates are staged and applied only after every target
/// in the transaction succeeds. Fails closed on any mismatch or unexpected decryption failure.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_full_transaction_memos(
    raw_txid: [u8; 32],
    raw_tx: &RawTransaction,
    network: CliNetwork,
    prepared_sapling: Option<&sapling_crypto::note_encryption::PreparedIncomingViewingKey>,
    prepared_orchard: Option<&orchard::keys::PreparedIncomingViewingKey>,
    targets: &[MemoTarget],
    chunk_payments: &mut [DetectedPayment],
) -> Result<(), ScanError> {
    apply_full_transaction_memos_for_params(
        raw_txid,
        raw_tx,
        NetworkParams::default_for(network),
        prepared_sapling,
        prepared_orchard,
        targets,
        chunk_payments,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_full_transaction_memos_for_params(
    raw_txid: [u8; 32],
    raw_tx: &RawTransaction,
    params: NetworkParams,
    prepared_sapling: Option<&sapling_crypto::note_encryption::PreparedIncomingViewingKey>,
    prepared_orchard: Option<&orchard::keys::PreparedIncomingViewingKey>,
    targets: &[MemoTarget],
    chunk_payments: &mut [DetectedPayment],
) -> Result<(), ScanError> {
    let Some(first_target) = targets.first() else {
        return Ok(());
    };
    let expected_txid = TxId::from_bytes(raw_txid);
    let expected_txid_str = expected_txid.to_string();
    let Some(first_payment) = chunk_payments.get(first_target.payment_idx) else {
        return Err(ScanError::MemoDecryptionFailed {
            block_height: 0,
            txid: expected_txid_str,
            pool: "unknown",
            output_index: 0,
        });
    };
    let first_height = first_payment.block_height;

    if raw_tx.height == 0 || raw_tx.height != first_height {
        return Err(ScanError::TransactionHeightMismatch {
            txid: expected_txid_str,
            expected_height: first_height,
            actual_height: raw_tx.height,
        });
    }

    let height_u32 =
        u32::try_from(first_height).map_err(|_| ScanError::InvalidBlockHeight(first_height))?;
    let consensus_height = BlockHeight::from_u32(height_u32);
    let branch_id = BranchId::for_height(&params, consensus_height);
    let mut cursor = &raw_tx.data[..];
    let full_tx = Transaction::read(&mut cursor, branch_id)
        .and_then(|tx| {
            if cursor.is_empty() {
                Ok(tx)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "trailing bytes after raw transaction",
                ))
            }
        })
        .map_err(|err| ScanError::MalformedRawTransaction {
            block_height: first_height,
            detail: sanitize_decode_error_detail(&err),
        })?;

    let actual_txid = full_tx.txid();
    if actual_txid != expected_txid {
        return Err(ScanError::TransactionMismatch {
            expected_txid: expected_txid_str,
            actual_txid: actual_txid.to_string(),
        });
    }

    let mut staged_updates: Vec<(usize, MemoStatus, Option<String>)> =
        Vec::with_capacity(targets.len());

    for target in targets {
        let Some(payment) = chunk_payments.get(target.payment_idx) else {
            return Err(ScanError::MemoDecryptionFailed {
                block_height: first_height,
                txid: expected_txid_str,
                pool: "unknown",
                output_index: 0,
            });
        };
        if payment.txid != expected_txid_str {
            return Err(ScanError::TransactionMismatch {
                expected_txid: expected_txid_str,
                actual_txid: payment.txid.clone(),
            });
        }
        if raw_tx.height == 0 || raw_tx.height != payment.block_height {
            return Err(ScanError::TransactionHeightMismatch {
                txid: payment.txid.clone(),
                expected_height: payment.block_height,
                actual_height: raw_tx.height,
            });
        }
        let output_idx = payment.output_index as usize;
        let pool_label = match payment.pool {
            DetectedPool::Sapling => "sapling",
            DetectedPool::Orchard => "orchard",
            DetectedPool::Ironwood => "ironwood",
            DetectedPool::Transparent => continue,
        };
        let decrypted: Option<(u64, [u8; 43], [u8; 512])> = match payment.pool {
            DetectedPool::Sapling => prepared_sapling.and_then(|sapling_ivk| {
                let bundle = full_tx.sapling_bundle()?;
                let output = bundle.shielded_outputs().get(output_idx)?;
                let domain = SaplingDomain::new(zip212_enforcement(&params, consensus_height));
                try_note_decryption(&domain, sapling_ivk, output).map(|(note, recipient, memo)| {
                    (note.value().inner(), recipient.to_bytes(), memo)
                })
            }),
            DetectedPool::Orchard => prepared_orchard.and_then(|orchard_ivk| {
                let bundle = full_tx.orchard_bundle()?;
                let action = bundle.actions().get(output_idx)?;
                let domain = NoteEncryptionDomain::<OrchardVersion>::for_action(action);
                try_note_decryption(&domain, orchard_ivk, action).map(|(note, recipient, memo)| {
                    (note.value().inner(), recipient.to_raw_address_bytes(), memo)
                })
            }),
            DetectedPool::Ironwood => prepared_orchard.and_then(|orchard_ivk| {
                let bundle = full_tx.ironwood_bundle()?;
                let action = bundle.actions().get(output_idx)?;
                let domain = NoteEncryptionDomain::<IronwoodVersion>::for_action(action);
                try_note_decryption(&domain, orchard_ivk, action).map(|(note, recipient, memo)| {
                    (note.value().inner(), recipient.to_raw_address_bytes(), memo)
                })
            }),
            DetectedPool::Transparent => None,
        };

        let Some((actual_zat, actual_recipient_bytes, memo_bytes)) = decrypted else {
            return Err(ScanError::MemoDecryptionFailed {
                block_height: payment.block_height,
                txid: payment.txid.clone(),
                pool: pool_label,
                output_index: payment.output_index,
            });
        };

        if actual_zat != payment.amount_zat {
            return Err(ScanError::MemoValueMismatch {
                block_height: payment.block_height,
                txid: payment.txid.clone(),
                pool: pool_label,
                output_index: payment.output_index,
                expected_zat: payment.amount_zat,
                actual_zat,
            });
        }

        if let Some(expected_recipient_bytes) = target.expected_recipient_bytes
            && actual_recipient_bytes != expected_recipient_bytes
        {
            return Err(ScanError::MemoRecipientMismatch {
                block_height: payment.block_height,
                txid: payment.txid.clone(),
                pool: pool_label,
                output_index: payment.output_index,
            });
        }

        let (memo_status, memo_text) = parse_decrypted_memo(&memo_bytes);
        staged_updates.push((target.payment_idx, memo_status, memo_text));
    }

    for (payment_idx, memo_status, memo_text) in staged_updates {
        let payment = &mut chunk_payments[payment_idx];
        let has_text = memo_status == MemoStatus::Text;
        payment.memo_status = memo_status;
        payment.memo_text = memo_text;
        payment.limitations = shielded_limitations(payment.pool, has_text);
    }

    Ok(())
}

/// Returns `true` ONLY when `raw_bytes` can be provably shown NOT to contain a transparent
/// output paying `queried_addr` or any address in `watched_taddrs`. Any truncated header,
/// unknown version, unreadable transparent bundle, V7 PQ output, or matching recipient returns
/// `false` so the caller fails closed with `ScanError::MalformedRawTransaction`.
pub(crate) fn try_prove_malformed_tx_non_payment(
    raw_bytes: &[u8],
    watched_taddrs: &HashMap<TransparentAddress, String>,
    queried_addr: TransparentAddress,
) -> bool {
    use zcash_primitives::transaction::TxVersion;
    use zcash_primitives::transaction::bytes::{
        LegacyTransparentBundleBytes, TransactionBodyBytes, TransactionBytes,
    };

    let check_legacy_bundle = |bundle: &LegacyTransparentBundleBytes| -> bool {
        let authorized = match bundle.to_authorized() {
            Ok(opt) => opt,
            Err(_) => return false,
        };
        let Some(tb) = authorized else {
            return true;
        };
        !tb.vout().iter().any(|tx_out| {
            tx_out
                .recipient_address()
                .is_some_and(|addr| addr == queried_addr || watched_taddrs.contains_key(&addr))
        })
    };

    if let Ok(tx_bytes) = TransactionBytes::read(&mut &raw_bytes[..]) {
        return match tx_bytes.into_body() {
            TransactionBodyBytes::Legacy(body) => check_legacy_bundle(body.transparent()),
            TransactionBodyBytes::V5(body) => check_legacy_bundle(body.transparent()),
            TransactionBodyBytes::V6(body) => check_legacy_bundle(body.transparent()),
            TransactionBodyBytes::V7(body) => {
                let Some(effects) = body.transparent() else {
                    return true;
                };
                if !effects.pq_outputs().is_empty() {
                    return false;
                }
                let legacy = LegacyTransparentBundleBytes::from_parts(
                    Vec::new(),
                    effects.outputs().to_vec(),
                );
                check_legacy_bundle(&legacy)
            }
        };
    }

    // Fallback: parse just the transaction header and transparent bundle prefix for v1-v6
    // transactions whose trailing shielded payload or branch ID failed full validation.
    let mut cursor = raw_bytes;
    let Ok(version) = TxVersion::read(&mut cursor) else {
        return false;
    };
    match version {
        // `TxVersion::read` already consumes both the 4-byte header and, for overwintered
        // V3/V4/V5/V6 transactions, the 4-byte `nVersionGroupId`. Thus for Sprout/V3/V4
        // `cursor` already points directly at `LegacyTransparentBundleBytes`, while V5/V6
        // carry 12 additional header bytes (`nConsensusBranchId`, `nLockTime`, `nExpiryHeight`).
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {}
        TxVersion::V5 | TxVersion::V6 => {
            if cursor.len() < 12 {
                return false;
            }
            cursor = &cursor[12..];
        }
        TxVersion::V7 => return false,
    }
    let Ok(legacy_bundle) = LegacyTransparentBundleBytes::read(&mut cursor) else {
        return false;
    };
    check_legacy_bundle(&legacy_bundle)
}

#[derive(Default)]
struct TaddrAddressScanOutcome {
    payments: Vec<DetectedPayment>,
    seen_outputs: HashSet<(String, DetectedPool, u32)>,
    had_activity: bool,
    quarantined_txs: u64,
}

#[allow(clippy::too_many_arguments)]
async fn stream_and_process_taddr_with_retry(
    client: &mut CompactTxStreamerClient<Channel>,
    params: NetworkParams,
    derived_addr: TransparentAddress,
    encoded_addr: &str,
    query_start_height: u64,
    chunk_start: u64,
    chunk_end: u64,
    watched_taddrs: &HashMap<TransparentAddress, String>,
    prior_seen_outputs: &HashSet<(String, DetectedPool, u32)>,
    aggregate_validator: &mut TransparentScanAggregateValidator,
    use_txids_fallback: &mut bool,
    grpc_counter: &AtomicU64,
    taddr_stream_timeout_secs: u64,
    taddr_stream_timeout: Duration,
    backoff_base_ms: u64,
) -> Result<TaddrAddressScanOutcome, ScanError> {
    let req_timeout = Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS);
    let taddr_msg_timeout = Duration::from_secs(GRPC_STREAM_MESSAGE_TIMEOUT_SECS);
    // Pin the per-address deadline across all retry attempts so retries cannot multiply total wall time.
    let taddr_deadline = tokio::time::Instant::now() + taddr_stream_timeout;
    let mut backoff_ms = backoff_base_ms;
    let saved_agg = aggregate_validator.snapshot();

    let filter = TransparentAddressBlockFilter {
        address: encoded_addr.to_string(),
        range: Some(BlockRange {
            start: Some(BlockId {
                height: query_start_height,
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: chunk_end,
                hash: Vec::new(),
            }),
            pool_types: Vec::new(),
        }),
    };

    for attempt in 1..=GRPC_MAX_ATTEMPTS {
        aggregate_validator.restore(saved_agg);
        let mut rpc_name = if *use_txids_fallback {
            "GetTaddressTxids"
        } else {
            "GetTaddressTransactions"
        };

        let addr_remaining_before_open =
            taddr_deadline.saturating_duration_since(tokio::time::Instant::now());
        if addr_remaining_before_open.is_zero() {
            return Err(ScanError::GrpcFailed(format!(
                "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
            )));
        }
        let open_timeout = req_timeout
            .min(addr_remaining_before_open)
            .min(aggregate_validator.remaining_time()?);
        grpc_counter.fetch_add(1, Ordering::Relaxed);
        let open_res = if *use_txids_fallback {
            tokio::time::timeout(open_timeout, client.get_taddress_txids(filter.clone())).await
        } else {
            tokio::time::timeout(
                open_timeout,
                client.get_taddress_transactions(filter.clone()),
            )
            .await
        };

        let mut tx_stream = match open_res {
            Ok(Ok(resp)) => resp.into_inner(),
            Ok(Err(status)) if !*use_txids_fallback && status.code() == Code::Unimplemented => {
                *use_txids_fallback = true;
                rpc_name = "GetTaddressTxids";
                let fb_addr_remaining =
                    taddr_deadline.saturating_duration_since(tokio::time::Instant::now());
                if fb_addr_remaining.is_zero() {
                    return Err(ScanError::GrpcFailed(format!(
                        "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                    )));
                }
                let fallback_timeout = req_timeout
                    .min(fb_addr_remaining)
                    .min(aggregate_validator.remaining_time()?);
                grpc_counter.fetch_add(1, Ordering::Relaxed);
                match tokio::time::timeout(
                    fallback_timeout,
                    client.get_taddress_txids(filter.clone()),
                )
                .await
                {
                    Ok(Ok(resp)) => resp.into_inner(),
                    Ok(Err(fb_status))
                        if attempt < GRPC_MAX_ATTEMPTS
                            && is_transient_grpc_code(fb_status.code()) =>
                    {
                        let rem =
                            taddr_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            return Err(ScanError::GrpcFailed(format!(
                                "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                            )));
                        }
                        let wait = Duration::from_millis(backoff_ms)
                            .min(rem)
                            .min(aggregate_validator.remaining_time()?);
                        tokio::time::sleep(wait).await;
                        backoff_ms = backoff_ms.saturating_mul(3);
                        continue;
                    }
                    Ok(Err(fb_status)) => {
                        return Err(ScanError::GrpcFailed(format!(
                            "GetTaddressTxids: {}",
                            fb_status.message()
                        )));
                    }
                    Err(_) => {
                        aggregate_validator.remaining_time()?;
                        if fallback_timeout == fb_addr_remaining {
                            return Err(ScanError::GrpcFailed(format!(
                                "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                            )));
                        }
                        if attempt < GRPC_MAX_ATTEMPTS {
                            let rem = taddr_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            if rem.is_zero() {
                                return Err(ScanError::GrpcFailed(format!(
                                    "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                                )));
                            }
                            let wait = Duration::from_millis(backoff_ms)
                                .min(rem)
                                .min(aggregate_validator.remaining_time()?);
                            tokio::time::sleep(wait).await;
                            backoff_ms = backoff_ms.saturating_mul(3);
                            continue;
                        }
                        return Err(ScanError::GrpcFailed(format!(
                            "GetTaddressTxids: timed out after {GRPC_REQUEST_TIMEOUT_SECS}s opening stream"
                        )));
                    }
                }
            }
            Ok(Err(status))
                if attempt < GRPC_MAX_ATTEMPTS && is_transient_grpc_code(status.code()) =>
            {
                let rem = taddr_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return Err(ScanError::GrpcFailed(format!(
                        "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                    )));
                }
                let wait = Duration::from_millis(backoff_ms)
                    .min(rem)
                    .min(aggregate_validator.remaining_time()?);
                tokio::time::sleep(wait).await;
                backoff_ms = backoff_ms.saturating_mul(3);
                continue;
            }
            Ok(Err(status)) => {
                return Err(ScanError::GrpcFailed(format!(
                    "{rpc_name}: {}",
                    status.message()
                )));
            }
            Err(_) => {
                aggregate_validator.remaining_time()?;
                if open_timeout == addr_remaining_before_open {
                    return Err(ScanError::GrpcFailed(format!(
                        "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                    )));
                }
                if attempt < GRPC_MAX_ATTEMPTS {
                    let rem = taddr_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        return Err(ScanError::GrpcFailed(format!(
                            "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                        )));
                    }
                    let wait = Duration::from_millis(backoff_ms)
                        .min(rem)
                        .min(aggregate_validator.remaining_time()?);
                    tokio::time::sleep(wait).await;
                    backoff_ms = backoff_ms.saturating_mul(3);
                    continue;
                }
                return Err(ScanError::GrpcFailed(format!(
                    "{rpc_name}: timed out after {GRPC_REQUEST_TIMEOUT_SECS}s opening stream"
                )));
            }
        };

        let mut taddr_validator = TransparentAddressStreamValidator::new(
            MAX_TADDR_STREAM_TXS_PER_ADDRESS,
            MAX_TADDR_STREAM_BYTES_PER_ADDRESS,
        );
        let mut outcome = TaddrAddressScanOutcome::default();
        let mut first_invalid_height: Option<u64> = None;
        let mut invalid_height_count = 0u64;
        let retry_stream;

        loop {
            let remaining = taddr_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                if let Some(first_h) = first_invalid_height {
                    return Err(ScanError::InvalidTransparentHeight {
                        height: first_h,
                        end_height: chunk_end,
                        invalid_height_count,
                    });
                }
                return Err(ScanError::GrpcFailed(format!(
                    "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                )));
            }
            let agg_remaining = aggregate_validator.remaining_time()?;
            let step_timeout = taddr_msg_timeout.min(remaining).min(agg_remaining);
            let next_msg = match tokio::time::timeout(step_timeout, tx_stream.message()).await {
                Ok(Ok(msg)) => msg,
                Ok(Err(status)) => {
                    if let Some(first_h) = first_invalid_height {
                        return Err(ScanError::InvalidTransparentHeight {
                            height: first_h,
                            end_height: chunk_end,
                            invalid_height_count,
                        });
                    }
                    if attempt < GRPC_MAX_ATTEMPTS && is_transient_grpc_code(status.code()) {
                        retry_stream = true;
                        break;
                    }
                    return Err(ScanError::GrpcFailed(format!(
                        "{rpc_name} stream: {}",
                        status.message()
                    )));
                }
                Err(_) => {
                    if let Some(first_h) = first_invalid_height {
                        return Err(ScanError::InvalidTransparentHeight {
                            height: first_h,
                            end_height: chunk_end,
                            invalid_height_count,
                        });
                    }
                    aggregate_validator.remaining_time()?;
                    if step_timeout == remaining {
                        return Err(ScanError::GrpcFailed(format!(
                            "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                        )));
                    }
                    if attempt < GRPC_MAX_ATTEMPTS {
                        retry_stream = true;
                        break;
                    }
                    return Err(ScanError::GrpcFailed(format!(
                        "{rpc_name} stream: timed out after {GRPC_STREAM_MESSAGE_TIMEOUT_SECS}s waiting for next transaction"
                    )));
                }
            };
            let Some(raw_tx) = next_msg else {
                if let Some(first_h) = first_invalid_height {
                    return Err(ScanError::InvalidTransparentHeight {
                        height: first_h,
                        end_height: chunk_end,
                        invalid_height_count,
                    });
                }
                return Ok(outcome);
            };

            // Enforce per-address and aggregate tx-count / byte limits before decoding.
            taddr_validator.validate_tx(&raw_tx)?;
            aggregate_validator.validate_tx(&raw_tx)?;

            if raw_tx.height == 0 || raw_tx.height == u64::MAX || raw_tx.height > chunk_end {
                if first_invalid_height.is_none() {
                    first_invalid_height = Some(raw_tx.height);
                }
                invalid_height_count = invalid_height_count
                    .checked_add(1)
                    .ok_or(ScanError::AmountOverflow)?;
                continue;
            }

            if first_invalid_height.is_some() {
                // Once an invalid height has been seen, keep draining only to count further
                // invalid heights under the bounded stream limits without decoding or recording.
                continue;
            }

            // Decode and verify that this transaction actually pays to the queried address
            // BEFORE updating dynamic gap activity or `max_used_transparent_index`.
            let height_u32 = u32::try_from(raw_tx.height)
                .map_err(|_| ScanError::InvalidBlockHeight(raw_tx.height))?;
            let consensus_height = BlockHeight::from_u32(height_u32);
            let branch_id = BranchId::for_height(&params, consensus_height);

            let mut cursor = &raw_tx.data[..];
            let tx = match Transaction::read(&mut cursor, branch_id).and_then(|tx| {
                if cursor.is_empty() {
                    Ok(tx)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "trailing bytes after raw transaction",
                    ))
                }
            }) {
                Ok(tx) => tx,
                Err(err) => {
                    if try_prove_malformed_tx_non_payment(
                        &raw_tx.data,
                        watched_taddrs,
                        derived_addr,
                    ) {
                        // Only attribute quarantined non-paying txs to the chunk that covers their
                        // height so multi-chunk scans with query_start_height = 1 do not
                        // double-count an earlier chunk's quarantined tx into later chunks.
                        if raw_tx.height >= chunk_start {
                            outcome.quarantined_txs = outcome
                                .quarantined_txs
                                .checked_add(1)
                                .ok_or(ScanError::AmountOverflow)?;
                        }
                        continue;
                    }
                    return Err(ScanError::MalformedRawTransaction {
                        block_height: raw_tx.height,
                        detail: sanitize_decode_error_detail(&err),
                    });
                }
            };

            let Some(t_bundle) = tx.transparent_bundle() else {
                continue;
            };

            // Only positive-value outputs paying `derived_addr` count as gap-limit activity.
            // Zero-value outputs (e.g., OP_RETURN / dust-zero probes) must never advance batches.
            let has_positive_output_to_queried = t_bundle.vout().iter().any(|tx_out| {
                tx_out.recipient_address() == Some(derived_addr) && tx_out.value().into_u64() > 0
            });
            if !has_positive_output_to_queried {
                continue;
            }

            if raw_tx.height < chunk_start {
                outcome.had_activity = true;
                continue;
            }

            let txid = tx.txid().to_string();
            let is_coinbase = zcash_primitives::transaction::coinbase::is_coinbase(&tx);
            let has_transparent_inputs = !is_coinbase && !t_bundle.vin().is_empty();
            let has_shielded_spends = tx
                .sapling_bundle()
                .is_some_and(|b| !b.shielded_spends().is_empty())
                || tx
                    .orchard_bundle()
                    .is_some_and(|b| b.flags().spends_enabled() && !b.actions().is_empty())
                || tx
                    .ironwood_bundle()
                    .is_some_and(|b| b.flags().spends_enabled() && !b.actions().is_empty());

            let (sender_identified, classification, limitations) = classify_transparent_funding(
                is_coinbase,
                has_transparent_inputs,
                has_shielded_spends,
            );

            for (vout_idx, tx_out) in t_bundle.vout().iter().enumerate() {
                let amount_zat = tx_out.value().into_u64();
                if amount_zat == 0 {
                    continue;
                }
                let Some(recipient) = tx_out.recipient_address() else {
                    continue;
                };
                if recipient == derived_addr {
                    outcome.had_activity = true;
                }
                if !watched_taddrs.contains_key(&recipient) {
                    continue;
                }
                let output_index = vout_idx as u32;
                let key = (txid.clone(), DetectedPool::Transparent, output_index);
                if prior_seen_outputs.contains(&key) || !outcome.seen_outputs.insert(key) {
                    continue;
                }

                aggregate_validator.record_payment()?;

                outcome.payments.push(DetectedPayment {
                    network: params.network.as_str(),
                    txid: txid.clone(),
                    pool: DetectedPool::Transparent,
                    output_index,
                    amount_zat,
                    block_height: raw_tx.height,
                    detected: true,
                    sender_identified,
                    classification,
                    limitations,
                    memo_status: MemoStatus::NotApplicable,
                    memo_text: None,
                });
            }
        }

        if retry_stream {
            let rem = taddr_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(ScanError::GrpcFailed(format!(
                    "{rpc_name} stream: exceeded per-address transparent stream deadline of {taddr_stream_timeout_secs}s (raise --taddr-stream-timeout-secs)"
                )));
            }
            let wait = Duration::from_millis(backoff_ms)
                .min(rem)
                .min(aggregate_validator.remaining_time()?);
            tokio::time::sleep(wait).await;
            backoff_ms = backoff_ms.saturating_mul(3);
            continue;
        }
    }
    unreachable!("retry loop always returns on final attempt")
}

/// Computes the next `pending_rollback_height` to persist for a scan chunk:
/// clears to `None` only when `is_final_chunk` is true AND this chunk covered the pending
/// rollback height. During intermediate recovery chunks, advances to `chunk_end + 1` only when
/// the chunk covered `pending`; otherwise leaves `pending` unchanged.
pub(crate) fn compute_next_pending_rollback_height(
    active_pending_rollback_height: Option<u64>,
    chunk_start: u64,
    chunk_end: u64,
    is_final_chunk: bool,
) -> Option<u64> {
    let pending = active_pending_rollback_height?;
    let covered_pending = chunk_start <= pending && chunk_end >= pending;
    if is_final_chunk && covered_pending {
        None
    } else if covered_pending {
        Some(chunk_end.saturating_add(1))
    } else {
        Some(pending)
    }
}

/// Resolves `--start-height` and `--full-history` safely:
/// - Rejects `--start-height 0` and heights above `u32::MAX`.
/// - Rejects using `--start-height` and `--full-history` together.
/// - On `mainnet` and `testnet`, requires either explicit `--start-height` or explicit
///   `--full-history` opt-in (never silently defaults to block 1).
/// - On `regtest`, defaults to block 1 when neither flag is supplied.
pub fn resolve_start_height(
    network: CliNetwork,
    start_height: Option<u64>,
    full_history: bool,
) -> Result<u64, ScanError> {
    if start_height.is_some() && full_history {
        return Err(ScanError::ConflictingStartHeightAndFullHistory);
    }
    match (network, start_height, full_history) {
        (_, Some(0), _) => Err(ScanError::InvalidStartHeight { value: 0 }),
        (_, Some(h), _) if u32::try_from(h).is_err() => {
            Err(ScanError::InvalidStartHeight { value: h })
        }
        (_, Some(h), false) => Ok(h),
        (_, Some(_), true) => Err(ScanError::ConflictingStartHeightAndFullHistory),
        (_, None, true) => Ok(1),
        (CliNetwork::Regtest, None, false) => Ok(1),
        (CliNetwork::Mainnet | CliNetwork::Testnet, None, false) => {
            Err(ScanError::MissingStartHeight {
                network: network.as_str(),
            })
        }
    }
}

/// Validates that `gap_limit` stays within `[DEFAULT_TRANSPARENT_GAP_LIMIT, MAX_GAP_LIMIT]`.
pub fn validate_gap_limit(gap_limit: u32) -> Result<(), ScanError> {
    if !(DEFAULT_TRANSPARENT_GAP_LIMIT..=MAX_GAP_LIMIT).contains(&gap_limit) {
        return Err(ScanError::InvalidGapLimit(gap_limit));
    }
    Ok(())
}

/// Validates that `chunk_size` stays within `[MIN_SCAN_CHUNK_SIZE, MAX_SCAN_CHUNK_SIZE]`.
pub fn validate_chunk_size(chunk_size: u64) -> Result<(), ScanError> {
    if !(MIN_SCAN_CHUNK_SIZE..=MAX_SCAN_CHUNK_SIZE).contains(&chunk_size) {
        return Err(ScanError::InvalidChunkSize {
            value: chunk_size,
            min: MIN_SCAN_CHUNK_SIZE,
            max: MAX_SCAN_CHUNK_SIZE,
        });
    }
    Ok(())
}

/// Validates that `reorg_window` stays within `[MIN_REORG_WINDOW, MAX_REORG_WINDOW]`.
pub fn validate_reorg_window(reorg_window: u64) -> Result<(), ScanError> {
    if !(MIN_REORG_WINDOW..=MAX_REORG_WINDOW).contains(&reorg_window) {
        return Err(ScanError::InvalidReorgWindow {
            value: reorg_window,
            min: MIN_REORG_WINDOW,
            max: MAX_REORG_WINDOW,
        });
    }
    Ok(())
}

/// Scans Zaino gRPC locally in bounded block chunks (`chunk_size`) using the provided UIVK across
/// Transparent, Sapling, Orchard, and Ironwood. Persists each chunk atomically to SQLite, performs
/// pre-scan deep reorg checkpoint verification, dynamic gap-limit transparent discovery, unified
/// 4-pool in-memory deduplication, and optional local full-transaction encrypted memo decryption.
/// `requested_end_height` and `chain_tip` are distinct parameters so historical rescans never
/// trigger destructive rollbacks.
/// The UIVK never leaves local memory and is never logged or transmitted.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn scan_zaino(
    store: &mut AuditStore,
    client: &mut CompactTxStreamerClient<Channel>,
    uivk: &UnifiedIncomingViewingKey,
    network: CliNetwork,
    endpoint: &str,
    start_height: u64,
    requested_end_height: u64,
    chain_tip: u64,
    gap_limit: u32,
    reorg_window: u64,
    chunk_size: u64,
    fetch_memos: bool,
    allow_gap: bool,
    initial_grpc_requests: u64,
) -> Result<ScanOutput, ScanError> {
    scan_zaino_with_prev_hash_override(
        store,
        client,
        uivk,
        network,
        endpoint,
        start_height,
        requested_end_height,
        chain_tip,
        gap_limit,
        reorg_window,
        chunk_size,
        fetch_memos,
        allow_gap,
        initial_grpc_requests,
        false,
    )
    .await
}

/// Same as `scan_zaino` with explicit configurable deadlines, override flags, and test hooks.
/// Transparent payments are streamed directly into each chunk commit (never materialized across
/// the whole scan range), oversized legitimate compact chunks are auto-split down to single blocks,
/// transient transparent-stream errors retry with bounded backoff without duplicating payments,
/// malformed non-paying transparent transactions are quarantined with explicit incompleteness
/// warnings, and invalid transparent heights (`0`, `u64::MAX`, `> chunk_end`) fail closed without
/// advancing any checkpoint.
#[allow(clippy::too_many_arguments)]
pub async fn scan_zaino_with_options(
    store: &mut AuditStore,
    client: &mut CompactTxStreamerClient<Channel>,
    uivk: &UnifiedIncomingViewingKey,
    network: CliNetwork,
    endpoint: &str,
    start_height: u64,
    requested_end_height: u64,
    chain_tip: u64,
    gap_limit: u32,
    reorg_window: u64,
    chunk_size: u64,
    fetch_memos: bool,
    allow_gap: bool,
    initial_grpc_requests: u64,
    options: ScanRuntimeOptions,
) -> Result<ScanOutput, ScanError> {
    options.deadlines.validate()?;
    let redacted_endpoint = redact_endpoint_for_display(endpoint)?;
    options
        .regtest_activations
        .validate()
        .map_err(ScanError::InvalidRegtestActivations)?;
    let params = NetworkParams::new(network, options.regtest_activations);
    if options.allow_missing_prev_hash {
        eprintln!(
            "warning: --allow-missing-prev-hash is enabled; omitted prev_hash fields in CompactBlock streams will be accepted, weakening chain-continuity proof (malformed or mismatched prev_hash values still fail closed)"
        );
    }
    validate_gap_limit(gap_limit)?;
    validate_chunk_size(chunk_size)?;
    validate_reorg_window(reorg_window)?;
    if start_height == 0 {
        return Err(ScanError::InvalidStartHeight { value: 0 });
    }
    if requested_end_height == 0 {
        return Err(ScanError::InvalidBlockHeight(0));
    }
    if chain_tip == 0 {
        return Err(ScanError::InvalidBlockHeight(0));
    }
    if u32::try_from(start_height).is_err() {
        return Err(ScanError::InvalidBlockHeight(start_height));
    }
    if u32::try_from(requested_end_height).is_err() {
        return Err(ScanError::InvalidBlockHeight(requested_end_height));
    }
    if u32::try_from(chain_tip).is_err() {
        return Err(ScanError::InvalidBlockHeight(chain_tip));
    }
    if requested_end_height > chain_tip {
        return Err(ScanError::EndHeightExceedsTip {
            requested_end_height,
            tip_height: chain_tip,
        });
    }
    if start_height > requested_end_height {
        return Err(ScanError::StartHeightExceedsTip {
            start_height,
            tip_height: requested_end_height,
        });
    }

    let end_height = requested_end_height;
    let grpc_counter = Arc::new(AtomicU64::new(initial_grpc_requests));

    #[cfg(test)]
    let compact_byte_budget_override = options.compact_chunk_byte_budget_override;
    #[cfg(not(test))]
    let compact_byte_budget_override: Option<usize> = None;

    #[cfg(test)]
    let max_taddr_total_txs = options
        .max_taddr_total_txs_override
        .unwrap_or(MAX_TADDR_SCAN_TOTAL_TXS);
    #[cfg(not(test))]
    let max_taddr_total_txs = MAX_TADDR_SCAN_TOTAL_TXS;

    #[cfg(test)]
    let max_taddr_total_bytes = options
        .max_taddr_total_bytes_override
        .unwrap_or(MAX_TADDR_SCAN_TOTAL_BYTES);
    #[cfg(not(test))]
    let max_taddr_total_bytes = MAX_TADDR_SCAN_TOTAL_BYTES;

    #[cfg(test)]
    let max_taddr_total_payments = options
        .max_taddr_total_payments_override
        .unwrap_or(MAX_TADDR_SCAN_TOTAL_PAYMENTS);
    #[cfg(not(test))]
    let max_taddr_total_payments = MAX_TADDR_SCAN_TOTAL_PAYMENTS;

    #[cfg(test)]
    let backoff_base_ms = options
        .retry_backoff_base_ms_override
        .unwrap_or(DEFAULT_RETRY_BACKOFF_BASE_MS);
    #[cfg(not(test))]
    let backoff_base_ms = DEFAULT_RETRY_BACKOFF_BASE_MS;

    grpc_counter.fetch_add(1, Ordering::Relaxed);
    let end_block_hash = fetch_block_hash_hex(client, requested_end_height).await?;

    // 0. Pre-scan checkpoint verification: detect shallow or deep reorgs, interrupted rollbacks
    // (`pending_rollback_height`), or shorter chain tips, and roll back atomically to the proven
    // common ancestor.
    let mut reorg_detected = false;
    let mut reorg_rollback_height = None;
    let mut effective_start_height = start_height;

    let reorg_outcome = {
        let rpc_client = client.clone();
        let rpc_counter = Arc::clone(&grpc_counter);
        resolve_reorg_and_recovery(
            store,
            network.as_str(),
            requested_end_height,
            chain_tip,
            reorg_window,
            move |height| {
                let mut c = rpc_client.clone();
                let counter = Arc::clone(&rpc_counter);
                async move {
                    if height > chain_tip {
                        Ok(None)
                    } else {
                        counter.fetch_add(1, Ordering::Relaxed);
                        fetch_block_hash_hex(&mut c, height).await.map(Some)
                    }
                }
            },
        )
        .await?
    };

    if let Some((rollback_height, _)) = reorg_outcome {
        reorg_detected = true;
        reorg_rollback_height = Some(rollback_height);
        effective_start_height = effective_start_height.min(rollback_height);
    }

    let prior_end_after_reorg = store
        .highest_scan_run_for_network(network.as_str())?
        .map(|r| r.end_height);
    validate_no_scan_gap(prior_end_after_reorg, effective_start_height, allow_gap)?;

    let mut committed_max_used_tidx = store
        .get_network_state(network.as_str())?
        .max_used_transparent_index;

    let prepared_sapling = uivk.sapling().as_ref().map(|ivk| ivk.prepare());
    let prepared_orchard = uivk
        .orchard()
        .as_ref()
        .map(orchard::keys::PreparedIncomingViewingKey::new);
    let scanned_pools = ScannedPools {
        transparent: uivk.has_transparent(),
        sapling: prepared_sapling.is_some(),
        orchard: prepared_orchard.is_some(),
        ironwood: prepared_orchard.is_some(),
    };

    let mut aggregate_taddr_validator = TransparentScanAggregateValidator::with_limits(
        max_taddr_total_txs,
        max_taddr_total_payments,
        max_taddr_total_bytes,
        options.deadlines.taddr_total_timeout_secs,
    );
    let mut use_txids_fallback = false;
    let mut max_transparent_addresses_scanned = 0u32;

    #[cfg(test)]
    let compact_stream_timeout = options
        .compact_stream_timeout_override
        .unwrap_or_else(|| Duration::from_secs(options.deadlines.compact_stream_timeout_secs));
    #[cfg(not(test))]
    let compact_stream_timeout = Duration::from_secs(options.deadlines.compact_stream_timeout_secs);

    #[cfg(test)]
    let taddr_stream_timeout = options
        .taddr_stream_timeout_override
        .unwrap_or_else(|| Duration::from_secs(options.deadlines.taddr_stream_timeout_secs));
    #[cfg(not(test))]
    let taddr_stream_timeout = Duration::from_secs(options.deadlines.taddr_stream_timeout_secs);

    let mut summary_acc = ScanSummaryAccumulator::default();
    let mut last_checkpoint: Option<(u64, String)> = None;
    let mut total_newly_inserted = 0usize;
    let mut total_already_recorded = 0usize;
    let mut total_missing_prev_hash_blocks = 0u64;
    let mut total_quarantined_transparent_txs = 0u64;
    let mut total_compact_chunk_splits = 0u64;

    let mut expected_prev_hash: Option<String> = if effective_start_height > 1 {
        store.stored_block_hash_at(network.as_str(), effective_start_height - 1)?
    } else {
        None
    };
    let mut active_pending_rollback_height = reorg_rollback_height;

    let mut chunk_start = effective_start_height;
    while chunk_start <= end_height {
        let mut chunk_end = chunk_start
            .saturating_add(chunk_size.saturating_sub(1))
            .min(end_height);

        let mut chunk_seen_outputs: HashSet<(String, DetectedPool, u32)> = HashSet::new();
        let mut chunk_payments: Vec<DetectedPayment> = Vec::new();
        let mut chunk_memo_targets: HashMap<[u8; 32], Vec<MemoTarget>> = HashMap::new();
        let mut chunk_checkpoints: Vec<(u64, String)> = Vec::new();
        let mut stream_end_hash_opt: Option<String> = None;
        let mut chunk_missing_prev_hash_blocks = 0u64;

        // 1. Shielded chunk scanning with automatic splitting on legitimate oversized chunks.
        if prepared_sapling.is_some() || prepared_orchard.is_some() {
            let outcome = loop {
                match stream_and_process_compact_chunk_with_retry(
                    client,
                    params,
                    chunk_start,
                    chunk_end,
                    end_height,
                    expected_prev_hash.as_deref(),
                    prepared_sapling.as_ref(),
                    prepared_orchard.as_ref(),
                    fetch_memos,
                    &chunk_seen_outputs,
                    &grpc_counter,
                    options.allow_missing_prev_hash,
                    options.deadlines.compact_stream_timeout_secs,
                    compact_stream_timeout,
                    compact_byte_budget_override,
                    backoff_base_ms,
                )
                .await
                {
                    Ok(out) => break out,
                    Err(ScanError::StreamByteBudgetExceeded {
                        bytes_received,
                        max_bytes,
                        ..
                    }) if chunk_start < chunk_end => {
                        let span = chunk_end - chunk_start + 1;
                        let half = (span / 2).max(1);
                        let new_end = chunk_start + half - 1;
                        total_compact_chunk_splits = total_compact_chunk_splits
                            .checked_add(1)
                            .ok_or(ScanError::AmountOverflow)?;
                        eprintln!(
                            "info: compact chunk {chunk_start}..={chunk_end} exceeded byte budget ({bytes_received} > {max_bytes} bytes); auto-splitting to {chunk_start}..={new_end}"
                        );
                        chunk_end = new_end;
                    }
                    Err(err) => return Err(err),
                }
            };

            chunk_seen_outputs.extend(outcome.newly_seen_outputs);
            chunk_payments = outcome.payments;
            chunk_memo_targets = outcome.memo_targets;
            chunk_checkpoints = outcome.checkpoints;
            stream_end_hash_opt = outcome.chunk_end_hash;
            chunk_missing_prev_hash_blocks = outcome.missing_prev_hash_blocks;
        }

        // 1b. Local encrypted memo decryption: fetch each detected tx once with bounded retry,
        // verify txid/height/value/recipient integrity, decrypt targeted outputs, and drop raw bytes.
        if fetch_memos && !chunk_memo_targets.is_empty() {
            for (raw_txid, targets) in chunk_memo_targets {
                let raw_tx = get_transaction_with_retry(client, raw_txid, &grpc_counter).await?;
                apply_full_transaction_memos_for_params(
                    raw_txid,
                    &raw_tx,
                    params,
                    prepared_sapling.as_ref(),
                    prepared_orchard.as_ref(),
                    &targets,
                    &mut chunk_payments,
                )?;
                // `raw_tx` drops immediately at end of loop iteration.
            }
        }

        // 2. Transparent pool streamed directly into this chunk commit (no cross-chunk
        // materialization or cloning of `all_payments`).
        let mut chunk_max_used_tidx = committed_max_used_tidx;
        let mut chunk_quarantined_txs = 0u64;
        if uivk.has_transparent() {
            let mut watched_taddrs: HashMap<TransparentAddress, String> = HashMap::new();
            let mut chunk_taddrs_scanned = 0u32;
            let min_required_end = compute_min_required_transparent_end(
                committed_max_used_tidx,
                gap_limit,
                MAX_TRANSPARENT_DERIVED_ADDRESSES,
            );
            let mut batch_start = 0u32;
            loop {
                let Some(effective_batch_size) = compute_transparent_batch_size(
                    batch_start,
                    gap_limit,
                    MAX_TRANSPARENT_DERIVED_ADDRESSES,
                ) else {
                    return Err(ScanError::TransparentGapLimitExceeded {
                        max_addresses: MAX_TRANSPARENT_DERIVED_ADDRESSES,
                    });
                };
                let batch = derive_transparent_address_batch(
                    uivk,
                    network,
                    batch_start,
                    effective_batch_size,
                )?;
                if batch.is_empty() {
                    break;
                }
                for derived in &batch {
                    watched_taddrs.insert(derived.address, derived.encoded.clone());
                }
                chunk_taddrs_scanned = chunk_taddrs_scanned.saturating_add(batch.len() as u32);

                let mut batch_max_active_index: Option<u32> = None;

                for (offset, derived) in batch.iter().enumerate() {
                    let child_index = batch_start.saturating_add(offset as u32);
                    let query_start_height = transparent_query_start_height(
                        chunk_start,
                        child_index,
                        committed_max_used_tidx,
                    );
                    let addr_outcome = stream_and_process_taddr_with_retry(
                        client,
                        params,
                        derived.address,
                        &derived.encoded,
                        query_start_height,
                        chunk_start,
                        chunk_end,
                        &watched_taddrs,
                        &chunk_seen_outputs,
                        &mut aggregate_taddr_validator,
                        &mut use_txids_fallback,
                        &grpc_counter,
                        options.deadlines.taddr_stream_timeout_secs,
                        taddr_stream_timeout,
                        backoff_base_ms,
                    )
                    .await?;

                    if addr_outcome.quarantined_txs > 0 {
                        chunk_quarantined_txs = chunk_quarantined_txs
                            .checked_add(addr_outcome.quarantined_txs)
                            .ok_or(ScanError::AmountOverflow)?;
                    }
                    if addr_outcome.had_activity {
                        batch_max_active_index = Some(
                            batch_max_active_index.map_or(child_index, |p| p.max(child_index)),
                        );
                        chunk_max_used_tidx =
                            Some(chunk_max_used_tidx.map_or(child_index, |p| p.max(child_index)));
                    }
                    chunk_seen_outputs.extend(addr_outcome.seen_outputs);
                    chunk_payments.extend(addr_outcome.payments);
                }

                let next_start = batch_start.saturating_add(effective_batch_size);
                if !should_continue_transparent_gap_scan(
                    batch_max_active_index,
                    gap_limit,
                    next_start,
                    min_required_end,
                    MAX_TRANSPARENT_DERIVED_ADDRESSES,
                )? {
                    break;
                }
                batch_start = next_start;
            }
            max_transparent_addresses_scanned =
                max_transparent_addresses_scanned.max(chunk_taddrs_scanned);
        }

        let next_total_quarantined_transparent_txs = if chunk_quarantined_txs > 0 {
            total_quarantined_transparent_txs
                .checked_add(chunk_quarantined_txs)
                .ok_or(ScanError::AmountOverflow)?
        } else {
            total_quarantined_transparent_txs
        };

        let is_final_chunk = chunk_end == end_height;
        let expected_chunk_end_hash = if is_final_chunk {
            end_block_hash.clone()
        } else {
            grpc_counter.fetch_add(1, Ordering::Relaxed);
            fetch_block_hash_hex(client, chunk_end).await?
        };

        if let Some(stream_end_hash) = stream_end_hash_opt
            && stream_end_hash != expected_chunk_end_hash
        {
            return Err(ScanError::BlockHashMismatch {
                height: chunk_end,
                expected_hash: expected_chunk_end_hash,
                actual_hash: stream_end_hash,
            });
        }
        let chunk_end_hash = expected_chunk_end_hash;

        // Preserve `pending_rollback_height` across intermediate reorg-recovery chunks without
        // ever lowering it below `rollback_height`, and clear it atomically to `NULL` only when
        // the final chunk proved coverage of the pending rollback height.
        let next_pending_rollback_height = compute_next_pending_rollback_height(
            active_pending_rollback_height,
            chunk_start,
            chunk_end,
            is_final_chunk,
        );

        // Pre-validate summary and aggregate counter arithmetic BEFORE committing this chunk
        // so an overflow fails closed without leaving an uncommitted-failure over committed state.
        let mut next_summary_acc = summary_acc.clone();
        for payment in &chunk_payments {
            next_summary_acc.record_payment(payment)?;
        }
        let _ = next_summary_acc.clone().finish()?;
        let next_total_missing_prev_hash_blocks = total_missing_prev_hash_blocks
            .checked_add(chunk_missing_prev_hash_blocks)
            .ok_or_else(|| ScanError::StreamProtocolViolation {
                chunk_start,
                chunk_end,
                detail: "missing_prev_hash_blocks counter overflow".to_string(),
            })?;

        if chunk_quarantined_txs > 0 {
            eprintln!(
                "warning: quarantined {chunk_quarantined_txs} malformed non-paying transparent transaction(s) in chunk {chunk_start}..={chunk_end}; transparent scan is marked incomplete and quarantined entries did not count as gap-limit activity (recorded in SQLite and signed schema 1.2.0 audit reports; pre-1.2.0 reports do not record transparent incompleteness)"
            );
        }

        // Atomically commit this chunk's payments, checkpoints, and high-water mark to SQLite.
        // Only advances `max_used_transparent_index` for activity inside committed chunks.
        let chunk_counts = store.record_scan_run_full(
            network.as_str(),
            &redacted_endpoint,
            chunk_start,
            chunk_end,
            &chunk_end_hash,
            gap_limit,
            &chunk_payments,
            &chunk_checkpoints,
            chunk_max_used_tidx,
            next_pending_rollback_height,
            Some((
                options.allow_missing_prev_hash,
                chunk_missing_prev_hash_blocks,
            )),
            Some(scanned_pools),
            Some(ScanRunIntegrity {
                quarantined_transparent_txs: chunk_quarantined_txs,
                sapling_activation_override: options.sapling_activation_override,
            }),
        )?;
        total_newly_inserted = total_newly_inserted
            .checked_add(chunk_counts.newly_inserted)
            .ok_or(ScanError::AmountOverflow)?;
        total_already_recorded = total_already_recorded
            .checked_add(chunk_counts.already_recorded)
            .ok_or(ScanError::AmountOverflow)?;
        total_missing_prev_hash_blocks = next_total_missing_prev_hash_blocks;
        total_quarantined_transparent_txs = next_total_quarantined_transparent_txs;
        summary_acc = next_summary_acc;

        // `chunk_payments` and `chunk_seen_outputs` drop immediately after commit.
        // Retain only the last committed checkpoint in memory (O(1)).
        if let Some(last) = chunk_checkpoints.into_iter().last() {
            last_checkpoint = Some(last);
        }
        committed_max_used_tidx = chunk_max_used_tidx;

        active_pending_rollback_height = next_pending_rollback_height;
        expected_prev_hash = Some(chunk_end_hash);

        if is_final_chunk {
            break;
        }
        chunk_start = chunk_end.saturating_add(1);
    }

    let mut summary = summary_acc.finish()?;
    summary.newly_inserted = total_newly_inserted;
    summary.already_recorded = total_already_recorded;
    summary.grpc_requests = grpc_counter.load(Ordering::Relaxed);
    summary.allow_missing_prev_hash_used = options.allow_missing_prev_hash;
    summary.missing_prev_hash_blocks = total_missing_prev_hash_blocks;
    summary.invalid_transparent_heights = 0;
    summary.quarantined_transparent_txs = total_quarantined_transparent_txs;
    summary.transparent_stream_incomplete = total_quarantined_transparent_txs > 0;
    summary.compact_chunk_splits = total_compact_chunk_splits;
    summary.sapling_activation_override_used = options.sapling_activation_override.used;

    let mut warnings = Vec::new();
    let mut missing_pools = Vec::new();
    if !scanned_pools.transparent {
        missing_pools.push("transparent");
    }
    if !scanned_pools.sapling {
        missing_pools.push("sapling");
    }
    if !scanned_pools.orchard {
        missing_pools.push("orchard");
    }
    if !scanned_pools.ironwood {
        missing_pools.push("ironwood");
    }
    if !missing_pools.is_empty() {
        warnings.push(format!(
            "WARNING: UIVK is missing pool component(s): {}; donations to those pool(s) were NOT scanned and will be recorded as 'not_scanned' in metadata.pool_coverage",
            missing_pools.join(", ")
        ));
    }
    let mut partial_activation_pools = Vec::new();
    if scanned_pools.transparent && effective_start_height > 1 {
        partial_activation_pools.push("transparent (activation 1)");
    }
    if scanned_pools.sapling
        && let Some(act_h) = params.activation_height(NetworkUpgrade::Sapling)
        && effective_start_height > u64::from(u32::from(act_h))
    {
        partial_activation_pools.push("sapling");
    }
    if scanned_pools.orchard
        && let Some(act_h) = params.activation_height(NetworkUpgrade::Nu5)
        && effective_start_height > u64::from(u32::from(act_h))
    {
        partial_activation_pools.push("orchard");
    }
    if scanned_pools.ironwood
        && let Some(act_h) = params.activation_height(NetworkUpgrade::Nu6_3)
        && effective_start_height > u64::from(u32::from(act_h))
    {
        partial_activation_pools.push("ironwood");
    }
    if !partial_activation_pools.is_empty() {
        warnings.push(format!(
            "warning: scan started at height {effective_start_height}, after block 1 / pool activation for {}; receipts before height {effective_start_height} are NOT covered unless this is at or before the wallet birthday height",
            partial_activation_pools.join(", ")
        ));
    }

    Ok(ScanOutput {
        network: network.as_str(),
        endpoint: redacted_endpoint,
        db_path: String::new(),
        start_height: effective_start_height,
        end_height,
        end_block_hash,
        transparent_gap_limit: gap_limit,
        transparent_addresses_scanned: max_transparent_addresses_scanned,
        fetch_memos,
        reorg_detected,
        reorg_rollback_height,
        pools: ScanPoolPresence {
            transparent: scanned_pools.transparent,
            sapling: scanned_pools.sapling,
            orchard: scanned_pools.orchard,
            ironwood: scanned_pools.ironwood,
        },
        warnings,
        summary,
        block_checkpoints: last_checkpoint.into_iter().collect(),
        max_used_transparent_index: committed_max_used_tidx,
    })
}

/// Same as `scan_zaino` with an explicit loudly-warned `allow_missing_prev_hash` override.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn scan_zaino_with_prev_hash_override(
    store: &mut AuditStore,
    client: &mut CompactTxStreamerClient<Channel>,
    uivk: &UnifiedIncomingViewingKey,
    network: CliNetwork,
    endpoint: &str,
    start_height: u64,
    requested_end_height: u64,
    chain_tip: u64,
    gap_limit: u32,
    reorg_window: u64,
    chunk_size: u64,
    fetch_memos: bool,
    allow_gap: bool,
    initial_grpc_requests: u64,
    allow_missing_prev_hash: bool,
) -> Result<ScanOutput, ScanError> {
    scan_zaino_with_options(
        store,
        client,
        uivk,
        network,
        endpoint,
        start_height,
        requested_end_height,
        chain_tip,
        gap_limit,
        reorg_window,
        chunk_size,
        fetch_memos,
        allow_gap,
        initial_grpc_requests,
        ScanRuntimeOptions {
            allow_missing_prev_hash,
            ..Default::default()
        },
    )
    .await
}

pub fn scan_output_to_json(output: &ScanOutput) -> Result<String, ScanError> {
    serde_json::to_string_pretty(output).map_err(|_| ScanError::SerializeFailed)
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll};
    use std::time::Instant;

    use tokio::net::TcpListener;
    use tonic::body::Body as TonicBody;
    use tonic::codegen::{Service, http, tokio_stream};
    use tonic::server::{Grpc, NamedService, ServerStreamingService, UnaryService};
    use tonic::{Request, Response, Status};
    use zcash_client_backend::proto::compact_formats::{CompactBlock, CompactTx};
    use zcash_client_backend::proto::service::{
        BlockId, BlockRange, ChainSpec, Empty, LightdInfo, RawTransaction,
        TransparentAddressBlockFilter, TxFilter,
    };
    use zcash_keys::encoding::AddressCodec;
    use zcash_keys::keys::UnifiedIncomingViewingKey;
    use zcash_primitives::transaction::{TransactionData, TxVersion};
    use zcash_protocol::consensus::{BlockHeight, BranchId};
    use zcash_protocol::value::Zatoshis;
    use zcash_transparent::address::{Script, TransparentAddress};
    use zcash_transparent::bundle::{Authorized, Bundle as TransparentBundle, TxOut};

    use super::{
        CompactChunkOutcome, CompactChunkStreamValidator, DEFAULT_SCAN_CHUNK_SIZE,
        DEFAULT_TRANSPARENT_GAP_LIMIT, DetectedPayment, DetectedPool,
        GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS, GRPC_MAX_COMPACT_BLOCK_DECODING_SIZE,
        GRPC_MAX_RAW_TX_DECODING_SIZE, GRPC_TADDR_STREAM_TIMEOUT_SECS, MAX_COMPACT_CHUNK_BYTES_MAX,
        MAX_COMPACT_CHUNK_BYTES_MIN, MAX_GAP_LIMIT, MAX_TADDR_STREAM_BYTES_PER_ADDRESS,
        MAX_TADDR_STREAM_TXS_PER_ADDRESS, MAX_TRANSPARENT_DERIVED_ADDRESSES, MemoStatus,
        PlaintextHttpOutcome, PlaintextHttpPolicy, ScanError, TransparentAddressStreamValidator,
        apply_full_transaction_memos, build_grpc_endpoint, classify_plaintext_http_policy,
        compute_next_pending_rollback_height, connect_and_validate_zaino,
        enforce_plaintext_http_policy, estimate_compact_block_bytes, get_transaction_with_retry,
        is_invisible_format_or_bidi, max_compact_chunk_bytes, process_compact_block,
        resolve_reorg_and_recovery, sanitize_memo_text, scan_zaino, transparent_query_start_height,
        validate_gap_limit, validate_lightd_info,
    };
    use crate::keys::derive_transparent_address_batch;
    use crate::network::CliNetwork;
    use crate::store::AuditStore;

    /// Public ZIP-316 documentation example UIVK (not a real wallet secret).
    const EXAMPLE_MAINNET_UIVK: &str = "uivk1djetqg3fws7y7qu5tekynvcdhz69gsyq07ewvppmzxdqhpfzdgmx8urnkqzv7ylz78ez43ux266pqjhecd59fzhn7wpe6zarnzh804hjtkyad25ryqla5pnc8p5wdl3phj9fczhz64zprun3ux7y9jc08567xryumuz59rjmg4uuflpjqwnq0j0tzce0x74t4tv3gfjq7nczkawxy6y7hse733ae3vw7qfjd0ss0pytvezxp42p6rrpzeh6t2zrz7zpjk0xhngcm6gwdppxs58jkx56gsfflugehf5vjlmu7vj3393gj6u37wenavtqyhdvcdeaj86s6jczl4zq";

    #[derive(Clone)]
    struct MockStreamerState {
        tip_height: Arc<AtomicU64>,
        active_addresses: Arc<HashSet<String>>,
        dummy_tx_bytes: Arc<Vec<u8>>,
        taddr_requests_total: Arc<AtomicU64>,
        taddr_historical_requests: Arc<AtomicU64>,
        taddr_incremental_requests: Arc<AtomicU64>,
        fail_first_block_range_calls: Arc<AtomicU64>,
        block_range_calls: Arc<AtomicU64>,
        fork_from_height: Arc<AtomicU64>,
        fail_block_range_at_or_above: Arc<AtomicU64>,
        stream_anomaly_mode: Arc<AtomicU64>,
        taddr_anomaly_mode: Arc<AtomicU64>,
        get_tx_calls: Arc<AtomicU64>,
        mock_get_tx_bytes: Arc<Vec<u8>>,
        mock_get_tx_height: Arc<AtomicU64>,
        corrupt_prev_hash_at_height: Arc<AtomicU64>,
        corrupt_stream_hash_at_height: Arc<AtomicU64>,
        omit_prev_hash_at_height: Arc<AtomicU64>,
        wrong_get_block_height_at: Arc<AtomicU64>,
    }

    impl Default for MockStreamerState {
        fn default() -> Self {
            Self {
                tip_height: Arc::new(AtomicU64::new(0)),
                active_addresses: Arc::new(HashSet::new()),
                dummy_tx_bytes: Arc::new(Vec::new()),
                taddr_requests_total: Arc::new(AtomicU64::new(0)),
                taddr_historical_requests: Arc::new(AtomicU64::new(0)),
                taddr_incremental_requests: Arc::new(AtomicU64::new(0)),
                fail_first_block_range_calls: Arc::new(AtomicU64::new(0)),
                block_range_calls: Arc::new(AtomicU64::new(0)),
                fork_from_height: Arc::new(AtomicU64::new(u64::MAX)),
                fail_block_range_at_or_above: Arc::new(AtomicU64::new(u64::MAX)),
                stream_anomaly_mode: Arc::new(AtomicU64::new(0)),
                taddr_anomaly_mode: Arc::new(AtomicU64::new(0)),
                get_tx_calls: Arc::new(AtomicU64::new(0)),
                mock_get_tx_bytes: Arc::new(Vec::new()),
                mock_get_tx_height: Arc::new(AtomicU64::new(0)),
                corrupt_prev_hash_at_height: Arc::new(AtomicU64::new(u64::MAX)),
                corrupt_stream_hash_at_height: Arc::new(AtomicU64::new(u64::MAX)),
                omit_prev_hash_at_height: Arc::new(AtomicU64::new(u64::MAX)),
                wrong_get_block_height_at: Arc::new(AtomicU64::new(u64::MAX)),
            }
        }
    }

    fn build_minimal_v5_tx_bytes(height: u32, lock_time: u32) -> (Vec<u8>, [u8; 32], String) {
        let tx_data = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(height)),
            lock_time,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            None,
        );
        let tx = tx_data
            .expect("build minimal v5 tx")
            .freeze()
            .expect("freeze minimal v5 tx");
        let txid = tx.txid();
        let mut bytes = Vec::new();
        tx.write(&mut bytes).expect("serialize minimal v5 tx");
        (bytes, *txid.as_ref(), txid.to_string())
    }

    fn build_taddr_payment_tx_bytes(encoded_addr: &str, amount_zat: u64, height: u32) -> Vec<u8> {
        let addr = TransparentAddress::decode(&CliNetwork::Regtest, encoded_addr)
            .expect("decode regtest transparent address");
        let tx_out = TxOut::new(
            Zatoshis::from_u64(amount_zat).expect("valid zatoshis"),
            Script::from(addr.script()),
        );
        let t_bundle = TransparentBundle::from_legacy_parts(Vec::new(), vec![tx_out], Authorized);
        let tx_data = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(height)),
            0,
            BlockHeight::from_u32(0),
            Some(t_bundle),
            None,
            None,
            None,
        );
        let tx = tx_data
            .expect("build transparent payment tx")
            .freeze()
            .expect("freeze transparent payment tx");
        let mut bytes = Vec::new();
        tx.write(&mut bytes).expect("serialize taddr payment tx");
        bytes
    }

    impl MockStreamerState {
        fn block_hash_for_height(&self, height: u64) -> Vec<u8> {
            let mut hash = [0u8; 32];
            hash[0..8].copy_from_slice(&height.to_le_bytes());
            if height >= self.fork_from_height.load(Ordering::Relaxed) {
                hash[31] = 0xFF;
            }
            hash.to_vec()
        }
    }

    impl NamedService for MockStreamerState {
        const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
    }

    struct GetLightdInfoSvc(MockStreamerState);
    impl UnaryService<Empty> for GetLightdInfoSvc {
        type Response = LightdInfo;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, _req: Request<Empty>) -> Self::Future {
            let tip = self.0.tip_height.load(Ordering::Relaxed);
            Box::pin(async move {
                Ok(Response::new(LightdInfo {
                    chain_name: "regtest".to_string(),
                    sapling_activation_height: 1,
                    block_height: tip,
                    ..Default::default()
                }))
            })
        }
    }

    struct GetLatestBlockSvc(MockStreamerState);
    impl UnaryService<ChainSpec> for GetLatestBlockSvc {
        type Response = BlockId;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, _req: Request<ChainSpec>) -> Self::Future {
            let tip = self.0.tip_height.load(Ordering::Relaxed);
            Box::pin(async move {
                Ok(Response::new(BlockId {
                    height: tip,
                    hash: vec![0xAB; 32],
                }))
            })
        }
    }

    struct GetBlockSvc(MockStreamerState);
    impl UnaryService<BlockId> for GetBlockSvc {
        type Response = CompactBlock;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, req: Request<BlockId>) -> Self::Future {
            let state = self.0.clone();
            let height = req.into_inner().height;
            Box::pin(async move {
                let resp_height =
                    if height == state.wrong_get_block_height_at.load(Ordering::Relaxed) {
                        height.saturating_add(1)
                    } else {
                        height
                    };
                Ok(Response::new(CompactBlock {
                    height: resp_height,
                    hash: state.block_hash_for_height(height),
                    prev_hash: if height > 0 {
                        state.block_hash_for_height(height - 1)
                    } else {
                        vec![0u8; 32]
                    },
                    ..Default::default()
                }))
            })
        }
    }

    struct GetBlockRangeSvc(MockStreamerState);
    impl ServerStreamingService<BlockRange> for GetBlockRangeSvc {
        type Response = CompactBlock;
        type ResponseStream =
            Pin<Box<dyn tokio_stream::Stream<Item = Result<CompactBlock, Status>> + Send>>;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::ResponseStream>, Status>> + Send>>;
        fn call(&mut self, req: Request<BlockRange>) -> Self::Future {
            let state = self.0.clone();
            let range = req.into_inner();
            let start = range.start.map_or(1, |b| b.height);
            let end = range.end.map_or(start, |b| b.height);
            Box::pin(async move {
                let call_idx = state.block_range_calls.fetch_add(1, Ordering::Relaxed);
                let fail_count = state.fail_first_block_range_calls.load(Ordering::Relaxed);
                if call_idx < fail_count {
                    return Err(Status::unavailable("simulated transient network glitch"));
                }
                if start >= state.fail_block_range_at_or_above.load(Ordering::Relaxed) {
                    return Err(Status::permission_denied(
                        "simulated fatal mid-chunk interruption",
                    ));
                }
                let anomaly = state.stream_anomaly_mode.load(Ordering::Relaxed);
                let corrupt_prev = state.corrupt_prev_hash_at_height.load(Ordering::Relaxed);
                let corrupt_hash = state.corrupt_stream_hash_at_height.load(Ordering::Relaxed);
                let omit_prev = state.omit_prev_hash_at_height.load(Ordering::Relaxed);
                let make_block = |h: u64| {
                    let mut hash = state.block_hash_for_height(h);
                    if h == corrupt_hash {
                        hash[30] ^= 0x55;
                    }
                    let mut prev_hash = if h == omit_prev {
                        Vec::new()
                    } else if h > 0 {
                        state.block_hash_for_height(h - 1)
                    } else {
                        vec![0u8; 32]
                    };
                    if h == corrupt_prev && !prev_hash.is_empty() {
                        prev_hash[30] ^= 0xAA;
                    }
                    CompactBlock {
                        height: h,
                        hash,
                        prev_hash,
                        ..Default::default()
                    }
                };
                let blocks: Vec<Result<CompactBlock, Status>> = if anomaly == 1 && call_idx == 0 {
                    // Yield two valid blocks then fail mid-stream with a retryable transient error.
                    let mut partial: Vec<Result<CompactBlock, Status>> = (start
                        ..=start.saturating_add(1).min(end))
                        .map(|h| Ok(make_block(h)))
                        .collect();
                    partial.push(Err(Status::unavailable(
                        "simulated mid-stream transient disconnect",
                    )));
                    partial
                } else if anomaly == 2 {
                    // Yield an excess block beyond `end` to trigger a non-retryable protocol error.
                    (start..=end.saturating_add(1))
                        .map(|h| Ok(make_block(h)))
                        .collect()
                } else {
                    (start..=end).map(|h| Ok(make_block(h))).collect()
                };
                let stream: Self::ResponseStream = Box::pin(tokio_stream::iter(blocks));
                Ok(Response::new(stream))
            })
        }
    }

    struct GetTaddrTxsSvc(MockStreamerState);
    impl ServerStreamingService<TransparentAddressBlockFilter> for GetTaddrTxsSvc {
        type Response = RawTransaction;
        type ResponseStream =
            Pin<Box<dyn tokio_stream::Stream<Item = Result<RawTransaction, Status>> + Send>>;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::ResponseStream>, Status>> + Send>>;
        fn call(&mut self, req: Request<TransparentAddressBlockFilter>) -> Self::Future {
            let state = self.0.clone();
            let filter = req.into_inner();
            Box::pin(async move {
                state.taddr_requests_total.fetch_add(1, Ordering::Relaxed);
                let start_h = filter
                    .range
                    .as_ref()
                    .and_then(|r| r.start.as_ref())
                    .map_or(1, |b| b.height);
                if start_h <= 1 {
                    state
                        .taddr_historical_requests
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    state
                        .taddr_incremental_requests
                        .fetch_add(1, Ordering::Relaxed);
                }

                // Update MockStreamerState to honor filter.range.end on GetTaddressTransactions.
                let end_h = filter
                    .range
                    .as_ref()
                    .and_then(|r| r.end.as_ref())
                    .map_or(u64::MAX, |b| b.height);
                let taddr_anomaly = state.taddr_anomaly_mode.load(Ordering::Relaxed);
                // Every active address has a historical tx at block height 50.
                let txs = if taddr_anomaly == 1 && state.active_addresses.contains(&filter.address)
                {
                    // Malicious empty raw transaction bytes at height 1.
                    vec![Ok(RawTransaction {
                        data: Vec::new(),
                        height: 1,
                    })]
                } else if taddr_anomaly == 2 && state.active_addresses.contains(&filter.address) {
                    // Unrelated valid transaction that does NOT pay to `filter.address`.
                    vec![Ok(RawTransaction {
                        data: (*state.dummy_tx_bytes).clone(),
                        height: 50,
                    })]
                } else if state.active_addresses.contains(&filter.address)
                    && start_h <= 50
                    && end_h >= 50
                {
                    vec![Ok(RawTransaction {
                        data: build_taddr_payment_tx_bytes(&filter.address, 100_000, 50),
                        height: 50,
                    })]
                } else {
                    Vec::new()
                };
                let stream: Self::ResponseStream = Box::pin(tokio_stream::iter(txs));
                Ok(Response::new(stream))
            })
        }
    }

    struct GetTxSvc(MockStreamerState);
    impl UnaryService<TxFilter> for GetTxSvc {
        type Response = RawTransaction;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, _req: Request<TxFilter>) -> Self::Future {
            let state = self.0.clone();
            Box::pin(async move {
                state.get_tx_calls.fetch_add(1, Ordering::Relaxed);
                Ok(Response::new(RawTransaction {
                    data: (*state.mock_get_tx_bytes).clone(),
                    height: state.mock_get_tx_height.load(Ordering::Relaxed),
                }))
            })
        }
    }

    impl Service<http::Request<TonicBody>> for MockStreamerState {
        type Response = http::Response<TonicBody>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<TonicBody>) -> Self::Future {
            let state = self.clone();
            match req.uri().path() {
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(GetLightdInfoSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(GetLatestBlockSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlock" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(GetBlockSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.server_streaming(GetBlockRangeSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTransactions" => {
                    Box::pin(async move {
                        let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                        Ok(grpc.server_streaming(GetTaddrTxsSvc(state), req).await)
                    })
                }
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTransaction" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(GetTxSvc(state), req).await)
                }),
                _ => Box::pin(async move {
                    Ok(Status::unimplemented("unimplemented mock RPC").into_http())
                }),
            }
        }
    }

    #[tokio::test]
    async fn dynamic_gap_limit_benchmark_and_grpc_request_budget() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");
        assert!(uivk.has_transparent());

        // Derive 200 active transparent addresses (10 consecutive batches of gap_limit = 20).
        let active_derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 200)
            .expect("derive 200 transparent addresses");
        let active_addresses: HashSet<String> =
            active_derived.into_iter().map(|d| d.encoded).collect();
        assert_eq!(active_addresses.len(), 200);

        // Build a valid minimal v5 Zcash transaction for Transaction::read during the initial scan.
        let tx_data = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(50)),
            0,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            None,
        );
        let tx = tx_data
            .expect("build minimal v5 tx")
            .freeze()
            .expect("freeze minimal v5 tx");
        let mut dummy_tx_bytes = Vec::new();
        tx.write(&mut dummy_tx_bytes)
            .expect("serialize minimal v5 tx");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            active_addresses: Arc::new(active_addresses),
            dummy_tx_bytes: Arc::new(dummy_tx_bytes),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock gRPC port");
        let addr = listener.local_addr().expect("mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        // Pass 1: initial full scan (1..=100) discovering all 200 active addresses + 20 empty trailing gap.
        let t0 = Instant::now();
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect to local mock gRPC");
        let output1 = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("initial 200-address scan must succeed");
        let elapsed1 = t0.elapsed();

        assert_eq!(output1.transparent_addresses_scanned, 220);
        assert_eq!(output1.max_used_transparent_index, Some(199));
        // Budget: 2 (LightdInfo + LatestBlock) + 1 (GetBlock tip) + 1 (GetBlockRange) + 220 (taddrs) = 224.
        assert_eq!(output1.summary.grpc_requests, 224);
        assert_eq!(state.taddr_requests_total.load(Ordering::Relaxed), 220);

        // Pass 2: incremental scan (101..=105) reusing `max_used_transparent_index = 199`.
        // Indices 0..=199 must use incremental range (101..=105), avoiding 200 redundant historical queries!
        state.tip_height.store(105, Ordering::Relaxed);
        state.taddr_requests_total.store(0, Ordering::Relaxed);
        state.taddr_historical_requests.store(0, Ordering::Relaxed);
        state.taddr_incremental_requests.store(0, Ordering::Relaxed);

        let t1 = Instant::now();
        let (mut client2, tip2, init_rpcs2) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 101, false)
                .await
                .expect("reconnect to mock gRPC");
        let output2 = scan_zaino(
            &mut store,
            &mut client2,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            101,
            tip2,
            tip2,
            20,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init_rpcs2,
        )
        .await
        .expect("incremental 200-address scan must succeed");
        let elapsed2 = t1.elapsed();

        assert_eq!(output2.transparent_addresses_scanned, 220);
        // Budget: 2 + 1 (tip hash) + 1 (reorg checkpoint hash at 100) + 1 (GetBlockRange) + 220 = 225.
        assert_eq!(output2.summary.grpc_requests, 225);
        assert_eq!(
            state.taddr_incremental_requests.load(Ordering::Relaxed),
            200
        );
        assert_eq!(state.taddr_historical_requests.load(Ordering::Relaxed), 20);
        assert_eq!(transparent_query_start_height(101, 0, Some(199)), 101);
        assert_eq!(transparent_query_start_height(101, 199, Some(199)), 101);
        assert_eq!(transparent_query_start_height(101, 200, Some(199)), 1);

        eprintln!(
            "[benchmark] 200 active taddrs (10 batches + 1 empty gap = 220 scanned): pass1={}ms ({} gRPC reqs), pass2_incremental={}ms ({} gRPC reqs, 200 historical queries avoided)",
            elapsed1.as_millis(),
            output1.summary.grpc_requests,
            elapsed2.as_millis(),
            output2.summary.grpc_requests
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn chunked_scan_commits_checkpoints_and_retries_transient_errors() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            // Force first GetBlockRange attempt to fail transiently (Unavailable) and verify retry succeeds!
            fail_first_block_range_calls: Arc::new(AtomicU64::new(1)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock gRPC port");
        let addr = listener.local_addr().expect("mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        // Scan 1..=100 with chunk_size = 25 => 4 chunks (1..=25, 26..=50, 51..=75, 76..=100) + 1 retry = 5 GetBlockRange RPCs.
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect to mock gRPC");
        let output = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            25,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("chunked scan with transient retry must succeed");

        assert_eq!(output.start_height, 1);
        assert_eq!(output.end_height, 100);
        assert_eq!(state.block_range_calls.load(Ordering::Relaxed), 5);
        assert_eq!(store.scan_run_count().unwrap(), 4);

        // Verify all 4 chunks merge into contiguous coverage 1..=100 with zero gaps.
        let cov = store
            .scan_coverage_for_network("regtest")
            .unwrap()
            .expect("coverage");
        assert!(cov.coverage_complete);
        assert_eq!(cov.scanned_ranges, vec![(1, 100)]);
        assert!(cov.unscanned_gaps.is_empty());

        // Subsequent incremental scan from 101..=105 checks reorg checkpoint at 100 cleanly.
        state.tip_height.store(105, Ordering::Relaxed);
        let (mut client2, tip2, init_rpcs2) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 101, false)
                .await
                .expect("reconnect");
        let output2 = scan_zaino(
            &mut store,
            &mut client2,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            101,
            tip2,
            tip2,
            20,
            10,
            25,
            false,
            false,
            init_rpcs2,
        )
        .await
        .expect("post-chunked incremental scan must succeed");
        assert!(!output2.reorg_detected);
        assert_eq!(store.scan_run_count().unwrap(), 5);

        server_handle.abort();
    }

    #[tokio::test]
    async fn mid_chunk_reorg_recovery_preserves_pending_rollback_and_resumes() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(60)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock gRPC port");
        let addr = listener.local_addr().expect("mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        // 1. Initial normal chunked scan 1..=60 (chunk_size = 20): pending_rollback_height must stay None.
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");
        let initial = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            20,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("initial scan must succeed");
        assert!(!initial.reorg_detected);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );

        // 2. Simulate reorg starting at block 41 (common ancestor <= 40, walkback lands at 39)
        // AND crash during chunk 2 (49..=58). With chunk_size = 10, chunk 1 (39..=48) commits
        // and must advance pending_rollback_height to Some(49).
        state.fork_from_height.store(41, Ordering::Relaxed);
        state
            .fail_block_range_at_or_above
            .store(49, Ordering::Relaxed);

        let (mut client2, tip2, init_rpcs2) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 60, false)
                .await
                .expect("reconnect for reorg");
        let interrupted = scan_zaino(
            &mut store,
            &mut client2,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            60,
            tip2,
            tip2,
            20,
            10,
            10,
            false,
            false,
            init_rpcs2,
        )
        .await;
        assert!(
            interrupted.is_err(),
            "chunk 2 (49..=58) must fail to simulate mid-recovery crash"
        );
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(49),
            "intermediate reorg recovery chunk must advance pending_rollback_height to chunk_end + 1"
        );

        // 3. Recover network and re-run with start_height = 55 (would trigger ScanRangeGap if pending_rollback_height were cleared).
        // Scan must auto-resume from 49 and clear pending_rollback_height to None only once final chunk 60 completes.
        state
            .fail_block_range_at_or_above
            .store(u64::MAX, Ordering::Relaxed);
        let (mut client3, tip3, init_rpcs3) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 55, false)
                .await
                .expect("reconnect after recovery");
        let resumed = scan_zaino(
            &mut store,
            &mut client3,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            55,
            tip3,
            tip3,
            20,
            10,
            5,
            false,
            false,
            init_rpcs3,
        )
        .await
        .expect("interrupted reorg recovery must auto-resume without ScanRangeGap");
        assert!(resumed.reorg_detected);
        assert_eq!(resumed.reorg_rollback_height, Some(49));
        assert_eq!(resumed.start_height, 49);
        assert_eq!(resumed.end_height, 60);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None,
            "final chunk must atomically clear pending_rollback_height to None"
        );

        let cov = store
            .scan_coverage_for_network("regtest")
            .unwrap()
            .expect("coverage");
        assert!(cov.coverage_complete);
        assert_eq!(cov.scanned_ranges, vec![(1, 60)]);

        server_handle.abort();
    }

    #[tokio::test]
    async fn chunked_scan_defers_max_used_transparent_index_until_final_chunk() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        // Mark transparent child index 2 as active.
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 5)
            .expect("derive transparent batch");
        let mut active_addresses = HashSet::new();
        active_addresses.insert(derived[2].encoded.clone());

        let tx_data = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(50)),
            0,
            BlockHeight::from_u32(0),
            None,
            None,
            None,
            None,
        );
        let dummy_tx = tx_data
            .expect("build dummy v5 tx")
            .freeze()
            .expect("freeze dummy v5 tx");
        let mut dummy_tx_bytes = Vec::new();
        dummy_tx
            .write(&mut dummy_tx_bytes)
            .expect("serialize dummy v5 tx");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(60)),
            active_addresses: Arc::new(active_addresses),
            dummy_tx_bytes: Arc::new(dummy_tx_bytes),
            // Let chunk 1 (1..=20) succeed and fail chunk 2 (21..=40).
            fail_block_range_at_or_above: Arc::new(AtomicU64::new(21)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock gRPC port");
        let addr = listener.local_addr().expect("mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        // 1. Interrupted scan: chunk 1 (1..=20) commits, chunk 2 (21..=40) fails.
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");
        let res = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            20,
            false,
            false,
            init_rpcs,
        )
        .await;
        assert!(res.is_err(), "chunk 2 must fail as configured");
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .max_used_transparent_index,
            None,
            "max_used_transparent_index must not be persisted before the final chunk succeeds"
        );

        // 2. Resume scan 21..=60 and complete the final chunk: max_used_transparent_index = Some(2) is persisted.
        state
            .fail_block_range_at_or_above
            .store(u64::MAX, Ordering::Relaxed);
        let (mut client2, tip2, init_rpcs2) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 21, false)
                .await
                .expect("reconnect");
        let completed = scan_zaino(
            &mut store,
            &mut client2,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            21,
            tip2,
            tip2,
            20,
            10,
            20,
            false,
            false,
            init_rpcs2,
        )
        .await
        .expect("resumed chunked scan must succeed");
        assert_eq!(completed.max_used_transparent_index, Some(2));
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .max_used_transparent_index,
            Some(2),
            "final chunk must atomically persist max_used_transparent_index"
        );

        server_handle.abort();
    }

    fn synthetic_compact_hash(height: u64) -> Vec<u8> {
        let mut h = [0u8; 32];
        h[0..8].copy_from_slice(&height.to_le_bytes());
        h.to_vec()
    }

    fn synthetic_compact_block(height: u64, extra_payload_bytes: usize) -> CompactBlock {
        let vtx = if extra_payload_bytes > 0 {
            vec![CompactTx {
                outputs: vec![
                    zcash_client_backend::proto::compact_formats::CompactSaplingOutput {
                        ciphertext: vec![0x11; extra_payload_bytes],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }]
        } else {
            Vec::new()
        };
        CompactBlock {
            height,
            hash: synthetic_compact_hash(height),
            prev_hash: synthetic_compact_hash(height.saturating_sub(1)),
            vtx,
            ..Default::default()
        }
    }

    #[test]
    fn compact_stream_validator_accepts_exact_contiguous_chunk() {
        let mut validator = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None)
            .expect("valid range must initialize");
        let mut expected_bytes = 0usize;
        for h in 100..=102 {
            let block = synthetic_compact_block(h, 64);
            let block_bytes = estimate_compact_block_bytes(&block);
            expected_bytes += block_bytes;
            let measured = validator
                .validate_block(&block)
                .expect("contiguous block must pass");
            assert_eq!(measured, block_bytes);
        }
        let (count, total_bytes) = validator.finish().expect("complete chunk must finish");
        assert_eq!(count, 3);
        assert_eq!(total_bytes, expected_bytes);
        assert!(total_bytes > 0);
        assert_eq!(max_compact_chunk_bytes(1), MAX_COMPACT_CHUNK_BYTES_MIN);
        assert_eq!(max_compact_chunk_bytes(1000), MAX_COMPACT_CHUNK_BYTES_MAX);
        const { assert!(GRPC_MAX_COMPACT_BLOCK_DECODING_SIZE < GRPC_MAX_RAW_TX_DECODING_SIZE) };
    }

    #[test]
    fn compact_stream_validator_rejects_excess_duplicate_order_range_and_truncation() {
        // 1. Excess block (4th block on [100..=102])
        let mut v_excess = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        for h in 100..=102 {
            v_excess
                .validate_block(&synthetic_compact_block(h, 0))
                .unwrap();
        }
        assert!(matches!(
            v_excess.validate_block(&synthetic_compact_block(103, 0)),
            Err(ScanError::StreamProtocolViolation {
                chunk_start: 100,
                chunk_end: 102,
                ref detail,
            }) if detail.contains("excess block")
        ));

        // 2. Duplicate height (100, 100)
        let mut v_dup = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        v_dup
            .validate_block(&synthetic_compact_block(100, 0))
            .unwrap();
        assert!(matches!(
            v_dup.validate_block(&synthetic_compact_block(100, 0)),
            Err(ScanError::StreamProtocolViolation {
                chunk_start: 100,
                chunk_end: 102,
                ref detail,
            }) if detail.contains("unexpected block height 100 (expected 101)")
        ));

        // 3. Out-of-order / skipped height (100, 102)
        let mut v_skip = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        v_skip
            .validate_block(&synthetic_compact_block(100, 0))
            .unwrap();
        assert!(matches!(
            v_skip.validate_block(&synthetic_compact_block(102, 0)),
            Err(ScanError::StreamProtocolViolation {
                chunk_start: 100,
                chunk_end: 102,
                ref detail,
            }) if detail.contains("unexpected block height 102 (expected 101)")
        ));

        // 4. Out-of-range height (99 or 103 on [100..=102])
        let mut v_low = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        assert!(matches!(
            v_low.validate_block(&synthetic_compact_block(99, 0)),
            Err(ScanError::StreamProtocolViolation { .. })
        ));
        let mut v_high = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        assert!(matches!(
            v_high.validate_block(&synthetic_compact_block(103, 0)),
            Err(ScanError::StreamProtocolViolation { .. })
        ));

        // 5. Truncated EOF (100, 101 on [100..=102])
        let mut v_trunc = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        v_trunc
            .validate_block(&synthetic_compact_block(100, 0))
            .unwrap();
        v_trunc
            .validate_block(&synthetic_compact_block(101, 0))
            .unwrap();
        assert!(matches!(
            v_trunc.finish(),
            Err(ScanError::StreamProtocolViolation {
                chunk_start: 100,
                chunk_end: 102,
                ref detail,
            }) if detail.contains("truncated block stream: received 2 of 3")
        ));
    }

    #[test]
    fn compact_stream_validator_aborts_immediately_on_byte_budget_exceeded() {
        let block = synthetic_compact_block(100, 200);
        let single_size = estimate_compact_block_bytes(&block);
        // Allow exactly 1 block, reject the 2nd block immediately.
        let mut validator =
            CompactChunkStreamValidator::new(100, 102, single_size, None).expect("init validator");
        validator
            .validate_block(&block)
            .expect("first block fits exact budget");
        let second = synthetic_compact_block(101, 200);
        assert!(matches!(
            validator.validate_block(&second),
            Err(ScanError::StreamByteBudgetExceeded {
                chunk_start: 100,
                chunk_end: 102,
                bytes_received,
                max_bytes,
            }) if bytes_received == single_size * 2 && max_bytes == single_size
        ));
    }

    #[tokio::test]
    async fn mid_chunk_transient_error_discards_partial_state_and_protocol_violation_fails_without_retry()
     {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(5)),
            // Mode 1: emit blocks 1..=2 then transient Unavailable on attempt 1, succeed on attempt 2.
            stream_anomaly_mode: Arc::new(AtomicU64::new(1)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock gRPC port");
        let addr = listener.local_addr().expect("mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect to mock gRPC");
        let output = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            5,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("mid-stream transient failure must retry cleanly");

        assert_eq!(state.block_range_calls.load(Ordering::Relaxed), 2);
        assert_eq!(store.scan_run_count().unwrap(), 1);
        // Checkpoints must all be persisted in SQLite for heights 1..=5, while ScanOutput
        // retains only the last committed checkpoint in memory (O(1)).
        for h in 1..=5 {
            assert!(
                store.stored_block_hash_at("regtest", h).unwrap().is_some(),
                "expected persisted checkpoint in SQLite at height {h}"
            );
        }
        let checkpoint_heights: Vec<u64> =
            output.block_checkpoints.iter().map(|(h, _)| *h).collect();
        assert_eq!(checkpoint_heights, vec![5]);

        // Now verify a non-transient protocol violation (Mode 2: excess block) fails on attempt 1 with ZERO retries.
        state.block_range_calls.store(0, Ordering::Relaxed);
        state.stream_anomaly_mode.store(2, Ordering::Relaxed);
        state.tip_height.store(8, Ordering::Relaxed);
        let (mut client2, tip2, init_rpcs2) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 6, false)
                .await
                .expect("reconnect to mock gRPC");
        let err = scan_zaino(
            &mut store,
            &mut client2,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            6,
            tip2,
            tip2,
            20,
            10,
            3,
            false,
            false,
            init_rpcs2,
        )
        .await
        .expect_err("excess block stream must be rejected");
        assert!(matches!(
            err,
            ScanError::StreamProtocolViolation {
                chunk_start: 6,
                chunk_end: 8,
                ..
            }
        ));
        assert_eq!(
            state.block_range_calls.load(Ordering::Relaxed),
            1,
            "protocol violations must not be retried"
        );

        server_handle.abort();
    }

    #[test]
    fn plaintext_http_policy_enforces_loopback_private_lan_and_remote_rejection() {
        // 1. Remote plaintext http:// on mainnet & testnet is rejected by default.
        for (url, net, expected_net) in [
            ("http://example.com:9067", CliNetwork::Mainnet, "mainnet"),
            ("http://192.0.2.1:9067", CliNetwork::Mainnet, "mainnet"),
            ("http://198.51.100.1:9067", CliNetwork::Testnet, "testnet"),
        ] {
            assert_eq!(
                classify_plaintext_http_policy(url, net),
                PlaintextHttpPolicy::RejectRemote
            );
            let err = enforce_plaintext_http_policy(url, net, false)
                .expect_err("remote plaintext http:// must be rejected by default");
            assert!(matches!(
                err,
                ScanError::InsecureRemoteEndpoint { network } if network == expected_net
            ));
            let rendered = err.to_string();
            assert!(rendered.contains(expected_net));
            assert!(rendered.contains("--allow-insecure-remote"));
            assert!(rendered.contains("https://"));

            // Explicit opt-in permits connection with remote warning outcome.
            assert_eq!(
                enforce_plaintext_http_policy(url, net, true)
                    .expect("explicit opt-in must permit remote http://"),
                PlaintextHttpOutcome::WarnRemoteAllowed
            );
        }

        // 2. Regtest allows both local and remote http:// silently without opt-in.
        for url in ["http://127.0.0.1:28137", "http://example.com:28137"] {
            assert_eq!(
                enforce_plaintext_http_policy(url, CliNetwork::Regtest, false).unwrap(),
                PlaintextHttpOutcome::AllowSilently
            );
        }

        // 3. Loopback http:// on mainnet/testnet is allowed silently without opt-in.
        for url in [
            "http://localhost:9067",
            "http://LOCALHOST:9067",
            "http://sub.localhost:9067",
            "http://127.0.0.1:9067",
            "http://127.0.0.2:9067",
            "http://[::1]:9067",
        ] {
            for net in [CliNetwork::Mainnet, CliNetwork::Testnet] {
                assert_eq!(
                    enforce_plaintext_http_policy(url, net, false).unwrap(),
                    PlaintextHttpOutcome::AllowSilently,
                    "loopback {url} must be allowed silently on {}",
                    net.as_str()
                );
            }
        }

        // 4. Private / link-local LAN http:// triggers warning (not silent allow, not hard reject).
        for url in [
            "http://10.0.0.5:9067",
            "http://172.16.0.5:9067",
            "http://192.168.1.10:9067",
            "http://169.254.1.10:9067",
            "http://[fd00::1]:9067",
            "http://[fe80::1]:9067",
        ] {
            for net in [CliNetwork::Mainnet, CliNetwork::Testnet] {
                assert_eq!(
                    enforce_plaintext_http_policy(url, net, false).unwrap(),
                    PlaintextHttpOutcome::WarnPrivateLan,
                    "private LAN {url} must warn on {}",
                    net.as_str()
                );
            }
        }

        // 5. Fail-closed spoof and edge-case hosts must be rejected by default.
        for url in [
            "http://0.0.0.0:9067",
            "http://localhost.:9067",
            "http://[::ffff:127.0.0.1]:9067",
            "http://127.0.0.1.example.com:9067",
            "http://localhost@example.com:9067",
        ] {
            for net in [CliNetwork::Mainnet, CliNetwork::Testnet] {
                assert!(
                    matches!(
                        enforce_plaintext_http_policy(url, net, false),
                        Err(ScanError::InsecureRemoteEndpoint { .. })
                    ),
                    "edge-case URL {url} must be rejected fail-closed on {}",
                    net.as_str()
                );
            }
        }

        // 6. Sanitized error message must never leak userinfo credentials.
        let cred_err = enforce_plaintext_http_policy(
            "http://secretuser:secretpass@example.com:9067",
            CliNetwork::Mainnet,
            false,
        )
        .expect_err("userinfo URL must be rejected");
        let cred_msg = cred_err.to_string();
        assert!(!cred_msg.contains("secretuser"));
        assert!(!cred_msg.contains("secretpass"));
    }

    #[tokio::test]
    async fn connect_and_validate_zaino_rejects_remote_http_before_network_connect() {
        for (url, expected_net, net) in [
            ("http://192.0.2.1:9067", "mainnet", CliNetwork::Mainnet),
            ("http://198.51.100.1:9067", "testnet", CliNetwork::Testnet),
        ] {
            let err = connect_and_validate_zaino(url, net, 1, false)
                .await
                .expect_err("connect_and_validate_zaino must reject remote http:// immediately");
            assert!(matches!(
                err,
                ScanError::InsecureRemoteEndpoint { network } if network == expected_net
            ));
        }
    }

    #[test]
    fn f5_validate_lightd_info_enforces_mainnet_and_testnet_sapling_heights() {
        // Public network heights must match zcash_protocol consensus constants.
        assert!(validate_lightd_info(CliNetwork::Mainnet, "main", 419_200).is_ok());
        assert!(validate_lightd_info(CliNetwork::Mainnet, "mainnet", 419_200).is_ok());
        assert!(matches!(
            validate_lightd_info(CliNetwork::Mainnet, "main", 1),
            Err(ScanError::ChainMismatch {
                expected: "mainnet",
                ref actual,
            }) if actual.contains("sapling_activation_height=1") && actual.contains("expected 419200")
        ));

        assert!(validate_lightd_info(CliNetwork::Testnet, "test", 280_000).is_ok());
        assert!(validate_lightd_info(CliNetwork::Testnet, "testnet", 280_000).is_ok());
        // Regtest server reporting chain_name="test" with sapling=1 must be rejected as Testnet.
        assert!(matches!(
            validate_lightd_info(CliNetwork::Testnet, "test", 1),
            Err(ScanError::ChainMismatch {
                expected: "testnet",
                ref actual,
            }) if actual.contains("sapling_activation_height=1") && actual.contains("expected 280000")
        ));

        // Regtest accepts regtest or test/testnet with custom height below public Testnet.
        assert!(validate_lightd_info(CliNetwork::Regtest, "regtest", 1).is_ok());
        assert!(validate_lightd_info(CliNetwork::Regtest, "test", 1).is_ok());
        assert!(validate_lightd_info(CliNetwork::Regtest, "testnet", 1).is_ok());
    }

    #[test]
    fn f8_classify_plaintext_http_policy_fails_closed_on_unparseable_uris() {
        for bad_uri in ["not a valid uri", "://bad"] {
            for net in [CliNetwork::Mainnet, CliNetwork::Testnet] {
                assert_eq!(
                    classify_plaintext_http_policy(bad_uri, net),
                    PlaintextHttpPolicy::RejectRemote,
                    "unparseable URI '{bad_uri}' must fail closed on {}",
                    net.as_str()
                );
            }
        }
    }

    #[test]
    fn f9_compute_next_pending_rollback_height_never_lowers_below_rollback_height() {
        assert_eq!(
            compute_next_pending_rollback_height(Some(195), 100, 119, false),
            Some(195)
        );
        assert_eq!(
            compute_next_pending_rollback_height(Some(195), 195, 214, false),
            Some(215)
        );
        assert_eq!(
            compute_next_pending_rollback_height(Some(195), 195, 250, true),
            None
        );
        // Uncovered final chunk must NOT clear pending_rollback_height.
        assert_eq!(
            compute_next_pending_rollback_height(Some(195), 100, 150, true),
            Some(195)
        );
        assert_eq!(
            compute_next_pending_rollback_height(None, 100, 119, false),
            None
        );
    }

    #[tokio::test]
    async fn f10c_endpoint_rejects_embedded_userinfo_without_leaking_credentials() {
        for (url, net) in [
            (
                "https://secretuser:secretpass@example.com:443",
                CliNetwork::Mainnet,
            ),
            (
                "http://secretuser:secretpass@example.com:9067",
                CliNetwork::Mainnet,
            ),
        ] {
            let build_err = build_grpc_endpoint(url)
                .expect_err("build_grpc_endpoint must reject embedded userinfo");
            assert!(matches!(build_err, ScanError::InvalidEndpoint(_)));
            let build_msg = build_err.to_string();
            assert!(!build_msg.contains("secretuser"));
            assert!(!build_msg.contains("secretpass"));

            let conn_err = connect_and_validate_zaino(url, net, 1, false)
                .await
                .expect_err("connect_and_validate_zaino must reject embedded userinfo");
            assert!(matches!(conn_err, ScanError::InvalidEndpoint(_)));
            let conn_msg = conn_err.to_string();
            assert!(!conn_msg.contains("secretuser"));
            assert!(!conn_msg.contains("secretpass"));
        }
    }

    fn synthetic_shielded_payment(txid: String, height: u64) -> DetectedPayment {
        DetectedPayment {
            network: "regtest",
            txid,
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 100_000,
            block_height: height,
            detected: true,
            sender_identified: false,
            classification: super::PaymentClassification::Unverifiable,
            limitations: "Synthetic shielded test payment.",
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        }
    }

    #[tokio::test]
    async fn f1_get_transaction_memo_rejects_txid_substitution_without_retry() {
        let (_expected_bytes, expected_raw_txid, expected_txid_str) =
            build_minimal_v5_tx_bytes(50, 0);
        let (substituted_bytes, _sub_raw_txid, sub_txid_str) = build_minimal_v5_tx_bytes(50, 1);
        assert_ne!(expected_txid_str, sub_txid_str);

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(60)),
            mock_get_tx_bytes: Arc::new(substituted_bytes),
            mock_get_tx_height: Arc::new(AtomicU64::new(50)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock gRPC port");
        let addr = listener.local_addr().expect("mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let (mut client, _tip, _init) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect to mock gRPC");
        let grpc_counter = AtomicU64::new(0);
        let raw_tx = get_transaction_with_retry(&mut client, expected_raw_txid, &grpc_counter)
            .await
            .expect("mock GetTransaction returns substituted tx");
        assert_eq!(state.get_tx_calls.load(Ordering::Relaxed), 1);

        let mut payments = vec![synthetic_shielded_payment(expected_txid_str.clone(), 50)];
        let err = apply_full_transaction_memos(
            expected_raw_txid,
            &raw_tx,
            CliNetwork::Regtest,
            None,
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: None,
            }],
            &mut payments,
        )
        .expect_err("substituted txid must be rejected immediately");

        assert!(matches!(
            err,
            ScanError::TransactionMismatch {
                ref expected_txid,
                ref actual_txid,
            } if expected_txid == &expected_txid_str && actual_txid == &sub_txid_str
        ));
        assert_eq!(
            state.get_tx_calls.load(Ordering::Relaxed),
            1,
            "txid mismatch must not trigger retries"
        );
        assert_eq!(payments[0].memo_status, MemoStatus::NotFetched);
        assert_eq!(payments[0].memo_text, None);

        server_handle.abort();
    }

    #[tokio::test]
    async fn f1_get_transaction_memo_rejects_nonzero_height_mismatch_without_retry() {
        let (tx_bytes, raw_txid, txid_str) = build_minimal_v5_tx_bytes(50, 0);

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            mock_get_tx_bytes: Arc::new(tx_bytes),
            // Non-zero height 99 disagrees with expected height 50.
            mock_get_tx_height: Arc::new(AtomicU64::new(99)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock gRPC port");
        let addr = listener.local_addr().expect("mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let (mut client, _tip, _init) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect to mock gRPC");
        let grpc_counter = AtomicU64::new(0);
        let raw_tx = get_transaction_with_retry(&mut client, raw_txid, &grpc_counter)
            .await
            .expect("mock GetTransaction returns mismatched height");

        let mut payments = vec![synthetic_shielded_payment(txid_str.clone(), 50)];
        let err = apply_full_transaction_memos(
            raw_txid,
            &raw_tx,
            CliNetwork::Regtest,
            None,
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: None,
            }],
            &mut payments,
        )
        .expect_err("non-zero height mismatch must be rejected");

        assert!(matches!(
            err,
            ScanError::TransactionHeightMismatch {
                ref txid,
                expected_height: 50,
                actual_height: 99,
            } if txid == &txid_str
        ));
        assert_eq!(state.get_tx_calls.load(Ordering::Relaxed), 1);

        server_handle.abort();
    }

    #[test]
    fn f1_apply_full_transaction_memos_fails_closed_when_full_decrypt_returns_none() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");
        let prepared_sapling = uivk.sapling().as_ref().map(|ivk| ivk.prepare());
        let (tx_bytes, raw_txid, txid_str) = build_minimal_v5_tx_bytes(50, 0);
        let raw_tx = RawTransaction {
            data: tx_bytes,
            height: 50,
        };

        // Matching txid and height with missing/undecryptable output must fail closed instead of staying NotFetched.
        let mut payments = vec![synthetic_shielded_payment(txid_str.clone(), 50)];
        let err = apply_full_transaction_memos(
            raw_txid,
            &raw_tx,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: None,
            }],
            &mut payments,
        )
        .expect_err("failed full note decryption must return an explicit error");

        assert!(matches!(
            err,
            ScanError::MemoDecryptionFailed {
                block_height: 50,
                ref txid,
                pool: "sapling",
                output_index: 0,
            } if txid == &txid_str
        ));
        assert_eq!(payments[0].memo_status, MemoStatus::NotFetched);
    }

    #[tokio::test]
    async fn f2_transparent_stream_rejects_empty_and_ignores_unrelated_tx_without_advancing_gap() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 20)
            .expect("derive first transparent batch");
        // Mark index 0 as targeted by the malicious mock server.
        let mut active_addresses = HashSet::new();
        active_addresses.insert(derived[0].encoded.clone());
        // Prepare an unrelated valid transaction paying to a completely different address (index 19).
        let unrelated_tx_bytes = build_taddr_payment_tx_bytes(&derived[19].encoded, 50_000, 50);

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(60)),
            active_addresses: Arc::new(active_addresses),
            dummy_tx_bytes: Arc::new(unrelated_tx_bytes),
            // Mode 1: return empty malformed { height: 1, data: [] } for index 0.
            taddr_anomaly_mode: Arc::new(AtomicU64::new(1)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock gRPC port");
        let addr = listener.local_addr().expect("mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        // 1. Empty raw_tx at height 1 must fail closed without advancing max_used_transparent_index.
        let (mut client1, tip1, init1) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 10, false)
                .await
                .expect("connect");
        let err = scan_zaino(
            &mut store,
            &mut client1,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            10,
            tip1,
            tip1,
            20,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init1,
        )
        .await
        .expect_err("empty raw_tx in transparent stream must fail closed");
        assert!(matches!(
            err,
            ScanError::MalformedRawTransaction {
                block_height: 1,
                ..
            }
        ));
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .max_used_transparent_index,
            None
        );

        // 2. Unrelated valid tx (not paying to queried index 0) must NOT advance gap or max_used_transparent_index.
        state.taddr_anomaly_mode.store(2, Ordering::Relaxed);
        let (mut client2, tip2, init2) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("reconnect");
        let out = scan_zaino(
            &mut store,
            &mut client2,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip2,
            tip2,
            20,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init2,
        )
        .await
        .expect("unrelated valid tx must be ignored safely");
        assert_eq!(out.transparent_addresses_scanned, 20);
        assert_eq!(out.max_used_transparent_index, None);
        assert_eq!(out.summary.total.count, 0);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .max_used_transparent_index,
            None
        );

        server_handle.abort();
    }

    #[test]
    fn f2_transparent_stream_validator_enforces_tx_count_and_byte_limits() {
        // 1. Transaction count cap.
        let mut v_count = TransparentAddressStreamValidator::new(2, 1024);
        let small = RawTransaction {
            data: vec![0xAA; 16],
            height: 10,
        };
        v_count.validate_tx(&small).expect("tx 1 within cap");
        v_count.validate_tx(&small).expect("tx 2 within cap");
        assert!(matches!(
            v_count.validate_tx(&small),
            Err(ScanError::TaddrStreamLimitExceeded { ref detail })
                if detail.contains("more than 2 transactions")
        ));

        // 2. Cumulative byte budget cap.
        let mut v_bytes = TransparentAddressStreamValidator::new(10, 50);
        let chunk = RawTransaction {
            data: vec![0xBB; 30],
            height: 10,
        };
        v_bytes.validate_tx(&chunk).expect("first 30 bytes fit");
        assert!(matches!(
            v_bytes.validate_tx(&chunk),
            Err(ScanError::TaddrStreamLimitExceeded { ref detail })
                if detail.contains("50 byte budget")
        ));

        // 3. Sanity check production constants (also ensures F3 stream deadlines > 60s unary timeout).
        const {
            assert!(MAX_TADDR_STREAM_TXS_PER_ADDRESS >= 10_000);
            assert!(MAX_TADDR_STREAM_BYTES_PER_ADDRESS >= 64 * 1024 * 1024);
            assert!(super::MAX_TADDR_SCAN_TOTAL_TXS >= MAX_TADDR_STREAM_TXS_PER_ADDRESS);
            assert!(super::MAX_TADDR_SCAN_TOTAL_BYTES >= MAX_TADDR_STREAM_BYTES_PER_ADDRESS as u64);
            assert!(super::GRPC_TADDR_SCAN_TOTAL_TIMEOUT_SECS >= GRPC_TADDR_STREAM_TIMEOUT_SECS);
            assert!(MAX_TRANSPARENT_DERIVED_ADDRESSES >= 220);
            assert!(GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS > super::GRPC_REQUEST_TIMEOUT_SECS);
            assert!(GRPC_TADDR_STREAM_TIMEOUT_SECS > super::GRPC_REQUEST_TIMEOUT_SECS);
        }
    }

    #[test]
    fn v026_mixed_funding_classification_and_risk_assessment_axes() {
        // 1. Mixed transparent inputs + shielded spends must be unverifiable with sender_identified = false.
        let (sender_id, class, lim) = super::classify_transparent_funding(false, true, true);
        assert!(!sender_id);
        assert_eq!(class, super::PaymentClassification::Unverifiable);
        assert!(lim.contains("mixed transaction"));
        assert!(lim.contains("shielded spends"));
        assert_eq!(
            super::derive_verification_and_risk(DetectedPool::Transparent, sender_id, class),
            (
                super::VerificationStatus::ShieldedFundedTransparent,
                super::RiskAssessment::InsufficientVisibility,
            )
        );

        // 2. Pure transparent inputs remain inspected with no risk flags.
        let (t_id, t_class, _) = super::classify_transparent_funding(false, true, false);
        assert!(t_id);
        assert_eq!(t_class, super::PaymentClassification::NoRiskIndicators);
        assert_eq!(
            super::derive_verification_and_risk(DetectedPool::Transparent, t_id, t_class),
            (
                super::VerificationStatus::TransparentInputsInspected,
                super::RiskAssessment::NoFlags,
            )
        );

        // 3. Coinbase remains inspected with sender_identified = false and no risk flags.
        let (cb_id, cb_class, _) = super::classify_transparent_funding(true, false, false);
        assert!(!cb_id);
        assert_eq!(cb_class, super::PaymentClassification::NoRiskIndicators);
        assert_eq!(
            super::derive_verification_and_risk(DetectedPool::Transparent, cb_id, cb_class),
            (
                super::VerificationStatus::TransparentInputsInspected,
                super::RiskAssessment::NoFlags,
            )
        );

        // 4. Pure shielded-funded transparent output is unverifiable with insufficient visibility.
        let (sf_id, sf_class, _) = super::classify_transparent_funding(false, false, true);
        assert!(!sf_id);
        assert_eq!(sf_class, super::PaymentClassification::Unverifiable);
        assert_eq!(
            super::derive_verification_and_risk(DetectedPool::Transparent, sf_id, sf_class),
            (
                super::VerificationStatus::ShieldedFundedTransparent,
                super::RiskAssessment::InsufficientVisibility,
            )
        );

        // 5. Distinct risk_assessment outputs across all closed enum variants (no substring matching).
        assert_eq!(
            super::derive_verification_and_risk(
                DetectedPool::Transparent,
                true,
                super::PaymentClassification::PotentialRisk,
            )
            .1,
            super::RiskAssessment::PotentialFlags
        );
        assert_eq!(
            super::derive_verification_and_risk(
                DetectedPool::Transparent,
                true,
                super::PaymentClassification::HighRisk,
            )
            .1,
            super::RiskAssessment::HighRisk
        );
        assert_eq!(
            super::derive_verification_and_risk(
                DetectedPool::Ironwood,
                false,
                super::PaymentClassification::Unverifiable,
            ),
            (
                super::VerificationStatus::ShieldedUnverifiable,
                super::RiskAssessment::InsufficientVisibility,
            )
        );
        assert_eq!(
            super::PaymentClassification::from_str_label("No known risk indicators detected"),
            None
        );
        assert_eq!(
            super::PaymentClassification::from_str_label("Unknown custom label"),
            None
        );
    }

    #[test]
    fn v026_transparent_cap_clamping_and_near_cap_rescan_completion() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        // 1. derive_transparent_address_batch strictly enforces start_index + batch_size <= 10_000.
        let last_ten = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 9_990, 10)
            .expect("indices 9990..10000 must succeed");
        assert_eq!(last_ten.len(), 10);
        assert_eq!(
            derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 9_990, 11).unwrap_err(),
            crate::keys::KeyError::InvalidGapLimit {
                value: 10_001,
                max: MAX_GAP_LIMIT,
            }
        );
        assert_eq!(
            derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 10_000, 1).unwrap_err(),
            crate::keys::KeyError::InvalidGapLimit {
                value: 10_001,
                max: MAX_GAP_LIMIT,
            }
        );

        let simulate = |gap_limit: u32, prior_max: Option<u32>, active: &[u32]| {
            let min_required_end = super::compute_min_required_transparent_end(
                prior_max,
                gap_limit,
                MAX_TRANSPARENT_DERIVED_ADDRESSES,
            );
            let mut batch_start = 0u32;
            let mut batches = Vec::new();
            loop {
                let Some(size) = super::compute_transparent_batch_size(
                    batch_start,
                    gap_limit,
                    MAX_TRANSPARENT_DERIVED_ADDRESSES,
                ) else {
                    return Err(ScanError::TransparentGapLimitExceeded {
                        max_addresses: MAX_TRANSPARENT_DERIVED_ADDRESSES,
                    });
                };
                let batch_end = batch_start + size;
                assert!(
                    batch_end <= MAX_TRANSPARENT_DERIVED_ADDRESSES,
                    "derived index must never reach or exceed 10_000"
                );
                batches.push((batch_start, size));
                let batch_max_active = active
                    .iter()
                    .copied()
                    .filter(|&i| i >= batch_start && i < batch_end)
                    .max();
                let next_start = batch_start.saturating_add(size);
                if !super::should_continue_transparent_gap_scan(
                    batch_max_active,
                    gap_limit,
                    next_start,
                    min_required_end,
                    MAX_TRANSPARENT_DERIVED_ADDRESSES,
                )? {
                    return Ok(batches);
                }
                batch_start = next_start;
            }
        };

        // 2. Non-dividing gap_limit (6_000) clamps second batch to 4_000 (6_000..10_000) and exits cleanly.
        let batches = simulate(6_000, None, &[10]).expect("clamped scan must exit cleanly");
        assert_eq!(batches, vec![(0, 6_000), (6_000, 4_000)]);

        // 3. Rescan near cap with high-water mark 9_985 and empty tail completes without error.
        for gl in [20u32, 30u32] {
            let near_cap = simulate(gl, Some(9_985), &[])
                .expect("near-cap rescan with empty tail must succeed");
            let (last_start, last_size) = *near_cap.last().unwrap();
            assert_eq!(last_start + last_size, MAX_TRANSPARENT_DERIVED_ADDRESSES);
        }

        // 4. Genuine active usage in final batch reaching index 9_999 still fails with TransparentGapLimitExceeded.
        let err = simulate(5_000, None, &[10, 9_995]).expect_err(
            "active usage in final batch at cap must report TransparentGapLimitExceeded",
        );
        assert!(matches!(
            err,
            ScanError::TransparentGapLimitExceeded {
                max_addresses: 10_000
            }
        ));
    }

    #[tokio::test]
    async fn v026_aggregate_transparent_scan_budget_enforces_tx_byte_and_deadline_caps() {
        let small = RawTransaction {
            data: vec![0xAA; 16],
            height: 10,
        };

        // 1. Aggregate transaction count across multiple addresses.
        let mut agg_txs = super::TransparentScanAggregateValidator::new(3, 1024, 60);
        agg_txs.validate_tx(&small).expect("addr 0 tx 1");
        agg_txs.validate_tx(&small).expect("addr 1 tx 2");
        agg_txs.validate_tx(&small).expect("addr 2 tx 3");
        assert!(matches!(
            agg_txs.validate_tx(&small),
            Err(ScanError::TaddrStreamLimitExceeded { ref detail })
                if detail.contains("more than 3 transactions")
        ));

        // 2. Aggregate byte budget across multiple addresses.
        let mut agg_bytes = super::TransparentScanAggregateValidator::new(10, 40, 60);
        agg_bytes.validate_tx(&small).expect("addr 0 bytes 16");
        agg_bytes.validate_tx(&small).expect("addr 1 bytes 32");
        assert!(matches!(
            agg_bytes.validate_tx(&small),
            Err(ScanError::TaddrStreamLimitExceeded { ref detail })
                if detail.contains("40 byte budget")
        ));

        // 3. Aggregate wall-clock deadline expiration.
        let expired = tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap_or_else(tokio::time::Instant::now);
        let mut agg_deadline =
            super::TransparentScanAggregateValidator::with_deadline(10, 1024, expired, 1_800);
        assert!(matches!(
            agg_deadline.remaining_time(),
            Err(ScanError::TaddrStreamLimitExceeded { ref detail })
                if detail.contains("total deadline of 1800s")
        ));
        assert!(matches!(
            agg_deadline.validate_tx(&small),
            Err(ScanError::TaddrStreamLimitExceeded { ref detail })
                if detail.contains("total deadline of 1800s")
        ));
    }

    #[test]
    fn f4_process_compact_block_fails_closed_on_malformed_txid_length() {
        let prior_seen = HashSet::new();
        for bad_txid in [vec![], vec![0xAB; 31]] {
            let block = CompactBlock {
                height: 100,
                hash: vec![0x42; 32],
                vtx: vec![CompactTx {
                    txid: bad_txid,
                    ..Default::default()
                }],
                ..Default::default()
            };
            let mut outcome = CompactChunkOutcome::default();
            let err = process_compact_block(
                &block,
                CliNetwork::Regtest,
                100,
                100,
                100,
                None,
                None,
                false,
                &prior_seen,
                &mut outcome,
            )
            .expect_err("CompactTx with non-32-byte txid must fail closed");
            assert!(matches!(
                err,
                ScanError::MalformedCompactData {
                    block_height: 100,
                    pool: "compact_tx",
                }
            ));
        }
    }

    #[test]
    fn f13_sanitize_memo_text_strips_invisible_format_and_bidi_chars() {
        let raw = "\u{FEFF}Hello\u{200B} \u{202E}world\u{200E}\u{2060}\u{061C}\u{00AD}!\tline2";
        assert_eq!(sanitize_memo_text(raw), "Hello world! line2");
        assert!(is_invisible_format_or_bidi('\u{FEFF}'));
        assert!(is_invisible_format_or_bidi('\u{200B}'));
        assert!(is_invisible_format_or_bidi('\u{202E}'));
        assert!(is_invisible_format_or_bidi('\u{2066}'));
        assert!(!is_invisible_format_or_bidi('A'));
    }

    #[test]
    fn f19_validate_gap_limit_enforces_upper_and_lower_bounds() {
        assert!(validate_gap_limit(DEFAULT_TRANSPARENT_GAP_LIMIT).is_ok());
        assert!(validate_gap_limit(MAX_GAP_LIMIT).is_ok());
        assert!(matches!(
            validate_gap_limit(DEFAULT_TRANSPARENT_GAP_LIMIT - 1),
            Err(ScanError::InvalidGapLimit(19))
        ));
        let over = MAX_GAP_LIMIT + 1;
        assert!(matches!(
            validate_gap_limit(over),
            Err(ScanError::InvalidGapLimit(v)) if v == over
        ));
    }

    const LIVE_MAINNET_DEFAULT_ENDPOINT: &str = "https://zec.rocks:443";
    const LIVE_TESTNET_DEFAULT_ENDPOINT: &str = "https://testnet.zec.rocks:443";
    const LIVE_MAINNET_MIN_TIP_HEIGHT: u64 = 2_500_000;
    const LIVE_TESTNET_MIN_TIP_HEIGHT: u64 = super::TESTNET_SAPLING_ACTIVATION_HEIGHT;
    const LIVE_CONNECT_TIMEOUT_SECS: u64 = 30;
    const LIVE_RPC_TIMEOUT_SECS: u64 = 60;
    const LIVE_STREAM_MSG_TIMEOUT_SECS: u64 = 30;
    const LIVE_BLOCK_RANGE_LEN: u64 = 10;
    const LIVE_MAX_ATTEMPTS: usize = 3;
    const LIVE_RETRY_BACKOFF_BASE_SECS: u64 = 2;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LiveFailureClass {
        NetworkUnreachable,
        ProtocolIncompatible,
    }

    impl LiveFailureClass {
        fn prefix(self) -> &'static str {
            match self {
                Self::NetworkUnreachable => "LIVE_NETWORK_UNREACHABLE",
                Self::ProtocolIncompatible => "LIVE_PROTOCOL_INCOMPATIBLE",
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct LiveCheckError {
        class: LiveFailureClass,
        detail: String,
    }

    impl LiveCheckError {
        fn network_unreachable(detail: impl Into<String>) -> Self {
            Self {
                class: LiveFailureClass::NetworkUnreachable,
                detail: sanitize_live_detail(&detail.into()),
            }
        }

        fn protocol_incompatible(detail: impl Into<String>) -> Self {
            Self {
                class: LiveFailureClass::ProtocolIncompatible,
                detail: sanitize_live_detail(&detail.into()),
            }
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct LiveNetworkSpec {
        network: CliNetwork,
        env_var: &'static str,
        default_endpoint: &'static str,
        expected_chain_name: &'static str,
        min_tip_height: u64,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct LiveCheckReport {
        endpoint: String,
        chain_name: String,
        tip_height: u64,
        sapling_activation_height: u64,
        range_start: u64,
        range_end: u64,
        blocks_checked: u64,
    }

    fn sanitize_live_detail(raw: &str) -> String {
        let mut out = String::new();
        let mut last_was_space = true;
        for ch in raw.chars() {
            if ch.is_ascii_whitespace() {
                if !last_was_space && !out.is_empty() {
                    out.push(' ');
                    last_was_space = true;
                }
            } else if ch.is_ascii_graphic() {
                out.push(ch);
                last_was_space = false;
            }
            if out.len() >= 240 {
                break;
            }
        }
        let trimmed = out.trim_end();
        if trimmed.is_empty() {
            "no-detail".to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn classify_live_grpc_status(rpc_name: &str, status: &Status) -> LiveCheckError {
        let detail = format!(
            "{rpc_name} failed with gRPC {:?}: {}",
            status.code(),
            sanitize_live_detail(status.message())
        );
        match status.code() {
            tonic::Code::Unavailable
            | tonic::Code::DeadlineExceeded
            | tonic::Code::ResourceExhausted
            | tonic::Code::Aborted
            | tonic::Code::Cancelled
            | tonic::Code::Unknown => LiveCheckError::network_unreachable(detail),
            _ => LiveCheckError::protocol_incompatible(detail),
        }
    }

    fn validate_live_endpoint(
        raw_endpoint: &str,
    ) -> Result<tonic::transport::Endpoint, LiveCheckError> {
        let (grpc_ep, uses_tls) = build_grpc_endpoint(raw_endpoint).map_err(|err| {
            LiveCheckError::protocol_incompatible(format!("invalid endpoint: {err}"))
        })?;
        if !uses_tls {
            return Err(LiveCheckError::protocol_incompatible(
                "live integration endpoints must use https:// TLS",
            ));
        }
        Ok(grpc_ep.connect_timeout(std::time::Duration::from_secs(LIVE_CONNECT_TIMEOUT_SECS)))
    }

    fn validate_live_lightd_info(
        spec: &LiveNetworkSpec,
        chain_name: &str,
        sapling_activation_height: u64,
        block_height: u64,
    ) -> Result<(), LiveCheckError> {
        validate_lightd_info(spec.network, chain_name, sapling_activation_height).map_err(
            |err| {
                LiveCheckError::protocol_incompatible(format!(
                    "GetLightdInfo validation failed: {err}"
                ))
            },
        )?;
        if chain_name.trim() != spec.expected_chain_name {
            return Err(LiveCheckError::protocol_incompatible(format!(
                "unexpected chain_name '{}', expected '{}'",
                super::sanitize_chain_name(chain_name),
                spec.expected_chain_name
            )));
        }
        if block_height <= spec.min_tip_height {
            return Err(LiveCheckError::protocol_incompatible(format!(
                "unexpected tip height {block_height}, expected > {}",
                spec.min_tip_height
            )));
        }
        Ok(())
    }

    fn compute_bounded_live_block_range(
        tip_height: u64,
        max_blocks: u64,
    ) -> Result<(u64, u64), LiveCheckError> {
        if tip_height == 0 || max_blocks == 0 {
            return Err(LiveCheckError::protocol_incompatible(format!(
                "invalid block range inputs tip_height={tip_height} max_blocks={max_blocks}"
            )));
        }
        let span = max_blocks
            .checked_sub(1)
            .ok_or_else(|| LiveCheckError::protocol_incompatible("block range span underflow"))?;
        let start = if tip_height > span {
            tip_height.checked_sub(span).ok_or_else(|| {
                LiveCheckError::protocol_incompatible("block range start underflow")
            })?
        } else {
            1
        };
        let count = tip_height
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| LiveCheckError::protocol_incompatible("block range count overflow"))?;
        if count == 0 || count > max_blocks {
            return Err(LiveCheckError::protocol_incompatible(format!(
                "computed block range count {count} out of bounds 1..={max_blocks}"
            )));
        }
        Ok((start, tip_height))
    }

    fn validate_live_compact_block(
        validator: &mut CompactChunkStreamValidator,
        block: &CompactBlock,
    ) -> Result<(), LiveCheckError> {
        if block.hash.len() != 32 {
            return Err(LiveCheckError::protocol_incompatible(format!(
                "compact block at height {} has hash length {}, expected 32",
                block.height,
                block.hash.len()
            )));
        }
        validator.validate_block(block).map_err(|err| {
            LiveCheckError::protocol_incompatible(format!("compact block continuity failed: {err}"))
        })?;
        Ok(())
    }

    async fn run_live_with_bounded_retry<T, F, Fut>(
        max_attempts: usize,
        backoff_base: std::time::Duration,
        mut op: F,
    ) -> Result<(T, usize), (LiveCheckError, usize)>
    where
        F: FnMut(usize) -> Fut,
        Fut: std::future::Future<Output = Result<T, LiveCheckError>>,
    {
        let attempts = max_attempts.max(1);
        for attempt in 1..=attempts {
            match op(attempt).await {
                Ok(val) => return Ok((val, attempt)),
                Err(err)
                    if err.class == LiveFailureClass::NetworkUnreachable && attempt < attempts =>
                {
                    if !backoff_base.is_zero() {
                        let shift = u32::try_from(attempt.saturating_sub(1)).unwrap_or(0);
                        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
                        let delay = backoff_base.saturating_mul(mult);
                        tokio::time::sleep(delay).await;
                    }
                }
                Err(err) => return Err((err, attempt)),
            }
        }
        unreachable!("retry loop always returns on final attempt")
    }

    async fn run_live_check_once(
        spec: &LiveNetworkSpec,
        raw_endpoint: &str,
    ) -> Result<LiveCheckReport, LiveCheckError> {
        let grpc_ep = validate_live_endpoint(raw_endpoint)?;
        let connect_timeout = std::time::Duration::from_secs(LIVE_CONNECT_TIMEOUT_SECS);
        let rpc_timeout = std::time::Duration::from_secs(LIVE_RPC_TIMEOUT_SECS);
        let msg_timeout = std::time::Duration::from_secs(LIVE_STREAM_MSG_TIMEOUT_SECS);

        let channel = tokio::time::timeout(connect_timeout, grpc_ep.connect())
            .await
            .map_err(|_| {
                LiveCheckError::network_unreachable(format!(
                    "connect timed out after {LIVE_CONNECT_TIMEOUT_SECS}s"
                ))
            })?
            .map_err(|err| {
                LiveCheckError::network_unreachable(format!(
                    "TLS/transport connect failed: {}",
                    super::redact_endpoint_in_error_text(&err.to_string(), raw_endpoint)
                ))
            })?;

        let mut meta_client = zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient::new(channel.clone())
            .max_decoding_message_size(GRPC_MAX_RAW_TX_DECODING_SIZE);
        let mut compact_client = zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient::new(channel)
            .max_decoding_message_size(GRPC_MAX_COMPACT_BLOCK_DECODING_SIZE);

        let mut info_req = Request::new(Empty {});
        info_req.set_timeout(rpc_timeout);
        let info = tokio::time::timeout(rpc_timeout, meta_client.get_lightd_info(info_req))
            .await
            .map_err(|_| {
                LiveCheckError::network_unreachable(format!(
                    "GetLightdInfo timed out after {LIVE_RPC_TIMEOUT_SECS}s"
                ))
            })?
            .map_err(|status| classify_live_grpc_status("GetLightdInfo", &status))?
            .into_inner();

        validate_live_lightd_info(
            spec,
            &info.chain_name,
            info.sapling_activation_height,
            info.block_height,
        )?;

        let (range_start, range_end) =
            compute_bounded_live_block_range(info.block_height, LIVE_BLOCK_RANGE_LEN)?;
        let expected_count = range_end
            .checked_sub(range_start)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| {
                LiveCheckError::protocol_incompatible("expected block count overflow")
            })?;

        let mut range_req = Request::new(BlockRange {
            start: Some(BlockId {
                height: range_start,
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: range_end,
                hash: Vec::new(),
            }),
            pool_types: Vec::new(),
        });
        range_req.set_timeout(rpc_timeout);
        let mut stream =
            tokio::time::timeout(rpc_timeout, compact_client.get_block_range(range_req))
                .await
                .map_err(|_| {
                    LiveCheckError::network_unreachable(format!(
                        "GetBlockRange open timed out after {LIVE_RPC_TIMEOUT_SECS}s"
                    ))
                })?
                .map_err(|status| classify_live_grpc_status("GetBlockRange", &status))?
                .into_inner();

        let mut validator = CompactChunkStreamValidator::new(
            range_start,
            range_end,
            max_compact_chunk_bytes(expected_count),
            None,
        )
        .map_err(|err| {
            LiveCheckError::protocol_incompatible(format!("validator init failed: {err}"))
        })?;

        tokio::time::timeout(rpc_timeout, async {
            loop {
                let next_msg = tokio::time::timeout(msg_timeout, stream.message())
                    .await
                    .map_err(|_| {
                        LiveCheckError::network_unreachable(format!(
                            "GetBlockRange message timed out after {LIVE_STREAM_MSG_TIMEOUT_SECS}s"
                        ))
                    })?
                    .map_err(|status| classify_live_grpc_status("GetBlockRange stream", &status))?;
                match next_msg {
                    Some(block) => validate_live_compact_block(&mut validator, &block)?,
                    None => break,
                }
            }
            Ok::<(), LiveCheckError>(())
        })
        .await
        .map_err(|_| {
            LiveCheckError::network_unreachable(format!(
                "GetBlockRange stream timed out after {LIVE_RPC_TIMEOUT_SECS}s"
            ))
        })??;

        let (blocks_checked, _bytes) = validator.finish().map_err(|err| {
            LiveCheckError::protocol_incompatible(format!("GetBlockRange incomplete: {err}"))
        })?;
        if blocks_checked != expected_count {
            return Err(LiveCheckError::protocol_incompatible(format!(
                "received {blocks_checked} blocks, expected {expected_count}"
            )));
        }

        let redacted_endpoint =
            super::redact_endpoint_for_display(raw_endpoint).map_err(|err| {
                LiveCheckError::protocol_incompatible(format!("invalid endpoint: {err}"))
            })?;
        Ok(LiveCheckReport {
            endpoint: redacted_endpoint,
            chain_name: super::sanitize_chain_name(&info.chain_name),
            tip_height: info.block_height,
            sapling_activation_height: info.sapling_activation_height,
            range_start,
            range_end,
            blocks_checked,
        })
    }

    async fn execute_live_network_check(spec: LiveNetworkSpec) {
        let raw_endpoint =
            std::env::var(spec.env_var).unwrap_or_else(|_| spec.default_endpoint.to_string());
        match run_live_with_bounded_retry(
            LIVE_MAX_ATTEMPTS,
            std::time::Duration::from_secs(LIVE_RETRY_BACKOFF_BASE_SECS),
            |_| run_live_check_once(&spec, &raw_endpoint),
        )
        .await
        {
            Ok((report, attempts)) => {
                println!(
                    "LIVE_CHECK_PASS network={} endpoint={} chain_name={} tip_height={} sapling_activation_height={} blocks_checked={} range={}..={} attempts={}",
                    spec.network.as_str(),
                    report.endpoint,
                    report.chain_name,
                    report.tip_height,
                    report.sapling_activation_height,
                    report.blocks_checked,
                    report.range_start,
                    report.range_end,
                    attempts
                );
            }
            Err((err, attempts)) => {
                println!(
                    "LIVE_CHECK_FAIL network={} class={} attempts={} detail={}",
                    spec.network.as_str(),
                    err.class.prefix(),
                    attempts,
                    err.detail
                );
                panic!(
                    "{}: network={} attempts={} detail={}",
                    err.class.prefix(),
                    spec.network.as_str(),
                    attempts,
                    err.detail
                );
            }
        }
    }

    fn live_mainnet_spec() -> LiveNetworkSpec {
        LiveNetworkSpec {
            network: CliNetwork::Mainnet,
            env_var: "ZECAUDIT_MAINNET_ENDPOINT",
            default_endpoint: LIVE_MAINNET_DEFAULT_ENDPOINT,
            expected_chain_name: "main",
            min_tip_height: LIVE_MAINNET_MIN_TIP_HEIGHT,
        }
    }

    fn live_testnet_spec() -> LiveNetworkSpec {
        LiveNetworkSpec {
            network: CliNetwork::Testnet,
            env_var: "ZECAUDIT_TESTNET_ENDPOINT",
            default_endpoint: LIVE_TESTNET_DEFAULT_ENDPOINT,
            expected_chain_name: "test",
            min_tip_height: LIVE_TESTNET_MIN_TIP_HEIGHT,
        }
    }

    #[tokio::test]
    #[ignore = "Requires live network access to public Zcash Mainnet TLS endpoint (ZECAUDIT_MAINNET_ENDPOINT)"]
    async fn issue18_live_network_mainnet() {
        execute_live_network_check(live_mainnet_spec()).await;
    }

    #[tokio::test]
    #[ignore = "Requires live network access to public Zcash Testnet TLS endpoint (ZECAUDIT_TESTNET_ENDPOINT)"]
    async fn issue18_live_network_testnet() {
        execute_live_network_check(live_testnet_spec()).await;
    }

    #[test]
    fn issue18_live_error_classification_and_endpoint_validation() {
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::DeadlineExceeded,
            tonic::Code::ResourceExhausted,
            tonic::Code::Aborted,
            tonic::Code::Cancelled,
            tonic::Code::Unknown,
        ] {
            let err = classify_live_grpc_status("GetLightdInfo", &Status::new(code, "transient"));
            assert_eq!(err.class, LiveFailureClass::NetworkUnreachable);
            assert_eq!(err.class.prefix(), "LIVE_NETWORK_UNREACHABLE");
        }

        for code in [
            tonic::Code::Unimplemented,
            tonic::Code::InvalidArgument,
            tonic::Code::FailedPrecondition,
            tonic::Code::OutOfRange,
            tonic::Code::DataLoss,
            tonic::Code::Internal,
            tonic::Code::NotFound,
            tonic::Code::PermissionDenied,
            tonic::Code::Unauthenticated,
        ] {
            let err = classify_live_grpc_status("GetBlockRange", &Status::new(code, "protocol"));
            assert_eq!(err.class, LiveFailureClass::ProtocolIncompatible);
            assert_eq!(err.class.prefix(), "LIVE_PROTOCOL_INCOMPATIBLE");
        }

        for bad in [
            "https://alice:s3cr3t@zec.rocks:443",
            "https://zec.rocks:443?api_key=s3cr3t",
            "https://zec.rocks:443#s3cr3tfrag",
            "http://zec.rocks:443",
        ] {
            let err = validate_live_endpoint(bad).expect_err("must reject invalid live endpoint");
            assert_eq!(err.class, LiveFailureClass::ProtocolIncompatible);
            for secret in ["alice", "s3cr3t", "api_key", "s3cr3tfrag"] {
                assert!(
                    !err.detail.contains(secret),
                    "error leaked '{secret}': {}",
                    err.detail
                );
            }
        }
        assert!(validate_live_endpoint(LIVE_MAINNET_DEFAULT_ENDPOINT).is_ok());
        assert!(validate_live_endpoint(LIVE_TESTNET_DEFAULT_ENDPOINT).is_ok());

        let mainnet = live_mainnet_spec();
        let testnet = live_testnet_spec();
        assert!(validate_live_lightd_info(&mainnet, "main", 419_200, 3_000_000).is_ok());
        assert!(validate_live_lightd_info(&testnet, "test", 280_000, 3_500_000).is_ok());

        assert_eq!(
            validate_live_lightd_info(&mainnet, "test", 419_200, 3_000_000)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );
        assert_eq!(
            validate_live_lightd_info(&mainnet, "main", 419_201, 3_000_000)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );
        assert_eq!(
            validate_live_lightd_info(&mainnet, "main", 419_200, 2_500_000)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );
        assert_eq!(
            validate_live_lightd_info(&testnet, "main", 280_000, 3_500_000)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );
        assert_eq!(
            validate_live_lightd_info(&testnet, "test", 1, 3_500_000)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );
        assert_eq!(
            validate_live_lightd_info(&testnet, "test", 280_000, 280_000)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );
    }

    #[tokio::test]
    async fn issue18_live_retry_policy_retries_only_unreachable() {
        let calls = Arc::new(AtomicU64::new(0));
        let calls_ref = calls.clone();
        let err = run_live_with_bounded_retry(3, std::time::Duration::ZERO, move |_| {
            let c = calls_ref.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(LiveCheckError::protocol_incompatible("bad chain"))
            }
        })
        .await
        .expect_err("protocol incompatibility must fail immediately");
        assert_eq!(err.0.class, LiveFailureClass::ProtocolIncompatible);
        assert_eq!(err.1, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let calls = Arc::new(AtomicU64::new(0));
        let calls_ref = calls.clone();
        let ok = run_live_with_bounded_retry(3, std::time::Duration::ZERO, move |attempt| {
            let c = calls_ref.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                if attempt < 3 {
                    Err(LiveCheckError::network_unreachable("flapped"))
                } else {
                    Ok("ok")
                }
            }
        })
        .await
        .expect("transient outage must succeed within retry budget");
        assert_eq!(ok, ("ok", 3));
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        let calls = Arc::new(AtomicU64::new(0));
        let calls_ref = calls.clone();
        let err = run_live_with_bounded_retry(3, std::time::Duration::ZERO, move |_| {
            let c = calls_ref.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(LiveCheckError::network_unreachable("still down"))
            }
        })
        .await
        .expect_err("exhausted retries must fail");
        assert_eq!(err.0.class, LiveFailureClass::NetworkUnreachable);
        assert_eq!(err.1, 3);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn issue18_live_block_range_bounds_and_continuity() {
        assert_eq!(
            compute_bounded_live_block_range(3_000_000, 10).unwrap(),
            (2_999_991, 3_000_000)
        );
        assert_eq!(compute_bounded_live_block_range(10, 10).unwrap(), (1, 10));
        assert_eq!(compute_bounded_live_block_range(5, 10).unwrap(), (1, 5));
        assert_eq!(
            compute_bounded_live_block_range(0, 10).unwrap_err().class,
            LiveFailureClass::ProtocolIncompatible
        );
        assert_eq!(
            compute_bounded_live_block_range(100, 0).unwrap_err().class,
            LiveFailureClass::ProtocolIncompatible
        );

        let make_chain = |start: u64, count: u64| -> Vec<CompactBlock> {
            let mut blocks = Vec::new();
            let mut prev = vec![0xaa; 32];
            for offset in 0..count {
                let height = start.checked_add(offset).unwrap();
                let hash = vec![u8::try_from(height % 251).unwrap(); 32];
                blocks.push(CompactBlock {
                    height,
                    hash: hash.clone(),
                    prev_hash: prev,
                    ..Default::default()
                });
                prev = hash;
            }
            blocks
        };

        let start = 100u64;
        let end = 109u64;
        let chain = make_chain(start, 10);
        let mut validator =
            CompactChunkStreamValidator::new(start, end, max_compact_chunk_bytes(10), None)
                .expect("init validator");
        for block in &chain {
            validate_live_compact_block(&mut validator, block).expect("valid block");
        }
        assert_eq!(validator.finish().unwrap().0, 10);

        // Non-32-byte hash and empty hash must fail as ProtocolIncompatible.
        let mut v_short_hash =
            CompactChunkStreamValidator::new(start, end, max_compact_chunk_bytes(10), None)
                .unwrap();
        let mut short_hash = chain[0].clone();
        short_hash.hash.pop();
        assert_eq!(
            validate_live_compact_block(&mut v_short_hash, &short_hash)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );
        let mut empty_hash = chain[0].clone();
        empty_hash.hash.clear();
        assert_eq!(
            validate_live_compact_block(&mut v_short_hash, &empty_hash)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );

        // Broken prev_hash between block 4 and block 5.
        let mut v_broken_prev =
            CompactChunkStreamValidator::new(start, end, max_compact_chunk_bytes(10), None)
                .unwrap();
        for block in &chain[..4] {
            validate_live_compact_block(&mut v_broken_prev, block).unwrap();
        }
        let mut bad_prev = chain[4].clone();
        bad_prev.prev_hash[0] ^= 0xff;
        assert_eq!(
            validate_live_compact_block(&mut v_broken_prev, &bad_prev)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );

        // Missing prev_hash.
        let mut v_missing_prev =
            CompactChunkStreamValidator::new(start, end, max_compact_chunk_bytes(10), None)
                .unwrap();
        let mut missing_prev = chain[0].clone();
        missing_prev.prev_hash.clear();
        assert_eq!(
            validate_live_compact_block(&mut v_missing_prev, &missing_prev)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );

        // Out-of-order / skipped height.
        let mut v_skip =
            CompactChunkStreamValidator::new(start, end, max_compact_chunk_bytes(10), None)
                .unwrap();
        validate_live_compact_block(&mut v_skip, &chain[0]).unwrap();
        assert_eq!(
            validate_live_compact_block(&mut v_skip, &chain[2])
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );

        // Truncated range (9 of 10 blocks).
        let mut v_trunc =
            CompactChunkStreamValidator::new(start, end, max_compact_chunk_bytes(10), None)
                .unwrap();
        for block in &chain[..9] {
            validate_live_compact_block(&mut v_trunc, block).unwrap();
        }
        assert!(v_trunc.finish().is_err());

        // Excess block (11th block).
        let mut v_excess =
            CompactChunkStreamValidator::new(start, end, max_compact_chunk_bytes(10), None)
                .unwrap();
        for block in &chain {
            validate_live_compact_block(&mut v_excess, block).unwrap();
        }
        let extra = CompactBlock {
            height: 110,
            hash: vec![0xbb; 32],
            prev_hash: chain[9].hash.clone(),
            ..Default::default()
        };
        assert_eq!(
            validate_live_compact_block(&mut v_excess, &extra)
                .unwrap_err()
                .class,
            LiveFailureClass::ProtocolIncompatible
        );
    }

    #[test]
    fn issue18_live_integration_workflow() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let wf_path = root.join(".github/workflows/live-integration.yml");
        let ci_path = root.join(".github/workflows/ci.yml");
        let wf_bytes = std::fs::read(&wf_path).expect("read live-integration.yml");
        assert!(
            wf_bytes.iter().all(|&b| b < 128),
            "live-integration.yml must be pure ASCII"
        );
        let wf = String::from_utf8(wf_bytes).expect("utf8 live-integration.yml");
        let ci = std::fs::read_to_string(&ci_path).expect("read ci.yml");

        let strip_comments = |src: &str| -> String {
            src.lines()
                .map(|line| {
                    let trimmed = line.trim_start();
                    if trimmed.starts_with('#') {
                        ""
                    } else {
                        line.split(" #").next().unwrap_or(line)
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let wf_no_comments = strip_comments(&wf);

        assert!(wf_no_comments.contains("schedule:"));
        assert!(wf_no_comments.contains("cron:"));
        assert!(wf_no_comments.contains("workflow_dispatch:"));
        assert!(
            !wf_no_comments
                .lines()
                .any(|l| matches!(l.trim(), "push:" | "pull_request:")),
            "live-integration.yml must not trigger on push or pull_request"
        );
        assert!(wf_no_comments.contains("contents: read"));
        assert!(
            !wf_no_comments.contains(": write"),
            "live-integration.yml must not request write permissions"
        );
        assert!(wf_no_comments.contains("cancel-in-progress: false"));
        assert!(wf_no_comments.contains("timeout-minutes: 15"));
        assert!(wf_no_comments.contains("persist-credentials: false"));
        assert!(wf_no_comments.contains("issue18_live_network_"));
        assert!(wf_no_comments.contains("--ignored"));
        assert!(wf_no_comments.contains("--test-threads=1"));
        assert!(wf_no_comments.contains("GITHUB_STEP_SUMMARY"));
        assert!(wf_no_comments.contains("LIVE_NETWORK_UNREACHABLE"));
        assert!(wf_no_comments.contains("LIVE_PROTOCOL_INCOMPATIBLE"));

        for prefix in [
            "actions/checkout@",
            "dtolnay/rust-toolchain@",
            "Swatinem/rust-cache@",
        ] {
            let ci_pin = ci
                .lines()
                .find_map(|l| {
                    l.trim()
                        .strip_prefix("uses: ")
                        .filter(|u| u.starts_with(prefix))
                })
                .unwrap_or_else(|| panic!("ci.yml missing pinned action {prefix}"));
            assert!(
                wf.contains(ci_pin),
                "live-integration.yml must reuse exact pinned action '{ci_pin}' from ci.yml"
            );
        }
    }

    #[tokio::test]
    async fn issue3_missing_common_ancestor_fails_closed() {
        // Case 1: Only end_height checkpoint exists (no checkpoint below rollback height).
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let hash_110 = "aa".repeat(32);
        let fork_110 = "bb".repeat(32);
        let p_105 = DetectedPayment {
            network: "regtest",
            txid: "11".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: 105,
            detected: true,
            sender_identified: false,
            classification: super::PaymentClassification::Unverifiable,
            limitations: "Sapling shielded test payment.",
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &hash_110,
                20,
                &[p_105],
                &[],
                None,
            )
            .expect("seed run without ancestor checkpoint");

        let err = resolve_reorg_and_recovery(&mut store, "regtest", 110, 110, 10, {
            let f = fork_110.clone();
            move |_| {
                let h = f.clone();
                async move { Ok(Some(h)) }
            }
        })
        .await
        .expect_err("missing ancestor checkpoint must fail closed");
        assert!(matches!(
            err,
            ScanError::NoCommonAncestor {
                search_start_height: 100,
                ..
            }
        ));
        assert_eq!(store.donation_count().unwrap(), 1);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );

        // Case 2: Checkpoints exist down to height 1, but ALL diverge.
        let mut store2 = AuditStore::open_in_memory().expect("open second in-memory db");
        let cps: Vec<(u64, String)> = (1u64..=20).map(|h| (h, format!("{h:064x}"))).collect();
        store2
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &cps.last().unwrap().1,
                20,
                &[],
                &cps,
                None,
            )
            .expect("seed chain with checkpoints 1..=20");

        let err2 = resolve_reorg_and_recovery(&mut store2, "regtest", 20, 20, 5, |h| async move {
            Ok(Some(format!("{:064x}", h + 10_000)))
        })
        .await
        .expect_err("all-diverging checkpoints down to height 1 must fail closed");
        assert!(matches!(err2, ScanError::NoCommonAncestor { .. }));
        assert_eq!(store2.scan_run_count().unwrap(), 1);
        assert_eq!(
            store2
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );
    }

    #[test]
    fn issue3_broken_prev_hash_within_chunk_fails_closed() {
        // 1. Mismatched prev_hash between consecutive blocks in a chunk.
        let mut v_mismatch = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        v_mismatch
            .validate_block(&synthetic_compact_block(100, 0))
            .expect("block 100 valid");
        let mut bad_101 = synthetic_compact_block(101, 0);
        bad_101.prev_hash = synthetic_compact_hash(999);
        assert!(matches!(
            v_mismatch.validate_block(&bad_101),
            Err(ScanError::StreamProtocolViolation {
                chunk_start: 100,
                chunk_end: 102,
                ref detail,
            }) if detail.contains("broken prev_hash chain at height 101")
        ));

        // 2. Missing prev_hash when prior block hash is known.
        let mut v_missing = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        v_missing
            .validate_block(&synthetic_compact_block(100, 0))
            .expect("block 100 valid");
        let mut missing_101 = synthetic_compact_block(101, 0);
        missing_101.prev_hash.clear();
        assert!(matches!(
            v_missing.validate_block(&missing_101),
            Err(ScanError::StreamProtocolViolation {
                chunk_start: 100,
                chunk_end: 102,
                ref detail,
            }) if detail.contains("missing prev_hash at height 101")
        ));

        // 3. Malformed prev_hash byte length.
        let mut v_len = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None).unwrap();
        let mut bad_len = synthetic_compact_block(100, 0);
        bad_len.prev_hash = vec![0xAA; 16];
        assert!(matches!(
            v_len.validate_block(&bad_len),
            Err(ScanError::StreamProtocolViolation {
                chunk_start: 100,
                chunk_end: 102,
                ref detail,
            }) if detail.contains("malformed prev_hash length 16")
        ));
    }

    #[tokio::test]
    async fn issue3_broken_prev_hash_across_chunks_fails_closed() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(10)),
            // Corrupt prev_hash on the first block of chunk 2 (chunk_size = 5 -> block 6).
            corrupt_prev_hash_at_height: Arc::new(AtomicU64::new(6)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock port");
        let addr = listener.local_addr().expect("local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        let err = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            5,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect_err("broken prev_hash across chunk boundary must fail closed");
        assert!(matches!(
            err,
            ScanError::StreamProtocolViolation {
                chunk_start: 6,
                chunk_end: 10,
                ref detail,
            } if detail.contains("broken prev_hash chain at height 6")
        ));
        // Only chunk 1 (1..=5) committed; chunk 2 failed without retry (2 GetBlockRange calls total).
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(state.block_range_calls.load(Ordering::Relaxed), 2);

        server_handle.abort();
    }

    #[tokio::test]
    async fn issue3_chunk_end_hash_mismatch_between_stream_and_getblock_fails_closed() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(10)),
            // Corrupt stream hash on intermediate chunk 1 end (block 5).
            corrupt_stream_hash_at_height: Arc::new(AtomicU64::new(5)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock port");
        let addr = listener.local_addr().expect("local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        let err_mid = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            5,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect_err("intermediate chunk end hash mismatch must fail closed");
        assert!(matches!(
            err_mid,
            ScanError::BlockHashMismatch { height: 5, .. }
        ));
        assert_eq!(store.scan_run_count().unwrap(), 0);

        // Now corrupt stream hash on final chunk end (block 10).
        state
            .corrupt_stream_hash_at_height
            .store(10, Ordering::Relaxed);
        let err_final = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            10,
            false,
            false,
            0,
        )
        .await
        .expect_err("final chunk end hash mismatch must fail closed");
        assert!(matches!(
            err_final,
            ScanError::BlockHashMismatch { height: 10, .. }
        ));
        assert_eq!(store.scan_run_count().unwrap(), 0);

        server_handle.abort();
    }

    #[tokio::test]
    async fn issue3_historical_rescan_does_not_trigger_destructive_rollback() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock port");
        let addr = listener.local_addr().expect("local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        // 1. Initial scan up to tip = 100.
        let initial = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            50,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("initial scan 1..=100");
        assert!(!initial.reorg_detected);

        // 2. Historical rescan with requested_end_height = 40 < prior_end (100) <= chain_tip (100).
        // Must NOT trigger rollback or set pending_rollback_height.
        let historical = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            40,
            tip,
            20,
            10,
            40,
            false,
            false,
            0,
        )
        .await
        .expect("historical rescan 1..=40 must succeed without rollback");
        assert!(!historical.reorg_detected);
        assert_eq!(historical.reorg_rollback_height, None);
        assert_eq!(historical.end_height, 40);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );
        assert_eq!(
            store
                .highest_scan_run_for_network("regtest")
                .unwrap()
                .unwrap()
                .end_height,
            100
        );

        // 3. Direct requested_end_height > chain_tip must fail closed with EndHeightExceedsTip.
        let err = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            105,
            100,
            20,
            10,
            50,
            false,
            false,
            0,
        )
        .await
        .expect_err("requested_end_height > chain_tip must fail");
        assert!(matches!(
            err,
            ScanError::EndHeightExceedsTip {
                requested_end_height: 105,
                tip_height: 100,
            }
        ));

        server_handle.abort();
    }

    #[tokio::test]
    async fn issue3_post_rollback_counters_and_transparent_high_water_mark_consistency() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 10)
            .expect("derive transparent batch");
        let addr_idx_1 = derived[1].encoded.clone();
        let addr_idx_5 = derived[5].encoded.clone();

        // Store counters test: run 1 covers 1..=100 with payment at 50 and payment at 95.
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let make_taddr_pay = |txid_byte: u8, h: u64| DetectedPayment {
            network: "regtest",
            txid: format!("{txid_byte:02x}").repeat(32),
            pool: DetectedPool::Transparent,
            output_index: 0,
            amount_zat: 100_000,
            block_height: h,
            detected: true,
            sender_identified: false,
            classification: super::PaymentClassification::Unverifiable,
            limitations: "Transparent test payment.",
            memo_status: MemoStatus::NotApplicable,
            memo_text: None,
        };

        let mock_for_hash = MockStreamerState::default();
        let cps: Vec<(u64, String)> = (1u64..=100)
            .map(|h| {
                let raw: [u8; 32] = mock_for_hash
                    .block_hash_for_height(h)
                    .try_into()
                    .expect("32-byte hash");
                (h, super::block_hash_bytes_to_hex(&raw))
            })
            .collect();
        let hash_100 = cps.last().unwrap().1.clone();
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                100,
                &hash_100,
                20,
                &[make_taddr_pay(0x11, 50), make_taddr_pay(0x22, 95)],
                &cps,
                Some(5),
            )
            .expect("seed run with index 5 high-water mark");
        assert_eq!(store.scan_run_counters(1).unwrap(), (2, 2, 0));
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .max_used_transparent_index,
            Some(5)
        );

        // Rollback from height 80 removes payment at 95, keeps payment at 50,
        // recomputes run 1 counters to (1, 1, 0), and invalidates max_used_transparent_index to None.
        store
            .rollback_from_height("regtest", 80)
            .expect("rollback from 80");
        assert_eq!(store.scan_run_counters(1).unwrap(), (1, 1, 0));
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .max_used_transparent_index,
            None,
            "rollback must invalidate max_used_transparent_index"
        );

        // Post-rollback recovery scan only observes active index 1 (index 5 was orphaned),
        // so max_used_transparent_index must be recomputed downward to Some(1).
        let mut active_addresses = HashSet::new();
        active_addresses.insert(addr_idx_1);
        let _unused = addr_idx_5;

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            active_addresses: Arc::new(active_addresses),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock port");
        let addr = listener.local_addr().expect("local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 80, false)
                .await
                .expect("connect");

        let recovered = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            80,
            tip,
            tip,
            20,
            10,
            25,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("post-rollback recovery scan");
        assert_eq!(recovered.max_used_transparent_index, Some(1));
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .max_used_transparent_index,
            Some(1),
            "post-rollback scan must recompute max_used_transparent_index downward to Some(1)"
        );
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn issue27_ancestor_walk_enforces_rpc_count_and_deadline_budgets() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;

        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let cps: Vec<(u64, String)> = (1u64..=50).map(|h| (h, format!("{h:064x}"))).collect();
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                50,
                &cps.last().unwrap().1,
                20,
                &[],
                &cps,
                None,
            )
            .expect("seed checkpoints 1..=50");

        // 1. RPC count budget (1 initial tip check + 3 walk RPCs = 4 total).
        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let err_rpc = super::resolve_reorg_and_recovery_with_budget(
            &mut store,
            "regtest",
            50,
            50,
            1,
            3,
            Duration::from_secs(10),
            {
                let counter = Arc::clone(&rpc_calls);
                move |h| {
                    counter.fetch_add(1, Ordering::Relaxed);
                    async move { Ok(Some(format!("{:064x}", h + 10_000))) }
                }
            },
        )
        .await
        .expect_err("exceeding RPC walk budget must fail closed");
        assert!(matches!(
            err_rpc,
            ScanError::AncestorWalkBudgetExceeded {
                search_start_height: 49,
                ref detail,
                ..
            } if detail.contains("maximum of 3 ancestor-walk RPCs")
        ));
        let err_rpc_msg = err_rpc.to_string();
        assert!(
            err_rpc_msg.contains("--reorg-window") && err_rpc_msg.contains("fresh database"),
            "AncestorWalkBudgetExceeded must explain recovery options: {err_rpc_msg}"
        );
        assert_eq!(rpc_calls.load(Ordering::Relaxed), 4);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );
        assert_eq!(store.scan_run_count().unwrap(), 1);

        // 2. Total deadline budget.
        let err_deadline = super::resolve_reorg_and_recovery_with_budget(
            &mut store,
            "regtest",
            50,
            50,
            1,
            100,
            Duration::from_millis(30),
            |h| async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                Ok(Some(format!("{:064x}", h + 10_000)))
            },
        )
        .await
        .expect_err("exceeding total walk deadline must fail closed");
        assert!(matches!(
            err_deadline,
            ScanError::AncestorWalkBudgetExceeded { ref detail, .. } if detail.contains("deadline")
        ));
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );
        assert_eq!(store.scan_run_count().unwrap(), 1);
    }

    #[tokio::test]
    async fn issue27_post_rollback_gap_validation_rejects_unallowed_gap() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            fork_from_height: Arc::new(AtomicU64::new(81)),
            ..Default::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock port");
        let addr = listener.local_addr().expect("local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        // Pre-fork chain hashes (matching mock at <= 80, diverging at >= 81).
        let canonical_hash = |h: u64| {
            let mut raw = [0u8; 32];
            raw[0..8].copy_from_slice(&h.to_le_bytes());
            super::block_hash_bytes_to_hex(&raw)
        };
        let cps_1_50: Vec<(u64, String)> = (1u64..=50).map(|h| (h, canonical_hash(h))).collect();
        let cps_80_100: Vec<(u64, String)> =
            (80u64..=100).map(|h| (h, canonical_hash(h))).collect();

        // Run 1: 1..=50. Run 2: 81..=100 (disjoint run recorded previously with --allow-gap),
        // with proven common ancestor checkpoint at 80.
        store
            .record_scan_run_with_state(
                "regtest",
                &endpoint,
                1,
                50,
                &canonical_hash(50),
                20,
                &[],
                &cps_1_50,
                None,
            )
            .expect("seed run 1");
        store
            .record_scan_run_with_state(
                "regtest",
                &endpoint,
                81,
                100,
                &canonical_hash(100),
                20,
                &[],
                &cps_80_100,
                None,
            )
            .expect("seed run 2");

        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 85, false)
                .await
                .expect("connect");

        // Rollback with reorg_window = 1 proves ancestor at 80 and deletes run 2 (81..=100),
        // leaving run 1 (1..=50) as highest surviving run.
        // Post-rollback gap validation must reject effective_start_height=81 > 51 when allow_gap=false!
        let err = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            85,
            tip,
            tip,
            20,
            1,
            25,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect_err("post-rollback gap must be rejected when allow_gap is false");
        assert!(matches!(
            err,
            ScanError::ScanRangeGap {
                prior_end_height: 50,
                requested_start_height: 81,
            }
        ));
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(81)
        );

        // Rescanning from height 51 closes the gap and clears pending_rollback_height cleanly.
        let recovered = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            51,
            tip,
            tip,
            20,
            1,
            25,
            false,
            false,
            0,
        )
        .await
        .expect("closing gap from 51 must succeed");
        assert_eq!(recovered.start_height, 51);
        assert_eq!(recovered.end_height, tip);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn issue27_first_block_and_transparent_only_chain_proof_limits() {
        use zcash_address::unified::{
            Container, Encoding as UnifiedEncoding, Ivk as UnifiedIvk, Revision, Uitem, Uivk,
        };
        use zcash_protocol::consensus::NetworkType;

        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");

        // Part A: First-block limit.
        // Without a stored checkpoint at height 9, block 10's prev_hash cannot be verified.
        let state_a = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(11)),
            corrupt_prev_hash_at_height: Arc::new(AtomicU64::new(10)),
            ..Default::default()
        };
        let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind mock A");
        let addr_a = listener_a.local_addr().unwrap();
        let incoming_a = tokio_stream::wrappers::TcpListenerStream::new(listener_a);
        let server_state_a = state_a.clone();
        let server_a = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state_a)
                .serve_with_incoming(incoming_a)
                .await;
        });

        let endpoint_a = format!("http://{addr_a}");
        let mut store_a = AuditStore::open_in_memory().expect("open store A");
        let (mut client_a, tip_a, init_rpcs_a) =
            connect_and_validate_zaino(&endpoint_a, CliNetwork::Regtest, 10, false)
                .await
                .expect("connect A");

        scan_zaino(
            &mut store_a,
            &mut client_a,
            &uivk,
            CliNetwork::Regtest,
            &endpoint_a,
            10,
            tip_a,
            tip_a,
            20,
            10,
            10,
            false,
            false,
            init_rpcs_a,
        )
        .await
        .expect(
            "first block 10 without prior checkpoint at 9 succeeds even with arbitrary prev_hash",
        );

        // Once checkpoint 11 IS stored, corrupting block 12's prev_hash fails closed immediately.
        state_a.tip_height.store(12, Ordering::Relaxed);
        state_a
            .corrupt_prev_hash_at_height
            .store(12, Ordering::Relaxed);
        let err_12 = scan_zaino(
            &mut store_a,
            &mut client_a,
            &uivk,
            CliNetwork::Regtest,
            &endpoint_a,
            12,
            12,
            12,
            20,
            10,
            10,
            false,
            false,
            0,
        )
        .await
        .expect_err("corrupt prev_hash after stored checkpoint 11 must fail closed");
        assert!(matches!(
            err_12,
            ScanError::StreamProtocolViolation {
                chunk_start: 12,
                chunk_end: 12,
                ref detail,
            } if detail.contains("broken prev_hash chain at height 12")
        ));
        server_a.abort();

        // Part B: Transparent-only UIVK skips GetBlockRange entirely (no compact-block chain proof).
        let (_, _, parsed_uivk) =
            Uivk::decode(EXAMPLE_MAINNET_UIVK).expect("decode example UIVK container");
        let p2pkh_only: Vec<Uitem<UnifiedIvk>> = parsed_uivk
            .items_as_parsed()
            .iter()
            .filter(|item| matches!(item, Uitem::Data(UnifiedIvk::P2pkh(_))))
            .cloned()
            .collect();
        assert_eq!(p2pkh_only.len(), 1, "example UIVK must contain P2PKH item");
        let t_only_container =
            Uivk::try_from_items(Revision::R2, p2pkh_only).expect("build R2 transparent-only Uivk");
        let t_only_encoded = t_only_container.encode(&NetworkType::Regtest);
        let t_only_uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Regtest, &t_only_encoded)
            .expect("decode transparent-only UIVK");
        assert!(t_only_uivk.has_transparent());
        assert!(t_only_uivk.sapling().is_none());
        assert!(t_only_uivk.orchard().is_none());

        let derived = derive_transparent_address_batch(&t_only_uivk, CliNetwork::Regtest, 0, 1)
            .expect("derive transparent address");
        let mut active_addresses = HashSet::new();
        active_addresses.insert(derived[0].encoded.clone());

        let state_b = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(60)),
            active_addresses: Arc::new(active_addresses),
            // Would fail if GetBlockRange were called.
            corrupt_prev_hash_at_height: Arc::new(AtomicU64::new(3)),
            ..Default::default()
        };
        let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind mock B");
        let addr_b = listener_b.local_addr().unwrap();
        let incoming_b = tokio_stream::wrappers::TcpListenerStream::new(listener_b);
        let server_state_b = state_b.clone();
        let server_b = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state_b)
                .serve_with_incoming(incoming_b)
                .await;
        });

        let endpoint_b = format!("http://{addr_b}");
        let mut store_b = AuditStore::open_in_memory().expect("open store B");
        let (mut client_b, tip_b, init_rpcs_b) =
            connect_and_validate_zaino(&endpoint_b, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect B");
        let out_b = scan_zaino(
            &mut store_b,
            &mut client_b,
            &t_only_uivk,
            CliNetwork::Regtest,
            &endpoint_b,
            1,
            tip_b,
            tip_b,
            20,
            10,
            60,
            false,
            false,
            init_rpcs_b,
        )
        .await
        .expect("transparent-only scan succeeds without GetBlockRange");
        assert_eq!(state_b.block_range_calls.load(Ordering::Relaxed), 0);
        assert!(out_b.block_checkpoints.is_empty());
        assert_eq!(out_b.summary.total.count, 1);
        assert!(
            store_b
                .stored_block_hash_at("regtest", tip_b)
                .unwrap()
                .is_some(),
            "tip hash from GetBlock must still be stored"
        );
        server_b.abort();
    }

    #[tokio::test]
    async fn issue27_prev_hash_wire_shape_and_allow_missing_override() {
        use tonic_prost::prost::Message;
        use zcash_client_backend::proto::compact_formats::ChainMetadata;
        use zcash_primitives::block::{BlockHash, BlockHeaderData};

        // 1. Round-trip realistic Zaino/lightwalletd CompactBlock protobuf wire bytes.
        let mut prev_raw = synthetic_compact_hash(99);
        let mut wire_blocks = Vec::new();
        for h in 100u64..=102 {
            let hash_raw = synthetic_compact_hash(h);
            let cb = CompactBlock {
                height: h,
                hash: hash_raw.clone(),
                prev_hash: prev_raw.clone(),
                time: 1_700_000_000 + (h as u32),
                header: Vec::new(),
                vtx: Vec::new(),
                chain_metadata: Some(ChainMetadata {
                    sapling_commitment_tree_size: 10 + (h as u32),
                    orchard_commitment_tree_size: 20 + (h as u32),
                    ironwood_commitment_tree_size: 30 + (h as u32),
                }),
            };
            let encoded = cb.encode_to_vec();
            let decoded = CompactBlock::decode(encoded.as_slice()).expect("decode wire block");
            wire_blocks.push(decoded);
            prev_raw = hash_raw;
        }
        let mut wire_validator = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None)
            .expect("init wire validator");
        for blk in &wire_blocks {
            wire_validator
                .validate_block(blk)
                .expect("wire-decoded CompactBlock must pass prev_hash check");
        }
        wire_validator.finish().expect("wire chunk complete");

        // Flipping one byte of decoded prev_hash must fail closed.
        let mut bad_wire_validator = CompactChunkStreamValidator::new(100, 102, 1024 * 1024, None)
            .expect("init bad wire validator");
        bad_wire_validator.validate_block(&wire_blocks[0]).unwrap();
        let mut flipped = wire_blocks[1].clone();
        flipped.prev_hash[0] ^= 0x01;
        assert!(matches!(
            bad_wire_validator.validate_block(&flipped),
            Err(ScanError::StreamProtocolViolation { ref detail, .. })
                if detail.contains("broken prev_hash chain at height 101")
        ));

        // 2. Full header parity check (matching header + hash + prev_hash accepted; tampered rejected).
        let prev_block_hash = BlockHash([0x33; 32]);
        let header = BlockHeaderData {
            version: 4,
            prev_block: prev_block_hash,
            merkle_root: [0x11; 32],
            final_sapling_root: [0x22; 32],
            time: 1_700_000_500,
            bits: 0x1f07_ffff,
            nonce: [0x44; 32],
            solution: vec![0x55; 4],
        }
        .freeze()
        .expect("freeze block header");
        let mut header_bytes = Vec::new();
        header.write(&mut header_bytes).expect("write block header");
        let header_hash_bytes = header.hash().0.to_vec();
        let cb_with_header = CompactBlock {
            height: 200,
            hash: header_hash_bytes.clone(),
            prev_hash: prev_block_hash.0.to_vec(),
            header: header_bytes,
            ..Default::default()
        };
        assert_eq!(
            super::extract_compact_block_hash_hex(&cb_with_header).unwrap(),
            header.hash().to_string()
        );
        assert_eq!(
            super::extract_compact_block_prev_hash_hex(&cb_with_header, 200, 200).unwrap(),
            Some(prev_block_hash.to_string())
        );

        let mut cb_bad_hash = cb_with_header.clone();
        cb_bad_hash.hash[0] ^= 0xFF;
        assert!(matches!(
            super::extract_compact_block_hash_hex(&cb_bad_hash),
            Err(ScanError::BlockHashMismatch { height: 200, .. })
        ));
        let mut cb_bad_prev = cb_with_header;
        cb_bad_prev.prev_hash[0] ^= 0xFF;
        assert!(matches!(
            super::extract_compact_block_prev_hash_hex(&cb_bad_prev, 200, 200),
            Err(ScanError::StreamProtocolViolation { ref detail, .. })
                if detail.contains("header prev_hash mismatch at height 200")
        ));

        // 3. Explicit --allow-missing-prev-hash override behavior.
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");
        let state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(5)),
            omit_prev_hash_at_height: Arc::new(AtomicU64::new(3)),
            ..Default::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock port");
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_state = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(server_state)
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = format!("http://{addr}");
        let mut store = AuditStore::open_in_memory().expect("open store");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        // Default (false) fails closed on omitted prev_hash at height 3.
        let err_default = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            10,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect_err("omitted prev_hash must fail closed by default");
        assert!(matches!(
            err_default,
            ScanError::StreamProtocolViolation { ref detail, .. }
                if detail.contains("missing prev_hash at height 3")
        ));

        // Explicit override (true) succeeds.
        let ok_override = super::scan_zaino_with_prev_hash_override(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            10,
            false,
            false,
            0,
            true,
        )
        .await
        .expect("explicit allow_missing_prev_hash override must succeed");
        assert_eq!(ok_override.end_height, tip);

        // Override STILL fails closed on malformed prev_hash and present-but-mismatched prev_hash.
        let mut v_override = CompactChunkStreamValidator::with_allow_missing_prev_hash(
            100,
            102,
            1024 * 1024,
            None,
            true,
        )
        .unwrap();
        v_override
            .validate_block(&synthetic_compact_block(100, 0))
            .unwrap();
        let mut bad_len = synthetic_compact_block(101, 0);
        bad_len.prev_hash = vec![0xAA; 16];
        assert!(matches!(
            v_override.validate_block(&bad_len),
            Err(ScanError::StreamProtocolViolation { ref detail, .. })
                if detail.contains("malformed prev_hash length 16")
        ));
        let mut bad_mismatch = synthetic_compact_block(101, 0);
        bad_mismatch.prev_hash = synthetic_compact_hash(999);
        assert!(matches!(
            v_override.validate_block(&bad_mismatch),
            Err(ScanError::StreamProtocolViolation { ref detail, .. })
                if detail.contains("broken prev_hash chain at height 101")
        ));

        // 4. First-block missing prev_hash fails closed by default and is counted with override.
        let mut first_missing = synthetic_compact_block(100, 0);
        first_missing.prev_hash.clear();
        let mut v_first_default = CompactChunkStreamValidator::new(100, 100, 1024 * 1024, None)
            .expect("init first-block default validator");
        assert!(matches!(
            v_first_default.validate_block(&first_missing),
            Err(ScanError::StreamProtocolViolation { ref detail, .. })
                if detail.contains("missing prev_hash at height 100")
        ));
        let mut v_first_override = CompactChunkStreamValidator::with_allow_missing_prev_hash(
            100,
            100,
            1024 * 1024,
            None,
            true,
        )
        .expect("init first-block override validator");
        v_first_override
            .validate_block(&first_missing)
            .expect("first block without prev_hash allowed under override");
        assert_eq!(v_first_override.missing_prev_hash_blocks(), 1);

        // End-to-end fresh scan with omitted prev_hash on block 1 fails closed by default
        // and succeeds with allow_missing_prev_hash = true.
        state.omit_prev_hash_at_height.store(1, Ordering::Relaxed);
        let mut fresh_store = AuditStore::open_in_memory().expect("open fresh store");
        let err_first_e2e = scan_zaino(
            &mut fresh_store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            10,
            false,
            false,
            0,
        )
        .await
        .expect_err("first block missing prev_hash must fail closed by default");
        assert!(matches!(
            err_first_e2e,
            ScanError::StreamProtocolViolation { ref detail, .. }
                if detail.contains("missing prev_hash at height 1")
        ));
        let ok_first_override = super::scan_zaino_with_prev_hash_override(
            &mut fresh_store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            10,
            false,
            false,
            0,
            true,
        )
        .await
        .expect("first block missing prev_hash must succeed under explicit override");
        assert_eq!(ok_first_override.end_height, tip);
        assert!(
            ok_first_override.summary.allow_missing_prev_hash_used,
            "ScanSummary must record allow_missing_prev_hash_used = true"
        );
        assert_eq!(ok_first_override.summary.missing_prev_hash_blocks, 1);

        let snap = fresh_store
            .load_report_snapshot(Some("regtest"))
            .expect("load snapshot")
            .expect("snapshot exists");
        assert_eq!(
            snap.missing_prev_hash_override,
            Some(crate::store::StoredPrevHashOverrideSummary {
                used: true,
                affected_scan_runs: 1,
                missing_prev_hash_blocks: 1,
                unrecorded_scan_runs: 0,
            })
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn issue13_endpoint_rejects_query_tokens_fragments_and_userinfo_without_leak() {
        let cases = [
            (
                "https://example.com:443?token=super_secret_tok",
                "super_secret_tok",
            ),
            (
                "https://example.com:443/?api_key=my_api_secret",
                "my_api_secret",
            ),
            (
                "http://127.0.0.1:28137/grpc?auth=local_secret",
                "local_secret",
            ),
            ("https://example.com:443?", ""),
            ("https://example.com:443#frag_secret_val", "frag_secret_val"),
            (
                "https://user_secret:pass_secret@example.com:443",
                "pass_secret",
            ),
            ("https://user_secret:pass_secret@bad host", "pass_secret"),
            (
                "https://example.com:443/bad host?token=malformed_secret",
                "malformed_secret",
            ),
        ];
        for (url, secret) in cases {
            let build_err = build_grpc_endpoint(url)
                .expect_err("endpoint with credentials, query token, or fragment must fail");
            assert!(
                matches!(build_err, ScanError::InvalidEndpoint(_)),
                "unexpected error for {url}: {build_err}"
            );
            let build_msg = build_err.to_string();
            if !secret.is_empty() {
                assert!(
                    !build_msg.contains(secret),
                    "build_grpc_endpoint leaked secret in error: {build_msg}"
                );
            }

            let conn_err = connect_and_validate_zaino(url, CliNetwork::Mainnet, 1, false)
                .await
                .expect_err("connect_and_validate_zaino must reject endpoint credentials");
            assert!(matches!(conn_err, ScanError::InvalidEndpoint(_)));
            let conn_msg = conn_err.to_string();
            if !secret.is_empty() {
                assert!(
                    !conn_msg.contains(secret),
                    "connect_and_validate_zaino leaked secret in error: {conn_msg}"
                );
            }
        }
    }

    fn build_sapling_payment_tx(
        diversifier_step: u32,
        amount_zat: u64,
        memo_text: &str,
        height: u32,
        corrupt_ciphertext: bool,
    ) -> (
        sapling_crypto::note_encryption::PreparedIncomingViewingKey,
        Vec<u8>,
        [u8; 32],
        String,
        [u8; 43],
    ) {
        use ed25519_dalek::rand_core::{TryCryptoRng, TryRng};
        use sapling_crypto::note::Rseed;
        use sapling_crypto::note_encryption::{
            PreparedIncomingViewingKey, SaplingDomain, sapling_note_encryption,
        };
        use sapling_crypto::value::{NoteValue, ValueCommitTrapdoor, ValueCommitment};
        use sapling_crypto::zip32::ExtendedSpendingKey;
        use zcash_note_encryption::Domain;
        use zcash_primitives::transaction::Transaction;
        use zcash_primitives::transaction::bytes::{
            LegacyTransparentBundleBytes, SaplingBundleBytes, SaplingOutputBytes,
            TransactionBodyBytes, TransactionBytes, V5TransactionBodyBytes,
        };
        use zcash_protocol::memo::Memo;

        struct DetRng(u64);
        impl TryRng for DetRng {
            type Error = Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Infallible> {
                Ok(self.try_next_u64()? as u32)
            }
            fn try_next_u64(&mut self) -> Result<u64, Infallible> {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                Ok(x)
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
                for chunk in dst.chunks_mut(8) {
                    let bytes = self.try_next_u64()?.to_le_bytes();
                    let n = chunk.len();
                    chunk.copy_from_slice(&bytes[..n]);
                }
                Ok(())
            }
        }
        impl TryCryptoRng for DetRng {}

        let dfvk = ExtendedSpendingKey::master(&[0x42u8; 32])
            .expect("master sapling key")
            .to_diversifiable_full_viewing_key();
        let ivk = dfvk.fvk().vk.ivk();
        let prepared_ivk = PreparedIncomingViewingKey::new(&ivk);
        let (mut j, mut recipient) = dfvk.default_address();
        for _ in 0..diversifier_step {
            j.increment().expect("next diversifier index");
            let (next_j, next_addr) = dfvk
                .find_address(j)
                .expect("next valid sapling diversifier address");
            j = next_j;
            recipient = next_addr;
        }
        let recipient_bytes = recipient.to_bytes();

        let rseed = Rseed::AfterZip212([0x11u8; 32]);
        let note = recipient.create_note(NoteValue::from_raw(amount_zat), rseed);
        let mut memo_bytes = [0u8; 512];
        let parsed_memo = Memo::from_bytes(memo_text.as_bytes()).expect("valid text memo");
        memo_bytes.copy_from_slice(parsed_memo.encode().as_array());

        let mut rng = DetRng(0x9E37_79B9_7F4A_7C15 ^ u64::from(diversifier_step));
        let enc = sapling_note_encryption(None, note.clone(), memo_bytes, &mut rng);
        let rcv = ValueCommitTrapdoor::random(&mut rng);
        let cv = ValueCommitment::derive(note.value(), rcv);
        let cmu = note.cmu();
        let epk: [u8; 32] = SaplingDomain::epk_bytes(enc.epk())
            .as_ref()
            .try_into()
            .expect("32-byte epk");
        let enc_ct_bytes = enc.encrypt_note_plaintext();
        let mut enc_ct: [u8; 580] = enc_ct_bytes
            .as_ref()
            .try_into()
            .expect("580-byte Sapling enc_ciphertext");
        if corrupt_ciphertext {
            enc_ct[0] ^= 0xFF;
            enc_ct[10] ^= 0xAA;
        }
        let out_ct = enc.encrypt_outgoing_plaintext(&cv, &cmu, &mut rng);

        let out_bytes =
            SaplingOutputBytes::from_parts(cv.to_bytes(), cmu.to_bytes(), epk, enc_ct, out_ct);
        let value_balance = -(amount_zat as i64);
        let s_bundle = SaplingBundleBytes::from_parts(
            Vec::new(),
            vec![out_bytes],
            value_balance,
            None,
            Vec::new(),
            Vec::new(),
            vec![[0u8; 192]],
            Some([0u8; 64]),
        )
        .expect("valid v5 sapling bundle bytes");

        let branch_id = BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(height));
        let body = V5TransactionBodyBytes::from_parts(
            LegacyTransparentBundleBytes::from_parts(Vec::new(), Vec::new()),
            Some(s_bundle),
            None,
        );
        let tx_bytes = TransactionBytes::from_parts(
            TxVersion::V5,
            Some(u32::from(branch_id)),
            0,
            BlockHeight::from_u32(height + 20),
            TransactionBodyBytes::V5(body),
        )
        .expect("valid v5 tx bytes");
        let mut bytes = Vec::new();
        tx_bytes.write(&mut bytes).expect("serialize v5 sapling tx");
        let parsed =
            Transaction::read(&bytes[..], branch_id).expect("serialized sapling tx must parse");
        let txid = parsed.txid();
        (
            prepared_ivk,
            bytes,
            *txid.as_ref(),
            txid.to_string(),
            recipient_bytes,
        )
    }

    fn build_taddr_multi_vout_tx_bytes(encoded_addrs: &[(&str, u64)], height: u32) -> Vec<u8> {
        let outputs: Vec<TxOut<Zatoshis>> = encoded_addrs
            .iter()
            .map(|(encoded, amount_zat)| {
                let addr = TransparentAddress::decode(&CliNetwork::Regtest, encoded)
                    .expect("decode regtest taddr");
                TxOut::new(
                    Zatoshis::from_u64(*amount_zat).expect("valid zatoshis"),
                    Script::from(addr.script()),
                )
            })
            .collect();
        let t_bundle = TransparentBundle::from_legacy_parts(Vec::new(), outputs, Authorized);
        let tx = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(height)),
            0,
            BlockHeight::from_u32(0),
            Some(t_bundle),
            None,
            None,
            None,
        )
        .expect("build multi-vout tx")
        .freeze()
        .expect("freeze multi-vout tx");
        let mut bytes = Vec::new();
        tx.write(&mut bytes).expect("serialize multi-vout tx");
        bytes
    }

    type TaddrAttemptScripts = HashMap<String, Vec<Vec<Result<RawTransaction, Status>>>>;

    #[derive(Clone)]
    struct ScriptedTaddrMock {
        tip_height: u64,
        use_txids_fallback: bool,
        get_block_range_calls: Arc<AtomicU64>,
        get_taddr_txs_calls: Arc<AtomicU64>,
        get_taddr_txids_calls: Arc<AtomicU64>,
        scripts: Arc<TaddrAttemptScripts>,
        attempt_counters: Arc<std::sync::Mutex<HashMap<String, usize>>>,
        corrupt_chunk_block_bytes: usize,
        fork_from_height: u64,
        block_range_delay_ms: u64,
        taddr_delay_ms: u64,
        chain_name_override: Option<&'static str>,
        sapling_activation_height_override: Option<u64>,
    }

    impl ScriptedTaddrMock {
        fn new(tip_height: u64) -> Self {
            Self {
                tip_height,
                use_txids_fallback: false,
                get_block_range_calls: Arc::new(AtomicU64::new(0)),
                get_taddr_txs_calls: Arc::new(AtomicU64::new(0)),
                get_taddr_txids_calls: Arc::new(AtomicU64::new(0)),
                scripts: Arc::new(HashMap::new()),
                attempt_counters: Arc::new(std::sync::Mutex::new(HashMap::new())),
                corrupt_chunk_block_bytes: 0,
                fork_from_height: u64::MAX,
                block_range_delay_ms: 0,
                taddr_delay_ms: 0,
                chain_name_override: None,
                sapling_activation_height_override: None,
            }
        }

        fn block_hash_for_height(&self, height: u64) -> Vec<u8> {
            let mut hash = [0u8; 32];
            hash[0..8].copy_from_slice(&height.to_le_bytes());
            if height >= self.fork_from_height {
                hash[31] = 0xFF;
            }
            hash.to_vec()
        }

        fn next_stream_for(&self, address: &str) -> Vec<Result<RawTransaction, Status>> {
            let Some(attempts) = self.scripts.get(address) else {
                return Vec::new();
            };
            let mut guard = self.attempt_counters.lock().expect("lock attempts");
            let idx = guard.entry(address.to_string()).or_insert(0);
            let chosen = attempts.get(*idx).or_else(|| attempts.last());
            *idx = idx.saturating_add(1);
            chosen.cloned().unwrap_or_default()
        }
    }

    impl NamedService for ScriptedTaddrMock {
        const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
    }

    struct ScriptedInfoSvc(ScriptedTaddrMock);
    impl UnaryService<Empty> for ScriptedInfoSvc {
        type Response = LightdInfo;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, _req: Request<Empty>) -> Self::Future {
            let tip = self.0.tip_height;
            let chain_name = self.0.chain_name_override.unwrap_or("regtest").to_string();
            let sapling_h = self.0.sapling_activation_height_override.unwrap_or(1);
            Box::pin(async move {
                Ok(Response::new(LightdInfo {
                    chain_name,
                    sapling_activation_height: sapling_h,
                    block_height: tip,
                    ..Default::default()
                }))
            })
        }
    }

    struct ScriptedLatestSvc(ScriptedTaddrMock);
    impl UnaryService<ChainSpec> for ScriptedLatestSvc {
        type Response = BlockId;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, _req: Request<ChainSpec>) -> Self::Future {
            let tip = self.0.tip_height;
            let hash = self.0.block_hash_for_height(tip);
            Box::pin(async move { Ok(Response::new(BlockId { height: tip, hash })) })
        }
    }

    struct ScriptedGetBlockSvc(ScriptedTaddrMock);
    impl UnaryService<BlockId> for ScriptedGetBlockSvc {
        type Response = CompactBlock;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, req: Request<BlockId>) -> Self::Future {
            let h = req.into_inner().height;
            let hash = self.0.block_hash_for_height(h);
            let prev_hash = if h > 0 {
                self.0.block_hash_for_height(h - 1)
            } else {
                Vec::new()
            };
            Box::pin(async move {
                Ok(Response::new(CompactBlock {
                    height: h,
                    hash,
                    prev_hash,
                    ..Default::default()
                }))
            })
        }
    }

    struct ScriptedBlockRangeSvc(ScriptedTaddrMock);
    impl ServerStreamingService<BlockRange> for ScriptedBlockRangeSvc {
        type Response = CompactBlock;
        type ResponseStream =
            Pin<Box<dyn tokio_stream::Stream<Item = Result<CompactBlock, Status>> + Send>>;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::ResponseStream>, Status>> + Send>>;
        fn call(&mut self, req: Request<BlockRange>) -> Self::Future {
            let state = self.0.clone();
            let range = req.into_inner();
            let start = range.start.map_or(1, |b| b.height);
            let end = range.end.map_or(start, |b| b.height);
            Box::pin(async move {
                state.get_block_range_calls.fetch_add(1, Ordering::Relaxed);
                if state.block_range_delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        state.block_range_delay_ms,
                    ))
                    .await;
                }
                let mut blocks = Vec::new();
                for h in start..=end {
                    let mut b = CompactBlock {
                        height: h,
                        hash: state.block_hash_for_height(h),
                        prev_hash: if h > 0 {
                            state.block_hash_for_height(h - 1)
                        } else {
                            Vec::new()
                        },
                        ..Default::default()
                    };
                    if state.corrupt_chunk_block_bytes > 0 {
                        let tx_count = (state.corrupt_chunk_block_bytes / 48).max(1);
                        for idx in 0..tx_count {
                            let mut txid = [0u8; 32];
                            txid[0..8].copy_from_slice(&(idx as u64).to_le_bytes());
                            b.vtx.push(CompactTx {
                                txid: txid.to_vec(),
                                ..Default::default()
                            });
                        }
                    }
                    blocks.push(Ok(b));
                }
                let stream: Self::ResponseStream = Box::pin(tokio_stream::iter(blocks));
                Ok(Response::new(stream))
            })
        }
    }

    struct ScriptedTaddrTxSvc(ScriptedTaddrMock);
    impl ServerStreamingService<TransparentAddressBlockFilter> for ScriptedTaddrTxSvc {
        type Response = RawTransaction;
        type ResponseStream =
            Pin<Box<dyn tokio_stream::Stream<Item = Result<RawTransaction, Status>> + Send>>;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::ResponseStream>, Status>> + Send>>;
        fn call(&mut self, req: Request<TransparentAddressBlockFilter>) -> Self::Future {
            let state = self.0.clone();
            let filter = req.into_inner();
            let start_h = filter
                .range
                .as_ref()
                .and_then(|r| r.start.as_ref())
                .map_or(1, |b| b.height);
            let end_h = filter
                .range
                .as_ref()
                .and_then(|r| r.end.as_ref())
                .map_or(u64::MAX, |b| b.height);
            Box::pin(async move {
                state.get_taddr_txs_calls.fetch_add(1, Ordering::Relaxed);
                if state.taddr_delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(state.taddr_delay_ms))
                        .await;
                }
                if state.use_txids_fallback {
                    return Err(Status::unimplemented(
                        "GetTaddressTransactions unimplemented",
                    ));
                }
                let items: Vec<Result<RawTransaction, Status>> = state
                    .next_stream_for(&filter.address)
                    .into_iter()
                    .filter(|res| match res {
                        Ok(tx) => {
                            // Always deliver invalid sentinel heights (0, u64::MAX, > tip) so tests can verify rejection.
                            tx.height == 0
                                || tx.height == u64::MAX
                                || tx.height > state.tip_height
                                || (tx.height >= start_h && tx.height <= end_h)
                        }
                        Err(_) => true,
                    })
                    .collect();
                let stream: Self::ResponseStream = Box::pin(tokio_stream::iter(items));
                Ok(Response::new(stream))
            })
        }
    }

    struct ScriptedTaddrTxidsSvc(ScriptedTaddrMock);
    impl ServerStreamingService<TransparentAddressBlockFilter> for ScriptedTaddrTxidsSvc {
        type Response = RawTransaction;
        type ResponseStream =
            Pin<Box<dyn tokio_stream::Stream<Item = Result<RawTransaction, Status>> + Send>>;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::ResponseStream>, Status>> + Send>>;
        fn call(&mut self, req: Request<TransparentAddressBlockFilter>) -> Self::Future {
            let state = self.0.clone();
            let filter = req.into_inner();
            let start_h = filter
                .range
                .as_ref()
                .and_then(|r| r.start.as_ref())
                .map_or(1, |b| b.height);
            let end_h = filter
                .range
                .as_ref()
                .and_then(|r| r.end.as_ref())
                .map_or(u64::MAX, |b| b.height);
            Box::pin(async move {
                state.get_taddr_txids_calls.fetch_add(1, Ordering::Relaxed);
                let items: Vec<Result<RawTransaction, Status>> = state
                    .next_stream_for(&filter.address)
                    .into_iter()
                    .filter(|res| match res {
                        Ok(tx) => {
                            tx.height == 0
                                || tx.height == u64::MAX
                                || tx.height > state.tip_height
                                || (tx.height >= start_h && tx.height <= end_h)
                        }
                        Err(_) => true,
                    })
                    .collect();
                let stream: Self::ResponseStream = Box::pin(tokio_stream::iter(items));
                Ok(Response::new(stream))
            })
        }
    }

    impl Service<http::Request<TonicBody>> for ScriptedTaddrMock {
        type Response = http::Response<TonicBody>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<TonicBody>) -> Self::Future {
            let state = self.clone();
            match req.uri().path() {
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(ScriptedInfoSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(ScriptedLatestSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlock" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(ScriptedGetBlockSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc
                        .server_streaming(ScriptedBlockRangeSvc(state), req)
                        .await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTransactions" => {
                    Box::pin(async move {
                        let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                        Ok(grpc.server_streaming(ScriptedTaddrTxSvc(state), req).await)
                    })
                }
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTxids" => {
                    Box::pin(async move {
                        let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                        Ok(grpc
                            .server_streaming(ScriptedTaddrTxidsSvc(state), req)
                            .await)
                    })
                }
                _ => Box::pin(async move {
                    Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .header("grpc-status", "12")
                        .body(TonicBody::empty())
                        .unwrap())
                }),
            }
        }
    }

    async fn spawn_scripted_mock(mock: ScriptedTaddrMock) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind scripted mock port");
        let addr = listener.local_addr().expect("scripted mock addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(mock)
                .serve_with_incoming(incoming)
                .await;
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn issue6_memo_integrity_valid_memo_attaches_and_rejects_mismatches() {
        let (prepared_sapling, tx_bytes, raw_txid, txid_str, recipient0) =
            build_sapling_payment_tx(0, 123_456, "Valid grant memo", 50, false);
        let (_, _, _, _, recipient1) =
            build_sapling_payment_tx(1, 123_456, "Valid grant memo", 50, false);
        assert_ne!(recipient0, recipient1);
        let prepared_sapling = Some(prepared_sapling);

        let make_payment = |amount_zat: u64, txid: String, output_index: u32| DetectedPayment {
            network: "regtest",
            txid,
            pool: DetectedPool::Sapling,
            output_index,
            amount_zat,
            block_height: 50,
            detected: true,
            sender_identified: false,
            classification: super::PaymentClassification::Unverifiable,
            limitations: super::shielded_limitations(DetectedPool::Sapling, false),
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };

        // 1. Valid memo attaches cleanly.
        let mut ok_payments = vec![make_payment(123_456, txid_str.clone(), 0)];
        let raw_ok = RawTransaction {
            data: tx_bytes.clone(),
            height: 50,
        };
        apply_full_transaction_memos(
            raw_txid,
            &raw_ok,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient0),
            }],
            &mut ok_payments,
        )
        .expect("valid memo must attach cleanly");
        assert_eq!(ok_payments[0].memo_status, MemoStatus::Text);
        assert_eq!(
            ok_payments[0].memo_text.as_deref(),
            Some("Valid grant memo")
        );

        // 2. Height 0 is rejected (never skipped).
        let mut zero_h_payments = vec![make_payment(123_456, txid_str.clone(), 0)];
        let raw_zero_h = RawTransaction {
            data: tx_bytes.clone(),
            height: 0,
        };
        let err_zero = apply_full_transaction_memos(
            raw_txid,
            &raw_zero_h,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient0),
            }],
            &mut zero_h_payments,
        )
        .expect_err("height 0 must fail closed");
        assert!(matches!(
            err_zero,
            ScanError::TransactionHeightMismatch {
                expected_height: 50,
                actual_height: 0,
                ..
            }
        ));
        assert_eq!(zero_h_payments[0].memo_status, MemoStatus::NotFetched);

        // 3. Value mismatch fails closed.
        let mut val_payments = vec![make_payment(999_999, txid_str.clone(), 0)];
        let err_val = apply_full_transaction_memos(
            raw_txid,
            &raw_ok,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient0),
            }],
            &mut val_payments,
        )
        .expect_err("value mismatch must fail closed");
        assert!(matches!(
            err_val,
            ScanError::MemoValueMismatch {
                expected_zat: 999_999,
                actual_zat: 123_456,
                ..
            }
        ));
        assert_eq!(val_payments[0].memo_status, MemoStatus::NotFetched);

        // 4. Recipient mismatch fails closed.
        let mut rcpt_payments = vec![make_payment(123_456, txid_str.clone(), 0)];
        let err_rcpt = apply_full_transaction_memos(
            raw_txid,
            &raw_ok,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient1),
            }],
            &mut rcpt_payments,
        )
        .expect_err("recipient mismatch must fail closed");
        assert!(matches!(
            err_rcpt,
            ScanError::MemoRecipientMismatch {
                pool: "sapling",
                output_index: 0,
                ..
            }
        ));
        assert_eq!(rcpt_payments[0].memo_status, MemoStatus::NotFetched);

        // 5. Missing output (out-of-bounds output_index) fails closed.
        let mut oob_payments = vec![make_payment(123_456, txid_str.clone(), 5)];
        let err_oob = apply_full_transaction_memos(
            raw_txid,
            &raw_ok,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient0),
            }],
            &mut oob_payments,
        )
        .expect_err("missing output must fail closed");
        assert!(matches!(err_oob, ScanError::MemoDecryptionFailed { .. }));

        // 6. Undecryptable corrupted ciphertext fails closed.
        let (_, bad_bytes, bad_raw_txid, bad_txid_str, _) =
            build_sapling_payment_tx(0, 123_456, "Valid grant memo", 50, true);
        let mut bad_payments = vec![make_payment(123_456, bad_txid_str, 0)];
        let raw_bad = RawTransaction {
            data: bad_bytes,
            height: 50,
        };
        let err_bad = apply_full_transaction_memos(
            bad_raw_txid,
            &raw_bad,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient0),
            }],
            &mut bad_payments,
        )
        .expect_err("corrupted ciphertext must fail closed");
        assert!(matches!(err_bad, ScanError::MemoDecryptionFailed { .. }));
        assert_eq!(bad_payments[0].memo_status, MemoStatus::NotFetched);

        // 6b. Different txid fails closed without leaking memo text.
        let (_, _, other_raw_txid, _, _) =
            build_sapling_payment_tx(0, 123_456, "Other secret memo", 50, false);
        let mut txid_payments = vec![make_payment(123_456, txid_str.clone(), 0)];
        let err_txid = apply_full_transaction_memos(
            other_raw_txid,
            &raw_ok,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient0),
            }],
            &mut txid_payments,
        )
        .expect_err("different txid must fail closed");
        assert!(matches!(err_txid, ScanError::TransactionMismatch { .. }));
        assert!(!err_txid.to_string().contains("Valid grant memo"));

        // 6c. Wrong non-zero height fails closed without leaking memo text.
        let mut wrong_h_payments = vec![make_payment(123_456, txid_str.clone(), 0)];
        let raw_wrong_h = RawTransaction {
            data: tx_bytes.clone(),
            height: 51,
        };
        let err_wrong_h = apply_full_transaction_memos(
            raw_txid,
            &raw_wrong_h,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient0),
            }],
            &mut wrong_h_payments,
        )
        .expect_err("wrong non-zero height must fail closed");
        assert!(matches!(
            err_wrong_h,
            ScanError::TransactionHeightMismatch {
                expected_height: 50,
                actual_height: 51,
                ..
            }
        ));
        assert!(!err_wrong_h.to_string().contains("Valid grant memo"));
        assert!(!err_val.to_string().contains("Valid grant memo"));
        assert!(!err_rcpt.to_string().contains("Valid grant memo"));
        assert!(!err_oob.to_string().contains("Valid grant memo"));
        assert!(!err_bad.to_string().contains("Valid grant memo"));

        // 6d. Trailing unconsumed bytes after a valid full transaction fail closed.
        let mut trailing_bytes = tx_bytes.clone();
        trailing_bytes.extend_from_slice(&[0xDE, 0xAD]);
        let mut trailing_payments = vec![make_payment(123_456, txid_str.clone(), 0)];
        let raw_trailing = RawTransaction {
            data: trailing_bytes,
            height: 50,
        };
        let err_trailing = apply_full_transaction_memos(
            raw_txid,
            &raw_trailing,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[super::MemoTarget {
                payment_idx: 0,
                expected_recipient_bytes: Some(recipient0),
            }],
            &mut trailing_payments,
        )
        .expect_err("trailing bytes after full tx in memo path must fail closed");
        assert!(matches!(
            err_trailing,
            ScanError::MalformedRawTransaction {
                block_height: 50,
                ..
            }
        ));
        assert_eq!(trailing_payments[0].memo_status, MemoStatus::NotFetched);
        assert!(!err_trailing.to_string().contains("Valid grant memo"));

        // 7. MemoStatus set remains frozen (5 variants).
        assert_eq!(
            [
                MemoStatus::NotFetched,
                MemoStatus::Empty,
                MemoStatus::Text,
                MemoStatus::BinaryOrNonUtf8,
                MemoStatus::NotApplicable,
            ]
            .iter()
            .filter(|s| MemoStatus::from_str_label(s.as_str()) == Some(**s))
            .count(),
            5
        );
    }

    #[tokio::test]
    async fn issue8_invalid_transparent_heights_fail_closed_with_count_and_no_checkpoint_advance() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 5)
            .expect("derive transparent batch");
        let addr0 = derived[0].encoded.clone();
        let valid_tx = build_taddr_payment_tx_bytes(&addr0, 50_000, 10);

        for bad_height in [0u64, u64::MAX, 41u64] {
            let mut scripts = HashMap::new();
            scripts.insert(
                addr0.clone(),
                vec![vec![
                    Ok(RawTransaction {
                        data: valid_tx.clone(),
                        height: 10,
                    }),
                    Ok(RawTransaction {
                        data: valid_tx.clone(),
                        height: bad_height,
                    }),
                ]],
            );
            let mut mock = ScriptedTaddrMock::new(40);
            mock.scripts = Arc::new(scripts);
            let (endpoint, server) = spawn_scripted_mock(mock).await;
            let mut store = AuditStore::open_in_memory().expect("open store");
            let (mut client, tip, init_rpcs) =
                connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                    .await
                    .expect("connect");

            let err = scan_zaino(
                &mut store,
                &mut client,
                &uivk,
                CliNetwork::Regtest,
                &endpoint,
                1,
                tip,
                tip,
                20,
                10,
                20,
                false,
                false,
                init_rpcs,
            )
            .await
            .expect_err("invalid transparent height must fail closed");
            assert!(
                matches!(
                    err,
                    ScanError::InvalidTransparentHeight {
                        height,
                        invalid_height_count: 1,
                        ..
                    } if height == bad_height
                ),
                "unexpected error for bad_height={bad_height}: {err}"
            );
            assert!(
                err.to_string().contains("invalid_transparent_heights=1"),
                "error must surface count: {err}"
            );
            // Neither chunk 1 nor chunk 2 checkpoint may advance past the failed height.
            assert_eq!(
                store.scan_run_count().unwrap(),
                0,
                "checkpoint must not advance past invalid transparent height {bad_height}"
            );
            assert_eq!(store.donation_count().unwrap(), 0);
            server.abort();
        }

        // Multiple invalid heights in a single stream are all counted before failing closed.
        let mut multi_scripts = HashMap::new();
        multi_scripts.insert(
            addr0,
            vec![vec![
                Ok(RawTransaction {
                    data: valid_tx.clone(),
                    height: 10,
                }),
                Ok(RawTransaction {
                    data: valid_tx.clone(),
                    height: 0,
                }),
                Ok(RawTransaction {
                    data: valid_tx.clone(),
                    height: u64::MAX,
                }),
                Ok(RawTransaction {
                    data: valid_tx,
                    height: 41,
                }),
            ]],
        );
        let mut mock = ScriptedTaddrMock::new(40);
        mock.scripts = Arc::new(multi_scripts);
        let (endpoint, server) = spawn_scripted_mock(mock).await;
        let mut store = AuditStore::open_in_memory().expect("open store");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");
        let err = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            20,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect_err("multiple invalid heights must fail closed with total count");
        assert!(
            matches!(
                err,
                ScanError::InvalidTransparentHeight {
                    height: 0,
                    invalid_height_count: 3,
                    ..
                }
            ),
            "expected invalid_height_count=3, got {err}"
        );
        assert!(err.to_string().contains("invalid_transparent_heights=3"));
        assert_eq!(store.scan_run_count().unwrap(), 0);
        assert_eq!(store.donation_count().unwrap(), 0);
        server.abort();
    }

    #[tokio::test]
    async fn issue8_issue19_transparent_stream_retries_mid_stream_and_fallback_without_duplicates()
    {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 5)
            .expect("derive transparent batch");
        let addr0 = derived[0].encoded.clone();
        let tx_bytes = build_taddr_payment_tx_bytes(&addr0, 75_000, 10);

        for use_txids_fallback in [false, true] {
            let mut scripts = HashMap::new();
            scripts.insert(
                addr0.clone(),
                vec![
                    // Attempt 1: yields one valid payment, then fails mid-stream transiently.
                    vec![
                        Ok(RawTransaction {
                            data: tx_bytes.clone(),
                            height: 10,
                        }),
                        Err(Status::unavailable("mid-stream transient drop")),
                    ],
                    // Attempt 2: yields full clean stream.
                    vec![Ok(RawTransaction {
                        data: tx_bytes.clone(),
                        height: 10,
                    })],
                ],
            );
            let mut mock = ScriptedTaddrMock::new(20);
            mock.use_txids_fallback = use_txids_fallback;
            mock.scripts = Arc::new(scripts);
            let txs_calls = Arc::clone(&mock.get_taddr_txs_calls);
            let txids_calls = Arc::clone(&mock.get_taddr_txids_calls);
            let (endpoint, server) = spawn_scripted_mock(mock).await;
            let mut store = AuditStore::open_in_memory().expect("open store");
            let (mut client, tip, init_rpcs) =
                connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                    .await
                    .expect("connect");

            let out = super::scan_zaino_with_options(
                &mut store,
                &mut client,
                &uivk,
                CliNetwork::Regtest,
                &endpoint,
                1,
                tip,
                tip,
                20,
                10,
                20,
                false,
                false,
                init_rpcs,
                super::ScanRuntimeOptions {
                    retry_backoff_base_ms_override: Some(1),
                    ..Default::default()
                },
            )
            .await
            .expect("mid-stream transient failure must retry cleanly");

            assert_eq!(out.summary.transparent.count, 1);
            assert_eq!(out.summary.transparent.total_zat, 75_000);
            assert_eq!(out.summary.newly_inserted, 1);
            assert_eq!(out.summary.already_recorded, 0);
            assert_eq!(store.donation_count().unwrap(), 1);
            if use_txids_fallback {
                assert!(txids_calls.load(Ordering::Relaxed) >= 2);
            } else {
                assert!(txs_calls.load(Ordering::Relaxed) >= 2);
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn issue8_malformed_non_paying_tx_is_quarantined_without_gap_activity() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 25)
            .expect("derive transparent batch");
        let addr0 = derived[0].encoded.clone();
        // Use a different non-watched regtest p2pkh address as the recipient.
        let other_addr = derived[24].encoded.clone();
        let mut malformed_non_paying = build_taddr_payment_tx_bytes(&other_addr, 50_000, 10);
        // Append corrupt trailing bytes so Transaction::read fails while header + vout remain intact.
        malformed_non_paying.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);

        let mut scripts = HashMap::new();
        scripts.insert(
            addr0,
            vec![vec![Ok(RawTransaction {
                data: malformed_non_paying,
                height: 10,
            })]],
        );
        let mut mock = ScriptedTaddrMock::new(20);
        mock.scripts = Arc::new(scripts);
        let (endpoint, server) = spawn_scripted_mock(mock).await;
        let mut store = AuditStore::open_in_memory().expect("open store");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        let out = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            20,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("provably non-paying malformed tx must be quarantined");

        assert_eq!(out.summary.quarantined_transparent_txs, 1);
        assert!(out.summary.transparent_stream_incomplete);
        assert_eq!(out.summary.total.count, 0);
        assert_eq!(out.transparent_addresses_scanned, 20);
        assert_eq!(out.max_used_transparent_index, None);
        server.abort();
    }

    #[tokio::test]
    async fn issue8_malformed_possibly_paying_tx_fails_closed() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 5)
            .expect("derive transparent batch");
        let addr0 = derived[0].encoded.clone();

        let mut malformed_paying = build_taddr_payment_tx_bytes(&addr0, 50_000, 10);
        malformed_paying.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let valid_full = build_taddr_payment_tx_bytes(&addr0, 50_000, 10);
        let truncated_vout = valid_full[..22].to_vec();

        for (label, bad_bytes) in [
            ("corrupt random bytes", vec![0xFF, 0x00, 0x11, 0x22]),
            ("truncated vout", truncated_vout),
            ("malformed tx paying watched addr", malformed_paying),
        ] {
            let mut scripts = HashMap::new();
            scripts.insert(
                addr0.clone(),
                vec![vec![Ok(RawTransaction {
                    data: bad_bytes,
                    height: 10,
                })]],
            );
            let mut mock = ScriptedTaddrMock::new(20);
            mock.scripts = Arc::new(scripts);
            let (endpoint, server) = spawn_scripted_mock(mock).await;
            let mut store = AuditStore::open_in_memory().expect("open store");
            let (mut client, tip, init_rpcs) =
                connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                    .await
                    .expect("connect");

            let err = scan_zaino(
                &mut store,
                &mut client,
                &uivk,
                CliNetwork::Regtest,
                &endpoint,
                1,
                tip,
                tip,
                20,
                10,
                20,
                false,
                false,
                init_rpcs,
            )
            .await
            .expect_err("malformed possibly-paying tx must fail closed");
            assert!(
                matches!(
                    err,
                    ScanError::MalformedRawTransaction {
                        block_height: 10,
                        ..
                    }
                ),
                "{label}: expected MalformedRawTransaction, got {err}"
            );
            server.abort();
        }
    }

    #[tokio::test]
    async fn issue19_oversized_legitimate_compact_chunk_auto_splits_and_completes() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        // Each block carries ~300 bytes; 4 blocks exceed a 600-byte chunk budget,
        // while a 1-block sub-chunk (~332 bytes) fits cleanly inside 600 bytes.
        let mut mock = ScriptedTaddrMock::new(4);
        mock.corrupt_chunk_block_bytes = 300;
        let (endpoint, server) = spawn_scripted_mock(mock).await;
        let mut store = AuditStore::open_in_memory().expect("open store");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        let out = super::scan_zaino_with_options(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            4,
            false,
            false,
            init_rpcs,
            super::ScanRuntimeOptions {
                compact_chunk_byte_budget_override: Some(600),
                ..Default::default()
            },
        )
        .await
        .expect("oversized legitimate chunk must auto-split and complete");

        assert!(
            out.summary.compact_chunk_splits >= 1,
            "expected at least one compact chunk split"
        );
        let cov = store
            .scan_coverage_for_network("regtest")
            .unwrap()
            .expect("coverage");
        assert!(cov.coverage_complete);
        assert_eq!(cov.scanned_ranges, vec![(1, 4)]);
        server.abort();

        // A single 1-block chunk exceeding the byte budget must still fail closed.
        let mut mock2 = ScriptedTaddrMock::new(2);
        mock2.corrupt_chunk_block_bytes = 1_000;
        let (endpoint2, server2) = spawn_scripted_mock(mock2).await;
        let mut store2 = AuditStore::open_in_memory().expect("open store2");
        let (mut client2, tip2, init_rpcs2) =
            connect_and_validate_zaino(&endpoint2, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect2");
        let err = super::scan_zaino_with_options(
            &mut store2,
            &mut client2,
            &uivk,
            CliNetwork::Regtest,
            &endpoint2,
            1,
            tip2,
            tip2,
            20,
            10,
            2,
            false,
            false,
            init_rpcs2,
            super::ScanRuntimeOptions {
                compact_chunk_byte_budget_override: Some(200),
                ..Default::default()
            },
        )
        .await
        .expect_err("single block exceeding byte budget must fail closed");
        assert!(
            matches!(err, ScanError::StreamByteBudgetExceeded { .. }),
            "expected StreamByteBudgetExceeded, got {err}"
        );
        server2.abort();
    }

    #[tokio::test]
    async fn issue26_many_vouts_single_tx_hits_payment_budget() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 5)
            .expect("derive transparent batch");
        let multi_vout_tx = build_taddr_multi_vout_tx_bytes(
            &[
                (&derived[0].encoded, 10_000),
                (&derived[1].encoded, 20_000),
                (&derived[2].encoded, 30_000),
                (&derived[3].encoded, 40_000),
                (&derived[4].encoded, 50_000),
            ],
            10,
        );
        let mut scripts = HashMap::new();
        scripts.insert(
            derived[0].encoded.clone(),
            vec![vec![Ok(RawTransaction {
                data: multi_vout_tx,
                height: 10,
            })]],
        );
        let mut mock = ScriptedTaddrMock::new(20);
        mock.scripts = Arc::new(scripts);
        let (endpoint, server) = spawn_scripted_mock(mock).await;
        let mut store = AuditStore::open_in_memory().expect("open store");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        let err = super::scan_zaino_with_options(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            20,
            false,
            false,
            init_rpcs,
            super::ScanRuntimeOptions {
                max_taddr_total_txs_override: Some(100),
                max_taddr_total_payments_override: Some(3),
                ..Default::default()
            },
        )
        .await
        .expect_err("single tx with 5 watched vouts must hit payment budget of 3");
        assert!(
            matches!(err, ScanError::TaddrStreamLimitExceeded { ref detail } if detail.contains("payment budget")),
            "expected payment budget error, got {err}"
        );
        assert_eq!(store.donation_count().unwrap(), 0);
        server.abort();
    }

    #[tokio::test]
    async fn issue26_issue17_budget_failure_preserves_committed_progress_and_resumes_cleanly() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 5)
            .expect("derive transparent batch");
        let addr0 = derived[0].encoded.clone();
        let tx_c1 = build_taddr_payment_tx_bytes(&addr0, 10_000, 10);
        let tx_c2 = build_taddr_payment_tx_bytes(&addr0, 20_000, 30);
        let tx_c3 = build_taddr_payment_tx_bytes(&addr0, 30_000, 50);

        let mut scripts = HashMap::new();
        scripts.insert(
            addr0,
            vec![vec![
                Ok(RawTransaction {
                    data: tx_c1,
                    height: 10,
                }),
                Ok(RawTransaction {
                    data: tx_c2,
                    height: 30,
                }),
                Ok(RawTransaction {
                    data: tx_c3,
                    height: 50,
                }),
            ]],
        );
        let mut mock = ScriptedTaddrMock::new(60);
        mock.scripts = Arc::new(scripts);
        let (endpoint, server) = spawn_scripted_mock(mock).await;
        let mut store = AuditStore::open_in_memory().expect("open store");

        // Run 1: payment budget of 1 allows Chunk 1 (1..=20) to commit, then fails inside Chunk 2 (21..=40).
        let (mut client1, tip1, init1) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect1");
        let err = super::scan_zaino_with_options(
            &mut store,
            &mut client1,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip1,
            tip1,
            20,
            10,
            20,
            false,
            false,
            init1,
            super::ScanRuntimeOptions {
                max_taddr_total_payments_override: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect_err("chunk 2 must fail on payment budget");
        assert!(matches!(err, ScanError::TaddrStreamLimitExceeded { .. }));
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(store.donation_count().unwrap(), 1);
        let cov_mid = store
            .scan_coverage_for_network("regtest")
            .unwrap()
            .expect("mid coverage");
        assert_eq!(cov_mid.scanned_ranges, vec![(1, 20)]);

        // Run 2: resume from 21..=60 with default budget -> commits chunks 2 & 3 with zero duplicates.
        let (mut client2, tip2, init2) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 21, false)
                .await
                .expect("connect2");
        let resumed = scan_zaino(
            &mut store,
            &mut client2,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            21,
            tip2,
            tip2,
            20,
            10,
            20,
            false,
            false,
            init2,
        )
        .await
        .expect("resumed scan must succeed");
        assert_eq!(resumed.summary.newly_inserted, 2);
        assert_eq!(resumed.summary.already_recorded, 0);
        assert_eq!(store.donation_count().unwrap(), 3);
        let cov_final = store
            .scan_coverage_for_network("regtest")
            .unwrap()
            .expect("final coverage");
        assert!(cov_final.coverage_complete);
        assert_eq!(cov_final.scanned_ranges, vec![(1, 60)]);

        // Run 3: overlapping rescan 1..=60 produces zero duplicates.
        let (mut client3, tip3, init3) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect3");
        let overlap = scan_zaino(
            &mut store,
            &mut client3,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip3,
            tip3,
            20,
            10,
            20,
            false,
            false,
            init3,
        )
        .await
        .expect("overlapping rescan must succeed");
        assert_eq!(overlap.summary.newly_inserted, 0);
        assert_eq!(overlap.summary.already_recorded, 3);
        assert_eq!(store.donation_count().unwrap(), 3);

        server.abort();
    }

    #[test]
    fn issue17_gap_limit_10000_early_activity_completes_while_late_activity_fails() {
        // Activity only at index 0 with gap_limit = 10_000 has 9_999 empty tail indices -> completes cleanly.
        assert!(
            !super::should_continue_transparent_gap_scan(Some(0), 10_000, 10_000, 0, 10_000)
                .unwrap()
        );
        // Activity at index 9_995 with gap_limit = 10_000 has only 4 empty tail indices -> fails closed.
        let err =
            super::should_continue_transparent_gap_scan(Some(9_995), 10_000, 10_000, 0, 10_000)
                .expect_err("late activity at cap must fail");
        assert!(matches!(
            err,
            ScanError::TransparentGapLimitExceeded {
                max_addresses: 10_000
            }
        ));
    }

    #[test]
    fn issue22_deadline_flags_bounds_and_actionable_errors() {
        let defaults = super::ScanDeadlines::default();
        assert_eq!(defaults.compact_stream_timeout_secs, 600);
        assert_eq!(defaults.taddr_stream_timeout_secs, 300);
        assert_eq!(defaults.taddr_total_timeout_secs, 1_800);
        assert!(defaults.validate().is_ok());

        for (bad, flag) in [
            (
                super::ScanDeadlines {
                    compact_stream_timeout_secs: 0,
                    ..defaults
                },
                "--compact-stream-timeout-secs",
            ),
            (
                super::ScanDeadlines {
                    compact_stream_timeout_secs: super::MAX_COMPACT_STREAM_TIMEOUT_SECS + 1,
                    ..defaults
                },
                "--compact-stream-timeout-secs",
            ),
            (
                super::ScanDeadlines {
                    taddr_stream_timeout_secs: 0,
                    ..defaults
                },
                "--taddr-stream-timeout-secs",
            ),
            (
                super::ScanDeadlines {
                    taddr_stream_timeout_secs: u64::MAX,
                    ..defaults
                },
                "--taddr-stream-timeout-secs",
            ),
            (
                super::ScanDeadlines {
                    taddr_total_timeout_secs: 0,
                    ..defaults
                },
                "--taddr-total-timeout-secs",
            ),
            (
                super::ScanDeadlines {
                    taddr_total_timeout_secs: super::MAX_TADDR_SCAN_TOTAL_TIMEOUT_SECS + 1,
                    ..defaults
                },
                "--taddr-total-timeout-secs",
            ),
        ] {
            let err = bad
                .validate()
                .expect_err("out-of-bounds deadline must fail");
            assert!(
                matches!(err, ScanError::InvalidDeadline { flag: f, .. } if f == flag),
                "expected InvalidDeadline naming {flag}, got {err}"
            );
            assert!(err.to_string().contains(flag));
        }

        // Aggregate deadline error names the exact flag.
        let expired = tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap_or_else(tokio::time::Instant::now);
        let agg = super::TransparentScanAggregateValidator::with_deadline(10, 1024, expired, 1_800);
        let err = agg
            .remaining_time()
            .expect_err("expired aggregate deadline");
        assert!(err.to_string().contains("--taddr-total-timeout-secs"));
    }

    #[test]
    fn issue22_sapling_activation_mismatch_fails_by_default_and_override_warns_loudly() {
        // Default fails closed.
        let err = super::validate_lightd_info_with_override(CliNetwork::Mainnet, "main", 1, false)
            .expect_err("mismatch must fail by default");
        assert!(
            matches!(
                err,
                ScanError::ChainMismatch {
                    expected: "mainnet",
                    ..
                }
            ),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains("419200"));
        assert!(err.to_string().contains("sapling_activation_height=1"));

        // Explicit override succeeds with loud warning naming expected vs reported and non-report disclosure.
        let res = super::validate_lightd_info_with_override(CliNetwork::Testnet, "test", 123, true)
            .expect("override must allow Sapling activation height mismatch");
        assert!(res.sapling_activation_override_used);
        assert_eq!(res.expected_sapling_activation_height, Some(280_000));
        assert_eq!(res.reported_sapling_activation_height, 123);
        let warning = res.warning.expect("override must produce warning");
        assert!(warning.contains("123"));
        assert!(warning.contains("280000"));
        assert!(warning.contains("signed schema 1.2.0"));
        assert!(warning.contains("pre-1.2.0"));

        // Chain-name mismatch STILL fails closed even with Sapling override enabled.
        let chain_err =
            super::validate_lightd_info_with_override(CliNetwork::Mainnet, "test", 1, true)
                .expect_err("chain_name mismatch must still fail closed");
        assert!(matches!(
            chain_err,
            ScanError::ChainMismatch {
                expected: "mainnet",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn issue8_issue19_retry_does_not_double_count_aggregate_tx_byte_budget() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 5)
            .expect("derive transparent batch");
        let addr0 = derived[0].encoded.clone();
        let tx_bytes = build_taddr_payment_tx_bytes(&addr0, 50_000, 10);
        let tx_len = tx_bytes.len() as u64;

        let mut scripts = HashMap::new();
        scripts.insert(
            addr0,
            vec![
                vec![
                    Ok(RawTransaction {
                        data: tx_bytes.clone(),
                        height: 10,
                    }),
                    Err(Status::unavailable("transient mid-stream drop")),
                ],
                vec![Ok(RawTransaction {
                    data: tx_bytes,
                    height: 10,
                })],
            ],
        );
        let mut mock = ScriptedTaddrMock::new(20);
        mock.scripts = Arc::new(scripts);
        let (endpoint, server) = spawn_scripted_mock(mock).await;
        let mut store = AuditStore::open_in_memory().expect("open store");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        // Tight aggregate budget equal to EXACTLY 1 tx and its exact byte length:
        // attempt 1 consumes the budget and fails transiently; attempt 2 must succeed
        // because all three counters are restored on retry.
        let out = super::scan_zaino_with_options(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            20,
            false,
            false,
            init_rpcs,
            super::ScanRuntimeOptions {
                max_taddr_total_txs_override: Some(1),
                max_taddr_total_bytes_override: Some(tx_len),
                max_taddr_total_payments_override: Some(1),
                retry_backoff_base_ms_override: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("retry must restore txs/bytes/payments counters and succeed");
        assert_eq!(out.summary.transparent.count, 1);
        assert_eq!(store.donation_count().unwrap(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn issue8_malformed_v4_tx_quarantine_and_fail_closed() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 25)
            .expect("derive transparent batch");
        let addr0 = derived[0].encoded.clone();
        let other_addr = derived[24].encoded.clone();

        // Build a malformed overwintered V4 Sapling transaction with a valid transparent vout
        // and truncated trailing Sapling section so both Transaction::read and TransactionBytes::read
        // fail and try_prove_malformed_tx_non_payment exercises its V4 fallback branch.
        let build_malformed_v4 = |encoded_recipient: &str| -> Vec<u8> {
            let v5 = build_taddr_payment_tx_bytes(encoded_recipient, 50_000, 10);
            let mut raw = Vec::new();
            raw.extend_from_slice(&0x8000_0004u32.to_le_bytes()); // header (V4 overwintered)
            raw.extend_from_slice(&0x892F_2085u32.to_le_bytes()); // Sapling nVersionGroupId
            // Strip the 20-byte V5 header and 3 trailing empty shielded bundle count bytes.
            raw.extend_from_slice(&v5[20..v5.len() - 3]); // vin + vout
            raw.extend_from_slice(&0u32.to_le_bytes()); // lock_time
            raw.extend_from_slice(&0u32.to_le_bytes()); // expiry_height
            raw.extend_from_slice(&0i64.to_le_bytes()); // valueBalance
            raw.push(0xFF); // invalid/truncated Sapling spend count
            raw
        };

        // 1. Non-paying malformed V4 tx must be quarantined without advancing gap state.
        let non_paying_v4 = build_malformed_v4(&other_addr);
        let mut scripts_ok = HashMap::new();
        scripts_ok.insert(
            addr0.clone(),
            vec![vec![Ok(RawTransaction {
                data: non_paying_v4,
                height: 10,
            })]],
        );
        let mut mock_ok = ScriptedTaddrMock::new(20);
        mock_ok.scripts = Arc::new(scripts_ok);
        let (ep1, s1) = spawn_scripted_mock(mock_ok).await;
        let mut store1 = AuditStore::open_in_memory().expect("open store1");
        let (mut c1, tip1, init1) = connect_and_validate_zaino(&ep1, CliNetwork::Regtest, 1, false)
            .await
            .expect("connect1");
        let out = scan_zaino(
            &mut store1,
            &mut c1,
            &uivk,
            CliNetwork::Regtest,
            &ep1,
            1,
            tip1,
            tip1,
            20,
            10,
            20,
            false,
            false,
            init1,
        )
        .await
        .expect("non-paying malformed V4 tx must be quarantined");
        assert_eq!(out.summary.quarantined_transparent_txs, 1);
        assert!(out.summary.transparent_stream_incomplete);
        assert_eq!(out.max_used_transparent_index, None);
        s1.abort();

        // 2. Paying malformed V4 tx must fail closed.
        let paying_v4 = build_malformed_v4(&addr0);
        let mut scripts_bad = HashMap::new();
        scripts_bad.insert(
            addr0,
            vec![vec![Ok(RawTransaction {
                data: paying_v4,
                height: 10,
            })]],
        );
        let mut mock_bad = ScriptedTaddrMock::new(20);
        mock_bad.scripts = Arc::new(scripts_bad);
        let (ep2, s2) = spawn_scripted_mock(mock_bad).await;
        let mut store2 = AuditStore::open_in_memory().expect("open store2");
        let (mut c2, tip2, init2) = connect_and_validate_zaino(&ep2, CliNetwork::Regtest, 1, false)
            .await
            .expect("connect2");
        let err = scan_zaino(
            &mut store2,
            &mut c2,
            &uivk,
            CliNetwork::Regtest,
            &ep2,
            1,
            tip2,
            tip2,
            20,
            10,
            20,
            false,
            false,
            init2,
        )
        .await
        .expect_err("paying malformed V4 tx must fail closed");
        assert!(matches!(
            err,
            ScanError::MalformedRawTransaction {
                block_height: 10,
                ..
            }
        ));
        s2.abort();
    }

    #[tokio::test]
    async fn issue22_compact_and_taddr_stream_deadlines_fire_and_name_flags() {
        // Prove no-retry by counting mock stream attempts instead of a wall-clock <180ms
        // ceiling: under parallel test load the compact half once measured 182.7ms due to
        // setup and scheduler overhead even though the 40ms deadline fired without retrying.
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");

        // 1. Compact chunk stream deadline fires and names --compact-stream-timeout-secs.
        let mut mock_compact = ScriptedTaddrMock::new(5);
        mock_compact.block_range_delay_ms = 200;
        let block_range_calls = Arc::clone(&mock_compact.get_block_range_calls);
        let (ep1, s1) = spawn_scripted_mock(mock_compact).await;
        let mut store1 = AuditStore::open_in_memory().expect("open store1");
        let (mut c1, tip1, init1) = connect_and_validate_zaino(&ep1, CliNetwork::Regtest, 1, false)
            .await
            .expect("connect1");
        let block_range_before = block_range_calls.load(Ordering::Relaxed);
        let err1 = super::scan_zaino_with_options(
            &mut store1,
            &mut c1,
            &uivk,
            CliNetwork::Regtest,
            &ep1,
            1,
            tip1,
            tip1,
            20,
            10,
            5,
            false,
            false,
            init1,
            super::ScanRuntimeOptions {
                compact_stream_timeout_override: Some(std::time::Duration::from_millis(40)),
                retry_backoff_base_ms_override: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect_err("compact stream deadline must fire");
        assert!(
            err1.to_string().contains("--compact-stream-timeout-secs"),
            "unexpected compact deadline error: {err1}"
        );
        let block_range_after = block_range_calls.load(Ordering::Relaxed);
        let block_range_attempts = block_range_after
            .checked_sub(block_range_before)
            .expect("block_range_calls counter must not decrease");
        assert_eq!(
            block_range_attempts, 1,
            "compact deadline must not retry: expected 1 GetBlockRange attempt, observed {block_range_attempts} (before={block_range_before}, after={block_range_after})"
        );
        s1.abort();

        // 2. Per-address transparent stream deadline fires and names --taddr-stream-timeout-secs.
        let mut mock_taddr = ScriptedTaddrMock::new(5);
        mock_taddr.taddr_delay_ms = 200;
        let taddr_txs_calls = Arc::clone(&mock_taddr.get_taddr_txs_calls);
        let taddr_txids_calls = Arc::clone(&mock_taddr.get_taddr_txids_calls);
        let (ep2, s2) = spawn_scripted_mock(mock_taddr).await;
        let mut store2 = AuditStore::open_in_memory().expect("open store2");
        let (mut c2, tip2, init2) = connect_and_validate_zaino(&ep2, CliNetwork::Regtest, 1, false)
            .await
            .expect("connect2");
        let taddr_txs_before = taddr_txs_calls.load(Ordering::Relaxed);
        let taddr_txids_before = taddr_txids_calls.load(Ordering::Relaxed);
        let err2 = super::scan_zaino_with_options(
            &mut store2,
            &mut c2,
            &uivk,
            CliNetwork::Regtest,
            &ep2,
            1,
            tip2,
            tip2,
            20,
            10,
            5,
            false,
            false,
            init2,
            super::ScanRuntimeOptions {
                taddr_stream_timeout_override: Some(std::time::Duration::from_millis(40)),
                retry_backoff_base_ms_override: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect_err("taddr stream deadline must fire");
        assert!(
            err2.to_string().contains("--taddr-stream-timeout-secs"),
            "unexpected taddr deadline error: {err2}"
        );
        let taddr_txs_after = taddr_txs_calls.load(Ordering::Relaxed);
        let taddr_txs_attempts = taddr_txs_after
            .checked_sub(taddr_txs_before)
            .expect("get_taddr_txs_calls counter must not decrease");
        let taddr_txids_after = taddr_txids_calls.load(Ordering::Relaxed);
        let taddr_txids_attempts = taddr_txids_after
            .checked_sub(taddr_txids_before)
            .expect("get_taddr_txids_calls counter must not decrease");
        assert_eq!(
            taddr_txs_attempts, 1,
            "taddr deadline must not retry: expected 1 GetTaddressTransactions attempt, observed {taddr_txs_attempts} (before={taddr_txs_before}, after={taddr_txs_after}, txids_attempts={taddr_txids_attempts})"
        );
        assert_eq!(
            taddr_txids_attempts, 0,
            "taddr deadline must not trigger GetTaddressTxids fallback: expected 0 attempts, observed {taddr_txids_attempts} (before={taddr_txids_before}, after={taddr_txids_after}, txs_attempts={taddr_txs_attempts})"
        );
        s2.abort();
    }

    #[test]
    fn issue26_summary_overflow_fails_closed() {
        let mut acc = super::ScanSummaryAccumulator::default();
        let p1 = DetectedPayment {
            network: "regtest",
            txid: "aa".repeat(32),
            pool: DetectedPool::Transparent,
            output_index: 0,
            amount_zat: u64::MAX,
            block_height: 10,
            detected: true,
            sender_identified: false,
            classification: super::PaymentClassification::Unverifiable,
            limitations: "synthetic",
            memo_status: MemoStatus::NotApplicable,
            memo_text: None,
        };
        let p2 = DetectedPayment {
            amount_zat: 1,
            pool: DetectedPool::Sapling,
            ..p1.clone()
        };
        acc.record_payment(&p1).expect("first fits in bucket");
        acc.record_payment(&p2).expect("second fits in its bucket");
        assert!(matches!(acc.finish(), Err(ScanError::AmountOverflow)));
    }

    #[test]
    fn issue5_classification_and_risk_closed_enum_serialization_golden() {
        let class_cases = [
            (
                super::PaymentClassification::Unverifiable,
                "\"Insufficient information / Unverifiable\"",
                "Insufficient information / Unverifiable",
            ),
            (
                super::PaymentClassification::NoRiskIndicators,
                "\"No automated risk flags triggered (not an AML/compliance clearance)\"",
                "No automated risk flags triggered (not an AML/compliance clearance)",
            ),
            (
                super::PaymentClassification::PotentialRisk,
                "\"Potential risk indicators detected\"",
                "Potential risk indicators detected",
            ),
            (
                super::PaymentClassification::HighRisk,
                "\"High-risk association detected\"",
                "High-risk association detected",
            ),
        ];
        for (variant, expected_json, expected_str) in class_cases {
            assert_eq!(variant.as_str(), expected_str);
            assert_eq!(variant.to_string(), expected_str);
            assert_eq!(serde_json::to_string(&variant).unwrap(), expected_json);
            assert_eq!(
                serde_json::from_str::<super::PaymentClassification>(expected_json).unwrap(),
                variant
            );
            assert_eq!(
                super::PaymentClassification::from_str_label(expected_str),
                Some(variant)
            );
        }

        let vs_cases = [
            (
                super::VerificationStatus::ShieldedUnverifiable,
                "\"Cryptographically Verified Receipt (Shielded Unverifiable Origin)\"",
                "Cryptographically Verified Receipt (Shielded Unverifiable Origin)",
            ),
            (
                super::VerificationStatus::ShieldedFundedTransparent,
                "\"Cryptographically Verified Receipt (Shielded-Funded Transparent Output)\"",
                "Cryptographically Verified Receipt (Shielded-Funded Transparent Output)",
            ),
            (
                super::VerificationStatus::TransparentInputsInspected,
                "\"Cryptographically Verified Receipt (Transparent Inputs Inspected)\"",
                "Cryptographically Verified Receipt (Transparent Inputs Inspected)",
            ),
        ];
        for (variant, expected_json, expected_str) in vs_cases {
            assert_eq!(variant.as_str(), expected_str);
            assert_eq!(variant.to_string(), expected_str);
            assert_eq!(serde_json::to_string(&variant).unwrap(), expected_json);
            assert_eq!(
                serde_json::from_str::<super::VerificationStatus>(expected_json).unwrap(),
                variant
            );
            assert_eq!(
                super::VerificationStatus::from_str_label(expected_str),
                Some(variant)
            );
        }

        let risk_cases = [
            (
                super::RiskAssessment::NoFlags,
                "\"No automated risk indicators triggered\"",
                "No automated risk indicators triggered",
            ),
            (
                super::RiskAssessment::InsufficientVisibility,
                "\"Insufficient on-chain visibility for automated risk screening\"",
                "Insufficient on-chain visibility for automated risk screening",
            ),
            (
                super::RiskAssessment::PotentialFlags,
                "\"Potential risk indicators detected\"",
                "Potential risk indicators detected",
            ),
            (
                super::RiskAssessment::HighRisk,
                "\"High-risk association detected\"",
                "High-risk association detected",
            ),
        ];
        for (variant, expected_json, expected_str) in risk_cases {
            assert_eq!(variant.as_str(), expected_str);
            assert_eq!(variant.to_string(), expected_str);
            assert_eq!(serde_json::to_string(&variant).unwrap(), expected_json);
            assert_eq!(
                serde_json::from_str::<super::RiskAssessment>(expected_json).unwrap(),
                variant
            );
            assert_eq!(
                super::RiskAssessment::from_str_label(expected_str),
                Some(variant)
            );
        }

        let invalid_strings = [
            "",
            "No known risk indicators detected",
            "Unknown custom label",
            "High-risk",
            "Potential risk",
            "No automated risk",
            " Insufficient information / Unverifiable",
            "insufficient information / unverifiable",
            "__proto__",
        ];
        for bad in invalid_strings {
            let bad_json = serde_json::to_string(bad).unwrap();
            assert_eq!(
                super::PaymentClassification::from_str_label(bad),
                None,
                "classification must reject '{bad}'"
            );
            assert!(
                serde_json::from_str::<super::PaymentClassification>(&bad_json).is_err(),
                "classification JSON must reject '{bad}'"
            );
            assert_eq!(
                super::VerificationStatus::from_str_label(bad),
                None,
                "verification_status must reject '{bad}'"
            );
            assert!(
                serde_json::from_str::<super::VerificationStatus>(&bad_json).is_err(),
                "verification_status JSON must reject '{bad}'"
            );
            assert_eq!(
                super::RiskAssessment::from_str_label(bad),
                None,
                "risk_assessment must reject '{bad}'"
            );
            assert!(
                serde_json::from_str::<super::RiskAssessment>(&bad_json).is_err(),
                "risk_assessment JSON must reject '{bad}'"
            );
        }
    }

    #[tokio::test]
    async fn issue5_per_pool_mixed_funding_integration_sapling_orchard_ironwood() {
        use zcash_primitives::transaction::Transaction;
        use zcash_primitives::transaction::TxId;
        use zcash_primitives::transaction::bytes::{
            IronwoodBundleBytes, LegacyTransparentBundleBytes, LegacyTransparentInputBytes,
            OrchardActionBytes, OrchardBundleBytes, SaplingBundleBytes, SaplingSpendBytes,
            TransactionBodyBytes, TransactionBytes, TransparentOutPointBytes,
            TransparentOutputBytes, TransparentOutputValueBytes, TransparentScriptBytes,
            V6TransactionBodyBytes,
        };

        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 1)
            .expect("derive transparent batch");
        let taddr_encoded = derived[0].encoded.clone();
        let taddr = TransparentAddress::decode(&CliNetwork::Regtest, &taddr_encoded)
            .expect("decode regtest taddr");
        let taddr_script = Script::from(taddr.script());

        let dummy_input = |tag: u8| {
            let mut prev = [0u8; 32];
            prev[0] = tag;
            LegacyTransparentInputBytes::from_parts(
                TransparentOutPointBytes::from_parts(TxId::from_bytes(prev), 0),
                TransparentScriptBytes::from_bytes(vec![0x51]),
                0xffff_fffe,
            )
        };
        let t_output = |amount_zat: u64| {
            TransparentOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(amount_zat as i64),
                TransparentScriptBytes::from(&taddr_script),
            )
        };
        let sapling_dfvk = sapling_crypto::zip32::ExtendedSpendingKey::master(&[0x42u8; 32])
            .expect("master sapling key")
            .to_diversifiable_full_viewing_key();
        let sapling_rk: [u8; 32] = sapling_dfvk.fvk().to_bytes()[0..32]
            .try_into()
            .expect("32-byte sapling rk");
        let sapling_cv: [u8; 32] = {
            use ed25519_dalek::rand_core::{TryCryptoRng, TryRng};
            struct DetRng(u64);
            impl TryRng for DetRng {
                type Error = Infallible;
                fn try_next_u32(&mut self) -> Result<u32, Infallible> {
                    Ok(self.try_next_u64()? as u32)
                }
                fn try_next_u64(&mut self) -> Result<u64, Infallible> {
                    let mut x = self.0;
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    self.0 = x;
                    Ok(x)
                }
                fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
                    for chunk in dst.chunks_mut(8) {
                        let bytes = self.try_next_u64()?.to_le_bytes();
                        let n = chunk.len();
                        chunk.copy_from_slice(&bytes[..n]);
                    }
                    Ok(())
                }
            }
            impl TryCryptoRng for DetRng {}
            let mut rng = DetRng(0xA5A5_5A5A_1234_5678);
            let rcv = sapling_crypto::value::ValueCommitTrapdoor::random(&mut rng);
            sapling_crypto::value::ValueCommitment::derive(
                sapling_crypto::value::NoteValue::from_raw(100_000),
                rcv,
            )
            .to_bytes()
        };
        let orchard_sk = orchard::keys::SpendingKey::from_bytes([7u8; 32]).unwrap();
        let orchard_rk: [u8; 32] = orchard::keys::FullViewingKey::from(&orchard_sk).to_bytes()
            [0..32]
            .try_into()
            .expect("32-byte orchard rk");
        let orchard_cv: [u8; 32] = orchard::value::ValueCommitment::derive_public(
            orchard::value::NoteValue::from_raw(100_000) - orchard::value::NoteValue::from_raw(0),
        )
        .to_bytes();

        let sapling_spend_bundle = |tag: u8| {
            let mut nf = [0u8; 32];
            nf[0] = tag;
            SaplingBundleBytes::from_parts(
                vec![SaplingSpendBytes::from_parts(sapling_cv, nf, sapling_rk)],
                Vec::new(),
                100_000,
                Some([0u8; 32]),
                vec![[0u8; 192]],
                vec![[0u8; 64]],
                Vec::new(),
                Some([0u8; 64]),
            )
            .expect("valid v6 sapling spend bundle")
        };
        let orchard_action_bundle = |flags: u8, tag: u8| {
            let mut nf = [0u8; 32];
            nf[0] = tag;
            OrchardBundleBytes::from_parts(
                vec![OrchardActionBytes::from_parts(
                    orchard_cv, nf, orchard_rk, [0u8; 32], orchard_rk, [0u8; 580], [0u8; 80],
                )],
                flags,
                100_000,
                [0u8; 32],
                vec![0u8; 4992],
                vec![[0u8; 64]],
                [0u8; 64],
            )
            .expect("valid orchard/ironwood bundle")
        };
        let build_v6 = |height: u32,
                        inputs: Vec<LegacyTransparentInputBytes>,
                        amount_zat: u64,
                        sapling: Option<SaplingBundleBytes>,
                        orchard: Option<OrchardBundleBytes>,
                        ironwood: Option<IronwoodBundleBytes>| {
            let branch_id =
                BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(height));
            let body = V6TransactionBodyBytes::from_parts(
                LegacyTransparentBundleBytes::from_parts(inputs, vec![t_output(amount_zat)]),
                sapling,
                orchard,
                ironwood,
            );
            let tx_bytes = TransactionBytes::from_parts(
                TxVersion::V6,
                Some(u32::from(branch_id)),
                0,
                BlockHeight::from_u32(height + 20),
                TransactionBodyBytes::V6(body),
            )
            .expect("valid v6 tx bytes");
            let mut raw = Vec::new();
            tx_bytes.write(&mut raw).expect("serialize v6 tx");
            let parsed = Transaction::read(&raw[..], branch_id).expect("parse v6 tx");
            (raw, parsed.txid().to_string())
        };

        // Distinct amounts act as deterministic identifiers for all 8 scenarios.
        let (tx_t_only, id_t_only) = build_v6(10, vec![dummy_input(1)], 10_001, None, None, None);
        let (tx_s_only, id_s_only) = build_v6(
            10,
            Vec::new(),
            10_002,
            Some(sapling_spend_bundle(2)),
            None,
            None,
        );
        let (tx_s_mixed, id_s_mixed) = build_v6(
            10,
            vec![dummy_input(3)],
            10_003,
            Some(sapling_spend_bundle(3)),
            None,
            None,
        );
        let (tx_o_only, id_o_only) = build_v6(
            10,
            Vec::new(),
            10_004,
            None,
            Some(orchard_action_bundle(0x03, 4)),
            None,
        );
        let (tx_o_mixed, id_o_mixed) = build_v6(
            10,
            vec![dummy_input(5)],
            10_005,
            None,
            Some(orchard_action_bundle(0x03, 5)),
            None,
        );
        let (tx_i_only, id_i_only) = build_v6(
            10,
            Vec::new(),
            10_006,
            None,
            None,
            Some(orchard_action_bundle(0x03, 6)),
        );
        let (tx_i_mixed, id_i_mixed) = build_v6(
            10,
            vec![dummy_input(7)],
            10_007,
            None,
            None,
            Some(orchard_action_bundle(0x03, 7)),
        );
        // Outputs-only (flags=0x02, spends disabled) on Orchard + Ironwood remains transparent-only.
        let (tx_t_with_shielded_outs, id_t_with_shielded_outs) = build_v6(
            10,
            vec![dummy_input(8)],
            10_008,
            None,
            Some(orchard_action_bundle(0x02, 8)),
            Some(orchard_action_bundle(0x02, 9)),
        );

        let all_raw = vec![
            Ok(RawTransaction {
                data: tx_t_only,
                height: 10,
            }),
            Ok(RawTransaction {
                data: tx_s_only,
                height: 10,
            }),
            Ok(RawTransaction {
                data: tx_s_mixed,
                height: 10,
            }),
            Ok(RawTransaction {
                data: tx_o_only,
                height: 10,
            }),
            Ok(RawTransaction {
                data: tx_o_mixed,
                height: 10,
            }),
            Ok(RawTransaction {
                data: tx_i_only,
                height: 10,
            }),
            Ok(RawTransaction {
                data: tx_i_mixed,
                height: 10,
            }),
            Ok(RawTransaction {
                data: tx_t_with_shielded_outs,
                height: 10,
            }),
        ];

        let mut scripts = HashMap::new();
        scripts.insert(taddr_encoded, vec![all_raw]);
        let mut mock = ScriptedTaddrMock::new(15);
        mock.scripts = Arc::new(scripts);
        let (endpoint, server) = spawn_scripted_mock(mock).await;
        let mut store = AuditStore::open_in_memory().expect("open store");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            20,
            20,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("scan mixed-funding transactions");
        server.abort();

        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let (report, _) = crate::report::build_signed_report(&store, &sk, false, None, 1, None)
            .expect("build signed report");
        let report_json = serde_json::to_string(&report).expect("serialize report");
        let verified = crate::report::verify_report_json(&report_json)
            .expect("mixed-funding report must pass semantic verification");

        let by_txid: HashMap<_, _> = verified
            .payments
            .iter()
            .map(|p| (p.txid.as_str(), p))
            .collect();
        assert_eq!(by_txid.len(), 8);

        let expected = [
            (
                id_t_only.as_str(),
                true,
                super::PaymentClassification::NoRiskIndicators,
                super::VerificationStatus::TransparentInputsInspected,
                super::RiskAssessment::NoFlags,
                "Transparent inputs are observable",
            ),
            (
                id_s_only.as_str(),
                false,
                super::PaymentClassification::Unverifiable,
                super::VerificationStatus::ShieldedFundedTransparent,
                super::RiskAssessment::InsufficientVisibility,
                "funded from a shielded pool",
            ),
            (
                id_s_mixed.as_str(),
                false,
                super::PaymentClassification::Unverifiable,
                super::VerificationStatus::ShieldedFundedTransparent,
                super::RiskAssessment::InsufficientVisibility,
                "mixed transaction",
            ),
            (
                id_o_only.as_str(),
                false,
                super::PaymentClassification::Unverifiable,
                super::VerificationStatus::ShieldedFundedTransparent,
                super::RiskAssessment::InsufficientVisibility,
                "funded from a shielded pool",
            ),
            (
                id_o_mixed.as_str(),
                false,
                super::PaymentClassification::Unverifiable,
                super::VerificationStatus::ShieldedFundedTransparent,
                super::RiskAssessment::InsufficientVisibility,
                "mixed transaction",
            ),
            (
                id_i_only.as_str(),
                false,
                super::PaymentClassification::Unverifiable,
                super::VerificationStatus::ShieldedFundedTransparent,
                super::RiskAssessment::InsufficientVisibility,
                "funded from a shielded pool",
            ),
            (
                id_i_mixed.as_str(),
                false,
                super::PaymentClassification::Unverifiable,
                super::VerificationStatus::ShieldedFundedTransparent,
                super::RiskAssessment::InsufficientVisibility,
                "mixed transaction",
            ),
            (
                id_t_with_shielded_outs.as_str(),
                true,
                super::PaymentClassification::NoRiskIndicators,
                super::VerificationStatus::TransparentInputsInspected,
                super::RiskAssessment::NoFlags,
                "Transparent inputs are observable",
            ),
        ];

        for (txid, exp_sender, exp_class, exp_vs, exp_risk, exp_lim_substr) in expected {
            let p = by_txid.get(txid).expect("payment present");
            assert_eq!(p.sender_identified, exp_sender, "txid {txid}");
            assert_eq!(p.classification, exp_class, "txid {txid}");
            assert_eq!(p.verification_status, Some(exp_vs), "txid {txid}");
            assert_eq!(p.risk_assessment, Some(exp_risk), "txid {txid}");
            assert!(
                p.limitations.contains(exp_lim_substr),
                "txid {txid} limitations '{}' missing '{exp_lim_substr}'",
                p.limitations
            );
        }
    }

    #[test]
    fn issue15_start_height_required_on_mainnet_testnet_and_rejects_zero() {
        use super::{ScanError, resolve_start_height};

        assert!(matches!(
            resolve_start_height(CliNetwork::Mainnet, None, false),
            Err(ScanError::MissingStartHeight { network: "mainnet" })
        ));
        assert!(matches!(
            resolve_start_height(CliNetwork::Testnet, None, false),
            Err(ScanError::MissingStartHeight { network: "testnet" })
        ));
        assert_eq!(
            resolve_start_height(CliNetwork::Mainnet, None, true).unwrap(),
            1
        );
        assert_eq!(
            resolve_start_height(CliNetwork::Testnet, None, true).unwrap(),
            1
        );
        assert_eq!(
            resolve_start_height(CliNetwork::Mainnet, Some(2_720_000), false).unwrap(),
            2_720_000
        );
        assert_eq!(
            resolve_start_height(CliNetwork::Regtest, None, false).unwrap(),
            1
        );
        for net in [
            CliNetwork::Mainnet,
            CliNetwork::Testnet,
            CliNetwork::Regtest,
        ] {
            assert!(matches!(
                resolve_start_height(net, Some(0), false),
                Err(ScanError::InvalidStartHeight { value: 0 })
            ));
            assert!(matches!(
                resolve_start_height(net, Some(u64::from(u32::MAX) + 1), false),
                Err(ScanError::InvalidStartHeight { .. })
            ));
            assert!(matches!(
                resolve_start_height(net, Some(10), true),
                Err(ScanError::ConflictingStartHeightAndFullHistory)
            ));
        }
    }

    #[test]
    fn issue15_bounds_reject_zero_and_absurd_chunk_reorg_values() {
        use super::{
            MAX_REORG_WINDOW, MAX_SCAN_CHUNK_SIZE, ScanError, validate_chunk_size,
            validate_reorg_window,
        };

        assert!(validate_chunk_size(1).is_ok());
        assert!(validate_chunk_size(MAX_SCAN_CHUNK_SIZE).is_ok());
        let err_c0 = validate_chunk_size(0).unwrap_err();
        assert!(matches!(
            err_c0,
            ScanError::InvalidChunkSize { value: 0, .. }
        ));
        assert!(err_c0.to_string().contains("--chunk-size"));
        let err_chi = validate_chunk_size(MAX_SCAN_CHUNK_SIZE + 1).unwrap_err();
        assert!(matches!(err_chi, ScanError::InvalidChunkSize { .. }));
        assert!(err_chi.to_string().contains("--chunk-size"));

        assert!(validate_reorg_window(1).is_ok());
        assert!(validate_reorg_window(MAX_REORG_WINDOW).is_ok());
        let err_r0 = validate_reorg_window(0).unwrap_err();
        assert!(matches!(
            err_r0,
            ScanError::InvalidReorgWindow { value: 0, .. }
        ));
        assert!(err_r0.to_string().contains("--reorg-window"));
        let err_rhi = validate_reorg_window(MAX_REORG_WINDOW + 1).unwrap_err();
        assert!(matches!(err_rhi, ScanError::InvalidReorgWindow { .. }));
        assert!(err_rhi.to_string().contains("--reorg-window"));
    }

    #[test]
    fn issue15_regtest_lightd_info_validates_activation_height_and_branch_id() {
        use super::validate_lightd_info_for_params;
        use crate::network::{NetworkParams, RegtestActivationHeights};

        let default_regtest = NetworkParams::default_for(CliNetwork::Regtest);
        // Matching default sapling_activation_height=1 and NU6.3 branch id at tip 100 succeeds.
        assert!(
            validate_lightd_info_for_params(default_regtest, "regtest", 1, "37a5165b", 100, false)
                .is_ok()
        );
        // Wrong sapling_activation_height fails naming the flag.
        let err_s =
            validate_lightd_info_for_params(default_regtest, "regtest", 10, "37a5165b", 100, false)
                .unwrap_err()
                .to_string();
        assert!(
            err_s.contains("--regtest-sapling-activation-height"),
            "{err_s}"
        );
        // Custom regtest activation heights matching the node succeed.
        let custom = NetworkParams::new(
            CliNetwork::Regtest,
            RegtestActivationHeights {
                sapling: 10,
                canopy: 20,
                nu5: 30,
                nu6_3: 40,
                nu7: None,
                nu8: None,
            },
        );
        assert!(
            validate_lightd_info_for_params(custom, "test", 10, "37a5165b", 100, false).is_ok()
        );
        // Branch ID mismatch at tip fails closed.
        let err_b = validate_lightd_info_for_params(custom, "test", 10, "37a5165b", 25, false)
            .unwrap_err()
            .to_string();
        assert!(err_b.contains("consensus_branch_id"), "{err_b}");
    }

    #[tokio::test]
    async fn issue15_zero_value_transparent_output_does_not_trigger_gap_limit_activity() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public example UIVK");
        let addrs =
            crate::keys::derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 20)
                .expect("derive batch 0..20");
        // Send a 0-zat output to index 0 (which previously set outcome.had_activity = true!).
        let zero_tx = build_taddr_payment_tx_bytes(&addrs[0].encoded, 0, 5);
        let mut scripts: TaddrAttemptScripts = HashMap::new();
        scripts.insert(
            addrs[0].encoded.clone(),
            vec![vec![Ok(RawTransaction {
                data: zero_tx,
                height: 5,
            })]],
        );

        let mut mock = ScriptedTaddrMock::new(10);
        mock.scripts = Arc::new(scripts);
        let (endpoint, handle) = spawn_scripted_mock(mock).await;
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect mock");
        let mut store = AuditStore::open_in_memory().expect("open mem db");
        let out = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            100,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("scan must succeed");

        assert_eq!(out.summary.transparent.count, 0);
        assert_eq!(
            out.max_used_transparent_index, None,
            "zero-value transparent output must NOT advance max_used_transparent_index"
        );
        assert_eq!(
            out.transparent_addresses_scanned, 20,
            "zero-value transparent output must NOT trigger a second gap-limit batch"
        );
        handle.abort();
    }

    #[test]
    fn issue16_memo_sanitization_strips_unicode_bidi_controls() {
        // Pure-ASCII source using \u{...} escapes for Bidi overrides, isolates, and zero-width marks.
        let payload = "Hello \u{202E}dlrow\u{202C} \u{2066}iso\u{2069}\u{200B}!";
        let mut raw = [0u8; 512];
        raw[..payload.len()].copy_from_slice(payload.as_bytes());
        let (status, text) = super::parse_decrypted_memo(&raw);
        assert_eq!(status, super::MemoStatus::Text);
        let cleaned = text.expect("sanitized memo text");
        assert!(!cleaned.contains('\u{202E}'));
        assert!(!cleaned.contains('\u{202C}'));
        assert!(!cleaned.contains('\u{2066}'));
        assert!(!cleaned.contains('\u{2069}'));
        assert!(!cleaned.contains('\u{200B}'));
        assert_eq!(cleaned, "Hello dlrow iso!");

        // Only Bidi/invisible controls -> treated as empty.
        let only_bidi = "\u{FEFF}\u{202E}\u{200B}\u{202C}";
        let mut raw_empty = [0u8; 512];
        raw_empty[..only_bidi.len()].copy_from_slice(only_bidi.as_bytes());
        assert_eq!(
            super::parse_decrypted_memo(&raw_empty),
            (super::MemoStatus::Empty, None)
        );
    }

    #[tokio::test]
    async fn issue8_quarantine_persisted_across_chunks_and_retries_without_double_counting() {
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode example UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 25)
            .expect("derive transparent batch");
        let addr0 = derived[0].encoded.clone();
        let other_addr = derived[24].encoded.clone();
        let mut malformed_non_paying = build_taddr_payment_tx_bytes(&other_addr, 50_000, 10);
        malformed_non_paying.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);

        // Attempt 1 on chunk 1..=10 yields quarantined tx then transient Unavailable error.
        // Attempt 2 on chunk 1..=10 yields the same quarantined tx and succeeds.
        // Chunk 11..=20 queries from height 1 and sees the same height-10 malformed tx again;
        // it must NOT double-count into chunk 11..=20.
        let mut scripts = HashMap::new();
        scripts.insert(
            addr0,
            vec![
                vec![
                    Ok(RawTransaction {
                        data: malformed_non_paying.clone(),
                        height: 10,
                    }),
                    Err(tonic::Status::unavailable("transient drop")),
                ],
                vec![Ok(RawTransaction {
                    data: malformed_non_paying.clone(),
                    height: 10,
                })],
                vec![Ok(RawTransaction {
                    data: malformed_non_paying,
                    height: 10,
                })],
            ],
        );
        let mut mock = ScriptedTaddrMock::new(20);
        mock.scripts = Arc::new(scripts);
        let (endpoint, server) = spawn_scripted_mock(mock).await;
        let mut store = AuditStore::open_in_memory().expect("open store");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&endpoint, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect");

        let out = super::scan_zaino_with_options(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &endpoint,
            1,
            tip,
            tip,
            20,
            10,
            10,
            false,
            false,
            init_rpcs,
            super::ScanRuntimeOptions {
                retry_backoff_base_ms_override: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("multi-chunk scan with retried quarantined tx succeeds");

        assert_eq!(out.summary.quarantined_transparent_txs, 1);
        assert!(out.summary.transparent_stream_incomplete);
        let snap = store
            .load_report_snapshot(Some("regtest"))
            .unwrap()
            .unwrap();
        let si = snap.scan_integrity.expect("scan_integrity stored");
        assert!(si.quarantine.transparent_stream_incomplete);
        assert_eq!(si.quarantine.quarantined_txs, 1);
        assert_eq!(si.quarantine.affected_scan_runs, 1);
        assert_eq!(si.quarantine.affected_height_ranges, vec![(1, 10)]);
        assert!(!si.sapling_activation_override.used);
        assert_eq!(si.unrecorded_scan_runs, 0);
        server.abort();
    }

    #[tokio::test]
    async fn issue22_sapling_override_recorded_with_heights_and_not_used_when_matching() {
        // 1. Override flag with mismatched height records used=true with both expected & reported heights.
        let mut mock_mismatch = ScriptedTaddrMock::new(10);
        mock_mismatch.chain_name_override = Some("test");
        mock_mismatch.sapling_activation_height_override = Some(123);
        let (ep_mismatch, s1) = spawn_scripted_mock(mock_mismatch).await;
        let (_c1, _t1, _r1, ov_mismatch) = super::connect_and_validate_zaino_with_options(
            &ep_mismatch,
            CliNetwork::Testnet,
            1,
            false,
            true,
        )
        .await
        .expect("override accepts mismatch");
        assert_eq!(
            ov_mismatch,
            crate::store::SaplingActivationOverrideRecord {
                used: true,
                expected_height: Some(super::TESTNET_SAPLING_ACTIVATION_HEIGHT),
                reported_height: Some(123),
            }
        );
        s1.abort();

        // 2. Override flag when server reports the matching expected height records NOT_USED.
        let mut mock_match = ScriptedTaddrMock::new(10);
        mock_match.chain_name_override = Some("test");
        mock_match.sapling_activation_height_override =
            Some(super::TESTNET_SAPLING_ACTIVATION_HEIGHT);
        let (ep_match, s2) = spawn_scripted_mock(mock_match).await;
        let (_c2, _t2, _r2, ov_match) = super::connect_and_validate_zaino_with_options(
            &ep_match,
            CliNetwork::Testnet,
            1,
            false,
            true,
        )
        .await
        .expect("matching height succeeds");
        assert_eq!(
            ov_match,
            crate::store::SaplingActivationOverrideRecord::NOT_USED
        );
        s2.abort();
    }

    #[derive(Clone)]
    struct MockVerifyStreamer {
        chain_name: Arc<std::sync::Mutex<String>>,
        sapling_activation_height: Arc<AtomicU64>,
        tip_height: Arc<AtomicU64>,
        fork_from_height: Arc<AtomicU64>,
        lightd_info_delay_ms: Arc<AtomicU64>,
        get_block_delay_ms: Arc<AtomicU64>,
        lightd_info_status: Arc<std::sync::Mutex<Option<Status>>>,
        get_block_status: Arc<std::sync::Mutex<Option<Status>>>,
        malformed_hash_at_height: Arc<AtomicU64>,
        wrong_response_height_at: Arc<AtomicU64>,
        get_lightd_info_calls: Arc<AtomicU64>,
        get_latest_block_calls: Arc<AtomicU64>,
        get_block_heights: Arc<std::sync::Mutex<Vec<u64>>>,
        get_block_range_calls: Arc<AtomicU64>,
        taddr_calls: Arc<AtomicU64>,
        get_tx_calls: Arc<AtomicU64>,
    }

    impl MockVerifyStreamer {
        fn new(chain_name: &str, sapling_activation_height: u64, tip_height: u64) -> Self {
            Self {
                chain_name: Arc::new(std::sync::Mutex::new(chain_name.to_string())),
                sapling_activation_height: Arc::new(AtomicU64::new(sapling_activation_height)),
                tip_height: Arc::new(AtomicU64::new(tip_height)),
                fork_from_height: Arc::new(AtomicU64::new(u64::MAX)),
                lightd_info_delay_ms: Arc::new(AtomicU64::new(0)),
                get_block_delay_ms: Arc::new(AtomicU64::new(0)),
                lightd_info_status: Arc::new(std::sync::Mutex::new(None)),
                get_block_status: Arc::new(std::sync::Mutex::new(None)),
                malformed_hash_at_height: Arc::new(AtomicU64::new(u64::MAX)),
                wrong_response_height_at: Arc::new(AtomicU64::new(u64::MAX)),
                get_lightd_info_calls: Arc::new(AtomicU64::new(0)),
                get_latest_block_calls: Arc::new(AtomicU64::new(0)),
                get_block_heights: Arc::new(std::sync::Mutex::new(Vec::new())),
                get_block_range_calls: Arc::new(AtomicU64::new(0)),
                taddr_calls: Arc::new(AtomicU64::new(0)),
                get_tx_calls: Arc::new(AtomicU64::new(0)),
            }
        }

        fn block_hash_for_height(&self, height: u64) -> Vec<u8> {
            let mut hash = [0u8; 32];
            hash[0..8].copy_from_slice(&height.to_le_bytes());
            if height >= self.fork_from_height.load(Ordering::Relaxed) {
                hash[31] = 0xFF;
            }
            hash.to_vec()
        }

        fn recorded_get_block_heights(&self) -> Vec<u64> {
            self.get_block_heights.lock().expect("lock").clone()
        }

        fn total_rpcs(&self) -> u64 {
            self.get_lightd_info_calls.load(Ordering::Relaxed)
                + self.get_latest_block_calls.load(Ordering::Relaxed)
                + (self.recorded_get_block_heights().len() as u64)
                + self.get_block_range_calls.load(Ordering::Relaxed)
                + self.taddr_calls.load(Ordering::Relaxed)
                + self.get_tx_calls.load(Ordering::Relaxed)
        }
    }

    impl NamedService for MockVerifyStreamer {
        const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
    }

    struct VerifyLightdInfoSvc(MockVerifyStreamer);
    impl UnaryService<Empty> for VerifyLightdInfoSvc {
        type Response = LightdInfo;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, _req: Request<Empty>) -> Self::Future {
            let state = self.0.clone();
            Box::pin(async move {
                state.get_lightd_info_calls.fetch_add(1, Ordering::Relaxed);
                let delay = state.lightd_info_delay_ms.load(Ordering::Relaxed);
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                if let Some(status) = state.lightd_info_status.lock().expect("lock").clone() {
                    return Err(status);
                }
                let chain_name = state.chain_name.lock().expect("lock").clone();
                Ok(Response::new(LightdInfo {
                    chain_name,
                    sapling_activation_height: state
                        .sapling_activation_height
                        .load(Ordering::Relaxed),
                    block_height: state.tip_height.load(Ordering::Relaxed),
                    ..Default::default()
                }))
            })
        }
    }

    struct VerifyGetBlockSvc(MockVerifyStreamer);
    impl UnaryService<BlockId> for VerifyGetBlockSvc {
        type Response = CompactBlock;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;
        fn call(&mut self, req: Request<BlockId>) -> Self::Future {
            let state = self.0.clone();
            let height = req.into_inner().height;
            Box::pin(async move {
                state.get_block_heights.lock().expect("lock").push(height);
                let delay = state.get_block_delay_ms.load(Ordering::Relaxed);
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                if let Some(status) = state.get_block_status.lock().expect("lock").clone() {
                    return Err(status);
                }
                let hash = if height == state.malformed_hash_at_height.load(Ordering::Relaxed) {
                    vec![0xAB; 16]
                } else {
                    state.block_hash_for_height(height)
                };
                let resp_height =
                    if height == state.wrong_response_height_at.load(Ordering::Relaxed) {
                        height.saturating_add(1)
                    } else {
                        height
                    };
                Ok(Response::new(CompactBlock {
                    height: resp_height,
                    hash,
                    prev_hash: if height > 0 {
                        state.block_hash_for_height(height - 1)
                    } else {
                        vec![0u8; 32]
                    },
                    ..Default::default()
                }))
            })
        }
    }

    impl Service<http::Request<TonicBody>> for MockVerifyStreamer {
        type Response = http::Response<TonicBody>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<TonicBody>) -> Self::Future {
            let state = self.clone();
            match req.uri().path() {
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(VerifyLightdInfoSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock" => Box::pin(async move {
                    state.get_latest_block_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(Status::unimplemented("GetLatestBlock must not be called").into_http())
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlock" => Box::pin(async move {
                    let mut grpc = Grpc::new(tonic_prost::ProstCodec::default());
                    Ok(grpc.unary(VerifyGetBlockSvc(state), req).await)
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange" => Box::pin(async move {
                    state.get_block_range_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(Status::unimplemented("GetBlockRange must not be called").into_http())
                }),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTransactions"
                | "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTxids" => {
                    Box::pin(async move {
                        state.taddr_calls.fetch_add(1, Ordering::Relaxed);
                        Ok(Status::unimplemented("taddr RPC must not be called").into_http())
                    })
                }
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTransaction" => Box::pin(async move {
                    state.get_tx_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(Status::unimplemented("GetTransaction must not be called").into_http())
                }),
                _ => Box::pin(async move {
                    Ok(Status::unimplemented("unimplemented verify mock RPC").into_http())
                }),
            }
        }
    }

    async fn spawn_verify_mock(state: MockVerifyStreamer) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind verify mock port");
        let addr = listener.local_addr().expect("verify mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(state)
                .serve_with_incoming(incoming)
                .await;
        });
        (format!("http://{addr}"), handle)
    }

    async fn spawn_primary_mock_state(
        state: MockStreamerState,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind primary mock port");
        let addr = listener.local_addr().expect("primary mock local addr");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(state)
                .serve_with_incoming(incoming)
                .await;
        });
        (format!("http://{addr}"), handle)
    }

    fn snapshot_store_state(
        store: &AuditStore,
        network: &str,
    ) -> (
        usize,
        usize,
        Option<(u64, String)>,
        crate::store::NetworkState,
    ) {
        (
            store.scan_run_count().expect("scan_run_count"),
            store.donation_count().expect("donation_count"),
            store
                .latest_block_checkpoint_at_or_below(network, u64::from(u32::MAX))
                .expect("latest cp"),
            store.get_network_state(network).expect("network state"),
        )
    }

    fn hash_hex_for_height(height: u64, forked: bool) -> String {
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&height.to_le_bytes());
        if forked {
            raw[31] = 0xFF;
        }
        raw.reverse();
        hex::encode(raw)
    }

    #[test]
    fn issue3_verify_endpoint_rejects_same_as_primary_after_normalization() {
        let identical_pairs = [
            (
                "https://zec.rocks:443",
                "HTTPS://ZEC.ROCKS/",
                CliNetwork::Mainnet,
            ),
            (
                "https://zec.rocks",
                "https://zec.rocks:443/",
                CliNetwork::Mainnet,
            ),
            (
                "http://example.invalid:80/rpc",
                "HTTP://EXAMPLE.INVALID/rpc/",
                CliNetwork::Regtest,
            ),
            (
                "http://127.0.0.1:28137",
                "http://localhost:28137/",
                CliNetwork::Regtest,
            ),
            (
                "http://127.0.0.1:28137",
                "http://[::1]:28137",
                CliNetwork::Regtest,
            ),
            (
                "http://localhost:28137",
                "http://[0:0:0:0:0:0:0:1]:28137",
                CliNetwork::Regtest,
            ),
            (
                "http://127.0.0.2:28137",
                "http://127.0.0.1:28137",
                CliNetwork::Regtest,
            ),
            (
                "http://127.0.0.1:9067",
                "http://127.1:9067",
                CliNetwork::Regtest,
            ),
            (
                "http://127.0.0.1:9067",
                "http://0x7f000001:9067",
                CliNetwork::Regtest,
            ),
            (
                "http://127.0.0.1:9067",
                "http://0177.0.0.1:9067",
                CliNetwork::Regtest,
            ),
            (
                "http://localhost:9067",
                "http://[::ffff:127.0.0.1]:9067",
                CliNetwork::Regtest,
            ),
            (
                "http://localhost:9067",
                "http://0.0.0.0:9067",
                CliNetwork::Regtest,
            ),
            (
                "http://localhost:9067",
                "http://[::]:9067",
                CliNetwork::Regtest,
            ),
            (
                "https://zec.rocks",
                "https://zec.rocks.:443",
                CliNetwork::Mainnet,
            ),
        ];

        for (primary, verify, net) in identical_pairs {
            let err = super::preflight_verify_endpoint(primary, verify, net, false, false)
                .expect_err(&format!(
                    "expected same-endpoint rejection for ({primary}, {verify})"
                ));
            assert!(
                matches!(err, ScanError::VerifyEndpointSameAsPrimary),
                "unexpected error for ({primary}, {verify}): {err}"
            );
            assert!(
                err.to_string().contains("independent"),
                "error should tell user verify endpoint must be independent: {err}"
            );
        }

        // Distinct ports on loopback and distinct hosts are accepted.
        super::preflight_verify_endpoint(
            "http://127.0.0.1:28137",
            "http://127.0.0.1:28138",
            CliNetwork::Regtest,
            false,
            false,
        )
        .expect("different loopback ports must be accepted");

        super::preflight_verify_endpoint(
            "https://node-a.example:443",
            "https://node-b.example:443",
            CliNetwork::Mainnet,
            false,
            false,
        )
        .expect("different hostnames must be accepted");
    }

    #[test]
    fn issue3_verify_endpoint_security_parity_and_sanitized_errors() {
        let secret = "SUP3R_S3CR3T_V3R1FY_T0K3N";
        let invalid_verify_urls = [
            format!("https://verify.example:443/?token={secret}"),
            format!("https://verify.example:443/#{secret}"),
            format!("https://user:{secret}@verify.example:443"),
            "ftp://verify.example:21".to_string(),
            "https://".to_string(),
        ];
        for bad_url in invalid_verify_urls {
            let err = super::preflight_verify_endpoint(
                "https://primary.example:443",
                &bad_url,
                CliNetwork::Mainnet,
                false,
                false,
            )
            .expect_err(&format!("expected rejection for {bad_url}"));
            assert!(
                matches!(err, ScanError::InvalidEndpoint(_)),
                "unexpected error for {bad_url}: {err}"
            );
            assert!(
                !err.to_string().contains(secret),
                "error leaked secret substring: {err}"
            );
        }

        // Remote plaintext http verify endpoint rejected without --allow-insecure-remote on mainnet & testnet.
        for net in [CliNetwork::Mainnet, CliNetwork::Testnet] {
            let err = super::preflight_verify_endpoint(
                "https://primary.example:443",
                "http://198.51.100.2:9067",
                net,
                false,
                false,
            )
            .expect_err("remote plaintext verify endpoint must be rejected");
            assert!(
                matches!(err, ScanError::InsecureRemoteEndpoint { .. }),
                "expected InsecureRemoteEndpoint, got: {err}"
            );

            // With --allow-insecure-remote, preflight passes and warning names verify side.
            super::preflight_verify_endpoint(
                "https://primary.example:443",
                "http://198.51.100.2:9067",
                net,
                true,
                false,
            )
            .expect("remote plaintext verify endpoint allowed with override");
        }

        let primary_remote_warn = super::format_plaintext_http_warning(
            super::EndpointRole::Primary,
            PlaintextHttpOutcome::WarnRemoteAllowed,
            CliNetwork::Mainnet,
        )
        .expect("primary remote warning");
        let verify_remote_warn = super::format_plaintext_http_warning(
            super::EndpointRole::Verify,
            PlaintextHttpOutcome::WarnRemoteAllowed,
            CliNetwork::Mainnet,
        )
        .expect("verify remote warning");
        assert!(primary_remote_warn.contains("primary endpoint"));
        assert!(verify_remote_warn.contains("verify (--verify-endpoint)"));
        assert_ne!(primary_remote_warn, verify_remote_warn);

        let primary_lan_warn = super::format_plaintext_http_warning(
            super::EndpointRole::Primary,
            PlaintextHttpOutcome::WarnPrivateLan,
            CliNetwork::Testnet,
        )
        .expect("primary LAN warning");
        let verify_lan_warn = super::format_plaintext_http_warning(
            super::EndpointRole::Verify,
            PlaintextHttpOutcome::WarnPrivateLan,
            CliNetwork::Testnet,
        )
        .expect("verify LAN warning");
        assert!(primary_lan_warn.contains("primary endpoint"));
        assert!(verify_lan_warn.contains("verify (--verify-endpoint)"));
    }

    #[test]
    fn issue3_verify_endpoint_rejects_allow_missing_prev_hash_before_connecting() {
        let err = super::preflight_verify_endpoint(
            "http://127.0.0.1:28137",
            "http://127.0.0.1:28138",
            CliNetwork::Regtest,
            false,
            true,
        )
        .expect_err("combining --verify-endpoint with --allow-missing-prev-hash must fail");
        assert!(
            matches!(
                err,
                ScanError::VerifyEndpointIncompatibleWithMissingPrevHash
            ),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn issue3_verify_endpoint_wrong_chain_fails_before_get_block() {
        let verify_state = MockVerifyStreamer::new("main", 419_200, 100);
        let (verify_ep, handle) = spawn_verify_mock(verify_state.clone()).await;

        let err = super::connect_and_validate_verify_endpoint(
            &verify_ep,
            crate::network::NetworkParams::default_for(CliNetwork::Testnet),
            false,
        )
        .await
        .err()
        .expect("wrong chain_name on verify endpoint must fail");
        assert!(
            matches!(
                err,
                ScanError::VerifyEndpointChainMismatch { expected: "testnet", ref actual } if actual == "main"
            ),
            "unexpected error: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("verify endpoint"),
            "must name verify side: {msg}"
        );
        assert_eq!(
            verify_state.get_lightd_info_calls.load(Ordering::Relaxed),
            1
        );
        assert!(verify_state.recorded_get_block_heights().is_empty());
        assert_eq!(verify_state.total_rpcs(), 1);
        handle.abort();
    }

    #[tokio::test]
    async fn issue3_verify_endpoint_sapling_activation_mismatch_ignores_primary_override() {
        // Primary succeeds with allow_sapling_activation_mismatch = true.
        let mut primary_mock = ScriptedTaddrMock::new(100);
        primary_mock.chain_name_override = Some("test");
        primary_mock.sapling_activation_height_override = Some(123);
        let (primary_ep, h_primary) = spawn_scripted_mock(primary_mock).await;
        let (_primary_client, _tip, _rpcs, ov) = super::connect_and_validate_zaino_with_options(
            &primary_ep,
            CliNetwork::Testnet,
            1,
            false,
            true,
        )
        .await
        .expect("primary accepts override");
        assert!(ov.used);

        // Verify endpoint with non-canonical Sapling activation MUST still fail closed.
        let verify_state = MockVerifyStreamer::new("test", 123, 100);
        let (verify_ep, h_verify) = spawn_verify_mock(verify_state.clone()).await;
        let err = super::connect_and_validate_verify_endpoint(
            &verify_ep,
            crate::network::NetworkParams::default_for(CliNetwork::Testnet),
            false,
        )
        .await
        .err()
        .expect("verify endpoint must reject Sapling activation mismatch");
        assert!(
            matches!(
                err,
                ScanError::VerifyEndpointChainMismatch {
                    expected: "testnet",
                    ..
                }
            ),
            "unexpected error: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("applies to --endpoint only"),
            "error must clarify override does not apply to verify endpoint: {msg}"
        );
        assert!(
            !msg.contains("pass --allow-sapling-activation-mismatch to override"),
            "error must not suggest passing override for verify endpoint: {msg}"
        );
        assert_eq!(
            verify_state.get_lightd_info_calls.load(Ordering::Relaxed),
            1
        );
        assert!(verify_state.recorded_get_block_heights().is_empty());

        h_primary.abort();
        h_verify.abort();
    }

    #[tokio::test]
    async fn issue3_independent_chain_verification_anchored_heights_and_rpc_budget() {
        // Pure height calculation & deduplication checks.
        assert_eq!(
            super::compute_independent_verification_heights(1, 100, None).expect("fresh"),
            vec![1, 100]
        );
        assert_eq!(
            super::compute_independent_verification_heights(51, 100, Some(50)).expect("inc"),
            vec![50, 51, 100]
        );
        assert_eq!(
            super::compute_independent_verification_heights(50, 100, Some(50)).expect("dedup cp"),
            vec![50, 100]
        );
        assert_eq!(
            super::compute_independent_verification_heights(100, 100, Some(100))
                .expect("dedup all"),
            vec![100]
        );
        // Checkpoint above end_height is excluded.
        assert_eq!(
            super::compute_independent_verification_heights(10, 50, Some(99))
                .expect("cp above end"),
            vec![10, 50]
        );

        let primary_state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            ..Default::default()
        };
        let (primary_ep, h_primary) = spawn_primary_mock_state(primary_state).await;
        let verify_state = MockVerifyStreamer::new("regtest", 1, 100);
        let (verify_ep, h_verify) = spawn_verify_mock(verify_state.clone()).await;

        let (mut primary_client, tip, init_rpcs) =
            connect_and_validate_zaino(&primary_ep, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect primary");
        assert_eq!(tip, 100);

        // 1. Fresh scan (start=1, end=100, no checkpoint) -> 1 GetLightdInfo + 2 GetBlock.
        let mut peer1 = super::connect_and_validate_verify_endpoint(
            &verify_ep,
            crate::network::NetworkParams::default_for(CliNetwork::Regtest),
            false,
        )
        .await
        .expect("connect verify");
        let heights1 =
            super::compute_independent_verification_heights(1, 100, None).expect("heights1");
        let summary1 =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer1, &heights1)
                .await
                .expect("matching hashes pass");
        assert_eq!(summary1.checked_heights, vec![1, 100]);
        assert_eq!(summary1.verify_rpcs, 3);
        assert_eq!(
            verify_state.get_lightd_info_calls.load(Ordering::Relaxed),
            1
        );
        assert_eq!(verify_state.recorded_get_block_heights(), vec![1, 100]);
        assert_eq!(
            verify_state.get_latest_block_calls.load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            verify_state.get_block_range_calls.load(Ordering::Relaxed),
            0
        );
        assert_eq!(verify_state.taddr_calls.load(Ordering::Relaxed), 0);
        assert_eq!(verify_state.get_tx_calls.load(Ordering::Relaxed), 0);
        assert_eq!(verify_state.total_rpcs(), 3);

        let stderr_line = summary1.format_stderr_line();
        assert!(stderr_line.contains("[1, 100]"));
        assert!(
            !stderr_line.contains(&verify_ep) && !stderr_line.contains(&primary_ep),
            "stderr summary must not echo endpoint URLs: {stderr_line}"
        );

        // Proceed with the actual scan after verification succeeds.
        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode uivk");
        let mut store = AuditStore::open_in_memory().expect("open store");
        let _out = scan_zaino(
            &mut store,
            &mut primary_client,
            &uivk,
            CliNetwork::Regtest,
            &primary_ep,
            1,
            100,
            100,
            DEFAULT_TRANSPARENT_GAP_LIMIT,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init_rpcs + summary1.primary_rpcs,
        )
        .await
        .expect("scan succeeds after independent verification");

        // 2. Incremental check with checkpoint at 50 (start=51, end=100) -> 1 GetLightdInfo + 3 GetBlock.
        let verify_state2 = MockVerifyStreamer::new("regtest", 1, 100);
        let (verify_ep2, h_verify2) = spawn_verify_mock(verify_state2.clone()).await;
        let mut peer2 = super::connect_and_validate_verify_endpoint(
            &verify_ep2,
            crate::network::NetworkParams::default_for(CliNetwork::Regtest),
            false,
        )
        .await
        .expect("connect verify2");
        let heights2 =
            super::compute_independent_verification_heights(51, 100, Some(50)).expect("heights2");
        let summary2 =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer2, &heights2)
                .await
                .expect("incremental matching hashes pass");
        assert_eq!(summary2.checked_heights, vec![50, 51, 100]);
        assert_eq!(summary2.verify_rpcs, 4);
        assert_eq!(
            verify_state2.recorded_get_block_heights(),
            vec![50, 51, 100]
        );
        assert_eq!(verify_state2.total_rpcs(), 4);

        // 3. When verify is absent, running scan_zaino makes zero RPCs to an idle verify server.
        let idle_verify = MockVerifyStreamer::new("regtest", 1, 100);
        let (_idle_ep, h_idle) = spawn_verify_mock(idle_verify.clone()).await;
        let _out_no_verify = scan_zaino(
            &mut store,
            &mut primary_client,
            &uivk,
            CliNetwork::Regtest,
            &primary_ep,
            1,
            100,
            100,
            DEFAULT_TRANSPARENT_GAP_LIMIT,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("scan without verify endpoint succeeds");
        assert_eq!(idle_verify.total_rpcs(), 0);

        h_primary.abort();
        h_verify.abort();
        h_verify2.abort();
        h_idle.abort();
    }

    #[tokio::test]
    async fn issue3_independent_chain_mismatch_fails_closed_without_db_writes() {
        let mut store = AuditStore::open_in_memory().expect("open store");
        store
            .record_scan_run_with_recovery_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                50,
                &hash_hex_for_height(50, false),
                20,
                &[],
                &[(50, hash_hex_for_height(50, false))],
                None,
                None,
            )
            .expect("seed prior run");
        let before = snapshot_store_state(&store, "regtest");

        let primary_state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            ..Default::default()
        };
        let (primary_ep, h_primary) = spawn_primary_mock_state(primary_state).await;
        let verify_state = MockVerifyStreamer::new("regtest", 1, 100);
        verify_state.fork_from_height.store(100, Ordering::Relaxed);
        let (verify_ep, h_verify) = spawn_verify_mock(verify_state).await;

        let (mut primary_client, _tip, _rpcs) =
            connect_and_validate_zaino(&primary_ep, CliNetwork::Regtest, 51, false)
                .await
                .expect("connect primary");
        let mut peer = super::connect_and_validate_verify_endpoint(
            &verify_ep,
            crate::network::NetworkParams::default_for(CliNetwork::Regtest),
            false,
        )
        .await
        .expect("connect verify");
        let cp = store
            .latest_block_checkpoint_at_or_below("regtest", 100)
            .expect("read cp")
            .map(|(h, _)| h);
        let heights =
            super::compute_independent_verification_heights(51, 100, cp).expect("heights");
        let err =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer, &heights)
                .await
                .expect_err("hash mismatch must fail closed");
        assert!(
            matches!(
                err,
                ScanError::IndependentChainMismatch { height: 100, ref primary_hash, ref verify_hash }
                if primary_hash == &hash_hex_for_height(100, false)
                    && verify_hash == &hash_hex_for_height(100, true)
            ),
            "unexpected error: {err}"
        );
        let msg = err.to_string();
        assert!(msg.contains("disagree"), "must state disagreement: {msg}");
        assert!(
            msg.contains("aborted before writing"),
            "must state abort: {msg}"
        );
        assert_eq!(snapshot_store_state(&store, "regtest"), before);

        h_primary.abort();
        h_verify.abort();
    }

    #[tokio::test]
    async fn issue3_verify_endpoint_tip_behind_fails_without_get_block_or_db_writes() {
        let store = AuditStore::open_in_memory().expect("open store");
        let before = snapshot_store_state(&store, "regtest");

        let primary_state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            ..Default::default()
        };
        let (primary_ep, h_primary) = spawn_primary_mock_state(primary_state).await;
        let verify_state = MockVerifyStreamer::new("regtest", 1, 98);
        let (verify_ep, h_verify) = spawn_verify_mock(verify_state.clone()).await;

        let (mut primary_client, _tip, _rpcs) =
            connect_and_validate_zaino(&primary_ep, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect primary");
        let mut peer = super::connect_and_validate_verify_endpoint(
            &verify_ep,
            crate::network::NetworkParams::default_for(CliNetwork::Regtest),
            false,
        )
        .await
        .expect("connect verify");
        let heights =
            super::compute_independent_verification_heights(1, 100, None).expect("heights");
        let err =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer, &heights)
                .await
                .expect_err("tip behind must fail closed");
        assert!(
            matches!(
                err,
                ScanError::VerifyEndpointTipBehind {
                    height: 100,
                    verify_tip: 98
                }
            ),
            "unexpected error: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("has not reached"),
            "must explain tip behind: {msg}"
        );
        assert!(
            msg.contains("wait"),
            "must give wait-and-rerun remedy: {msg}"
        );
        assert!(
            !msg.contains("disagree") && !msg.contains("mismatch"),
            "tip-behind must not read like a chain disagreement: {msg}"
        );
        assert!(
            verify_state.recorded_get_block_heights().is_empty(),
            "must NOT issue any GetBlock when verify tip is behind"
        );
        assert_eq!(snapshot_store_state(&store, "regtest"), before);

        h_primary.abort();
        h_verify.abort();
    }

    #[tokio::test]
    async fn issue3_verify_endpoint_unreachable_connect_refused_timeout_and_unavailable() {
        let store = AuditStore::open_in_memory().expect("open store");
        let before = snapshot_store_state(&store, "regtest");
        let regtest_params = crate::network::NetworkParams::default_for(CliNetwork::Regtest);

        // 1. Connection refused (bind then drop listener).
        let dead_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind temp port");
        let dead_addr = dead_listener.local_addr().expect("dead addr");
        drop(dead_listener);
        let err_refused = super::connect_and_validate_verify_endpoint_with_timeouts(
            &format!("http://{dead_addr}"),
            regtest_params,
            false,
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(500),
        )
        .await
        .err()
        .expect("connection refused must fail");
        assert!(
            matches!(err_refused, ScanError::VerifyEndpointUnreachable { .. }),
            "unexpected error: {err_refused}"
        );
        assert!(err_refused.to_string().contains("wait"));

        // 2. GetLightdInfo timeout.
        let slow_info = MockVerifyStreamer::new("regtest", 1, 100);
        slow_info.lightd_info_delay_ms.store(300, Ordering::Relaxed);
        let (ep_slow_info, h_slow_info) = spawn_verify_mock(slow_info).await;
        let err_info_timeout = super::connect_and_validate_verify_endpoint_with_timeouts(
            &ep_slow_info,
            regtest_params,
            false,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(50),
        )
        .await
        .err()
        .expect("GetLightdInfo timeout must fail");
        assert!(
            matches!(
                err_info_timeout,
                ScanError::VerifyEndpointUnreachable { .. }
            ),
            "unexpected error: {err_info_timeout}"
        );
        h_slow_info.abort();

        // 3. GetLightdInfo UNAVAILABLE.
        let unavail_info = MockVerifyStreamer::new("regtest", 1, 100);
        *unavail_info.lightd_info_status.lock().expect("lock") =
            Some(Status::unavailable("temporarily down"));
        let (ep_unavail, h_unavail) = spawn_verify_mock(unavail_info).await;
        let err_unavail =
            super::connect_and_validate_verify_endpoint(&ep_unavail, regtest_params, false)
                .await
                .err()
                .expect("UNAVAILABLE must fail");
        assert!(
            matches!(err_unavail, ScanError::VerifyEndpointUnreachable { .. }),
            "unexpected error: {err_unavail}"
        );
        h_unavail.abort();

        // 4. GetBlock timeout.
        let primary_state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            ..Default::default()
        };
        let (primary_ep, h_primary) = spawn_primary_mock_state(primary_state).await;
        let (mut primary_client, _tip, _rpcs) =
            connect_and_validate_zaino(&primary_ep, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect primary");

        let slow_block = MockVerifyStreamer::new("regtest", 1, 100);
        slow_block.get_block_delay_ms.store(300, Ordering::Relaxed);
        let (ep_slow_block, h_slow_block) = spawn_verify_mock(slow_block).await;
        let mut peer =
            super::connect_and_validate_verify_endpoint(&ep_slow_block, regtest_params, false)
                .await
                .expect("connect slow_block");
        let err_block_timeout = super::cross_check_anchored_block_hashes_with_timeout(
            &mut primary_client,
            &mut peer,
            &[1, 100],
            std::time::Duration::from_millis(50),
        )
        .await
        .expect_err("GetBlock timeout must fail");
        assert!(
            matches!(
                err_block_timeout,
                ScanError::VerifyEndpointUnreachable { .. }
            ),
            "unexpected error: {err_block_timeout}"
        );

        assert_eq!(snapshot_store_state(&store, "regtest"), before);
        h_primary.abort();
        h_slow_block.abort();
    }

    #[tokio::test]
    async fn issue3_verify_endpoint_protocol_errors_fail_closed() {
        let store = AuditStore::open_in_memory().expect("open store");
        let before = snapshot_store_state(&store, "regtest");
        let regtest_params = crate::network::NetworkParams::default_for(CliNetwork::Regtest);

        let primary_state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            ..Default::default()
        };
        let (primary_ep, h_primary) = spawn_primary_mock_state(primary_state).await;
        let (mut primary_client, _tip, _rpcs) =
            connect_and_validate_zaino(&primary_ep, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect primary");

        // 1. NOT_FOUND at height <= reported verify tip MUST be VerifyEndpointProtocolError, NOT VerifyEndpointTipBehind.
        let not_found_state = MockVerifyStreamer::new("regtest", 1, 100);
        *not_found_state.get_block_status.lock().expect("lock") =
            Some(Status::not_found("missing block below tip"));
        let (ep_nf, h_nf) = spawn_verify_mock(not_found_state).await;
        let mut peer_nf =
            super::connect_and_validate_verify_endpoint(&ep_nf, regtest_params, false)
                .await
                .expect("connect not_found");
        let err_nf =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer_nf, &[1, 100])
                .await
                .expect_err("NOT_FOUND below tip must fail");
        assert!(
            matches!(err_nf, ScanError::VerifyEndpointProtocolError { .. }),
            "NOT_FOUND below tip must be protocol error, got: {err_nf}"
        );
        assert!(err_nf.to_string().contains("NOT_FOUND"));
        h_nf.abort();

        // 2. Malformed 16-byte hash.
        let bad_hash_state = MockVerifyStreamer::new("regtest", 1, 100);
        bad_hash_state
            .malformed_hash_at_height
            .store(1, Ordering::Relaxed);
        let (ep_bh, h_bh) = spawn_verify_mock(bad_hash_state).await;
        let mut peer_bh =
            super::connect_and_validate_verify_endpoint(&ep_bh, regtest_params, false)
                .await
                .expect("connect bad_hash");
        let err_bh =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer_bh, &[1, 100])
                .await
                .expect_err("malformed hash must fail");
        assert!(
            matches!(err_bh, ScanError::VerifyEndpointProtocolError { .. }),
            "unexpected error: {err_bh}"
        );
        h_bh.abort();

        // 3. Unexpected status (INTERNAL).
        let internal_state = MockVerifyStreamer::new("regtest", 1, 100);
        *internal_state.get_block_status.lock().expect("lock") =
            Some(Status::internal("unexpected server fault"));
        let (ep_int, h_int) = spawn_verify_mock(internal_state).await;
        let mut peer_int =
            super::connect_and_validate_verify_endpoint(&ep_int, regtest_params, false)
                .await
                .expect("connect internal");
        let err_int =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer_int, &[1, 100])
                .await
                .expect_err("INTERNAL must fail");
        assert!(
            matches!(err_int, ScanError::VerifyEndpointProtocolError { .. }),
            "unexpected error: {err_int}"
        );
        h_int.abort();

        // 4. Response block.height != requested height.
        let wrong_h_state = MockVerifyStreamer::new("regtest", 1, 100);
        wrong_h_state
            .wrong_response_height_at
            .store(100, Ordering::Relaxed);
        let (ep_wh, h_wh) = spawn_verify_mock(wrong_h_state).await;
        let mut peer_wh =
            super::connect_and_validate_verify_endpoint(&ep_wh, regtest_params, false)
                .await
                .expect("connect wrong_h");
        let err_wh =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer_wh, &[1, 100])
                .await
                .expect_err("wrong block height must fail");
        assert!(
            matches!(err_wh, ScanError::VerifyEndpointProtocolError { .. }),
            "unexpected error: {err_wh}"
        );
        h_wh.abort();

        // 5. All three named failure classes + protocol error have visibly distinct messages.
        let msg_mismatch = ScanError::IndependentChainMismatch {
            height: 100,
            primary_hash: "aa".repeat(32),
            verify_hash: "bb".repeat(32),
        }
        .to_string();
        let msg_behind = ScanError::VerifyEndpointTipBehind {
            height: 100,
            verify_tip: 98,
        }
        .to_string();
        let msg_unreach = ScanError::VerifyEndpointUnreachable {
            detail: "connection refused".to_string(),
        }
        .to_string();
        let msg_proto = err_nf.to_string();
        assert_ne!(msg_mismatch, msg_behind);
        assert_ne!(msg_mismatch, msg_unreach);
        assert_ne!(msg_behind, msg_unreach);
        assert_ne!(msg_unreach, msg_proto);
        assert_ne!(msg_mismatch, msg_proto);
        assert_ne!(msg_behind, msg_proto);

        assert_eq!(snapshot_store_state(&store, "regtest"), before);
        h_primary.abort();
    }

    #[tokio::test]
    async fn issue3_primary_get_block_wrong_height_fails_closed_without_db_writes() {
        let store = AuditStore::open_in_memory().expect("open store");
        let before = snapshot_store_state(&store, "regtest");

        let primary_state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(100)),
            wrong_get_block_height_at: Arc::new(AtomicU64::new(100)),
            ..Default::default()
        };
        let (primary_ep, h_primary) = spawn_primary_mock_state(primary_state).await;
        let verify_state = MockVerifyStreamer::new("regtest", 1, 100);
        let (verify_ep, h_verify) = spawn_verify_mock(verify_state).await;

        let (mut primary_client, _tip, _rpcs) =
            connect_and_validate_zaino(&primary_ep, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect primary");
        let mut peer = super::connect_and_validate_verify_endpoint(
            &verify_ep,
            crate::network::NetworkParams::default_for(CliNetwork::Regtest),
            false,
        )
        .await
        .expect("connect verify");

        let err =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer, &[1, 100])
                .await
                .expect_err("primary returning wrong block height must fail closed");
        assert!(
            matches!(err, ScanError::GrpcFailed(ref detail) if detail.contains("unexpected block height")),
            "unexpected error: {err}"
        );
        assert_eq!(snapshot_store_state(&store, "regtest"), before);

        h_primary.abort();
        h_verify.abort();
    }

    #[test]
    fn issue13_endpoint_path_redaction_helper_and_proxy_prefix_preserved() {
        let unchanged = [
            "http://127.0.0.1:28137",
            "https://zec.rocks:443",
            "https://zec.rocks",
            "http://[::1]:28137",
            "http://127.0.0.1:28137/",
            "https://example.com:9067/",
            "https://example.com/",
            "http://[::1]:28137/",
        ];
        for url in unchanged {
            assert_eq!(
                super::redact_endpoint_for_display(url).expect("valid endpoint"),
                url,
                "endpoint without non-root path must remain unchanged: {url}"
            );
        }

        let redacted_cases = [
            (
                "https://example.com:9067/SECRET_TOKEN_VALUE",
                "https://example.com:9067/[redacted]",
                "SECRET_TOKEN_VALUE",
            ),
            (
                "https://example.com/SECRET_TOKEN_VALUE",
                "https://example.com/[redacted]",
                "SECRET_TOKEN_VALUE",
            ),
            (
                "https://example.com:9067/proxy/v1/SECRET_TOKEN_VALUE/",
                "https://example.com:9067/[redacted]",
                "SECRET_TOKEN_VALUE",
            ),
            (
                "https://example.com:9067//SECRET_TOKEN_VALUE",
                "https://example.com:9067/[redacted]",
                "SECRET_TOKEN_VALUE",
            ),
            (
                "http://[::1]:28137/SECRET_TOKEN_VALUE",
                "http://[::1]:28137/[redacted]",
                "SECRET_TOKEN_VALUE",
            ),
            (
                "http://[::1]/SECRET_TOKEN_VALUE",
                "http://[::1]/[redacted]",
                "SECRET_TOKEN_VALUE",
            ),
            (
                "https://example.com:9067/SPOOF_SECRET/[redacted]",
                "https://example.com:9067/[redacted]",
                "SPOOF_SECRET",
            ),
        ];
        for (raw, expected, secret) in redacted_cases {
            let actual = super::redact_endpoint_for_display(raw).expect("valid endpoint with path");
            assert_eq!(actual, expected, "unexpected redaction for {raw}");
            assert!(
                !actual.contains(secret),
                "redacted output leaked secret: {actual}"
            );
            assert_eq!(
                super::redact_endpoint_for_display(&actual).expect("redaction must be idempotent"),
                expected,
                "redaction was not idempotent for {actual}"
            );
        }

        // Invalid endpoints ending in /[redacted] must still fail closed without leaking secrets.
        let spoofed = [
            (
                "https://user:SPOOF_SECRET@example.com:9067/[redacted]",
                "SPOOF_SECRET",
            ),
            (
                "https://example.com:9067/?token=SPOOF_SECRET/[redacted]",
                "SPOOF_SECRET",
            ),
        ];
        for (raw, secret) in spoofed {
            let err = super::redact_endpoint_for_display(raw)
                .expect_err(&format!("spoofed redacted endpoint must fail: {raw}"));
            assert!(matches!(err, ScanError::InvalidEndpoint(_)));
            assert!(
                !err.to_string().contains(secret),
                "spoofed endpoint error leaked secret: {err}"
            );
        }

        // Reverse-proxy path prefix is preserved on the real gRPC connection URI.
        let proxy_url = "https://example.com:9067/reverse-proxy-prefix";
        let (grpc_ep, uses_tls) = build_grpc_endpoint(proxy_url).expect("build proxy endpoint");
        assert!(uses_tls);
        assert_eq!(grpc_ep.uri().path(), "/reverse-proxy-prefix");
        assert_eq!(
            super::redact_endpoint_for_display(proxy_url).expect("redact proxy url"),
            "https://example.com:9067/[redacted]"
        );

        // Error-text scrubber removes both full URL and standalone path while preserving no-path errors.
        let token_url = "https://example.com:9067/ERR_PATH_TOKEN";
        let raw_err = format!("transport failed for {token_url} at path /ERR_PATH_TOKEN");
        let scrubbed = super::redact_endpoint_in_error_text(&raw_err, token_url);
        assert!(
            !scrubbed.contains("ERR_PATH_TOKEN"),
            "scrubbed error leaked token: {scrubbed}"
        );
        assert!(scrubbed.contains("https://example.com:9067/[redacted]"));

        let no_path_err = "transport failed for http://127.0.0.1:28137";
        assert_eq!(
            super::redact_endpoint_in_error_text(no_path_err, "http://127.0.0.1:28137"),
            no_path_err
        );
    }

    #[tokio::test]
    async fn issue13_endpoint_path_token_redacted_in_db_and_scan_output() {
        let token = "SECRET_TOKEN_VALUE";
        let primary_state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(10)),
            ..Default::default()
        };
        let (base_ep, h_primary) = spawn_primary_mock_state(primary_state).await;
        let token_ep = format!("{base_ep}/{token}");
        let expected_redacted = format!(
            "{base_ep}/{}",
            super::REDACTED_ENDPOINT_PATH_MARKER.trim_start_matches('/')
        );
        assert_eq!(expected_redacted, format!("{base_ep}/[redacted]"));

        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode uivk");

        let tmp_dir = std::env::temp_dir().join(format!(
            "zecaudit_issue13_ep_redact_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        struct CleanupDir(std::path::PathBuf);
        impl Drop for CleanupDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = CleanupDir(tmp_dir.clone());

        // 1. Non-root token path connects, stores redacted form in file-backed SQLite, and prints redacted JSON.
        let db_token = tmp_dir.join("token.db");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&token_ep, CliNetwork::Regtest, 1, false)
                .await
                .expect("non-root reverse-proxy path must still connect");
        assert_eq!(tip, 10);
        let mut store = AuditStore::open(&db_token).expect("open file-backed db");
        let out = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &token_ep,
            1,
            10,
            10,
            DEFAULT_TRANSPARENT_GAP_LIMIT,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init_rpcs,
        )
        .await
        .expect("scan with non-root path succeeds");
        assert_eq!(out.endpoint, expected_redacted);
        let out_json = super::scan_output_to_json(&out).expect("serialize scan output");
        assert!(
            out_json.contains(&expected_redacted),
            "missing redacted marker in JSON: {out_json}"
        );
        assert!(
            !out_json.contains(token),
            "scan JSON leaked path token: {out_json}"
        );
        drop(store);

        let conn = rusqlite::Connection::open(&db_token).expect("reopen db directly");
        let stored_ep: String = conn
            .query_row("SELECT endpoint FROM scan_runs LIMIT 1", [], |r| r.get(0))
            .expect("query stored endpoint");
        assert_eq!(stored_ep, expected_redacted);
        assert!(
            !stored_ep.contains(token),
            "scan_runs.endpoint leaked token: {stored_ep}"
        );
        drop(conn);

        // 2. No-path and root-path endpoints store and print byte-for-byte unchanged.
        for (name, ep) in [
            ("nopath.db", base_ep.clone()),
            ("rootpath.db", format!("{base_ep}/")),
        ] {
            let db_path = tmp_dir.join(name);
            let (mut c, _tip, rpcs) =
                connect_and_validate_zaino(&ep, CliNetwork::Regtest, 1, false)
                    .await
                    .expect("connect");
            let mut st = AuditStore::open(&db_path).expect("open db");
            let res = scan_zaino(
                &mut st,
                &mut c,
                &uivk,
                CliNetwork::Regtest,
                &ep,
                1,
                10,
                10,
                DEFAULT_TRANSPARENT_GAP_LIMIT,
                10,
                DEFAULT_SCAN_CHUNK_SIZE,
                false,
                false,
                rpcs,
            )
            .await
            .expect("scan succeeds");
            assert_eq!(res.endpoint, ep);
            let json = super::scan_output_to_json(&res).expect("json");
            assert!(
                json.contains(&format!("\"endpoint\": \"{ep}\"")),
                "json: {json}"
            );
            drop(st);
            let c2 = rusqlite::Connection::open(&db_path).expect("reopen");
            let row_ep: String = c2
                .query_row("SELECT endpoint FROM scan_runs LIMIT 1", [], |r| r.get(0))
                .expect("query");
            assert_eq!(row_ep, ep);
        }

        // 3. Direct AuditStore::record_scan_run_full defense-in-depth redacts path token.
        let db_direct = tmp_dir.join("direct.db");
        let mut direct_store = AuditStore::open(&db_direct).expect("open direct db");
        let direct_token = "SECRET_DIRECT_DB_TOKEN";
        direct_store
            .record_scan_run_full(
                "regtest",
                &format!("https://example.com:9067/{direct_token}"),
                1,
                1,
                &hash_hex_for_height(1, false),
                20,
                &[],
                &[],
                None,
                None,
                Some((false, 0)),
                None,
                None,
            )
            .expect("direct record_scan_run_full");
        drop(direct_store);
        let direct_conn = rusqlite::Connection::open(&db_direct).expect("reopen direct db");
        let direct_ep: String = direct_conn
            .query_row("SELECT endpoint FROM scan_runs LIMIT 1", [], |r| r.get(0))
            .expect("query direct endpoint");
        assert_eq!(direct_ep, "https://example.com:9067/[redacted]");
        assert!(!direct_ep.contains(direct_token));

        // 4. Primary connect failure on closed port with token-bearing path leaks no token.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dead_addr = dead_listener.local_addr().expect("addr");
        drop(dead_listener);
        let conn_token = "SECRET_PRIMARY_CONNECT_TOKEN";
        let conn_err = connect_and_validate_zaino(
            &format!("http://{dead_addr}/{conn_token}"),
            CliNetwork::Regtest,
            1,
            false,
        )
        .await
        .expect_err("closed port must fail");
        assert!(matches!(conn_err, ScanError::ConnectFailed(_)));
        assert!(
            !conn_err.to_string().contains(conn_token),
            "ConnectFailed leaked path token: {conn_err}"
        );

        h_primary.abort();
    }

    #[tokio::test]
    async fn issue13_verify_endpoint_path_token_never_leaks() {
        let token = "SECRET_VERIFY_PATH_TOKEN";
        let regtest_params = crate::network::NetworkParams::default_for(CliNetwork::Regtest);

        // 1. Preflight rejections leak no token.
        let preflight_cases = [
            (
                format!("http://127.0.0.1:28137/{token}"),
                format!("http://127.0.0.1:28137/{token}"),
                CliNetwork::Regtest,
                false,
                false,
            ),
            (
                "http://127.0.0.1:28137".to_string(),
                format!("http://127.0.0.1:28138/{token}"),
                CliNetwork::Regtest,
                false,
                true,
            ),
            (
                "https://primary.example:443".to_string(),
                format!("http://198.51.100.2:9067/{token}"),
                CliNetwork::Mainnet,
                false,
                false,
            ),
        ];
        for (primary, verify, net, allow_insecure, allow_missing) in preflight_cases {
            let err = super::preflight_verify_endpoint(
                &primary,
                &verify,
                net,
                allow_insecure,
                allow_missing,
            )
            .expect_err("expected preflight rejection");
            assert!(
                !err.to_string().contains(token),
                "preflight error leaked verify token: {err}"
            );
        }

        // 2. Plaintext HTTP warnings contain no URL or token.
        for role in [super::EndpointRole::Primary, super::EndpointRole::Verify] {
            for outcome in [
                PlaintextHttpOutcome::WarnPrivateLan,
                PlaintextHttpOutcome::WarnRemoteAllowed,
            ] {
                let warn = super::format_plaintext_http_warning(role, outcome, CliNetwork::Mainnet)
                    .expect("expected warning");
                assert!(!warn.contains("http://198.51.100.2"));
                assert!(!warn.contains(token));
            }
        }

        // 3. Valid verify endpoint with non-root path connects and succeeds; stderr line has no token.
        let primary_state = MockStreamerState {
            tip_height: Arc::new(AtomicU64::new(10)),
            ..Default::default()
        };
        let (primary_ep, h_primary) = spawn_primary_mock_state(primary_state).await;
        let verify_state = MockVerifyStreamer::new("regtest", 1, 10);
        let (verify_base, h_verify) = spawn_verify_mock(verify_state).await;
        let verify_token_ep = format!("{verify_base}/{token}");

        let (mut primary_client, _tip, _rpcs) =
            connect_and_validate_zaino(&primary_ep, CliNetwork::Regtest, 1, false)
                .await
                .expect("connect primary");
        let mut peer =
            super::connect_and_validate_verify_endpoint(&verify_token_ep, regtest_params, false)
                .await
                .expect("verify endpoint with non-root path must connect");
        let summary =
            super::cross_check_anchored_block_hashes(&mut primary_client, &mut peer, &[1, 10])
                .await
                .expect("cross-check passes");
        let stderr_line = summary.format_stderr_line();
        assert!(
            !stderr_line.contains(token),
            "stderr summary leaked token: {stderr_line}"
        );
        assert!(!stderr_line.contains(&verify_base));

        // 4. Closed port failure leaks no token.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dead_addr = dead_listener.local_addr().expect("addr");
        drop(dead_listener);
        let err_unreach = super::connect_and_validate_verify_endpoint_with_timeouts(
            &format!("http://{dead_addr}/{token}"),
            regtest_params,
            false,
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(500),
        )
        .await
        .err()
        .expect("closed verify port must fail");
        assert!(matches!(
            err_unreach,
            ScanError::VerifyEndpointUnreachable { .. }
        ));
        assert!(
            !err_unreach.to_string().contains(token),
            "VerifyEndpointUnreachable leaked token: {err_unreach}"
        );

        // 5. Wrong chain_name leaks no token.
        let wrong_chain = MockVerifyStreamer::new("main", 419_200, 500_000);
        let (wrong_base, h_wrong) = spawn_verify_mock(wrong_chain).await;
        let err_chain = super::connect_and_validate_verify_endpoint(
            &format!("{wrong_base}/{token}"),
            regtest_params,
            false,
        )
        .await
        .err()
        .expect("wrong chain must fail");
        assert!(matches!(
            err_chain,
            ScanError::VerifyEndpointChainMismatch { .. }
        ));
        assert!(
            !err_chain.to_string().contains(token),
            "VerifyEndpointChainMismatch leaked token: {err_chain}"
        );

        // 6. Server status message echoing the endpoint path is redacted.
        let echo_state = MockVerifyStreamer::new("regtest", 1, 10);
        *echo_state.lightd_info_status.lock().expect("lock") =
            Some(Status::not_found(format!("route /{token} missing")));
        let (echo_base, h_echo) = spawn_verify_mock(echo_state).await;
        let err_proto = super::connect_and_validate_verify_endpoint(
            &format!("{echo_base}/{token}"),
            regtest_params,
            false,
        )
        .await
        .err()
        .expect("NOT_FOUND must fail");
        assert!(matches!(
            err_proto,
            ScanError::VerifyEndpointProtocolError { .. }
        ));
        let proto_msg = err_proto.to_string();
        assert!(
            !proto_msg.contains(token),
            "VerifyEndpointProtocolError leaked path token: {proto_msg}"
        );
        assert!(
            proto_msg.contains("/[redacted]"),
            "expected redaction marker: {proto_msg}"
        );

        h_primary.abort();
        h_verify.abort();
        h_wrong.abort();
        h_echo.abort();
    }

    #[tokio::test]
    async fn issue13_endpoint_validation_failures_with_path_and_token_never_leak() {
        let secret = "SECRET_VALIDATION_TOKEN_XYZ";
        let regtest_params = crate::network::NetworkParams::default_for(CliNetwork::Regtest);
        let cases = [
            format!("https://user:{secret}@example.com:9067/path"),
            format!("https://example.com:9067/path?token={secret}"),
            format!("https://example.com:9067/path#{secret}"),
            format!("ftp://example.com:9067/{secret}"),
        ];
        for url in cases {
            let e1 = build_grpc_endpoint(&url).expect_err("build_grpc_endpoint must fail");
            assert!(matches!(e1, ScanError::InvalidEndpoint(_)));
            assert!(
                !e1.to_string().contains(secret),
                "build_grpc_endpoint leaked: {e1}"
            );

            let e2 = super::redact_endpoint_for_display(&url).expect_err("redact must fail closed");
            assert!(matches!(e2, ScanError::InvalidEndpoint(_)));
            assert!(!e2.to_string().contains(secret), "redact leaked: {e2}");

            let e3 = super::preflight_verify_endpoint(
                &url,
                "https://verify.example:443",
                CliNetwork::Mainnet,
                false,
                false,
            )
            .expect_err("preflight primary must fail");
            assert!(matches!(e3, ScanError::InvalidEndpoint(_)));
            assert!(
                !e3.to_string().contains(secret),
                "preflight primary leaked: {e3}"
            );

            let e4 = super::preflight_verify_endpoint(
                "https://primary.example:443",
                &url,
                CliNetwork::Mainnet,
                false,
                false,
            )
            .expect_err("preflight verify must fail");
            assert!(matches!(e4, ScanError::InvalidEndpoint(_)));
            assert!(
                !e4.to_string().contains(secret),
                "preflight verify leaked: {e4}"
            );

            let e5 = connect_and_validate_zaino(&url, CliNetwork::Mainnet, 1, false)
                .await
                .expect_err("connect primary must fail");
            assert!(matches!(e5, ScanError::InvalidEndpoint(_)));
            assert!(
                !e5.to_string().contains(secret),
                "connect primary leaked: {e5}"
            );

            let e6 = super::connect_and_validate_verify_endpoint(&url, regtest_params, false)
                .await
                .err()
                .expect("connect verify must fail");
            assert!(matches!(e6, ScanError::InvalidEndpoint(_)));
            assert!(
                !e6.to_string().contains(secret),
                "connect verify leaked: {e6}"
            );
        }
    }

    struct E2eTempDir(std::path::PathBuf);

    impl E2eTempDir {
        fn new(label: &str) -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "zecaudit_issue18_e2e_{label}_{}_{seq}_{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create isolated e2e temp dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                    .expect("set isolated e2e temp dir mode 0700");
            }
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for E2eTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn copy_bundle_to(src_dir: &std::path::Path, dst_dir: &std::path::Path) -> std::path::PathBuf {
        std::fs::create_dir_all(dst_dir).expect("create tamper bundle copy dir");
        for name in ["audit_report.json", "audit_report.csv", "audit_report.pdf"] {
            std::fs::copy(src_dir.join(name), dst_dir.join(name))
                .expect("copy bundle artifact for tamper test");
        }
        dst_dir.join("audit_report.json")
    }

    #[tokio::test]
    async fn issue18_e2e_file_backed_scan_export_verify() {
        use crate::report::{
            EXIT_CODE_INVALID, EXIT_CODE_VALID_WITH_SCAN_WARNINGS, ReportError, SignedAuditReport,
            VerifyOptions, VerifyVerdict, export_public_key, export_reports_with_options,
            init_signing_key, verify_report_file,
        };

        // Setup: isolated 0700 tempdir, fixture UIVK, primary + agreeing verify mocks.
        let tmp = E2eTempDir::new("flow");
        let db_path = tmp.path().join("e2e_audit.db");
        let key_path = tmp.path().join("keys").join("signing.key");
        let pubkey_path = tmp.path().join("keys").join("issuer.pub");
        let out_dir = tmp.path().join("bundle_out");

        let uivk = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("decode public fixture UIVK");
        let derived = derive_transparent_address_batch(&uivk, CliNetwork::Regtest, 0, 50)
            .expect("derive regtest transparent addresses");
        let addr0 = derived[0].encoded.clone();
        let addr1 = derived[1].encoded.clone();
        // Outside the dynamic gap window (0..40) when addr0 is active with gap_limit=20.
        let unwatched_addr = derived[45].encoded.clone();

        let payment_tx = build_taddr_payment_tx_bytes(&addr0, 100_000, 50);
        let mut malformed_non_paying = build_taddr_payment_tx_bytes(&unwatched_addr, 50_000, 10);
        malformed_non_paying.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);

        let mut scripts = HashMap::new();
        scripts.insert(
            addr0,
            vec![vec![Ok(RawTransaction {
                data: payment_tx,
                height: 50,
            })]],
        );
        scripts.insert(
            addr1,
            vec![vec![Ok(RawTransaction {
                data: malformed_non_paying,
                height: 10,
            })]],
        );
        let mut primary_mock = ScriptedTaddrMock::new(100);
        primary_mock.scripts = Arc::new(scripts);
        let (primary_ep, h_primary) = spawn_scripted_mock(primary_mock).await;

        let verify_state = MockVerifyStreamer::new("regtest", 1, 100);
        let (verify_ep, h_verify) = spawn_verify_mock(verify_state.clone()).await;

        // Step A: Scan primary endpoint (with agreeing --verify-endpoint) into file-backed DB.
        super::preflight_verify_endpoint(
            &primary_ep,
            &verify_ep,
            CliNetwork::Regtest,
            false,
            false,
        )
        .expect("step A: verify endpoint preflight passes");
        let (mut client, tip, init_rpcs) =
            connect_and_validate_zaino(&primary_ep, CliNetwork::Regtest, 1, false)
                .await
                .expect("step A: connect primary mock");
        assert_eq!(tip, 100, "step A: mock tip height");

        let regtest_params = crate::network::NetworkParams::default_for(CliNetwork::Regtest);
        let mut verify_peer =
            super::connect_and_validate_verify_endpoint(&verify_ep, regtest_params, false)
                .await
                .expect("step A: connect verify mock");

        let mut store = AuditStore::open(&db_path).expect("step A: open file-backed AuditStore");
        let heights1 = super::compute_independent_verification_heights(1, tip, None)
            .expect("step A: compute initial verification heights");
        assert_eq!(heights1, vec![1, 100]);
        let v_summary1 =
            super::cross_check_anchored_block_hashes(&mut client, &mut verify_peer, &heights1)
                .await
                .expect("step A: independent verify endpoint agrees");
        assert_eq!(verify_state.recorded_get_block_heights(), vec![1, 100]);
        assert_eq!(verify_state.taddr_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            verify_state.get_block_range_calls.load(Ordering::Relaxed),
            0
        );
        assert_eq!(verify_state.get_tx_calls.load(Ordering::Relaxed), 0);

        let out1 = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &primary_ep,
            1,
            tip,
            tip,
            DEFAULT_TRANSPARENT_GAP_LIMIT,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init_rpcs + v_summary1.primary_rpcs,
        )
        .await
        .expect("step A: initial file-backed scan succeeds");

        assert_eq!(out1.summary.total.count, 1, "step A: total payment count");
        assert_eq!(out1.summary.total.total_zat, 100_000, "step A: total zat");
        assert_eq!(
            out1.summary.transparent.count, 1,
            "step A: transparent payment count"
        );
        assert_eq!(
            out1.summary.transparent.total_zat, 100_000,
            "step A: transparent total zat"
        );
        assert_eq!(out1.summary.newly_inserted, 1, "step A: newly inserted");
        assert_eq!(out1.summary.already_recorded, 0, "step A: already recorded");
        assert_eq!(
            out1.summary.quarantined_transparent_txs, 1,
            "step A: quarantined malformed non-paying tx"
        );
        assert!(
            out1.summary.transparent_stream_incomplete,
            "step A: transparent stream marked incomplete"
        );

        assert_eq!(
            store.scan_run_count().expect("step A: scan_run_count"),
            1,
            "step A: one scan_runs row persisted"
        );
        let run1 = store
            .latest_scan_run_for_network("regtest")
            .expect("step A: query latest scan_run")
            .expect("step A: scan_runs row exists");
        assert_eq!(run1.network, "regtest");
        assert_eq!(run1.start_height, 1);
        assert_eq!(run1.end_height, 100);
        assert_eq!(run1.end_block_hash, hash_hex_for_height(100, false));
        assert_eq!(run1.transparent_gap_limit, DEFAULT_TRANSPARENT_GAP_LIMIT);

        // Step B: Close and reopen from the same file, verify persistence, then rescan idempotently.
        drop(store);
        let mut store = AuditStore::open(&db_path).expect("step B: reopen file-backed AuditStore");

        assert_eq!(
            store.donation_count().expect("step B: donation_count"),
            1,
            "step B: donation count survived reopen"
        );
        let donations_before = store
            .list_donations("regtest")
            .expect("step B: list_donations before rescan");
        assert_eq!(donations_before.len(), 1);
        assert_eq!(donations_before[0].pool, DetectedPool::Transparent);
        assert_eq!(donations_before[0].amount_zat, 100_000);
        assert_eq!(donations_before[0].block_height, 50);
        let expected_txid = donations_before[0].txid.clone();

        let cov_before = store
            .scan_coverage_for_network("regtest")
            .expect("step B: scan_coverage_for_network")
            .expect("step B: coverage exists after reopen");
        assert_eq!(cov_before.min_start_height, 1);
        assert_eq!(cov_before.max_end_height, 100);
        assert_eq!(cov_before.scanned_ranges, vec![(1, 100)]);
        assert!(cov_before.coverage_complete);

        let cp_before = store
            .latest_block_checkpoint_at_or_below("regtest", 100)
            .expect("step B: latest checkpoint after reopen");
        assert_eq!(cp_before, Some((100, hash_hex_for_height(100, false))));

        let net_state = store
            .get_network_state("regtest")
            .expect("step B: network state after reopen");
        assert_eq!(net_state.max_used_transparent_index, Some(0));
        assert_eq!(net_state.pending_rollback_height, None);

        let heights2 = super::compute_independent_verification_heights(
            1,
            tip,
            cp_before.as_ref().map(|(h, _)| *h),
        )
        .expect("step B: compute rescan verification heights");
        assert_eq!(heights2, vec![1, 100]);
        let v_summary2 =
            super::cross_check_anchored_block_hashes(&mut client, &mut verify_peer, &heights2)
                .await
                .expect("step B: verify endpoint agrees on rescan");

        let out2 = scan_zaino(
            &mut store,
            &mut client,
            &uivk,
            CliNetwork::Regtest,
            &primary_ep,
            1,
            tip,
            tip,
            DEFAULT_TRANSPARENT_GAP_LIMIT,
            10,
            DEFAULT_SCAN_CHUNK_SIZE,
            false,
            false,
            init_rpcs + v_summary2.primary_rpcs,
        )
        .await
        .expect("step B: idempotent rescan succeeds");

        assert!(!out2.reorg_detected, "step B: no reorg on identical chain");
        assert_eq!(
            out2.summary.newly_inserted, 0,
            "step B: no duplicate insert"
        );
        assert_eq!(
            out2.summary.already_recorded, 1,
            "step B: payment deduplicated"
        );
        assert_eq!(out2.summary.total.count, 1, "step B: total count unchanged");
        assert_eq!(
            out2.summary.total.total_zat, 100_000,
            "step B: total zat unchanged"
        );
        assert_eq!(
            out2.summary.quarantined_transparent_txs, 1,
            "step B: quarantined tx counted on rescan"
        );
        assert!(out2.summary.transparent_stream_incomplete);

        assert_eq!(
            store
                .donation_count()
                .expect("step B: donation_count after rescan"),
            1
        );
        let donations_after = store
            .list_donations("regtest")
            .expect("step B: list_donations after rescan");
        assert_eq!(donations_after.len(), 1);
        assert_eq!(donations_after[0].txid, expected_txid);
        assert_eq!(donations_after[0].amount_zat, 100_000);
        assert_eq!(donations_after[0].block_height, 50);
        assert_eq!(
            store
                .scan_run_count()
                .expect("step B: scan_run_count after rescan"),
            2
        );
        let cov_after = store
            .scan_coverage_for_network("regtest")
            .expect("step B: coverage after rescan")
            .expect("step B: coverage exists after rescan");
        assert_eq!(cov_after.min_start_height, 1);
        assert_eq!(cov_after.max_end_height, 100);
        assert_eq!(cov_after.scanned_ranges, vec![(1, 100)]);
        assert!(cov_after.coverage_complete);
        let cp_after = store
            .latest_block_checkpoint_at_or_below("regtest", 100)
            .expect("step B: checkpoint after rescan");
        assert_eq!(cp_after, cp_before);

        drop(store);
        h_primary.abort();
        h_verify.abort();

        // Step C: Export signed bundle (JSON schema 1.2.0, CSV, PDF, bundle_manifest) from DB.
        let sk_init = init_signing_key(&key_path).expect("step C: init fixture signing key");
        let pk_export =
            export_public_key(&key_path, &pubkey_path).expect("step C: export fixture public key");
        assert_eq!(pk_export.public_key_hex, sk_init.public_key_hex);

        let export = export_reports_with_options(
            &db_path,
            &key_path,
            &out_dir,
            false,
            Some("ZecAudit E2E Fixture"),
            1,
            Some("regtest"),
            false,
            false,
            None,
        )
        .expect("step C: export signed bundle from reopened file DB");
        assert_eq!(export.payments_count, 1);
        assert_eq!(export.public_key_hex, sk_init.public_key_hex);

        let json_path = out_dir.join("audit_report.json");
        let csv_path = out_dir.join("audit_report.csv");
        let pdf_path = out_dir.join("audit_report.pdf");
        for artifact in [&json_path, &csv_path, &pdf_path] {
            let meta = std::fs::metadata(artifact).expect("step C: bundle file exists");
            assert!(meta.is_file(), "step C: bundle artifact is regular file");
            assert!(meta.len() > 0, "step C: bundle artifact is non-empty");
        }

        let orig_json_bytes = std::fs::read(&json_path).expect("step C: read exported JSON");
        let orig_csv_bytes = std::fs::read(&csv_path).expect("step C: read exported CSV");
        let orig_pdf_bytes = std::fs::read(&pdf_path).expect("step C: read exported PDF");

        let report: SignedAuditReport =
            serde_json::from_slice(&orig_json_bytes).expect("step C: parse exported JSON");
        assert_eq!(report.metadata.report_schema_version, "1.2.0");
        assert_eq!(report.metadata.total_scan_runs, 2);
        assert_eq!(report.payments.len(), 1);
        assert_eq!(report.payments[0].txid, expected_txid);
        assert_eq!(report.payments[0].amount_zat, 100_000);
        assert_eq!(report.summary.total.count, 1);
        assert_eq!(report.summary.total.total_zat, 100_000);

        let si = report
            .metadata
            .scan_integrity
            .as_ref()
            .expect("step C: metadata.scan_integrity present in schema 1.2.0");
        assert!(si.quarantine.transparent_stream_incomplete);
        assert_eq!(si.quarantine.quarantined_txs, 2);
        assert_eq!(si.quarantine.affected_scan_runs, 2);
        assert_eq!(
            si.quarantine.affected_height_ranges,
            vec!["1..=100".to_string()]
        );
        assert!(!si.sapling_activation_override.used);
        assert_eq!(si.unrecorded_scan_runs, None);

        let manifest = report
            .bundle_manifest
            .as_ref()
            .expect("step C: signed bundle_manifest present");
        assert_eq!(manifest.payload.bundle_schema_version, "1.2.0");
        assert_eq!(manifest.payload.csv_sha256, export.csv_sha256);
        assert_eq!(manifest.payload.pdf_sha256, export.pdf_sha256);
        assert_eq!(manifest.payload.csv_bytes, orig_csv_bytes.len() as u64);
        assert_eq!(manifest.payload.pdf_bytes, orig_pdf_bytes.len() as u64);

        // Step D: Verify exported bundle pinned to fixture public key.
        let pubkey_str = pubkey_path.to_str().expect("step D: utf8 pubkey path");
        let opts = VerifyOptions {
            expected_pubkey: Some(pubkey_str),
            ..Default::default()
        };
        let verified =
            verify_report_file(&json_path, opts).expect("step D: exported bundle verifies clean");
        assert_eq!(
            verified.verdict,
            VerifyVerdict::ValidPinnedWithScanWarnings,
            "step D: expected ValidPinnedWithScanWarnings due to quarantined tx"
        );
        assert!(
            verified.pdf_verified,
            "step D: PDF verified against manifest"
        );
        assert!(
            verified.pdf_warnings.is_empty(),
            "step D: no PDF warnings expected"
        );
        assert_eq!(verified.scan_integrity_warnings.len(), 1);
        assert!(
            verified.scan_integrity_warnings[0].contains("transparent stream incomplete"),
            "step D: unexpected scan warning: {}",
            verified.scan_integrity_warnings[0]
        );
        assert!(
            verified.scan_integrity_warnings[0].contains("quarantined"),
            "step D: unexpected scan warning: {}",
            verified.scan_integrity_warnings[0]
        );

        let (exit_code, stdout_line, stderr_lines) = crate::execute_verify_report(&json_path, opts);
        assert_eq!(exit_code, EXIT_CODE_VALID_WITH_SCAN_WARNINGS);
        assert_eq!(stdout_line, Some("VALID_WITH_SCAN_WARNINGS".to_string()));
        assert!(
            stderr_lines
                .iter()
                .any(|line| line.contains("transparent stream incomplete")
                    && line.contains("quarantined")),
            "step D: CLI stderr lines must carry quarantine warning: {stderr_lines:?}"
        );

        // Step E: Tamper detection on COPIES; originals remain untouched and re-verify clean.
        // (i) Change a payment amount in the copied JSON.
        let tamper_amount_json = copy_bundle_to(&out_dir, &tmp.path().join("tamper_amount"));
        let mut val_amount: serde_json::Value = serde_json::from_slice(
            &std::fs::read(&tamper_amount_json).expect("step E(i): read copied JSON"),
        )
        .expect("step E(i): parse copied JSON");
        assert_eq!(val_amount["payments"][0]["amount_zat"], 100_000);
        val_amount["payments"][0]["amount_zat"] = serde_json::json!(200_000);
        std::fs::write(
            &tamper_amount_json,
            serde_json::to_vec_pretty(&val_amount).expect("step E(i): serialize tampered JSON"),
        )
        .expect("step E(i): write tampered JSON");
        let err_amount = verify_report_file(&tamper_amount_json, opts)
            .expect_err("step E(i): tampered payment amount must fail verification");
        assert!(
            matches!(err_amount, ReportError::HashMismatch),
            "step E(i): expected HashMismatch, got: {err_amount}"
        );
        assert_eq!(err_amount.verify_exit_code(), EXIT_CODE_INVALID);

        // (ii-a) Alter/clear the scan_integrity quarantine warning in the copied JSON.
        let tamper_si_alter_json = copy_bundle_to(&out_dir, &tmp.path().join("tamper_si_alter"));
        let mut val_si_alter: serde_json::Value = serde_json::from_slice(
            &std::fs::read(&tamper_si_alter_json).expect("step E(ii-a): read copied JSON"),
        )
        .expect("step E(ii-a): parse copied JSON");
        val_si_alter["metadata"]["scan_integrity"]["quarantine"] = serde_json::json!({
            "transparent_stream_incomplete": false,
            "quarantined_txs": 0,
            "affected_scan_runs": 0,
            "affected_height_ranges": []
        });
        std::fs::write(
            &tamper_si_alter_json,
            serde_json::to_vec_pretty(&val_si_alter)
                .expect("step E(ii-a): serialize tampered JSON"),
        )
        .expect("step E(ii-a): write tampered JSON");
        let err_si_alter = verify_report_file(&tamper_si_alter_json, opts)
            .expect_err("step E(ii-a): altered scan_integrity must fail verification");
        assert!(
            matches!(err_si_alter, ReportError::HashMismatch),
            "step E(ii-a): expected HashMismatch, got: {err_si_alter}"
        );
        assert_eq!(err_si_alter.verify_exit_code(), EXIT_CODE_INVALID);

        // (ii-b) Remove metadata.scan_integrity completely in the copied JSON.
        let tamper_si_drop_json = copy_bundle_to(&out_dir, &tmp.path().join("tamper_si_drop"));
        let mut val_si_drop: serde_json::Value = serde_json::from_slice(
            &std::fs::read(&tamper_si_drop_json).expect("step E(ii-b): read copied JSON"),
        )
        .expect("step E(ii-b): parse copied JSON");
        let meta_obj = val_si_drop["metadata"]
            .as_object_mut()
            .expect("step E(ii-b): metadata is object");
        assert!(
            meta_obj.remove("scan_integrity").is_some(),
            "step E(ii-b): scan_integrity existed before removal"
        );
        std::fs::write(
            &tamper_si_drop_json,
            serde_json::to_vec_pretty(&val_si_drop).expect("step E(ii-b): serialize tampered JSON"),
        )
        .expect("step E(ii-b): write tampered JSON");
        let err_si_drop = verify_report_file(&tamper_si_drop_json, opts)
            .expect_err("step E(ii-b): removed scan_integrity must fail verification");
        assert!(
            matches!(err_si_drop, ReportError::HashMismatch),
            "step E(ii-b): expected HashMismatch, got: {err_si_drop}"
        );
        assert_eq!(err_si_drop.verify_exit_code(), EXIT_CODE_INVALID);

        // Verify originals are byte-identical and still pass verification cleanly.
        assert_eq!(
            std::fs::read(&json_path).expect("step E: re-read original JSON"),
            orig_json_bytes,
            "step E: original JSON must remain untouched"
        );
        assert_eq!(
            std::fs::read(&csv_path).expect("step E: re-read original CSV"),
            orig_csv_bytes,
            "step E: original CSV must remain untouched"
        );
        assert_eq!(
            std::fs::read(&pdf_path).expect("step E: re-read original PDF"),
            orig_pdf_bytes,
            "step E: original PDF must remain untouched"
        );
        let reverified = verify_report_file(&json_path, opts)
            .expect("step E: original bundle re-verifies clean");
        assert_eq!(
            reverified.verdict,
            VerifyVerdict::ValidPinnedWithScanWarnings
        );
        assert!(reverified.pdf_verified);
    }
}
