use std::collections::{HashMap, HashSet};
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
use crate::network::CliNetwork;
use crate::store::{AuditStore, RollbackCounts, StoreError};

pub const DEFAULT_TRANSPARENT_GAP_LIMIT: u32 = 20;
pub const DEFAULT_REORG_WINDOW: u64 = 10;
pub const DEFAULT_SCAN_CHUNK_SIZE: u64 = 1000;
pub const TESTNET_SAPLING_ACTIVATION_HEIGHT: u64 = 280_000;
pub const GRPC_MAX_COMPACT_BLOCK_DECODING_SIZE: usize = 8 * 1024 * 1024;
pub const GRPC_MAX_RAW_TX_DECODING_SIZE: usize = 16 * 1024 * 1024;
pub const GRPC_CONNECT_TIMEOUT_SECS: u64 = 15;
pub const GRPC_REQUEST_TIMEOUT_SECS: u64 = 60;
pub const GRPC_STREAM_MESSAGE_TIMEOUT_SECS: u64 = 30;
pub const GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS: u64 = 600;
pub const GRPC_TADDR_STREAM_TIMEOUT_SECS: u64 = 300;
pub const GRPC_TADDR_SCAN_TOTAL_TIMEOUT_SECS: u64 = 1_800;
pub const MAX_COMPACT_CHUNK_BYTES_MIN: usize = 16 * 1024 * 1024;
pub const MAX_COMPACT_CHUNK_BYTES_PER_BLOCK: usize = 2 * 1024 * 1024;
pub const MAX_COMPACT_CHUNK_BYTES_MAX: usize = 512 * 1024 * 1024;
pub const MAX_TADDR_STREAM_TXS_PER_ADDRESS: usize = 100_000;
pub const MAX_TADDR_STREAM_BYTES_PER_ADDRESS: usize = 512 * 1024 * 1024;
pub const MAX_TADDR_SCAN_TOTAL_TXS: usize = 500_000;
pub const MAX_TADDR_SCAN_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_TRANSPARENT_DERIVED_ADDRESSES: u32 = MAX_GAP_LIMIT;
pub const MAX_ANCESTOR_WALK_RPCS: usize = 128;
pub const ANCESTOR_WALK_TIMEOUT_SECS: u64 = 120;
const GRPC_MAX_ATTEMPTS: usize = 3;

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

/// Derives the orthogonal `verification_status` (what was cryptographically verified on-chain)
/// and `risk_assessment` (automated risk flag outcome) from a payment's pool and inspection facts.
pub fn derive_verification_and_risk(
    pool: DetectedPool,
    sender_identified: bool,
    classification: &str,
    limitations: &str,
) -> (&'static str, &'static str) {
    let verification_status = match pool {
        DetectedPool::Sapling | DetectedPool::Orchard | DetectedPool::Ironwood => {
            VERIFICATION_SHIELDED_UNVERIFIABLE
        }
        DetectedPool::Transparent => {
            if sender_identified
                || classification == CLASSIFICATION_NO_RISK_INDICATORS
                || limitations.contains("Transparent inputs are observable")
                || limitations.contains("Coinbase")
            {
                VERIFICATION_TRANSPARENT_INSPECTED
            } else {
                VERIFICATION_SHIELDED_FUNDED_TRANSPARENT
            }
        }
    };
    let risk_assessment =
        if classification == CLASSIFICATION_HIGH_RISK || classification.contains("High-risk") {
            RISK_ASSESSMENT_HIGH_RISK
        } else if classification == CLASSIFICATION_POTENTIAL_RISK
            || classification.contains("Potential risk")
        {
            RISK_ASSESSMENT_POTENTIAL_FLAGS
        } else if classification == CLASSIFICATION_NO_RISK_INDICATORS
            || classification.contains("No automated risk")
            || classification.contains("No known risk")
        {
            RISK_ASSESSMENT_NO_FLAGS
        } else {
            RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY
        };
    (verification_status, risk_assessment)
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
    pub classification: &'static str,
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
    pub payments: Vec<DetectedPayment>,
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
    InvalidGapLimit(u32),
    InvalidChunkSize,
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
            ScanError::InvalidGapLimit(g) => {
                write!(
                    f,
                    "transparent gap limit must be between {DEFAULT_TRANSPARENT_GAP_LIMIT} and {MAX_GAP_LIMIT}, got {g}"
                )
            }
            ScanError::InvalidChunkSize => write!(f, "--chunk-size must be at least 1"),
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

pub fn summarize_payments(payments: &[DetectedPayment]) -> ScanSummary {
    let mut transparent = (0usize, 0u64);
    let mut sapling = (0usize, 0u64);
    let mut orchard = (0usize, 0u64);
    let mut ironwood = (0usize, 0u64);

    for p in payments {
        match p.pool {
            DetectedPool::Transparent => {
                transparent.0 += 1;
                transparent.1 = transparent.1.saturating_add(p.amount_zat);
            }
            DetectedPool::Sapling => {
                sapling.0 += 1;
                sapling.1 = sapling.1.saturating_add(p.amount_zat);
            }
            DetectedPool::Orchard => {
                orchard.0 += 1;
                orchard.1 = orchard.1.saturating_add(p.amount_zat);
            }
            DetectedPool::Ironwood => {
                ironwood.0 += 1;
                ironwood.1 = ironwood.1.saturating_add(p.amount_zat);
            }
        }
    }

    let total_count = transparent.0 + sapling.0 + orchard.0 + ironwood.0;
    let total_zat = transparent
        .1
        .saturating_add(sapling.1)
        .saturating_add(orchard.1)
        .saturating_add(ironwood.1);

    let make = |(count, zat)| PoolSummary {
        count,
        total_zat: zat,
        total_zec: format_zat_as_zec(zat),
    };

    ScanSummary {
        transparent: make(transparent),
        sapling: make(sapling),
        orchard: make(orchard),
        ironwood: make(ironwood),
        total: make((total_count, total_zat)),
        newly_inserted: 0,
        already_recorded: 0,
        grpc_requests: 0,
        allow_missing_prev_hash_used: false,
        missing_prev_hash_blocks: 0,
    }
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

/// Validates the gRPC endpoint URL and configures WebPKI TLS (`ClientTlsConfig::with_webpki_roots`)
/// automatically for `https://` endpoints while preserving plaintext `http://` for local endpoints.
/// Returns `(endpoint, uses_tls)`.
pub fn build_grpc_endpoint(endpoint: &str) -> Result<(Endpoint, bool), ScanError> {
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

    let mut grpc_endpoint = Endpoint::from_shared(endpoint.to_string())
        .map_err(|_| ScanError::InvalidEndpoint("invalid gRPC endpoint URI".to_string()))?
        .connect_timeout(Duration::from_secs(GRPC_CONNECT_TIMEOUT_SECS));

    if uses_tls {
        let tls_config = ClientTlsConfig::new().with_webpki_roots();
        grpc_endpoint = grpc_endpoint
            .tls_config(tls_config)
            .map_err(|e| ScanError::TlsConfigFailed(e.to_string()))?;
    }

    Ok((grpc_endpoint, uses_tls))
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
/// - Mainnet and Testnet require both a matching `chain_name` and the exact `zcash_protocol`
///   Sapling activation height (preventing Regtest servers reporting `chain_name = "test"` with
///   height `1` from being accepted as public Testnet).
/// - Zebra + Zaino Regtest servers report `chain_name = "test"` with a custom Sapling activation
///   height below public Testnet's height, so `regtest` accepts `"test"`/`"testnet"` only when
///   `sapling_activation_height < testnet_sapling_height` while still rejecting Testnet/Mainnet.
pub fn validate_lightd_info(
    expected: CliNetwork,
    server_chain_name: &str,
    sapling_activation_height: u64,
) -> Result<(), ScanError> {
    let normalized = server_chain_name.trim().to_ascii_lowercase();
    match expected {
        CliNetwork::Mainnet | CliNetwork::Testnet => {
            validate_lightd_chain_name(expected, server_chain_name)?;
            if let Some(expected_sapling) = expected_sapling_activation_height(expected)
                && sapling_activation_height != expected_sapling
            {
                return Err(ScanError::ChainMismatch {
                    expected: expected.as_str(),
                    actual: format!(
                        "{} (sapling_activation_height={}, expected {})",
                        sanitize_chain_name(server_chain_name),
                        sapling_activation_height,
                        expected_sapling
                    ),
                });
            }
            Ok(())
        }
        CliNetwork::Regtest => {
            if validate_lightd_chain_name(expected, server_chain_name).is_ok() {
                return Ok(());
            }
            let testnet_sapling = expected_sapling_activation_height(CliNetwork::Testnet)
                .unwrap_or(TESTNET_SAPLING_ACTIVATION_HEIGHT);
            if matches!(normalized.as_str(), "test" | "testnet")
                && sapling_activation_height < testnet_sapling
            {
                return Ok(());
            }
            Err(ScanError::ChainMismatch {
                expected: expected.as_str(),
                actual: sanitize_chain_name(server_chain_name),
            })
        }
    }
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
    network: CliNetwork,
    start_height: u64,
) -> Result<(u64, u64), ScanError> {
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
    validate_lightd_info(network, &info.chain_name, info.sapling_activation_height)?;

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

    Ok((tip_height, 2))
}

/// Connects to the Zaino / Lightwalletd gRPC endpoint (with automatic WebPKI TLS for `https://`,
/// bounded decoding limits, and connect/request timeouts), enforces plaintext `http://` policy on
/// Testnet/Mainnet (rejecting remote plaintext `http://` unless `allow_insecure_remote` is true,
/// and warning on private/link-local LAN `http://`), verifies `GetLightdInfo`, and validates that
/// `start_height <= chain_tip_height` before any database access occurs.
/// Returns `(client, tip_height, grpc_requests_made)`.
pub async fn connect_and_validate_zaino(
    endpoint: &str,
    network: CliNetwork,
    start_height: u64,
    allow_insecure_remote: bool,
) -> Result<(CompactTxStreamerClient<Channel>, u64, u64), ScanError> {
    let (grpc_endpoint, uses_tls) = build_grpc_endpoint(endpoint)?;

    if !uses_tls {
        match enforce_plaintext_http_policy(endpoint, network, allow_insecure_remote)? {
            PlaintextHttpOutcome::AllowSilently => {}
            PlaintextHttpOutcome::WarnPrivateLan => {
                eprintln!(
                    "warning: connecting over unencrypted http:// to a private/link-local LAN {} endpoint; plaintext http:// exposes transparent addresses and (with --fetch-memos) shielded txids to LAN eavesdroppers or MITM attackers -- prefer https:// (TLS) or an encrypted tunnel",
                    network.as_str()
                );
            }
            PlaintextHttpOutcome::WarnRemoteAllowed => {
                eprintln!(
                    "warning: --allow-insecure-remote is enabled; connecting over unencrypted http:// to a remote {} endpoint exposes transparent addresses, scan height ranges, and (with --fetch-memos) shielded txids and permits MITM omissions -- strongly prefer https:// (TLS)",
                    network.as_str()
                );
            }
        }
    }

    let channel = grpc_endpoint
        .connect()
        .await
        .map_err(|e| ScanError::ConnectFailed(e.to_string()))?;

    let mut client = CompactTxStreamerClient::new(channel)
        .max_decoding_message_size(GRPC_MAX_RAW_TX_DECODING_SIZE);
    let (tip_height, init_rpcs) =
        connect_and_validate_inner(&mut client, network, start_height).await?;

    Ok((client, tip_height, init_rpcs))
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
    extract_compact_block_hash_hex(&block)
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
/// addresses combined) to bound total transactions, total raw bytes, and wall-clock duration.
#[derive(Debug, Clone)]
pub(crate) struct TransparentScanAggregateValidator {
    txs_seen: usize,
    cumulative_bytes: u64,
    max_total_txs: usize,
    max_total_bytes: u64,
    deadline: tokio::time::Instant,
    timeout_secs: u64,
}

impl TransparentScanAggregateValidator {
    pub(crate) fn new(max_total_txs: usize, max_total_bytes: u64, timeout_secs: u64) -> Self {
        Self::with_deadline(
            max_total_txs,
            max_total_bytes,
            tokio::time::Instant::now() + Duration::from_secs(timeout_secs),
            timeout_secs,
        )
    }

    pub(crate) fn with_deadline(
        max_total_txs: usize,
        max_total_bytes: u64,
        deadline: tokio::time::Instant,
        timeout_secs: u64,
    ) -> Self {
        Self {
            txs_seen: 0,
            cumulative_bytes: 0,
            max_total_txs,
            max_total_bytes,
            deadline,
            timeout_secs,
        }
    }

    pub(crate) fn remaining_time(&self) -> Result<Duration, ScanError> {
        let remaining = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ScanError::TaddrStreamLimitExceeded {
                detail: format!(
                    "aggregate transparent scan exceeded total deadline of {}s",
                    self.timeout_secs
                ),
            });
        }
        Ok(remaining)
    }

    pub(crate) fn validate_tx(&mut self, raw_tx: &RawTransaction) -> Result<(), ScanError> {
        self.remaining_time()?;
        let next_txs = self.txs_seen.saturating_add(1);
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
            .saturating_add(raw_tx.data.len() as u64);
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
}

/// Classifies the funding provenance of a transparent output from transaction input flags.
/// Mixed transactions combining transparent inputs with shielded spends are treated as
/// unverifiable because the shielded funding origin cannot be inspected on-chain.
pub(crate) fn classify_transparent_funding(
    is_coinbase: bool,
    has_transparent_inputs: bool,
    has_shielded_spends: bool,
) -> (bool, &'static str, &'static str) {
    if has_transparent_inputs && has_shielded_spends {
        (
            false,
            CLASSIFICATION_UNVERIFIABLE,
            "Transparent output in a mixed transaction combining transparent inputs with shielded spends: shielded funding origin is cryptographically hidden on-chain and full provenance cannot be verified.",
        )
    } else if has_transparent_inputs {
        (
            true,
            CLASSIFICATION_NO_RISK_INDICATORS,
            "Transparent inputs are observable on-chain as UTXO outpoints; real-world sender identity cannot be established from on-chain data alone.",
        )
    } else if is_coinbase {
        (
            false,
            CLASSIFICATION_NO_RISK_INDICATORS,
            "Coinbase reward output: generated by block mining with no sender address.",
        )
    } else if has_shielded_spends {
        (
            false,
            CLASSIFICATION_UNVERIFIABLE,
            "Transparent output funded from a shielded pool (no transparent inputs): sender address and origin are cryptographically hidden on-chain and cannot be verified.",
        )
    } else {
        (
            false,
            CLASSIFICATION_UNVERIFIABLE,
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
pub(crate) fn should_continue_transparent_gap_scan(
    batch_had_activity: bool,
    next_start: u32,
    min_required_end: u32,
    max_addresses: u32,
) -> Result<bool, ScanError> {
    if !batch_had_activity && next_start >= min_required_end {
        return Ok(false);
    }
    if next_start >= max_addresses {
        if batch_had_activity {
            return Err(ScanError::TransparentGapLimitExceeded { max_addresses });
        }
        return Ok(false);
    }
    Ok(true)
}

#[derive(Default)]
struct CompactChunkOutcome {
    payments: Vec<DetectedPayment>,
    memo_targets: HashMap<[u8; 32], Vec<usize>>,
    checkpoints: Vec<(u64, String)>,
    chunk_end_hash: Option<String>,
    newly_seen_outputs: HashSet<(String, DetectedPool, u32)>,
    missing_prev_hash_blocks: u64,
}

#[allow(clippy::too_many_arguments)]
fn process_compact_block(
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
    let block_height = block.height;
    let height_u32 =
        u32::try_from(block_height).map_err(|_| ScanError::InvalidBlockHeight(block_height))?;
    let consensus_height = BlockHeight::from_u32(height_u32);
    let zip212 = zip212_enforcement(&network, consensus_height);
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
                if let Some((note, _)) = try_compact_note_decryption(&domain, sapling_ivk, &compact)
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
                            classification: CLASSIFICATION_UNVERIFIABLE,
                            limitations: shielded_limitations(DetectedPool::Sapling, false),
                            memo_status: MemoStatus::NotFetched,
                            memo_text: None,
                        });
                        if fetch_memos {
                            outcome
                                .memo_targets
                                .entry(raw_txid)
                                .or_default()
                                .push(payment_idx);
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
                if let Some((note, _)) = try_compact_note_decryption(&domain, orchard_ivk, &compact)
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
                            classification: CLASSIFICATION_UNVERIFIABLE,
                            limitations: shielded_limitations(DetectedPool::Orchard, false),
                            memo_status: MemoStatus::NotFetched,
                            memo_text: None,
                        });
                        if fetch_memos {
                            outcome
                                .memo_targets
                                .entry(raw_txid)
                                .or_default()
                                .push(payment_idx);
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
                if let Some((note, _)) = try_compact_note_decryption(&domain, orchard_ivk, &compact)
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
                            classification: CLASSIFICATION_UNVERIFIABLE,
                            limitations: shielded_limitations(DetectedPool::Ironwood, false),
                            memo_status: MemoStatus::NotFetched,
                            memo_text: None,
                        });
                        if fetch_memos {
                            outcome
                                .memo_targets
                                .entry(raw_txid)
                                .or_default()
                                .push(payment_idx);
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
    network: CliNetwork,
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
) -> Result<CompactChunkOutcome, ScanError> {
    let expected_count = chunk_end
        .checked_sub(chunk_start)
        .and_then(|diff| diff.checked_add(1))
        .ok_or_else(|| ScanError::StreamProtocolViolation {
            chunk_start,
            chunk_end,
            detail: "invalid chunk height range".to_string(),
        })?;
    let max_bytes = max_compact_chunk_bytes(expected_count);

    // Clone the multiplexed HTTP/2 client handle (no new connection) with a tighter
    // per-message decoding cap tailored specifically to CompactBlock streams.
    let mut compact_client = client
        .clone()
        .max_decoding_message_size(GRPC_MAX_COMPACT_BLOCK_DECODING_SIZE);

    let req_timeout = Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS);
    let msg_timeout = Duration::from_secs(GRPC_STREAM_MESSAGE_TIMEOUT_SECS);
    let chunk_total_timeout = Duration::from_secs(GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS);
    let mut backoff_ms = 200u64;

    for attempt in 1..=GRPC_MAX_ATTEMPTS {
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
        match tokio::time::timeout(req_timeout, compact_client.get_block_range(range_req)).await {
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
                let chunk_deadline = tokio::time::Instant::now() + chunk_total_timeout;

                loop {
                    let remaining =
                        chunk_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(ScanError::GrpcFailed(format!(
                            "GetBlockRange stream: exceeded total chunk deadline of {GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS}s"
                        )));
                    }
                    let step_timeout = msg_timeout.min(remaining);
                    match tokio::time::timeout(step_timeout, stream.message()).await {
                        Ok(Ok(Some(block))) => {
                            // Non-transient protocol/budget/malformed-compact errors return immediately.
                            validator.validate_block(&block)?;
                            process_compact_block(
                                &block,
                                network,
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
                                "GetBlockRange stream: exceeded total chunk deadline of {GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS}s"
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
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = backoff_ms.saturating_mul(3);
            }
            Ok(Err(status))
                if attempt < GRPC_MAX_ATTEMPTS && is_transient_grpc_code(status.code()) =>
            {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = backoff_ms.saturating_mul(3);
            }
            Ok(Err(status)) => {
                return Err(ScanError::GrpcFailed(format!(
                    "GetBlockRange: {}",
                    status.message()
                )));
            }
            Err(_) if attempt < GRPC_MAX_ATTEMPTS => {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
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

/// Validates that a `GetTransaction` response matches the requested `txid` and expected block
/// height, verifies output index bounds, and decrypts full shielded note memos for all targeted
/// payments. Fails closed on any mismatch or unexpected decryption failure.
#[allow(clippy::too_many_arguments)]
fn apply_full_transaction_memos(
    raw_txid: [u8; 32],
    raw_tx: &RawTransaction,
    network: CliNetwork,
    prepared_sapling: Option<&sapling_crypto::note_encryption::PreparedIncomingViewingKey>,
    prepared_orchard: Option<&orchard::keys::PreparedIncomingViewingKey>,
    payment_indices: &[usize],
    chunk_payments: &mut [DetectedPayment],
) -> Result<(), ScanError> {
    let Some(&first_idx) = payment_indices.first() else {
        return Ok(());
    };
    let expected_txid = TxId::from_bytes(raw_txid);
    let expected_txid_str = expected_txid.to_string();
    let Some(first_payment) = chunk_payments.get(first_idx) else {
        return Err(ScanError::MemoDecryptionFailed {
            block_height: 0,
            txid: expected_txid_str,
            pool: "unknown",
            output_index: 0,
        });
    };
    let first_height = first_payment.block_height;

    if raw_tx.height != 0 && raw_tx.height != first_height {
        return Err(ScanError::TransactionHeightMismatch {
            txid: expected_txid_str,
            expected_height: first_height,
            actual_height: raw_tx.height,
        });
    }

    let height_u32 =
        u32::try_from(first_height).map_err(|_| ScanError::InvalidBlockHeight(first_height))?;
    let consensus_height = BlockHeight::from_u32(height_u32);
    let branch_id = BranchId::for_height(&network, consensus_height);
    let full_tx = Transaction::read(&raw_tx.data[..], branch_id).map_err(|err| {
        ScanError::MalformedRawTransaction {
            block_height: first_height,
            detail: sanitize_decode_error_detail(&err),
        }
    })?;

    let actual_txid = full_tx.txid();
    if actual_txid != expected_txid {
        return Err(ScanError::TransactionMismatch {
            expected_txid: expected_txid_str,
            actual_txid: actual_txid.to_string(),
        });
    }

    for &payment_idx in payment_indices {
        let Some(payment) = chunk_payments.get_mut(payment_idx) else {
            return Err(ScanError::MemoDecryptionFailed {
                block_height: first_height,
                txid: expected_txid_str,
                pool: "unknown",
                output_index: 0,
            });
        };
        if raw_tx.height != 0 && raw_tx.height != payment.block_height {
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
        let raw_memo: Option<[u8; 512]> = match payment.pool {
            DetectedPool::Sapling => prepared_sapling.and_then(|sapling_ivk| {
                let bundle = full_tx.sapling_bundle()?;
                let output = bundle.shielded_outputs().get(output_idx)?;
                let domain = SaplingDomain::new(zip212_enforcement(&network, consensus_height));
                try_note_decryption(&domain, sapling_ivk, output).map(|(_, _, memo)| memo)
            }),
            DetectedPool::Orchard => prepared_orchard.and_then(|orchard_ivk| {
                let bundle = full_tx.orchard_bundle()?;
                let action = bundle.actions().get(output_idx)?;
                let domain = NoteEncryptionDomain::<OrchardVersion>::for_action(action);
                try_note_decryption(&domain, orchard_ivk, action).map(|(_, _, memo)| memo)
            }),
            DetectedPool::Ironwood => prepared_orchard.and_then(|orchard_ivk| {
                let bundle = full_tx.ironwood_bundle()?;
                let action = bundle.actions().get(output_idx)?;
                let domain = NoteEncryptionDomain::<IronwoodVersion>::for_action(action);
                try_note_decryption(&domain, orchard_ivk, action).map(|(_, _, memo)| memo)
            }),
            DetectedPool::Transparent => None,
        };

        let Some(memo_bytes) = raw_memo else {
            return Err(ScanError::MemoDecryptionFailed {
                block_height: payment.block_height,
                txid: payment.txid.clone(),
                pool: pool_label,
                output_index: payment.output_index,
            });
        };

        let (memo_status, memo_text) = parse_decrypted_memo(&memo_bytes);
        let has_text = memo_status == MemoStatus::Text;
        payment.memo_status = memo_status;
        payment.memo_text = memo_text;
        payment.limitations = shielded_limitations(payment.pool, has_text);
    }

    Ok(())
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

/// Validates that `gap_limit` stays within `[DEFAULT_TRANSPARENT_GAP_LIMIT, MAX_GAP_LIMIT]`.
pub fn validate_gap_limit(gap_limit: u32) -> Result<(), ScanError> {
    if !(DEFAULT_TRANSPARENT_GAP_LIMIT..=MAX_GAP_LIMIT).contains(&gap_limit) {
        return Err(ScanError::InvalidGapLimit(gap_limit));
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

/// Same as `scan_zaino` with an explicit loudly-warned `allow_missing_prev_hash` override.
/// When `false` (the default), any omitted `prev_hash` field fails closed with
/// `ScanError::StreamProtocolViolation`. Even when `true`, malformed or mismatched `prev_hash`
/// values still fail closed.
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
    if allow_missing_prev_hash {
        eprintln!(
            "warning: --allow-missing-prev-hash is enabled; omitted prev_hash fields in CompactBlock streams will be accepted, weakening chain-continuity proof (malformed or mismatched prev_hash values still fail closed)"
        );
    }
    validate_gap_limit(gap_limit)?;
    if chunk_size == 0 {
        return Err(ScanError::InvalidChunkSize);
    }
    if start_height == 0 {
        return Err(ScanError::InvalidBlockHeight(0));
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

    let prior_max_used_tidx = store
        .get_network_state(network.as_str())?
        .max_used_transparent_index;

    // Unified in-memory deduplication across ALL four value pools (`(txid, pool, output_index)`).
    let mut seen_outputs: HashSet<(String, DetectedPool, u32)> = HashSet::new();

    // 1. Transparent pool via Dynamic Gap Limit batches of external p2pkh addresses
    // (`m/44'/133'/account'/0/i`). Queried once across the scan window (address-indexed on Zaino)
    // and partitioned by block height into the per-chunk atomic SQLite commits below.
    let mut watched_taddrs: HashMap<TransparentAddress, String> = HashMap::new();
    let mut transparent_payments: Vec<DetectedPayment> = Vec::new();
    let mut transparent_addresses_scanned = 0u32;
    let mut max_used_transparent_index: Option<u32> = prior_max_used_tidx;

    if uivk.has_transparent() {
        let req_timeout = Duration::from_secs(GRPC_REQUEST_TIMEOUT_SECS);
        let taddr_msg_timeout = Duration::from_secs(GRPC_STREAM_MESSAGE_TIMEOUT_SECS);
        let taddr_total_timeout = Duration::from_secs(GRPC_TADDR_STREAM_TIMEOUT_SECS);
        let mut aggregate_taddr_validator = TransparentScanAggregateValidator::new(
            MAX_TADDR_SCAN_TOTAL_TXS,
            MAX_TADDR_SCAN_TOTAL_BYTES,
            GRPC_TADDR_SCAN_TOTAL_TIMEOUT_SECS,
        );
        let min_required_end = compute_min_required_transparent_end(
            prior_max_used_tidx,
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
            let batch =
                derive_transparent_address_batch(uivk, network, batch_start, effective_batch_size)?;
            if batch.is_empty() {
                break;
            }
            for derived in &batch {
                watched_taddrs.insert(derived.address, derived.encoded.clone());
            }
            transparent_addresses_scanned =
                transparent_addresses_scanned.saturating_add(batch.len() as u32);

            let mut batch_had_activity = false;

            for (offset, derived) in batch.iter().enumerate() {
                let child_index = batch_start.saturating_add(offset as u32);
                let query_start_height = transparent_query_start_height(
                    effective_start_height,
                    child_index,
                    prior_max_used_tidx,
                );
                let filter = TransparentAddressBlockFilter {
                    address: derived.encoded.clone(),
                    range: Some(BlockRange {
                        start: Some(BlockId {
                            height: query_start_height,
                            hash: Vec::new(),
                        }),
                        end: Some(BlockId {
                            height: end_height,
                            hash: Vec::new(),
                        }),
                        pool_types: Vec::new(),
                    }),
                };

                let open_timeout = req_timeout.min(aggregate_taddr_validator.remaining_time()?);
                grpc_counter.fetch_add(1, Ordering::Relaxed);
                let open_res = match tokio::time::timeout(
                    open_timeout,
                    client.get_taddress_transactions(filter.clone()),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => {
                        aggregate_taddr_validator.remaining_time()?;
                        return Err(ScanError::GrpcFailed(format!(
                            "GetTaddressTransactions: timed out after {GRPC_REQUEST_TIMEOUT_SECS}s opening stream"
                        )));
                    }
                };
                let mut tx_stream = match open_res {
                    Ok(resp) => resp.into_inner(),
                    Err(status) if status.code() == Code::Unimplemented => {
                        let fallback_timeout =
                            req_timeout.min(aggregate_taddr_validator.remaining_time()?);
                        grpc_counter.fetch_add(1, Ordering::Relaxed);
                        match tokio::time::timeout(
                            fallback_timeout,
                            client.get_taddress_txids(filter),
                        )
                        .await
                        {
                            Ok(res) => res
                                .map_err(|e| {
                                    ScanError::GrpcFailed(format!(
                                        "GetTaddressTxids: {}",
                                        e.message()
                                    ))
                                })?
                                .into_inner(),
                            Err(_) => {
                                aggregate_taddr_validator.remaining_time()?;
                                return Err(ScanError::GrpcFailed(format!(
                                    "GetTaddressTxids: timed out after {GRPC_REQUEST_TIMEOUT_SECS}s opening stream"
                                )));
                            }
                        }
                    }
                    Err(status) => {
                        return Err(ScanError::GrpcFailed(format!(
                            "GetTaddressTransactions: {}",
                            status.message()
                        )));
                    }
                };

                let mut taddr_validator = TransparentAddressStreamValidator::new(
                    MAX_TADDR_STREAM_TXS_PER_ADDRESS,
                    MAX_TADDR_STREAM_BYTES_PER_ADDRESS,
                );
                let taddr_deadline = tokio::time::Instant::now() + taddr_total_timeout;

                loop {
                    let remaining =
                        taddr_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(ScanError::GrpcFailed(format!(
                            "GetTaddressTransactions stream: exceeded total stream deadline of {GRPC_TADDR_STREAM_TIMEOUT_SECS}s"
                        )));
                    }
                    let agg_remaining = aggregate_taddr_validator.remaining_time()?;
                    let step_timeout = taddr_msg_timeout.min(remaining).min(agg_remaining);
                    let next_msg = tokio::time::timeout(step_timeout, tx_stream.message())
                        .await
                        .map_err(|_| {
                            if let Err(agg_err) = aggregate_taddr_validator.remaining_time() {
                                agg_err
                            } else if step_timeout == remaining {
                                ScanError::GrpcFailed(format!(
                                    "GetTaddressTransactions stream: exceeded total stream deadline of {GRPC_TADDR_STREAM_TIMEOUT_SECS}s"
                                ))
                            } else {
                                ScanError::GrpcFailed(format!(
                                    "GetTaddressTransactions stream: timed out after {GRPC_STREAM_MESSAGE_TIMEOUT_SECS}s waiting for next transaction"
                                ))
                            }
                        })?
                        .map_err(|e| {
                            ScanError::GrpcFailed(format!(
                                "GetTaddressTransactions stream: {}",
                                e.message()
                            ))
                        })?;
                    let Some(raw_tx) = next_msg else {
                        break;
                    };

                    // Enforce per-address and aggregate tx-count / byte limits even on skipped heights.
                    taddr_validator.validate_tx(&raw_tx)?;
                    aggregate_taddr_validator.validate_tx(&raw_tx)?;

                    if raw_tx.height == 0 || raw_tx.height == u64::MAX || raw_tx.height > end_height
                    {
                        continue;
                    }

                    // Decode and verify that this transaction actually pays to the queried address
                    // BEFORE updating dynamic gap activity or `max_used_transparent_index`.
                    let height_u32 = u32::try_from(raw_tx.height)
                        .map_err(|_| ScanError::InvalidBlockHeight(raw_tx.height))?;
                    let consensus_height = BlockHeight::from_u32(height_u32);
                    let branch_id = BranchId::for_height(&network, consensus_height);

                    let tx = Transaction::read(&raw_tx.data[..], branch_id).map_err(|err| {
                        ScanError::MalformedRawTransaction {
                            block_height: raw_tx.height,
                            detail: sanitize_decode_error_detail(&err),
                        }
                    })?;

                    let Some(t_bundle) = tx.transparent_bundle() else {
                        continue;
                    };

                    let matches_queried_address = t_bundle
                        .vout()
                        .iter()
                        .any(|tx_out| tx_out.recipient_address() == Some(derived.address));
                    if !matches_queried_address {
                        continue;
                    }

                    batch_had_activity = true;
                    max_used_transparent_index = Some(
                        max_used_transparent_index
                            .map_or(child_index, |prev| prev.max(child_index)),
                    );

                    if raw_tx.height < effective_start_height {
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

                    let (sender_identified, classification, limitations) =
                        classify_transparent_funding(
                            is_coinbase,
                            has_transparent_inputs,
                            has_shielded_spends,
                        );

                    for (vout_idx, tx_out) in t_bundle.vout().iter().enumerate() {
                        let Some(recipient) = tx_out.recipient_address() else {
                            continue;
                        };
                        if !watched_taddrs.contains_key(&recipient) {
                            continue;
                        }
                        let output_index = vout_idx as u32;
                        if !seen_outputs.insert((
                            txid.clone(),
                            DetectedPool::Transparent,
                            output_index,
                        )) {
                            continue;
                        }
                        let amount_zat = tx_out.value().into_u64();
                        if amount_zat == 0 {
                            continue;
                        }

                        transparent_payments.push(DetectedPayment {
                            network: network.as_str(),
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
            }

            let next_start = batch_start.saturating_add(effective_batch_size);
            if !should_continue_transparent_gap_scan(
                batch_had_activity,
                next_start,
                min_required_end,
                MAX_TRANSPARENT_DERIVED_ADDRESSES,
            )? {
                break;
            }
            batch_start = next_start;
        }
    }

    // 2. Chunked shielded scanning (Sapling, Orchard, Ironwood) with per-chunk atomic SQLite
    // checkpoints, transient gRPC retry, and immediate per-tx memo buffer eviction.
    let prepared_sapling = uivk.sapling().as_ref().map(|ivk| ivk.prepare());
    let prepared_orchard = uivk
        .orchard()
        .as_ref()
        .map(orchard::keys::PreparedIncomingViewingKey::new);

    let mut all_payments: Vec<DetectedPayment> = Vec::new();
    let mut all_checkpoints: Vec<(u64, String)> = Vec::new();
    let mut total_newly_inserted = 0usize;
    let mut total_already_recorded = 0usize;
    let mut total_missing_prev_hash_blocks = 0u64;

    let mut expected_prev_hash: Option<String> = if effective_start_height > 1 {
        store.stored_block_hash_at(network.as_str(), effective_start_height - 1)?
    } else {
        None
    };
    let mut active_pending_rollback_height = reorg_rollback_height;

    let mut chunk_start = effective_start_height;
    while chunk_start <= end_height {
        let chunk_end = chunk_start
            .saturating_add(chunk_size.saturating_sub(1))
            .min(end_height);

        let mut chunk_payments: Vec<DetectedPayment> = Vec::new();
        let mut chunk_memo_targets: HashMap<[u8; 32], Vec<usize>> = HashMap::new();
        let mut chunk_checkpoints: Vec<(u64, String)> = Vec::new();
        let mut stream_end_hash_opt: Option<String> = None;
        let mut chunk_missing_prev_hash_blocks = 0u64;

        if prepared_sapling.is_some() || prepared_orchard.is_some() {
            let outcome = stream_and_process_compact_chunk_with_retry(
                client,
                network,
                chunk_start,
                chunk_end,
                end_height,
                expected_prev_hash.as_deref(),
                prepared_sapling.as_ref(),
                prepared_orchard.as_ref(),
                fetch_memos,
                &seen_outputs,
                &grpc_counter,
                allow_missing_prev_hash,
            )
            .await?;

            seen_outputs.extend(outcome.newly_seen_outputs);
            chunk_payments = outcome.payments;
            chunk_memo_targets = outcome.memo_targets;
            chunk_checkpoints = outcome.checkpoints;
            stream_end_hash_opt = outcome.chunk_end_hash;
            chunk_missing_prev_hash_blocks = outcome.missing_prev_hash_blocks;
        }

        // 2b. Local encrypted memo decryption: fetch each detected tx once with bounded retry,
        // verify txid/height integrity, decrypt its targeted outputs, and immediately drop raw bytes.
        if fetch_memos && !chunk_memo_targets.is_empty() {
            for (raw_txid, payment_indices) in chunk_memo_targets {
                let raw_tx = get_transaction_with_retry(client, raw_txid, &grpc_counter).await?;
                apply_full_transaction_memos(
                    raw_txid,
                    &raw_tx,
                    network,
                    prepared_sapling.as_ref(),
                    prepared_orchard.as_ref(),
                    &payment_indices,
                    &mut chunk_payments,
                )?;
                // `raw_tx` drops immediately at end of loop iteration.
            }
        }

        // Attach transparent payments falling inside this chunk's height range.
        for tp in &transparent_payments {
            if tp.block_height >= chunk_start && tp.block_height <= chunk_end {
                chunk_payments.push(tp.clone());
            }
        }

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
        // Defer persisting `max_used_transparent_index` until the final chunk succeeds so an
        // interrupted mid-range scan never records an ahead-of-progress transparent high-water mark.
        let persisted_max_tidx = if is_final_chunk {
            max_used_transparent_index
        } else {
            None
        };

        // Atomically commit this chunk's progress and checkpoint to SQLite.
        let chunk_counts = store.record_scan_run_with_prev_hash_state(
            network.as_str(),
            endpoint,
            chunk_start,
            chunk_end,
            &chunk_end_hash,
            gap_limit,
            &chunk_payments,
            &chunk_checkpoints,
            persisted_max_tidx,
            next_pending_rollback_height,
            Some((allow_missing_prev_hash, chunk_missing_prev_hash_blocks)),
        )?;
        total_newly_inserted += chunk_counts.newly_inserted;
        total_already_recorded += chunk_counts.already_recorded;
        total_missing_prev_hash_blocks = total_missing_prev_hash_blocks
            .checked_add(chunk_missing_prev_hash_blocks)
            .ok_or_else(|| ScanError::StreamProtocolViolation {
                chunk_start,
                chunk_end,
                detail: "missing_prev_hash_blocks counter overflow".to_string(),
            })?;

        all_payments.extend(chunk_payments);
        all_checkpoints.extend(chunk_checkpoints);

        active_pending_rollback_height = next_pending_rollback_height;
        expected_prev_hash = Some(chunk_end_hash);

        if is_final_chunk {
            break;
        }
        chunk_start = chunk_end.saturating_add(1);
    }

    all_payments.sort_by(|a, b| {
        a.block_height
            .cmp(&b.block_height)
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| a.pool.cmp(&b.pool))
            .then_with(|| a.output_index.cmp(&b.output_index))
            .then_with(|| a.amount_zat.cmp(&b.amount_zat))
    });

    let mut summary = summarize_payments(&all_payments);
    summary.newly_inserted = total_newly_inserted;
    summary.already_recorded = total_already_recorded;
    summary.grpc_requests = grpc_counter.load(Ordering::Relaxed);
    summary.allow_missing_prev_hash_used = allow_missing_prev_hash;
    summary.missing_prev_hash_blocks = total_missing_prev_hash_blocks;

    Ok(ScanOutput {
        network: network.as_str(),
        endpoint: endpoint.to_string(),
        db_path: String::new(),
        start_height: effective_start_height,
        end_height,
        end_block_hash,
        transparent_gap_limit: gap_limit,
        transparent_addresses_scanned,
        fetch_memos,
        reorg_detected,
        reorg_rollback_height,
        payments: all_payments,
        summary,
        block_checkpoints: all_checkpoints,
        max_used_transparent_index,
    })
}

pub fn scan_output_to_json(output: &ScanOutput) -> Result<String, ScanError> {
    serde_json::to_string_pretty(output).map_err(|_| ScanError::SerializeFailed)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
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
                Ok(Response::new(CompactBlock {
                    height,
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
                } else if state.active_addresses.contains(&filter.address) && start_h <= 50 {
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
        // Checkpoints must contain each height 1..=5 exactly once (no leftovers from aborted attempt 1).
        let checkpoint_heights: Vec<u64> =
            output.block_checkpoints.iter().map(|(h, _)| *h).collect();
        assert_eq!(checkpoint_heights, vec![1, 2, 3, 4, 5]);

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
            classification: super::CLASSIFICATION_UNVERIFIABLE,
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
            &[0],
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
            &[0],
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
            height: 0, // Height 0 (omitted) is allowed by protocol.
        };

        // Matching txid with missing/undecryptable output must fail closed instead of staying NotFetched.
        let mut payments = vec![synthetic_shielded_payment(txid_str.clone(), 50)];
        let err = apply_full_transaction_memos(
            raw_txid,
            &raw_tx,
            CliNetwork::Regtest,
            prepared_sapling.as_ref(),
            None,
            &[0],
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
        assert!(out.payments.is_empty());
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
        assert_eq!(class, super::CLASSIFICATION_UNVERIFIABLE);
        assert!(lim.contains("mixed transaction"));
        assert!(lim.contains("shielded spends"));
        assert_eq!(
            super::derive_verification_and_risk(DetectedPool::Transparent, sender_id, class, lim),
            (
                super::VERIFICATION_SHIELDED_FUNDED_TRANSPARENT,
                super::RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
            )
        );

        // 2. Pure transparent inputs remain inspected with no risk flags.
        let (t_id, t_class, t_lim) = super::classify_transparent_funding(false, true, false);
        assert!(t_id);
        assert_eq!(t_class, super::CLASSIFICATION_NO_RISK_INDICATORS);
        assert_eq!(
            super::derive_verification_and_risk(DetectedPool::Transparent, t_id, t_class, t_lim),
            (
                super::VERIFICATION_TRANSPARENT_INSPECTED,
                super::RISK_ASSESSMENT_NO_FLAGS,
            )
        );

        // 3. Coinbase remains inspected with sender_identified = false and no risk flags.
        let (cb_id, cb_class, cb_lim) = super::classify_transparent_funding(true, false, false);
        assert!(!cb_id);
        assert_eq!(cb_class, super::CLASSIFICATION_NO_RISK_INDICATORS);
        assert_eq!(
            super::derive_verification_and_risk(DetectedPool::Transparent, cb_id, cb_class, cb_lim,),
            (
                super::VERIFICATION_TRANSPARENT_INSPECTED,
                super::RISK_ASSESSMENT_NO_FLAGS,
            )
        );

        // 4. Pure shielded-funded transparent output is unverifiable with insufficient visibility.
        let (sf_id, sf_class, sf_lim) = super::classify_transparent_funding(false, false, true);
        assert!(!sf_id);
        assert_eq!(sf_class, super::CLASSIFICATION_UNVERIFIABLE);
        assert_eq!(
            super::derive_verification_and_risk(DetectedPool::Transparent, sf_id, sf_class, sf_lim,),
            (
                super::VERIFICATION_SHIELDED_FUNDED_TRANSPARENT,
                super::RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
            )
        );

        // 5. Distinct risk_assessment outputs across all classification labels (fail-closed default).
        assert_eq!(
            super::derive_verification_and_risk(
                DetectedPool::Transparent,
                true,
                super::CLASSIFICATION_POTENTIAL_RISK,
                "Transparent inputs are observable",
            )
            .1,
            super::RISK_ASSESSMENT_POTENTIAL_FLAGS
        );
        assert_eq!(
            super::derive_verification_and_risk(
                DetectedPool::Transparent,
                true,
                super::CLASSIFICATION_HIGH_RISK,
                "Transparent inputs are observable",
            )
            .1,
            super::RISK_ASSESSMENT_HIGH_RISK
        );
        assert_eq!(
            super::derive_verification_and_risk(
                DetectedPool::Transparent,
                true,
                "No known risk indicators detected",
                "Transparent inputs are observable",
            )
            .1,
            super::RISK_ASSESSMENT_NO_FLAGS
        );
        assert_eq!(
            super::derive_verification_and_risk(
                DetectedPool::Ironwood,
                false,
                "Unknown custom label",
                "Ironwood shielded",
            ),
            (
                super::VERIFICATION_SHIELDED_UNVERIFIABLE,
                super::RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
            )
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
                let had_activity = active.iter().any(|&i| i >= batch_start && i < batch_end);
                let next_start = batch_start.saturating_add(size);
                if !super::should_continue_transparent_gap_scan(
                    had_activity,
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

    #[tokio::test]
    #[ignore = "Requires live network access to public Zcash Mainnet TLS endpoint"]
    async fn mainnet_tls_lightd_info_live_check() {
        let endpoint = std::env::var("ZECAUDIT_MAINNET_ENDPOINT")
            .unwrap_or_else(|_| "https://zec.rocks:443".to_string());
        let (grpc_ep, uses_tls) =
            build_grpc_endpoint(&endpoint).expect("build Mainnet TLS endpoint");
        assert!(uses_tls);

        let channel = grpc_ep
            .connect()
            .await
            .expect("connect over WebPKI TLS to Mainnet");
        let mut client = zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient::new(channel)
            .max_decoding_message_size(super::GRPC_MAX_RAW_TX_DECODING_SIZE);
        let info = client
            .get_lightd_info(Empty {})
            .await
            .expect("GetLightdInfo on Mainnet")
            .into_inner();

        assert_eq!(info.chain_name, "main");
        assert!(info.block_height > 2_500_000);
        validate_lightd_info(
            CliNetwork::Mainnet,
            &info.chain_name,
            info.sapling_activation_height,
        )
        .expect("Mainnet GetLightdInfo validation must succeed");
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
            classification: super::CLASSIFICATION_UNVERIFIABLE,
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
            classification: super::CLASSIFICATION_UNVERIFIABLE,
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
        assert_eq!(out_b.payments.len(), 1);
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
}
