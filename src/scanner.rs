use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;

use orchard::note_encryption::{
    CompactAction, IronwoodDomain, IronwoodVersion, NoteEncryptionDomain, OrchardDomain,
    OrchardVersion,
};
use sapling_crypto::note_encryption::{CompactOutputDescription, SaplingDomain};
use serde::{Deserialize, Serialize};
use tonic::Code;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, ChainSpec, Empty, TransparentAddressBlockFilter, TxFilter,
    compact_tx_streamer_client::CompactTxStreamerClient,
};
use zcash_keys::keys::UnifiedIncomingViewingKey;
use zcash_note_encryption::{try_compact_note_decryption, try_note_decryption};
use zcash_primitives::transaction::{Transaction, components::sapling::zip212_enforcement};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::memo::Memo;
use zcash_transparent::address::TransparentAddress;

use crate::keys::{KeyError, derive_transparent_address_batch};
use crate::network::CliNetwork;
use crate::store::{AuditStore, RollbackCounts, StoreError, StoredScanRun};

pub const DEFAULT_TRANSPARENT_GAP_LIMIT: u32 = 20;
pub const DEFAULT_REORG_WINDOW: u64 = 10;
pub const TESTNET_SAPLING_ACTIVATION_HEIGHT: u64 = 280_000;

pub const CLASSIFICATION_UNVERIFIABLE: &str = "Insufficient information / Unverifiable";
pub const CLASSIFICATION_NO_RISK_INDICATORS: &str =
    "No automated risk flags triggered (not an AML/compliance clearance)";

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

fn sanitize_memo_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\n' | '\r' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn shielded_limitations(pool: DetectedPool, has_text_memo: bool) -> &'static str {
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
}

#[derive(Debug)]
pub enum ScanError {
    Key(KeyError),
    Store(StoreError),
    InvalidGapLimit(u32),
    InvalidEndpoint(String),
    TlsConfigFailed(String),
    ConnectFailed(String),
    ChainMismatch {
        expected: &'static str,
        actual: String,
    },
    GrpcFailed(String),
    InvalidBlockHeight(u64),
    MalformedBlockHash(u64),
    MalformedCompactData {
        block_height: u64,
        pool: &'static str,
    },
    MalformedRawTransaction {
        block_height: u64,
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
                    "transparent gap limit must be at least {DEFAULT_TRANSPARENT_GAP_LIMIT}, got {g}"
                )
            }
            ScanError::InvalidEndpoint(msg) => write!(f, "invalid Zaino gRPC endpoint: {msg}"),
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
            ScanError::GrpcFailed(msg) => write!(f, "Zaino gRPC request failed: {msg}"),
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
            ScanError::MalformedRawTransaction { block_height } => {
                write!(
                    f,
                    "failed to decode raw transaction returned at block height {block_height}"
                )
            }
            ScanError::SerializeFailed => write!(f, "failed to serialize scan output"),
        }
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
    }
}

/// Computes the inclusive block height from which a reorg rollback should begin.
pub fn compute_reorg_rollback_height(prior_end_height: u64, reorg_window: u64) -> u64 {
    prior_end_height.saturating_sub(reorg_window).max(1)
}

/// Checks whether the chain block hash at `prior.end_height` diverges from the stored
/// `prior.end_block_hash`. If a reorg is detected, atomically rolls back donations and
/// scan runs within `reorg_window` and returns `Some((rollback_height, counts))`.
pub fn reconcile_reorg_checkpoint(
    store: &mut AuditStore,
    network: &str,
    reorg_window: u64,
    prior: &StoredScanRun,
    chain_block_hash_at_prior_end: Option<&str>,
) -> Result<Option<(u64, RollbackCounts)>, ScanError> {
    if prior.end_block_hash.is_empty() {
        return Ok(None);
    }

    if chain_block_hash_at_prior_end == Some(prior.end_block_hash.as_str()) {
        return Ok(None);
    }

    let rollback_height = compute_reorg_rollback_height(prior.end_height, reorg_window);
    let counts = store.rollback_from_height(network, rollback_height)?;
    Ok(Some((rollback_height, counts)))
}

/// Drives dynamic gap-limit batch expansion: invokes `scan_batch(batch_start, gap_limit)`
/// repeatedly as long as each batch observes at least one transaction (`had_activity == true`),
/// stopping only after a full consecutive batch of `gap_limit` addresses has zero activity.
/// Returns the total number of transparent addresses scanned across all batches.
#[cfg(test)]
pub fn run_dynamic_gap_batches<F, E>(gap_limit: u32, mut scan_batch: F) -> Result<u32, E>
where
    F: FnMut(u32, u32) -> Result<(u32, bool), E>,
{
    let mut batch_start = 0u32;
    let mut total_scanned = 0u32;
    loop {
        let (scanned_in_batch, had_activity) = scan_batch(batch_start, gap_limit)?;
        total_scanned = total_scanned.saturating_add(scanned_in_batch);
        if scanned_in_batch == 0 || !had_activity {
            break;
        }
        batch_start = batch_start.saturating_add(gap_limit);
    }
    Ok(total_scanned)
}

/// Returns `true` if `host` refers to a loopback, link-local, RFC 1918 / ULA private address,
/// or `localhost`. Public hostnames and public IP addresses return `false`.
pub fn is_local_host(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() {
        return false;
    }
    let lower = bare.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

/// Returns `true` when `endpoint` uses plaintext `http://` to a non-local host on
/// `mainnet` or `testnet`.
pub fn is_insecure_remote_endpoint(endpoint: &str, network: CliNetwork) -> bool {
    if !matches!(network, CliNetwork::Mainnet | CliNetwork::Testnet) {
        return false;
    }
    let Ok(uri) = endpoint.parse::<Uri>() else {
        return false;
    };
    let is_http = uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("http"));
    let Some(host) = uri.host() else {
        return false;
    };
    is_http && !is_local_host(host)
}

/// Validates the gRPC endpoint URL and configures WebPKI TLS (`ClientTlsConfig::with_webpki_roots`)
/// automatically for `https://` endpoints while preserving plaintext `http://` for local endpoints.
/// Returns `(endpoint, uses_tls)`.
pub fn build_grpc_endpoint(endpoint: &str) -> Result<(Endpoint, bool), ScanError> {
    let parsed_uri: Uri = endpoint
        .parse()
        .map_err(|_| ScanError::InvalidEndpoint("malformed URL".to_string()))?;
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
        .map_err(|e| ScanError::InvalidEndpoint(e.to_string()))?;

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

/// Validates `GetLightdInfo` (`chain_name` and `sapling_activation_height`) against `--network`.
/// Zebra + Zaino Regtest servers report `chain_name = "test"` with a custom Sapling activation
/// height below public Zcash Testnet's height (280,000), so `regtest` accepts `"test"` only when
/// `sapling_activation_height < 280_000` while still rejecting public Testnet and Mainnet.
pub fn validate_lightd_info(
    expected: CliNetwork,
    server_chain_name: &str,
    sapling_activation_height: u64,
) -> Result<(), ScanError> {
    if validate_lightd_chain_name(expected, server_chain_name).is_ok() {
        return Ok(());
    }

    let normalized = server_chain_name.trim().to_ascii_lowercase();
    if expected == CliNetwork::Regtest
        && normalized == "test"
        && sapling_activation_height < TESTNET_SAPLING_ACTIVATION_HEIGHT
    {
        return Ok(());
    }

    Err(ScanError::ChainMismatch {
        expected: expected.as_str(),
        actual: sanitize_chain_name(server_chain_name),
    })
}

/// Connects to the Zaino / Lightwalletd gRPC endpoint (with automatic WebPKI TLS for `https://`),
/// warns on `stderr` for non-local plaintext `http://` on Testnet/Mainnet, and immediately verifies
/// `GetLightdInfo` before any database access or chain queries occur.
pub async fn connect_and_validate_zaino(
    endpoint: &str,
    network: CliNetwork,
) -> Result<CompactTxStreamerClient<Channel>, ScanError> {
    let (grpc_endpoint, uses_tls) = build_grpc_endpoint(endpoint)?;

    if !uses_tls && is_insecure_remote_endpoint(endpoint, network) {
        eprintln!(
            "warning: connecting over unencrypted http:// to a non-local {} endpoint; use https:// (TLS) for remote Zaino/Lightwalletd servers",
            network.as_str()
        );
    }

    let channel = grpc_endpoint
        .connect()
        .await
        .map_err(|e| ScanError::ConnectFailed(e.to_string()))?;

    let mut client = CompactTxStreamerClient::new(channel);
    let info = client
        .get_lightd_info(Empty {})
        .await
        .map_err(|e| ScanError::GrpcFailed(format!("GetLightdInfo: {}", e.message())))?
        .into_inner();
    validate_lightd_info(network, &info.chain_name, info.sapling_activation_height)?;

    Ok(client)
}

async fn fetch_block_hash_hex(
    client: &mut CompactTxStreamerClient<Channel>,
    height: u64,
) -> Result<String, ScanError> {
    let block = client
        .get_block(BlockId {
            height,
            hash: Vec::new(),
        })
        .await
        .map_err(|e| ScanError::GrpcFailed(format!("GetBlock({height}): {}", e.message())))?
        .into_inner();
    if block.hash.len() != 32 && block.header.is_empty() {
        return Err(ScanError::MalformedBlockHash(height));
    }
    Ok(block.hash().to_string())
}

/// Scans Zaino gRPC locally using the provided UIVK across Transparent, Sapling, Orchard, and Ironwood.
/// Performs pre-scan reorg checkpoint verification against SQLite, dynamic gap-limit transparent discovery,
/// and optional local full-transaction encrypted memo decryption (`fetch_memos`).
/// The UIVK never leaves local memory and is never logged or transmitted.
#[allow(clippy::too_many_arguments)]
pub async fn scan_zaino(
    store: &mut AuditStore,
    client: &mut CompactTxStreamerClient<Channel>,
    uivk: &UnifiedIncomingViewingKey,
    network: CliNetwork,
    endpoint: &str,
    start_height: u64,
    gap_limit: u32,
    reorg_window: u64,
    fetch_memos: bool,
) -> Result<ScanOutput, ScanError> {
    if gap_limit < DEFAULT_TRANSPARENT_GAP_LIMIT {
        return Err(ScanError::InvalidGapLimit(gap_limit));
    }

    let latest_block = client
        .get_latest_block(ChainSpec {})
        .await
        .map_err(|e| ScanError::GrpcFailed(format!("GetLatestBlock: {}", e.message())))?
        .into_inner();
    let end_height = latest_block.height;
    let end_block_hash = fetch_block_hash_hex(client, end_height).await?;

    // 0. Pre-scan checkpoint verification: detect chain reorgs at the prior scan's end_height
    // and atomically roll back the configurable reorg window if the block hash diverged.
    let mut reorg_detected = false;
    let mut reorg_rollback_height = None;
    let mut effective_start_height = start_height;

    if let Some(prior_run) = store.latest_scan_run_for_network(network.as_str())?
        && !prior_run.end_block_hash.is_empty()
    {
        let chain_hash_at_prior_end = if prior_run.end_height <= end_height {
            Some(fetch_block_hash_hex(client, prior_run.end_height).await?)
        } else {
            None
        };

        if let Some((rollback_height, _)) = reconcile_reorg_checkpoint(
            store,
            network.as_str(),
            reorg_window,
            &prior_run,
            chain_hash_at_prior_end.as_deref(),
        )? {
            reorg_detected = true;
            reorg_rollback_height = Some(rollback_height);
            effective_start_height = effective_start_height.min(rollback_height);
        }
    }

    if effective_start_height > end_height {
        let payments = Vec::new();
        let summary = summarize_payments(&payments);
        return Ok(ScanOutput {
            network: network.as_str(),
            endpoint: endpoint.to_string(),
            db_path: String::new(),
            start_height: effective_start_height,
            end_height,
            end_block_hash,
            transparent_gap_limit: gap_limit,
            transparent_addresses_scanned: 0,
            fetch_memos,
            reorg_detected,
            reorg_rollback_height,
            payments,
            summary,
        });
    }

    let mut payments = Vec::new();
    let mut shielded_memo_targets: Vec<(usize, [u8; 32])> = Vec::new();

    // 1. Shielded pools (Sapling, Orchard, Ironwood) via local trial decryption over compact blocks.
    let prepared_sapling = uivk.sapling().as_ref().map(|ivk| ivk.prepare());
    let prepared_orchard = uivk
        .orchard()
        .as_ref()
        .map(orchard::keys::PreparedIncomingViewingKey::new);

    if prepared_sapling.is_some() || prepared_orchard.is_some() {
        let range_req = BlockRange {
            start: Some(BlockId {
                height: effective_start_height,
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: end_height,
                hash: Vec::new(),
            }),
            pool_types: Vec::new(),
        };

        let mut stream = client
            .get_block_range(range_req)
            .await
            .map_err(|e| ScanError::GrpcFailed(format!("GetBlockRange: {}", e.message())))?
            .into_inner();

        while let Some(block) = stream
            .message()
            .await
            .map_err(|e| ScanError::GrpcFailed(format!("GetBlockRange stream: {}", e.message())))?
        {
            let block_height = block.height;
            let height_u32 = u32::try_from(block_height)
                .map_err(|_| ScanError::InvalidBlockHeight(block_height))?;
            let consensus_height = BlockHeight::from_u32(height_u32);
            let zip212 = zip212_enforcement(&network, consensus_height);

            for tx in &block.vtx {
                let Ok(raw_txid): Result<[u8; 32], _> = tx.txid.as_slice().try_into() else {
                    continue;
                };
                let txid = tx.txid().to_string();

                if let Some(sapling_ivk) = &prepared_sapling {
                    let domain = SaplingDomain::new(zip212);
                    for (output_idx, output) in tx.outputs.iter().enumerate() {
                        let compact = CompactOutputDescription::try_from(output).map_err(|_| {
                            ScanError::MalformedCompactData {
                                block_height,
                                pool: "sapling",
                            }
                        })?;
                        if let Some((note, _)) =
                            try_compact_note_decryption(&domain, sapling_ivk, &compact)
                        {
                            let amount_zat = note.value().inner();
                            if amount_zat > 0 {
                                let payment_idx = payments.len();
                                payments.push(DetectedPayment {
                                    network: network.as_str(),
                                    txid: txid.clone(),
                                    pool: DetectedPool::Sapling,
                                    output_index: output_idx as u32,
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
                                    shielded_memo_targets.push((payment_idx, raw_txid));
                                }
                            }
                        }
                    }
                }

                if let Some(orchard_ivk) = &prepared_orchard {
                    for (action_idx, action) in tx.actions.iter().enumerate() {
                        let compact = CompactAction::try_from(action).map_err(|_| {
                            ScanError::MalformedCompactData {
                                block_height,
                                pool: "orchard",
                            }
                        })?;
                        let domain = OrchardDomain::for_compact_action(&compact);
                        if let Some((note, _)) =
                            try_compact_note_decryption(&domain, orchard_ivk, &compact)
                        {
                            let amount_zat = note.value().inner();
                            if amount_zat > 0 {
                                let payment_idx = payments.len();
                                payments.push(DetectedPayment {
                                    network: network.as_str(),
                                    txid: txid.clone(),
                                    pool: DetectedPool::Orchard,
                                    output_index: action_idx as u32,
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
                                    shielded_memo_targets.push((payment_idx, raw_txid));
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
                        if let Some((note, _)) =
                            try_compact_note_decryption(&domain, orchard_ivk, &compact)
                        {
                            let amount_zat = note.value().inner();
                            if amount_zat > 0 {
                                let payment_idx = payments.len();
                                payments.push(DetectedPayment {
                                    network: network.as_str(),
                                    txid: txid.clone(),
                                    pool: DetectedPool::Ironwood,
                                    output_index: action_idx as u32,
                                    amount_zat,
                                    block_height,
                                    detected: true,
                                    sender_identified: false,
                                    classification: CLASSIFICATION_UNVERIFIABLE,
                                    limitations: shielded_limitations(
                                        DetectedPool::Ironwood,
                                        false,
                                    ),
                                    memo_status: MemoStatus::NotFetched,
                                    memo_text: None,
                                });
                                if fetch_memos {
                                    shielded_memo_targets.push((payment_idx, raw_txid));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 1b. Optional local encrypted memo decryption: fetch ONLY detected shielded transactions
    // via Zaino GetTransaction and decrypt the full 512-byte memo locally with the UIVK.
    if fetch_memos && !shielded_memo_targets.is_empty() {
        let mut fetched_txs: HashMap<[u8; 32], Transaction> = HashMap::new();

        for (payment_idx, raw_txid) in shielded_memo_targets {
            let payment = &mut payments[payment_idx];
            let height_u32 = u32::try_from(payment.block_height)
                .map_err(|_| ScanError::InvalidBlockHeight(payment.block_height))?;
            let consensus_height = BlockHeight::from_u32(height_u32);

            if let std::collections::hash_map::Entry::Vacant(entry) = fetched_txs.entry(raw_txid) {
                let raw_tx = client
                    .get_transaction(TxFilter {
                        block: None,
                        index: 0,
                        hash: raw_txid.to_vec(),
                    })
                    .await
                    .map_err(|e| ScanError::GrpcFailed(format!("GetTransaction: {}", e.message())))?
                    .into_inner();
                let branch_id = BranchId::for_height(&network, consensus_height);
                let full_tx = Transaction::read(&raw_tx.data[..], branch_id).map_err(|_| {
                    ScanError::MalformedRawTransaction {
                        block_height: payment.block_height,
                    }
                })?;
                entry.insert(full_tx);
            }

            let full_tx = &fetched_txs[&raw_txid];
            let output_idx = payment.output_index as usize;
            let raw_memo: Option<[u8; 512]> = match payment.pool {
                DetectedPool::Sapling => prepared_sapling.as_ref().and_then(|sapling_ivk| {
                    let bundle = full_tx.sapling_bundle()?;
                    let output = bundle.shielded_outputs().get(output_idx)?;
                    let domain = SaplingDomain::new(zip212_enforcement(&network, consensus_height));
                    try_note_decryption(&domain, sapling_ivk, output).map(|(_, _, memo)| memo)
                }),
                DetectedPool::Orchard => prepared_orchard.as_ref().and_then(|orchard_ivk| {
                    let bundle = full_tx.orchard_bundle()?;
                    let action = bundle.actions().get(output_idx)?;
                    let domain = NoteEncryptionDomain::<OrchardVersion>::for_action(action);
                    try_note_decryption(&domain, orchard_ivk, action).map(|(_, _, memo)| memo)
                }),
                DetectedPool::Ironwood => prepared_orchard.as_ref().and_then(|orchard_ivk| {
                    let bundle = full_tx.ironwood_bundle()?;
                    let action = bundle.actions().get(output_idx)?;
                    let domain = NoteEncryptionDomain::<IronwoodVersion>::for_action(action);
                    try_note_decryption(&domain, orchard_ivk, action).map(|(_, _, memo)| memo)
                }),
                DetectedPool::Transparent => None,
            };

            if let Some(memo_bytes) = raw_memo {
                let (memo_status, memo_text) = parse_decrypted_memo(&memo_bytes);
                let has_text = memo_status == MemoStatus::Text;
                payment.memo_status = memo_status;
                payment.memo_text = memo_text;
                payment.limitations = shielded_limitations(payment.pool, has_text);
            }
        }
    }

    // 2. Transparent pool via Dynamic Gap Limit batches of external p2pkh addresses
    // (`m/44'/133'/account'/0/i`) queried on Zaino. Expands automatically by `gap_limit`
    // whenever any address in the current batch has on-chain activity, stopping only after
    // a full consecutive batch of `gap_limit` addresses has zero transactions.
    let mut watched_taddrs: HashMap<TransparentAddress, String> = HashMap::new();
    let mut seen_transparent_outputs: HashSet<(String, usize)> = HashSet::new();
    let mut transparent_addresses_scanned = 0u32;

    if uivk.has_transparent() {
        let mut batch_start = 0u32;
        loop {
            let batch = derive_transparent_address_batch(uivk, network, batch_start, gap_limit)?;
            if batch.is_empty() {
                break;
            }
            for derived in &batch {
                watched_taddrs.insert(derived.address, derived.encoded.clone());
            }
            transparent_addresses_scanned =
                transparent_addresses_scanned.saturating_add(batch.len() as u32);

            let mut batch_had_activity = false;

            for derived in &batch {
                let filter = TransparentAddressBlockFilter {
                    address: derived.encoded.clone(),
                    range: Some(BlockRange {
                        start: Some(BlockId {
                            height: effective_start_height,
                            hash: Vec::new(),
                        }),
                        end: Some(BlockId {
                            height: end_height,
                            hash: Vec::new(),
                        }),
                        pool_types: Vec::new(),
                    }),
                };

                let mut tx_stream = match client.get_taddress_transactions(filter.clone()).await {
                    Ok(resp) => resp.into_inner(),
                    Err(status) if status.code() == Code::Unimplemented => client
                        .get_taddress_txids(filter)
                        .await
                        .map_err(|e| {
                            ScanError::GrpcFailed(format!("GetTaddressTxids: {}", e.message()))
                        })?
                        .into_inner(),
                    Err(status) => {
                        return Err(ScanError::GrpcFailed(format!(
                            "GetTaddressTransactions: {}",
                            status.message()
                        )));
                    }
                };

                while let Some(raw_tx) = tx_stream.message().await.map_err(|e| {
                    ScanError::GrpcFailed(format!(
                        "GetTaddressTransactions stream: {}",
                        e.message()
                    ))
                })? {
                    // Skip mempool (height 0) or non-mainchain fork sentinel (u64::MAX).
                    if raw_tx.height == 0 || raw_tx.height == u64::MAX {
                        continue;
                    }
                    if raw_tx.height < effective_start_height || raw_tx.height > end_height {
                        continue;
                    }

                    batch_had_activity = true;

                    let height_u32 = u32::try_from(raw_tx.height)
                        .map_err(|_| ScanError::InvalidBlockHeight(raw_tx.height))?;
                    let consensus_height = BlockHeight::from_u32(height_u32);
                    let branch_id = BranchId::for_height(&network, consensus_height);

                    let tx = Transaction::read(&raw_tx.data[..], branch_id).map_err(|_| {
                        ScanError::MalformedRawTransaction {
                            block_height: raw_tx.height,
                        }
                    })?;
                    let txid = tx.txid().to_string();

                    let Some(t_bundle) = tx.transparent_bundle() else {
                        continue;
                    };

                    let has_transparent_inputs =
                        !t_bundle.is_coinbase() && !t_bundle.vin.is_empty();
                    let has_shielded_spends = tx
                        .sapling_bundle()
                        .is_some_and(|b| !b.shielded_spends().is_empty())
                        || tx
                            .orchard_bundle()
                            .is_some_and(|b| b.flags().spends_enabled() && !b.actions().is_empty())
                        || tx
                            .ironwood_bundle()
                            .is_some_and(|b| b.flags().spends_enabled() && !b.actions().is_empty());

                    let (sender_identified, classification, limitations) = if has_transparent_inputs
                    {
                        (
                            true,
                            CLASSIFICATION_NO_RISK_INDICATORS,
                            "Transparent inputs are observable on-chain as UTXO outpoints; real-world sender identity cannot be established from on-chain data alone.",
                        )
                    } else if t_bundle.is_coinbase() {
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
                    };

                    for (vout_idx, tx_out) in t_bundle.vout.iter().enumerate() {
                        let Some(recipient) = tx_out.recipient_address() else {
                            continue;
                        };
                        if !watched_taddrs.contains_key(&recipient) {
                            continue;
                        }
                        if !seen_transparent_outputs.insert((txid.clone(), vout_idx)) {
                            continue;
                        }
                        let amount_zat = tx_out.value().into_u64();
                        if amount_zat == 0 {
                            continue;
                        }

                        payments.push(DetectedPayment {
                            network: network.as_str(),
                            txid: txid.clone(),
                            pool: DetectedPool::Transparent,
                            output_index: vout_idx as u32,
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

            if !batch_had_activity {
                break;
            }
            batch_start = batch_start.saturating_add(gap_limit);
        }
    }

    payments.sort_by(|a, b| {
        a.block_height
            .cmp(&b.block_height)
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| a.pool.cmp(&b.pool))
            .then_with(|| a.output_index.cmp(&b.output_index))
            .then_with(|| a.amount_zat.cmp(&b.amount_zat))
    });

    let summary = summarize_payments(&payments);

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
        payments,
        summary,
    })
}

pub fn scan_output_to_json(output: &ScanOutput) -> Result<String, ScanError> {
    serde_json::to_string_pretty(output).map_err(|_| ScanError::SerializeFailed)
}
