use std::collections::{HashMap, HashSet};
use std::fmt;

use orchard::note_encryption::{CompactAction, IronwoodDomain, OrchardDomain};
use sapling_crypto::note_encryption::{CompactOutputDescription, SaplingDomain};
use serde::{Deserialize, Serialize};
use tonic::Code;
use tonic::transport::Endpoint;
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, ChainSpec, TransparentAddressBlockFilter,
    compact_tx_streamer_client::CompactTxStreamerClient,
};
use zcash_keys::keys::UnifiedIncomingViewingKey;
use zcash_note_encryption::try_compact_note_decryption;
use zcash_primitives::transaction::{Transaction, components::sapling::zip212_enforcement};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_transparent::address::TransparentAddress;

use crate::keys::{KeyError, derive_transparent_addresses};
use crate::network::CliNetwork;

pub const DEFAULT_TRANSPARENT_GAP_LIMIT: u32 = 20;

const CLASSIFICATION_UNVERIFIABLE: &str = "Insufficient information / Unverifiable";
const CLASSIFICATION_NO_RISK_INDICATORS: &str = "No known risk indicators detected";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectedPool {
    Transparent,
    Sapling,
    Orchard,
    Ironwood,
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
    pub transparent_gap_limit: u32,
    pub payments: Vec<DetectedPayment>,
    pub summary: ScanSummary,
}

#[derive(Debug)]
pub enum ScanError {
    Key(KeyError),
    InvalidGapLimit(u32),
    InvalidEndpoint(String),
    ConnectFailed(String),
    GrpcFailed(String),
    InvalidBlockHeight(u64),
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

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Key(e) => write!(f, "{e}"),
            ScanError::InvalidGapLimit(g) => {
                write!(
                    f,
                    "transparent gap limit must be at least {DEFAULT_TRANSPARENT_GAP_LIMIT}, got {g}"
                )
            }
            ScanError::InvalidEndpoint(msg) => write!(f, "invalid Zaino gRPC endpoint: {msg}"),
            ScanError::ConnectFailed(msg) => {
                write!(f, "failed to connect to Zaino gRPC endpoint: {msg}")
            }
            ScanError::GrpcFailed(msg) => write!(f, "Zaino gRPC request failed: {msg}"),
            ScanError::InvalidBlockHeight(h) => {
                write!(f, "block height {h} exceeds supported u32 range")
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

/// Scans Zaino gRPC locally using the provided UIVK across Transparent, Sapling, Orchard, and Ironwood.
/// The UIVK never leaves local memory and is never logged or transmitted.
pub async fn scan_zaino(
    uivk: &UnifiedIncomingViewingKey,
    network: CliNetwork,
    endpoint: &str,
    start_height: u64,
    gap_limit: u32,
) -> Result<ScanOutput, ScanError> {
    if gap_limit < DEFAULT_TRANSPARENT_GAP_LIMIT {
        return Err(ScanError::InvalidGapLimit(gap_limit));
    }

    let channel = Endpoint::from_shared(endpoint.to_string())
        .map_err(|e| ScanError::InvalidEndpoint(e.to_string()))?
        .connect()
        .await
        .map_err(|e| ScanError::ConnectFailed(e.to_string()))?;

    let mut client = CompactTxStreamerClient::new(channel);

    let latest_block = client
        .get_latest_block(ChainSpec {})
        .await
        .map_err(|e| ScanError::GrpcFailed(format!("GetLatestBlock: {}", e.message())))?
        .into_inner();
    let end_height = latest_block.height;

    if start_height > end_height {
        let payments = Vec::new();
        let summary = summarize_payments(&payments);
        return Ok(ScanOutput {
            network: network.as_str(),
            endpoint: endpoint.to_string(),
            db_path: String::new(),
            start_height,
            end_height,
            transparent_gap_limit: gap_limit,
            payments,
            summary,
        });
    }

    let mut payments = Vec::new();

    // 1. Shielded pools (Sapling, Orchard, Ironwood) via local trial decryption over compact blocks.
    let prepared_sapling = uivk.sapling().as_ref().map(|ivk| ivk.prepare());
    let prepared_orchard = uivk
        .orchard()
        .as_ref()
        .map(orchard::keys::PreparedIncomingViewingKey::new);

    if prepared_sapling.is_some() || prepared_orchard.is_some() {
        let range_req = BlockRange {
            start: Some(BlockId {
                height: start_height,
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
                if tx.txid.len() != 32 {
                    continue;
                }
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
                                    limitations: "Sapling shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.",
                                });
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
                                    limitations: "Orchard shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.",
                                });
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
                                    limitations: "Ironwood (NU6.3) shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.",
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Transparent pool via locally derived p2pkh addresses (0..gap_limit) queried on Zaino.
    let derived_addrs = derive_transparent_addresses(uivk, network, gap_limit)?;
    let watched_taddrs: HashMap<TransparentAddress, String> = derived_addrs
        .iter()
        .map(|d| (d.address, d.encoded.clone()))
        .collect();
    let mut seen_transparent_outputs: HashSet<(String, usize)> = HashSet::new();

    for derived in &derived_addrs {
        let filter = TransparentAddressBlockFilter {
            address: derived.encoded.clone(),
            range: Some(BlockRange {
                start: Some(BlockId {
                    height: start_height,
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
                .map_err(|e| ScanError::GrpcFailed(format!("GetTaddressTxids: {}", e.message())))?
                .into_inner(),
            Err(status) => {
                return Err(ScanError::GrpcFailed(format!(
                    "GetTaddressTransactions: {}",
                    status.message()
                )));
            }
        };

        while let Some(raw_tx) = tx_stream.message().await.map_err(|e| {
            ScanError::GrpcFailed(format!("GetTaddressTransactions stream: {}", e.message()))
        })? {
            // Skip mempool (height 0) or non-mainchain fork sentinel (u64::MAX).
            if raw_tx.height == 0 || raw_tx.height == u64::MAX {
                continue;
            }
            if raw_tx.height < start_height || raw_tx.height > end_height {
                continue;
            }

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

            let has_transparent_inputs = !t_bundle.is_coinbase() && !t_bundle.vin.is_empty();
            let has_shielded_spends = tx
                .sapling_bundle()
                .is_some_and(|b| !b.shielded_spends().is_empty())
                || tx
                    .orchard_bundle()
                    .is_some_and(|b| b.flags().spends_enabled() && !b.actions().is_empty())
                || tx
                    .ironwood_bundle()
                    .is_some_and(|b| b.flags().spends_enabled() && !b.actions().is_empty());

            let (sender_identified, classification, limitations) = if has_transparent_inputs {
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
                });
            }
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
        start_height,
        end_height,
        transparent_gap_limit: gap_limit,
        payments,
        summary,
    })
}

pub fn scan_output_to_json(output: &ScanOutput) -> Result<String, ScanError> {
    serde_json::to_string_pretty(output).map_err(|_| ScanError::SerializeFailed)
}
