use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;

use crate::memo_crypto::{
    MEMO_NONCE_LEN, MEMO_TAG_LEN, MemoCryptoError, MemoKey, decrypt_memo, encrypt_memo,
    encrypt_memo_with_rng, fill_os_random_bytes,
};
use crate::scanner::{
    DetectedPayment, DetectedPool, MemoStatus, PaymentClassification, redact_endpoint_for_display,
};

pub const CURRENT_SCHEMA_VERSION: i32 = 8;
const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScannedPools {
    pub transparent: bool,
    pub sapling: bool,
    pub orchard: bool,
    pub ironwood: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredPoolCoverageStatus {
    Scanned,
    Partial,
    NotScanned,
    NotRecorded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPoolCoverageEntry {
    pub status: StoredPoolCoverageStatus,
    pub scanned_ranges: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPoolCoverage {
    pub transparent: StoredPoolCoverageEntry,
    pub sapling: StoredPoolCoverageEntry,
    pub orchard: StoredPoolCoverageEntry,
    pub ironwood: StoredPoolCoverageEntry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistCounts {
    pub newly_inserted: usize,
    pub already_recorded: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackCounts {
    pub deleted_donations: usize,
    pub deleted_scan_runs: usize,
    pub truncated_scan_runs: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkState {
    pub pending_rollback_height: Option<u64>,
    pub max_used_transparent_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCoverage {
    pub min_start_height: u64,
    pub max_end_height: u64,
    pub scanned_ranges: Vec<(u64, u64)>,
    pub unscanned_gaps: Vec<(u64, u64)>,
    pub coverage_complete: bool,
}

/// Merges overlapping or contiguous `(start_height, end_height)` intervals into sorted
/// disjoint scanned ranges and computes any unscanned gaps between them.
pub fn merge_scan_ranges(ranges: Vec<(u64, u64)>) -> Option<ScanCoverage> {
    let mut valid: Vec<(u64, u64)> = ranges.into_iter().filter(|(s, e)| s <= e).collect();
    if valid.is_empty() {
        return None;
    }
    valid.sort_unstable();

    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in valid {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }

    let mut gaps: Vec<(u64, u64)> = Vec::new();
    for window in merged.windows(2) {
        let gap_start = window[0].1.saturating_add(1);
        let gap_end = window[1].0.saturating_sub(1);
        if gap_start <= gap_end {
            gaps.push((gap_start, gap_end));
        }
    }

    let min_start_height = merged.first().map(|r| r.0).unwrap_or(0);
    let max_end_height = merged.last().map(|r| r.1).unwrap_or(0);
    let coverage_complete = gaps.is_empty();

    Some(ScanCoverage {
        min_start_height,
        max_end_height,
        scanned_ranges: merged,
        unscanned_gaps: gaps,
        coverage_complete,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredScanRun {
    pub id: i64,
    pub network: String,
    pub start_height: u64,
    pub end_height: u64,
    pub end_block_hash: String,
    pub transparent_gap_limit: u32,
    pub scanned_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDonation {
    pub network: String,
    pub txid: String,
    pub pool: DetectedPool,
    pub output_index: u32,
    pub amount_zat: u64,
    pub block_height: u64,
    pub detected: bool,
    pub sender_identified: bool,
    pub classification: PaymentClassification,
    pub limitations: String,
    pub memo_status: MemoStatus,
    pub memo_text: Option<String>,
}

/// Computes the effective minimum transparent gap limit guaranteed across all covered heights
/// using an O(N log N) sweep-line over widened `u128` coordinates (avoiding saturating height
/// math). For each elementary covered height interval, the guaranteed gap limit is the maximum
/// across all runs covering that interval; the returned value is the minimum of those per-interval
/// maxima across the union of covered ranges. Fails closed with `CorruptScanRunCoverage` on any
/// zero-height or inverted run.
pub(crate) fn compute_effective_transparent_gap_limit(
    network: &str,
    runs: &[(i64, u64, u64, u32)],
) -> Result<Option<u32>, StoreError> {
    let cap = runs
        .len()
        .checked_mul(2)
        .ok_or_else(|| StoreError::IntegerOverflow("gap_limit_events".to_string()))?;
    let mut events: Vec<(u128, bool, u32)> = Vec::with_capacity(cap);
    for &(run_id, start, end, gap_limit) in runs {
        if start == 0 || end == 0 || start > end {
            return Err(StoreError::CorruptScanRunCoverage {
                network: network.to_string(),
                run_id,
                start_height: start,
                end_height: end,
            });
        }
        events.push((u128::from(start), true, gap_limit));
        events.push((u128::from(end) + 1, false, gap_limit));
    }
    if events.is_empty() {
        return Ok(None);
    }
    events.sort_unstable_by_key(|&(coord, _, _)| coord);

    let mut active: BTreeMap<u32, usize> = BTreeMap::new();
    let mut effective_min: Option<u32> = None;
    let mut prev_x: Option<u128> = None;

    let mut idx = 0usize;
    while idx < events.len() {
        let x = events[idx].0;
        if let Some(px) = prev_x
            && x > px
            && let Some(&seg_max) = active.keys().next_back()
        {
            effective_min = Some(effective_min.map_or(seg_max, |m| m.min(seg_max)));
        }

        while idx < events.len() && events[idx].0 == x {
            let (_, is_start, gl) = events[idx];
            if is_start {
                *active.entry(gl).or_insert(0) += 1;
            } else if let Some(count) = active.get_mut(&gl) {
                if *count <= 1 {
                    active.remove(&gl);
                } else {
                    *count -= 1;
                }
            }
            idx += 1;
        }
        prev_x = Some(x);
    }

    Ok(effective_min)
}

fn run_overlaps_ranges(start: u64, end: u64, ranges: &[(u64, u64)]) -> bool {
    ranges.iter().any(|&(rs, re)| start <= re && end >= rs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredPrevHashOverrideSummary {
    pub used: bool,
    pub affected_scan_runs: usize,
    pub missing_prev_hash_blocks: u64,
    pub unrecorded_scan_runs: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaplingActivationOverrideRecord {
    pub used: bool,
    pub expected_height: Option<u64>,
    pub reported_height: Option<u64>,
}

impl SaplingActivationOverrideRecord {
    pub const NOT_USED: Self = Self {
        used: false,
        expected_height: None,
        reported_height: None,
    };
}

impl Default for SaplingActivationOverrideRecord {
    fn default() -> Self {
        Self::NOT_USED
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanRunIntegrity {
    pub quarantined_transparent_txs: u64,
    pub sapling_activation_override: SaplingActivationOverrideRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTransparentQuarantineSummary {
    pub transparent_stream_incomplete: bool,
    pub quarantined_txs: u64,
    pub affected_scan_runs: usize,
    pub affected_height_ranges: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSaplingActivationOverrideSummary {
    pub used: bool,
    pub affected_scan_runs: usize,
    pub expected_height: Option<u64>,
    pub reported_heights: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredScanIntegritySummary {
    pub quarantine: StoredTransparentQuarantineSummary,
    pub sapling_activation_override: StoredSaplingActivationOverrideSummary,
    pub unrecorded_scan_runs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportSnapshot {
    pub coverage_tip_run: StoredScanRun,
    pub effective_transparent_gap_limit: u32,
    pub total_scan_runs: usize,
    pub donations: Vec<StoredDonation>,
    pub coverage: ScanCoverage,
    pub network_state: NetworkState,
    pub end_block_hash: String,
    pub missing_prev_hash_override: Option<StoredPrevHashOverrideSummary>,
    pub pool_coverage: StoredPoolCoverage,
    pub scan_integrity: Option<StoredScanIntegritySummary>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EncryptMemosResult {
    pub db_path: String,
    pub schema_version: i32,
    pub encrypted_memos: usize,
    pub already_encrypted_memos: usize,
    pub skipped_without_memo: usize,
    pub wal_checkpoint_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum StoreError {
    DatabaseNotFound(String),
    NotRegularFile(String),
    CreateParentDirFailed(String),
    CreateDbFileFailed(String),
    SymlinkNotAllowed(String),
    PermissiveDbPermissions {
        path: String,
        mode: u32,
        detail: String,
    },
    SidecarInspectionFailed {
        path: String,
        detail: String,
    },
    UncheckpointedWalReadOnly(String),
    HotJournalReadOnly(String),
    ImmutableFallbackDisabled {
        path: String,
        detail: String,
    },
    UnsupportedSchemaVersion {
        found: i32,
        max_supported: i32,
    },
    InvalidSchema(String),
    Sqlite(rusqlite::Error),
    AmbiguousNetwork {
        networks: Vec<String>,
    },
    PaymentValidationFailed(String),
    ConflictingDonation {
        network: String,
        txid: String,
        pool: String,
        output_index: u32,
        detail: String,
    },
    InvalidStoredPool(String),
    InvalidStoredClassification(String),
    InvalidStoredMemoStatus(String),
    InvalidHeightRange {
        start_height: u64,
        end_height: u64,
    },
    InvalidBlockHeight(u64),
    InvalidEndpoint(String),
    CheckpointHashConflict {
        network: String,
        height: u64,
        existing_hash: String,
        incoming_hash: String,
    },
    BlockHashConflict {
        network: String,
        height: u64,
        hashes: Vec<String>,
    },
    IncompleteRollbackRecovery {
        network: String,
        pending_rollback_height: u64,
        scan_start: u64,
        scan_end: u64,
    },
    RollbackForeignKeyConflict {
        network: String,
        rollback_height: u64,
        run_id: i64,
        orphaned_donations: usize,
    },
    CorruptScanRunCoverage {
        network: String,
        run_id: i64,
        start_height: u64,
        end_height: u64,
    },
    CorruptScanRunMetadata {
        network: String,
        run_id: i64,
        detail: String,
    },
    IntegerOverflow(String),
    TimeError,
    MemoKeyRequired {
        network: String,
        txid: String,
        pool: String,
        output_index: u32,
    },
    MemoEncryptionFailed {
        network: String,
        txid: String,
        pool: String,
        output_index: u32,
        detail: String,
    },
    MemoDecryptionFailed {
        network: String,
        txid: String,
        pool: String,
        output_index: u32,
        detail: String,
    },
    CorruptMemoStorage {
        network: String,
        txid: String,
        pool: String,
        output_index: u32,
        detail: String,
    },
    RandomSourceFailed,
}

impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        StoreError::Sqlite(value)
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::DatabaseNotFound(path) => {
                write!(f, "SQLite database not found at '{path}'")
            }
            StoreError::NotRegularFile(path) => {
                write!(f, "SQLite database path '{path}' is not a regular file")
            }
            StoreError::CreateParentDirFailed(msg) => {
                write!(f, "failed to create parent directory for database: {msg}")
            }
            StoreError::CreateDbFileFailed(msg) => {
                write!(
                    f,
                    "failed to create database file with 0600 permissions: {msg}"
                )
            }
            StoreError::SymlinkNotAllowed(path) => {
                write!(
                    f,
                    "refusing to open symlinked SQLite database or sidecar path '{path}'"
                )
            }
            StoreError::PermissiveDbPermissions { path, mode, detail } => {
                write!(
                    f,
                    "SQLite file '{path}' has overly permissive Unix mode {mode:04o} and could not be tightened to 0600: {detail}"
                )
            }
            StoreError::SidecarInspectionFailed { path, detail } => {
                write!(
                    f,
                    "failed to inspect SQLite database or sidecar path '{path}': {detail}"
                )
            }
            StoreError::UncheckpointedWalReadOnly(path) => {
                write!(
                    f,
                    "refusing immutable read-only fallback because non-empty WAL sidecar exists at '{path}'; open the database read-write or run a checkpoint first to avoid omitting uncheckpointed transactions"
                )
            }
            StoreError::HotJournalReadOnly(path) => {
                write!(
                    f,
                    "refusing immutable read-only fallback because non-empty hot rollback journal exists at '{path}'; open the database read-write to complete crash recovery first"
                )
            }
            StoreError::ImmutableFallbackDisabled { path, detail } => {
                write!(
                    f,
                    "failed to open SQLite database '{path}' read-only ({detail}); automatic immutable=1 fallback is disabled because it can miss concurrent or uncheckpointed writes (pass --allow-immutable-db explicitly only for static read-only filesystems)"
                )
            }
            StoreError::UnsupportedSchemaVersion {
                found,
                max_supported,
            } => {
                write!(
                    f,
                    "unsupported SQLite schema user_version {found} (supported range: 0..={max_supported})"
                )
            }
            StoreError::InvalidSchema(detail) => {
                write!(f, "invalid SQLite database schema: {detail}")
            }
            StoreError::Sqlite(err) => write!(f, "SQLite error: {err}"),
            StoreError::AmbiguousNetwork { networks } => {
                write!(
                    f,
                    "database contains scan runs for multiple networks ({}); pass --network <mainnet|testnet|regtest> explicitly",
                    networks.join(", ")
                )
            }
            StoreError::PaymentValidationFailed(detail) => {
                write!(f, "payment validation failed before write: {detail}")
            }
            StoreError::ConflictingDonation {
                network,
                txid,
                pool,
                output_index,
                detail,
            } => {
                write!(
                    f,
                    "conflicting donation record for ({network}, {txid}, {pool}, {output_index}): {detail}"
                )
            }
            StoreError::InvalidStoredPool(pool) => {
                write!(f, "unrecognized pool value stored in database: '{pool}'")
            }
            StoreError::InvalidStoredClassification(classification) => {
                write!(
                    f,
                    "unrecognized classification value stored in database: '{classification}'"
                )
            }
            StoreError::InvalidStoredMemoStatus(status) => {
                write!(
                    f,
                    "unrecognized memo_status value stored in database: '{status}'"
                )
            }
            StoreError::InvalidHeightRange {
                start_height,
                end_height,
            } => {
                write!(
                    f,
                    "invalid scan height range: start_height ({start_height}) exceeds end_height ({end_height})"
                )
            }
            StoreError::InvalidBlockHeight(height) => {
                write!(f, "invalid block height {height} (must be >= 1)")
            }
            StoreError::CheckpointHashConflict {
                network,
                height,
                existing_hash,
                incoming_hash,
            } => {
                write!(
                    f,
                    "checkpoint hash conflict on {network} at height {height}: stored '{existing_hash}', incoming '{incoming_hash}'"
                )
            }
            StoreError::BlockHashConflict {
                network,
                height,
                hashes,
            } => {
                write!(
                    f,
                    "conflicting block hashes recorded on {network} at height {height}: {}",
                    hashes.join(", ")
                )
            }
            StoreError::IncompleteRollbackRecovery {
                network,
                pending_rollback_height,
                scan_start,
                scan_end,
            } => {
                write!(
                    f,
                    "cannot clear or advance pending_rollback_height ({pending_rollback_height}) on {network}: completed scan range {scan_start}..={scan_end} does not prove recovery coverage with a non-empty end_block_hash"
                )
            }
            StoreError::RollbackForeignKeyConflict {
                network,
                rollback_height,
                run_id,
                orphaned_donations,
            } => {
                write!(
                    f,
                    "cannot roll back {network} from height {rollback_height}: scan_runs row {run_id} has {orphaned_donations} surviving foreign-key donation reference(s) with no covering surviving scan run"
                )
            }
            StoreError::CorruptScanRunCoverage {
                network,
                run_id,
                start_height,
                end_height,
            } => {
                write!(
                    f,
                    "corrupt scan run coverage on {network} in scan_runs row {run_id}: start_height ({start_height}), end_height ({end_height})"
                )
            }
            StoreError::CorruptScanRunMetadata {
                network,
                run_id,
                detail,
            } => {
                write!(
                    f,
                    "corrupt scan run metadata on {network} in scan_runs row {run_id}: {detail}"
                )
            }
            StoreError::InvalidEndpoint(msg) => {
                write!(f, "invalid endpoint: {msg}")
            }
            StoreError::IntegerOverflow(field) => {
                write!(f, "integer conversion overflow for SQLite field '{field}'")
            }
            StoreError::TimeError => write!(f, "system clock error while recording scan timestamp"),
            StoreError::MemoKeyRequired {
                network,
                txid,
                pool,
                output_index,
            } => {
                write!(
                    f,
                    "memo key required to read encrypted memo for ({network}, {txid}, {pool}, {output_index}); pass --memo-key <PATH>"
                )
            }
            StoreError::MemoEncryptionFailed {
                network,
                txid,
                pool,
                output_index,
                detail,
            } => {
                write!(
                    f,
                    "failed to encrypt memo for ({network}, {txid}, {pool}, {output_index}): {detail}"
                )
            }
            StoreError::MemoDecryptionFailed {
                network,
                txid,
                pool,
                output_index,
                detail,
            } => {
                write!(
                    f,
                    "failed to decrypt encrypted memo for ({network}, {txid}, {pool}, {output_index}): {detail}; verify --memo-key matches the key used to encrypt this database and check database integrity"
                )
            }
            StoreError::CorruptMemoStorage {
                network,
                txid,
                pool,
                output_index,
                detail,
            } => {
                write!(
                    f,
                    "corrupt memo storage invariant for ({network}, {txid}, {pool}, {output_index}): {detail}"
                )
            }
            StoreError::RandomSourceFailed => {
                write!(
                    f,
                    "system random source unavailable; retry on a healthy OS entropy source"
                )
            }
        }
    }
}

fn u64_to_i64(val: u64, field: &str) -> Result<i64, StoreError> {
    i64::try_from(val).map_err(|_| StoreError::IntegerOverflow(field.to_string()))
}

fn usize_to_i64(val: usize, field: &str) -> Result<i64, StoreError> {
    i64::try_from(val).map_err(|_| StoreError::IntegerOverflow(field.to_string()))
}

fn i64_to_u64(val: i64, field: &str) -> Result<u64, StoreError> {
    u64::try_from(val).map_err(|_| StoreError::IntegerOverflow(field.to_string()))
}

fn i64_to_u32(val: i64, field: &str) -> Result<u32, StoreError> {
    u32::try_from(val).map_err(|_| StoreError::IntegerOverflow(field.to_string()))
}

fn i64_to_usize(val: i64, field: &str) -> Result<usize, StoreError> {
    usize::try_from(val).map_err(|_| StoreError::IntegerOverflow(field.to_string()))
}

/// Builds a sibling SQLite sidecar path (e.g., `<db>-wal` or `<db>-shm`) without requiring UTF-8.
fn sqlite_sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

/// Rejects `path` if `path` itself or any existing ancestor component is a symbolic link
/// (including dangling links). Stops scanning once a component does not exist yet.
fn reject_symlinked_path_and_parents(path: &Path) -> Result<(), StoreError> {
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
                return Err(StoreError::SymlinkNotAllowed(cur.display().to_string()));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(StoreError::SidecarInspectionFailed {
                    path: cur.display().to_string(),
                    detail: err.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Rejects `path` if `symlink_metadata` identifies it as a symbolic link (including dangling links).
/// Any metadata error other than `NotFound` fails closed with `SidecarInspectionFailed`.
fn reject_if_symlink(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(StoreError::SymlinkNotAllowed(path.display().to_string()))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::SidecarInspectionFailed {
            path: path.display().to_string(),
            detail: err.to_string(),
        }),
    }
}

/// Rejects symlinks across `path`, all existing ancestor directories, and SQLite sidecar files
/// (`-wal`, `-shm`, `-journal`).
fn reject_db_and_sidecar_symlinks(path: &Path) -> Result<(), StoreError> {
    reject_symlinked_path_and_parents(path)?;
    reject_if_symlink(path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = sqlite_sidecar_path(path, suffix);
        reject_if_symlink(&sidecar)?;
    }
    Ok(())
}

/// Inspects Unix permissions on the database and its sidecar files (`-wal`, `-shm`, `-journal`),
/// returning warning messages for any existing regular file with group/other access bits enabled
/// (`mode & 0o077 != 0`). Always returns an empty list on non-Unix platforms.
pub fn check_permissive_db_files(path: &Path) -> Vec<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut warnings = Vec::new();
        let mut targets = Vec::with_capacity(4);
        targets.push(path.to_path_buf());
        for suffix in ["-wal", "-shm", "-journal"] {
            targets.push(sqlite_sidecar_path(path, suffix));
        }
        for target in targets {
            if let Ok(meta) = fs::symlink_metadata(&target)
                && meta.file_type().is_file()
                && (meta.permissions().mode() & 0o077) != 0
            {
                warnings.push(format!(
                    "warning: SQLite file '{}' has overly permissive permissions (group/other accessible); run 'chmod 600' to protect audit data",
                    target.display()
                ));
            }
        }
        warnings
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Vec::new()
    }
}

/// Emits warnings to `stderr` if the database or any sidecar file has overly permissive Unix
/// permissions (`mode & 0o077 != 0`), without modifying existing permissions.
fn warn_if_permissive_db_files(path: &Path) {
    for warning in check_permissive_db_files(path) {
        eprintln!("{warning}");
    }
}

/// Opens an existing file or directory for metadata inspection / `fchmod` without following
/// symlinks on Linux and macOS (`O_NOFOLLOW | O_CLOEXEC`). Other Unix targets check
/// `symlink_metadata` before opening.
#[cfg(unix)]
fn open_nofollow_read(path: &Path, is_dir: bool) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    {
        let mut flags = 0o400000 | 0o2000000; // O_NOFOLLOW | O_CLOEXEC
        if is_dir {
            flags |= 0o200000; // O_DIRECTORY
        } else {
            flags |= 0o4000; // O_NONBLOCK
        }
        opts.custom_flags(flags);
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        let mut flags = 0o100000 | 0o2000000; // O_NOFOLLOW | O_CLOEXEC
        if is_dir {
            flags |= 0o40000; // O_DIRECTORY
        } else {
            flags |= 0o4000; // O_NONBLOCK
        }
        opts.custom_flags(flags);
    }
    #[cfg(target_os = "macos")]
    {
        let mut flags = 0x0100 | 0x1000000; // O_NOFOLLOW | O_CLOEXEC
        if is_dir {
            flags |= 0x100000; // O_DIRECTORY
        } else {
            flags |= 0x0004; // O_NONBLOCK
        }
        opts.custom_flags(flags);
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
        let _ = is_dir;
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::from_raw_os_error(40));
        }
    }
    opts.open(path)
}

#[cfg(unix)]
fn is_eloop_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const ELOOP: i32 = 40;
    err.raw_os_error() == Some(ELOOP)
}

/// Creates only missing components of `parent` with mode `0700` on Unix (via `DirBuilder` +
/// `O_NOFOLLOW` open + `fchmod`), leaving all existing parent directories' permissions untouched.
fn ensure_private_db_parent_dir(parent: &Path) -> Result<(), StoreError> {
    if parent.as_os_str().is_empty() || parent == Path::new(".") {
        return Ok(());
    }

    let mut missing = Vec::new();
    let mut cur = parent.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::SymlinkNotAllowed(cur.display().to_string()));
                }
                if !meta.is_dir() {
                    return Err(StoreError::CreateParentDirFailed(format!(
                        "'{}' exists and is not a directory",
                        cur.display()
                    )));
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
            Err(err) => {
                return Err(StoreError::CreateParentDirFailed(err.to_string()));
            }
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
                {
                    use std::os::unix::fs::PermissionsExt;
                    let res = open_nofollow_read(&dir, true)
                        .and_then(|f| f.set_permissions(fs::Permissions::from_mode(0o700)));
                    if let Err(err) = res {
                        for created in created_dirs.into_iter().rev() {
                            let _ = fs::remove_dir(&created);
                        }
                        if is_eloop_error(&err) {
                            return Err(StoreError::SymlinkNotAllowed(dir.display().to_string()));
                        }
                        return Err(StoreError::CreateParentDirFailed(err.to_string()));
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let f = match open_nofollow_read(&dir, true) {
                        Ok(f) => f,
                        Err(open_err) => {
                            for created in created_dirs.into_iter().rev() {
                                let _ = fs::remove_dir(&created);
                            }
                            if is_eloop_error(&open_err) {
                                return Err(StoreError::SymlinkNotAllowed(
                                    dir.display().to_string(),
                                ));
                            }
                            return Err(StoreError::CreateParentDirFailed(open_err.to_string()));
                        }
                    };
                    if !f.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                        for created in created_dirs.into_iter().rev() {
                            let _ = fs::remove_dir(&created);
                        }
                        return Err(StoreError::CreateParentDirFailed(format!(
                            "'{}' exists and is not a directory",
                            dir.display()
                        )));
                    }
                    if let Err(perm_err) = f.set_permissions(fs::Permissions::from_mode(0o700)) {
                        for created in created_dirs.into_iter().rev() {
                            let _ = fs::remove_dir(&created);
                        }
                        return Err(StoreError::CreateParentDirFailed(perm_err.to_string()));
                    }
                }
                #[cfg(not(unix))]
                {
                    let meta = fs::symlink_metadata(&dir)
                        .map_err(|e| StoreError::CreateParentDirFailed(e.to_string()))?;
                    if meta.file_type().is_symlink() {
                        for created in created_dirs.into_iter().rev() {
                            let _ = fs::remove_dir(&created);
                        }
                        return Err(StoreError::SymlinkNotAllowed(dir.display().to_string()));
                    }
                    if !meta.is_dir() {
                        for created in created_dirs.into_iter().rev() {
                            let _ = fs::remove_dir(&created);
                        }
                        return Err(StoreError::CreateParentDirFailed(format!(
                            "'{}' exists and is not a directory",
                            dir.display()
                        )));
                    }
                }
            }
            Err(err) => {
                for created in created_dirs.into_iter().rev() {
                    let _ = fs::remove_dir(&created);
                }
                return Err(StoreError::CreateParentDirFailed(err.to_string()));
            }
        }
    }

    Ok(())
}

/// Tightens any existing regular SQLite database or sidecar file (`-wal`, `-shm`, `-journal`)
/// with group/other permission bits (`mode & 0o077 != 0`) to `0600` on Unix by opening the file
/// with `O_NOFOLLOW` and applying `fchmod` directly on the open handle (closing the
/// stat-then-chmod TOCTOU window). Fails closed on symlinks, inspection errors, or chmod failures.
#[cfg(unix)]
fn tighten_db_file_permissions_with_hook<F>(
    path: &Path,
    mut set_mode_0600: F,
) -> Result<(), StoreError>
where
    F: FnMut(&fs::File) -> std::io::Result<()>,
{
    use std::os::unix::fs::PermissionsExt;

    let mut targets = Vec::with_capacity(4);
    targets.push(path.to_path_buf());
    for suffix in ["-wal", "-shm", "-journal"] {
        targets.push(sqlite_sidecar_path(path, suffix));
    }

    for target in targets {
        let file = match open_nofollow_read(&target, false) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) if is_eloop_error(&err) => {
                return Err(StoreError::SymlinkNotAllowed(target.display().to_string()));
            }
            Err(err) => {
                return Err(StoreError::SidecarInspectionFailed {
                    path: target.display().to_string(),
                    detail: err.to_string(),
                });
            }
        };
        let meta = file
            .metadata()
            .map_err(|err| StoreError::SidecarInspectionFailed {
                path: target.display().to_string(),
                detail: err.to_string(),
            })?;
        if meta.file_type().is_file() {
            let mode = meta.permissions().mode();
            if (mode & 0o077) != 0
                && let Err(err) = set_mode_0600(&file)
            {
                return Err(StoreError::PermissiveDbPermissions {
                    path: target.display().to_string(),
                    mode: mode & 0o777,
                    detail: err.to_string(),
                });
            }
        }
    }

    Ok(())
}

#[cfg(unix)]
fn tighten_db_file_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    tighten_db_file_permissions_with_hook(path, |f| {
        f.set_permissions(fs::Permissions::from_mode(0o600))
    })
}

#[cfg(not(unix))]
fn tighten_db_file_permissions(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

/// Prevents `immutable=1` read-only fallback when a symlinked DB/sidecar, non-empty `-wal` file,
/// or non-empty hot rollback `-journal` file exists.
fn check_sidecars_before_immutable(path: &Path) -> Result<(), StoreError> {
    reject_db_and_sidecar_symlinks(path)?;

    let wal_path = sqlite_sidecar_path(path, "-wal");
    match fs::symlink_metadata(&wal_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StoreError::SymlinkNotAllowed(
                    wal_path.display().to_string(),
                ));
            }
            if meta.len() > 0 {
                return Err(StoreError::UncheckpointedWalReadOnly(
                    wal_path.display().to_string(),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(StoreError::SidecarInspectionFailed {
                path: wal_path.display().to_string(),
                detail: err.to_string(),
            });
        }
    }

    let journal_path = sqlite_sidecar_path(path, "-journal");
    match fs::symlink_metadata(&journal_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StoreError::SymlinkNotAllowed(
                    journal_path.display().to_string(),
                ));
            }
            if meta.len() > 0 {
                return Err(StoreError::HotJournalReadOnly(
                    journal_path.display().to_string(),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(StoreError::SidecarInspectionFailed {
                path: journal_path.display().to_string(),
                detail: err.to_string(),
            });
        }
    }

    Ok(())
}

/// Percent-encodes a filesystem path for safe embedding inside a SQLite `file:<path>?...` URI.
/// Encodes `%` (`%25`), `?` (`%3f`), `#` (`%23`), and any other URI-unsafe bytes while
/// preserving `/` path separators and collapsing repeated leading slashes to avoid `file://`
/// authority misparsing.
pub(crate) fn encode_sqlite_uri_path(path: &Path) -> String {
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let raw = path.to_string_lossy();
    #[cfg(not(unix))]
    let bytes = raw.as_bytes();

    let mut encoded = String::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            #[cfg(windows)]
            b'\\' => encoded.push('/'),
            #[cfg(windows)]
            b':' => encoded.push(':'),
            b => {
                let _ = std::fmt::Write::write_fmt(&mut encoded, format_args!("%{b:02x}"));
            }
        }
    }
    if encoded.starts_with("//") {
        let trimmed = encoded.trim_start_matches('/');
        encoded = format!("/{trimmed}");
    }
    encoded
}

pub struct AuditStore {
    conn: Connection,
    memo_key: Option<MemoKey>,
}

impl AuditStore {
    /// Configures the optional symmetric key used for XChaCha20-Poly1305 memo encryption at rest.
    pub fn set_memo_key(&mut self, key: MemoKey) {
        self.memo_key = Some(key);
    }

    #[cfg(test)]
    pub fn clear_memo_key(&mut self) {
        self.memo_key = None;
    }
    /// Opens (or creates) a local SQLite audit database at `path` and initializes/migrates schema.
    /// On Unix, newly created parent directories are created with mode `0700` (preserving existing
    /// parent directories), newly created database files are pre-created atomically with `0600`
    /// permissions before SQLite opens them, and existing databases undergo a read-only schema
    /// preflight before any `chmod`, WAL activation, or write occurs (so foreign or future DB
    /// files are never modified before failing closed). Permissive existing DB/sidecar files
    /// (`mode & 0o077 != 0`) are tightened via `O_NOFOLLOW` + `fchmod` to `0600`.
    /// Viewing keys (UIVK/UFVK) are never stored in the database.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        reject_db_and_sidecar_symlinks(path)?;

        let existed_before = match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::SymlinkNotAllowed(path.display().to_string()));
                }
                if !meta.is_file() {
                    return Err(StoreError::NotRegularFile(path.display().to_string()));
                }
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(StoreError::SidecarInspectionFailed {
                    path: path.display().to_string(),
                    detail: err.to_string(),
                });
            }
        };

        if existed_before {
            // Read-only preflight before any chmod, RW open, or WAL switch so foreign or future
            // databases are never modified or given sidecars before rejection.
            let ro_conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            ro_conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
            let user_version: i32 = ro_conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if !(0..=CURRENT_SCHEMA_VERSION).contains(&user_version) {
                return Err(StoreError::UnsupportedSchemaVersion {
                    found: user_version,
                    max_supported: CURRENT_SCHEMA_VERSION,
                });
            }
            let tables = list_user_tables(&ro_conn)?;
            if !(user_version == 0 && tables.is_empty()) {
                validate_pre_migration_schema(&ro_conn, &tables, user_version)?;
                check_foreign_key_integrity(&ro_conn)?;
            }
            drop(ro_conn);
        } else {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                ensure_private_db_parent_dir(parent)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true).mode(0o600);
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
                ))]
                opts.custom_flags(0o400000); // O_NOFOLLOW
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "aarch64", target_arch = "arm")
                ))]
                opts.custom_flags(0o100000); // O_NOFOLLOW
                #[cfg(target_os = "macos")]
                opts.custom_flags(0x0100); // O_NOFOLLOW
                match opts.open(path) {
                    Ok(file) => {
                        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                            drop(file);
                            let _ = fs::remove_file(path);
                            return Err(StoreError::CreateDbFileFailed(err.to_string()));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(StoreError::CreateDbFileFailed(e.to_string())),
                }
            }
        }
        tighten_db_file_permissions(path)?;
        let conn = Connection::open(path)?;
        let mut store = Self {
            conn,
            memo_key: None,
        };
        store.init_schema()?;
        tighten_db_file_permissions(path)?;
        Ok(store)
    }

    /// Opens an existing local SQLite audit database strictly in read-only mode
    /// (`SQLITE_OPEN_READ_ONLY`) without automatic `immutable=1` fallback.
    #[cfg(test)]
    pub fn open_read_only(path: &Path) -> Result<Self, StoreError> {
        Self::open_read_only_inner(path, false, DEFAULT_BUSY_TIMEOUT_MS, None)
    }

    /// Opens an existing local SQLite audit database in read-only mode (`SQLITE_OPEN_READ_ONLY`),
    /// allowing `immutable=1` URI fallback only when `allow_immutable_fallback` is explicitly
    /// `true`, the failure is not `DatabaseBusy`/`DatabaseLocked`, and no symlink, non-empty
    /// `-wal`, or hot rollback `-journal` sidecar is present.
    pub fn open_read_only_with_options(
        path: &Path,
        allow_immutable_fallback: bool,
    ) -> Result<Self, StoreError> {
        Self::open_read_only_inner(
            path,
            allow_immutable_fallback,
            DEFAULT_BUSY_TIMEOUT_MS,
            #[cfg(test)]
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn open_read_only_with_timeout(
        path: &Path,
        allow_immutable_fallback: bool,
        busy_timeout_ms: u64,
    ) -> Result<Self, StoreError> {
        Self::open_read_only_inner(path, allow_immutable_fallback, busy_timeout_ms, None)
    }

    #[cfg(test)]
    pub(crate) fn open_read_only_with_injected_probe_error(
        path: &Path,
        allow_immutable_fallback: bool,
        forced_probe_error: Option<rusqlite::Error>,
    ) -> Result<Self, StoreError> {
        Self::open_read_only_inner(
            path,
            allow_immutable_fallback,
            DEFAULT_BUSY_TIMEOUT_MS,
            forced_probe_error,
        )
    }

    fn open_read_only_inner(
        path: &Path,
        allow_immutable_fallback: bool,
        busy_timeout_ms: u64,
        #[cfg(test)] forced_probe_error: Option<rusqlite::Error>,
    ) -> Result<Self, StoreError> {
        reject_db_and_sidecar_symlinks(path)?;

        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::SymlinkNotAllowed(path.display().to_string()));
                }
                if !meta.is_file() {
                    return Err(StoreError::NotRegularFile(path.display().to_string()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::DatabaseNotFound(path.display().to_string()));
            }
            Err(err) => {
                return Err(StoreError::SidecarInspectionFailed {
                    path: path.display().to_string(),
                    detail: err.to_string(),
                });
            }
        }

        warn_if_permissive_db_files(path);

        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let is_busy_or_locked = |err: &rusqlite::Error| {
            matches!(
                err,
                rusqlite::Error::SqliteFailure(f, _)
                    if matches!(
                        f.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    )
            )
        };
        let timeout = Duration::from_millis(busy_timeout_ms);
        let conn = match Connection::open_with_flags(path, flags) {
            Ok(c) => {
                c.busy_timeout(timeout)?;
                let probe_res = {
                    #[cfg(test)]
                    {
                        match forced_probe_error {
                            Some(err) => Err(err),
                            None => c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| {
                                r.get::<_, i64>(0)
                            }),
                        }
                    }
                    #[cfg(not(test))]
                    {
                        c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| {
                            r.get::<_, i64>(0)
                        })
                    }
                };
                match probe_res {
                    Ok(_) => c,
                    Err(err) if is_busy_or_locked(&err) => {
                        return Err(StoreError::Sqlite(err));
                    }
                    Err(err) => {
                        if !allow_immutable_fallback {
                            return Err(StoreError::ImmutableFallbackDisabled {
                                path: path.display().to_string(),
                                detail: err.to_string(),
                            });
                        }
                        check_sidecars_before_immutable(path)?;
                        let uri =
                            format!("file:{}?mode=ro&immutable=1", encode_sqlite_uri_path(path));
                        let imm_conn =
                            Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI)?;
                        imm_conn.busy_timeout(timeout)?;
                        imm_conn
                    }
                }
            }
            Err(err) if is_busy_or_locked(&err) => {
                return Err(StoreError::Sqlite(err));
            }
            Err(err) => {
                if !allow_immutable_fallback {
                    return Err(StoreError::ImmutableFallbackDisabled {
                        path: path.display().to_string(),
                        detail: err.to_string(),
                    });
                }
                check_sidecars_before_immutable(path)?;
                let uri = format!("file:{}?mode=ro&immutable=1", encode_sqlite_uri_path(path));
                let imm_conn =
                    Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI)?;
                imm_conn.busy_timeout(timeout)?;
                imm_conn
            }
        };

        validate_read_only_schema(&conn)?;
        Ok(Self {
            conn,
            memo_key: None,
        })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let mut store = Self {
            conn,
            memo_key: None,
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&mut self) -> Result<(), StoreError> {
        // Set busy_timeout BEFORE WAL activation or write locks so concurrent opens wait cleanly.
        self.conn
            .busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
        self.conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA secure_delete = ON;
            PRAGMA journal_mode = WAL;
            ",
        )?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let user_version: i32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if !(0..=CURRENT_SCHEMA_VERSION).contains(&user_version) {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: user_version,
                max_supported: CURRENT_SCHEMA_VERSION,
            });
        }

        let tables = list_user_tables(&tx)?;
        if user_version == 0 && tables.is_empty() {
            create_current_schema(&tx)?;
            set_user_version(&tx, CURRENT_SCHEMA_VERSION)?;
        } else {
            validate_pre_migration_schema(&tx, &tables, user_version)?;
            run_numbered_migrations(&tx, &tables, user_version)?;
        }

        validate_post_migration_schema(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Persists a scan run and all detected payments idempotently inside a single transaction.
    /// Duplicate rows matching `(network, txid, pool, output_index)` are ignored without error.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn record_scan_run(
        &mut self,
        network: &str,
        endpoint: &str,
        start_height: u64,
        end_height: u64,
        end_block_hash: &str,
        transparent_gap_limit: u32,
        payments: &[DetectedPayment],
    ) -> Result<PersistCounts, StoreError> {
        self.record_scan_run_with_recovery_state(
            network,
            endpoint,
            start_height,
            end_height,
            end_block_hash,
            transparent_gap_limit,
            payments,
            &[],
            None,
            None,
        )
    }

    /// Persists a scan run, detected payments, anchor block checkpoints, and transparent
    /// high-water index atomically, clearing any `pending_rollback_height` upon commit.
    /// Rejects invalid height ranges (`start_height > end_height`).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn record_scan_run_with_state(
        &mut self,
        network: &str,
        endpoint: &str,
        start_height: u64,
        end_height: u64,
        end_block_hash: &str,
        transparent_gap_limit: u32,
        payments: &[DetectedPayment],
        block_checkpoints: &[(u64, String)],
        max_used_transparent_index: Option<u32>,
    ) -> Result<PersistCounts, StoreError> {
        self.record_scan_run_with_recovery_state(
            network,
            endpoint,
            start_height,
            end_height,
            end_block_hash,
            transparent_gap_limit,
            payments,
            block_checkpoints,
            max_used_transparent_index,
            None,
        )
    }

    /// Persists a scan chunk atomically along with its anchor checkpoints, optional transparent
    /// high-water index (deferred to the final chunk), and explicit `next_pending_rollback_height`
    /// (`Some(chunk_end + 1)` for intermediate reorg recovery chunks, `None` once recovery completes
    /// or during normal scans).
    /// Rejects invalid height ranges (`start_height > end_height`).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn record_scan_run_with_recovery_state(
        &mut self,
        network: &str,
        endpoint: &str,
        start_height: u64,
        end_height: u64,
        end_block_hash: &str,
        transparent_gap_limit: u32,
        payments: &[DetectedPayment],
        block_checkpoints: &[(u64, String)],
        max_used_transparent_index: Option<u32>,
        next_pending_rollback_height: Option<u64>,
    ) -> Result<PersistCounts, StoreError> {
        self.record_scan_run_with_prev_hash_state(
            network,
            endpoint,
            start_height,
            end_height,
            end_block_hash,
            transparent_gap_limit,
            payments,
            block_checkpoints,
            max_used_transparent_index,
            next_pending_rollback_height,
            Some((false, 0)),
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn record_scan_run_with_prev_hash_state(
        &mut self,
        network: &str,
        endpoint: &str,
        start_height: u64,
        end_height: u64,
        end_block_hash: &str,
        transparent_gap_limit: u32,
        payments: &[DetectedPayment],
        block_checkpoints: &[(u64, String)],
        max_used_transparent_index: Option<u32>,
        next_pending_rollback_height: Option<u64>,
        prev_hash_override: Option<(bool, u64)>,
    ) -> Result<PersistCounts, StoreError> {
        self.record_scan_run_full(
            network,
            endpoint,
            start_height,
            end_height,
            end_block_hash,
            transparent_gap_limit,
            payments,
            block_checkpoints,
            max_used_transparent_index,
            next_pending_rollback_height,
            prev_hash_override,
            None,
            Some(ScanRunIntegrity::default()),
        )
    }

    /// Persists a scan chunk atomically along with its anchor checkpoints, optional transparent
    /// high-water index, `next_pending_rollback_height`, optional `--allow-missing-prev-hash`
    /// override state, optional per-pool scan presence, and optional per-run scan integrity
    /// metadata (`None` stores SQL `NULL` meaning "not recorded", never "did not happen").
    #[allow(clippy::too_many_arguments)]
    pub fn record_scan_run_full(
        &mut self,
        network: &str,
        endpoint: &str,
        start_height: u64,
        end_height: u64,
        end_block_hash: &str,
        transparent_gap_limit: u32,
        payments: &[DetectedPayment],
        block_checkpoints: &[(u64, String)],
        max_used_transparent_index: Option<u32>,
        next_pending_rollback_height: Option<u64>,
        prev_hash_override: Option<(bool, u64)>,
        scanned_pools: Option<ScannedPools>,
        scan_integrity: Option<ScanRunIntegrity>,
    ) -> Result<PersistCounts, StoreError> {
        let (st_col, ss_col, so_col, si_col) = match scanned_pools {
            Some(p) => (
                Some(i64::from(p.transparent)),
                Some(i64::from(p.sapling)),
                Some(i64::from(p.orchard)),
                Some(i64::from(p.ironwood)),
            ),
            None => (None, None, None, None),
        };
        let (quarantined_col, sapling_override_col, sapling_expected_col, sapling_reported_col) =
            match scan_integrity {
                Some(si) => {
                    let q_i64 = u64_to_i64(
                        si.quarantined_transparent_txs,
                        "quarantined_transparent_txs",
                    )?;
                    let ov = si.sapling_activation_override;
                    let (exp_col, rep_col) = if ov.used {
                        let (Some(exp_h), Some(rep_h)) = (ov.expected_height, ov.reported_height)
                        else {
                            return Err(StoreError::CorruptScanRunMetadata {
                                network: network.to_string(),
                                run_id: 0,
                                detail: "sapling_expected_activation_height and sapling_reported_activation_height must both be present when sapling_activation_override_used is true".to_string(),
                            });
                        };
                        if exp_h == 0 {
                            return Err(StoreError::CorruptScanRunMetadata {
                                network: network.to_string(),
                                run_id: 0,
                                detail: "sapling_expected_activation_height must be >= 1 when sapling_activation_override_used is true".to_string(),
                            });
                        }
                        if exp_h == rep_h {
                            return Err(StoreError::CorruptScanRunMetadata {
                                network: network.to_string(),
                                run_id: 0,
                                detail: "sapling_expected_activation_height and sapling_reported_activation_height must differ when sapling_activation_override_used is true".to_string(),
                            });
                        }
                        (
                            Some(u64_to_i64(exp_h, "sapling_expected_activation_height")?),
                            Some(u64_to_i64(rep_h, "sapling_reported_activation_height")?),
                        )
                    } else {
                        if ov.expected_height.is_some() || ov.reported_height.is_some() {
                            return Err(StoreError::CorruptScanRunMetadata {
                                network: network.to_string(),
                                run_id: 0,
                                detail: "sapling activation heights must be NULL when sapling_activation_override_used is false".to_string(),
                            });
                        }
                        (None, None)
                    };
                    (Some(q_i64), Some(i64::from(ov.used)), exp_col, rep_col)
                }
                None => (None, None, None, None),
            };
        let (allow_missing_col, missing_blocks_col) = match prev_hash_override {
            Some((used, missing_blocks)) => {
                if !used && missing_blocks > 0 {
                    return Err(StoreError::CorruptScanRunMetadata {
                        network: network.to_string(),
                        run_id: 0,
                        detail: "missing_prev_hash_blocks must be 0 when allow_missing_prev_hash is false"
                            .to_string(),
                    });
                }
                (
                    Some(i64::from(used)),
                    Some(u64_to_i64(missing_blocks, "missing_prev_hash_blocks")?),
                )
            }
            None => (None, None),
        };
        if start_height == 0 {
            return Err(StoreError::InvalidBlockHeight(0));
        }
        if end_height == 0 {
            return Err(StoreError::InvalidBlockHeight(0));
        }
        if start_height > end_height {
            return Err(StoreError::InvalidHeightRange {
                start_height,
                end_height,
            });
        }
        if next_pending_rollback_height == Some(0) {
            return Err(StoreError::InvalidBlockHeight(0));
        }

        for payment in payments {
            if payment.network != network {
                return Err(StoreError::PaymentValidationFailed(format!(
                    "payment network '{}' does not match scan run network '{}' for txid '{}'",
                    payment.network, network, payment.txid
                )));
            }
            if payment.block_height == 0
                || payment.block_height < start_height
                || payment.block_height > end_height
            {
                return Err(StoreError::PaymentValidationFailed(format!(
                    "payment block_height ({}) is outside scan run range {}..={} for txid '{}'",
                    payment.block_height, start_height, end_height, payment.txid
                )));
            }
            if payment.pool == DetectedPool::Transparent {
                if payment.memo_status != MemoStatus::NotApplicable {
                    return Err(StoreError::PaymentValidationFailed(format!(
                        "transparent payment must have memo_status 'not_applicable' (got '{}') for txid '{}'",
                        payment.memo_status.as_str(),
                        payment.txid
                    )));
                }
            } else if payment.memo_status == MemoStatus::NotApplicable {
                return Err(StoreError::PaymentValidationFailed(format!(
                    "shielded payment cannot have memo_status 'not_applicable' for txid '{}'",
                    payment.txid
                )));
            }
            if payment.memo_status == MemoStatus::Text {
                if !payment.memo_text.as_deref().is_some_and(|s| !s.is_empty()) {
                    return Err(StoreError::PaymentValidationFailed(format!(
                        "payment with memo_status 'text' must carry non-empty memo_text for txid '{}'",
                        payment.txid
                    )));
                }
            } else if payment.memo_text.is_some() {
                return Err(StoreError::PaymentValidationFailed(format!(
                    "payment with memo_status '{}' must not carry memo_text for txid '{}'",
                    payment.memo_status.as_str(),
                    payment.txid
                )));
            }
        }

        let stored_endpoint = redact_endpoint_for_display(endpoint)
            .map_err(|err| StoreError::InvalidEndpoint(err.to_string()))?;

        let now_unix = u64_to_i64(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| StoreError::TimeError)?
                .as_secs(),
            "scanned_at_unix",
        )?;
        let start_height_i64 = u64_to_i64(start_height, "start_height")?;
        let end_height_i64 = u64_to_i64(end_height, "end_height")?;
        let detected_count_i64 = usize_to_i64(payments.len(), "detected_count")?;

        let tx = self.conn.transaction()?;

        // Prevent silently mixing plaintext/encrypted memo storage modes or
        // encrypting new text memos under a different key than existing encrypted rows.
        if payments.iter().any(|p| p.memo_status == MemoStatus::Text) {
            let existing_encrypted = tx
                .query_row(
                    "SELECT network, txid, pool, output_index, memo_status,
                            memo_text, memo_ciphertext, memo_nonce
                     FROM donations
                     WHERE memo_ciphertext IS NOT NULL
                     ORDER BY id ASC
                     LIMIT 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, Option<String>>(5)?,
                            row.get::<_, Option<Vec<u8>>>(6)?,
                            row.get::<_, Option<Vec<u8>>>(7)?,
                        ))
                    },
                )
                .optional()?;

            if let Some((
                existing_network,
                existing_txid,
                existing_pool,
                existing_output_index_i64,
                existing_status_str,
                existing_memo_text,
                existing_memo_ct,
                existing_memo_nonce,
            )) = existing_encrypted
            {
                let _ = pool_from_str(&existing_pool)?;
                let existing_output_index = i64_to_u32(existing_output_index_i64, "output_index")?;
                let existing_memo_status = MemoStatus::from_str_label(&existing_status_str)
                    .ok_or_else(|| StoreError::InvalidStoredMemoStatus(existing_status_str))?;
                let _ = decode_stored_memo(
                    &existing_network,
                    &existing_txid,
                    &existing_pool,
                    existing_output_index,
                    existing_memo_status,
                    existing_memo_text,
                    existing_memo_ct,
                    existing_memo_nonce,
                    self.memo_key.as_ref(),
                    true,
                )?;
            }
        }

        tx.execute(
            "INSERT INTO scan_runs (
                network,
                endpoint,
                start_height,
                end_height,
                end_block_hash,
                transparent_gap_limit,
                detected_count,
                newly_inserted,
                already_recorded,
                scanned_at_unix,
                allow_missing_prev_hash,
                missing_prev_hash_blocks,
                scanned_transparent,
                scanned_sapling,
                scanned_orchard,
                scanned_ironwood,
                quarantined_transparent_txs,
                sapling_activation_override_used,
                sapling_expected_activation_height,
                sapling_reported_activation_height
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                network,
                stored_endpoint,
                start_height_i64,
                end_height_i64,
                end_block_hash,
                i64::from(transparent_gap_limit),
                detected_count_i64,
                now_unix,
                allow_missing_col,
                missing_blocks_col,
                st_col,
                ss_col,
                so_col,
                si_col,
                quarantined_col,
                sapling_override_col,
                sapling_expected_col,
                sapling_reported_col,
            ],
        )?;
        let run_id = tx.last_insert_rowid();

        let mut newly_inserted = 0usize;
        let mut already_recorded = 0usize;

        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO donations (
                    network,
                    txid,
                    pool,
                    output_index,
                    amount_zat,
                    block_height,
                    detected,
                    sender_identified,
                    classification,
                    limitations,
                    memo_status,
                    memo_text,
                    memo_ciphertext,
                    memo_nonce,
                    first_seen_run_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?;

            let mut upgrade_memo_stmt = tx.prepare(
                "UPDATE donations
                 SET memo_status = ?1, memo_text = ?2, memo_ciphertext = ?3, memo_nonce = ?4, limitations = ?5
                 WHERE network = ?6
                   AND txid = ?7
                   AND pool = ?8
                   AND output_index = ?9
                   AND memo_status = 'not_fetched'",
            )?;

            let mut conflict_check_stmt = tx.prepare(
                "SELECT amount_zat, block_height, detected, sender_identified, classification,
                        limitations, memo_status, memo_text, memo_ciphertext, memo_nonce
                 FROM donations
                 WHERE network = ?1
                   AND txid = ?2
                   AND pool = ?3
                   AND output_index = ?4",
            )?;

            for payment in payments {
                let amount_i64 = u64_to_i64(payment.amount_zat, "amount_zat")?;
                let height_i64 = u64_to_i64(payment.block_height, "block_height")?;
                let pool_str = pool_as_str(payment.pool);
                let (ins_memo_text, ins_memo_ct, ins_memo_nonce) = prepare_memo_storage(
                    self.memo_key.as_ref(),
                    payment.network,
                    &payment.txid,
                    pool_str,
                    payment.output_index,
                    payment.memo_status,
                    payment.memo_text.as_deref(),
                )?;
                let inserted = stmt.execute(params![
                    payment.network,
                    payment.txid,
                    pool_str,
                    i64::from(payment.output_index),
                    amount_i64,
                    height_i64,
                    i64::from(payment.detected),
                    i64::from(payment.sender_identified),
                    payment.classification.as_str(),
                    payment.limitations,
                    payment.memo_status.as_str(),
                    ins_memo_text,
                    ins_memo_ct.as_deref(),
                    ins_memo_nonce.as_ref().map(|n| n.as_slice()),
                    run_id,
                ])?;
                if inserted == 1 {
                    newly_inserted += 1;
                } else {
                    struct ExistingDonationRow {
                        amount_zat: i64,
                        block_height: i64,
                        detected: i64,
                        sender_identified: i64,
                        classification: String,
                        limitations: String,
                        memo_status: String,
                        memo_text: Option<String>,
                        memo_ciphertext: Option<Vec<u8>>,
                        memo_nonce: Option<Vec<u8>>,
                    }
                    let existing = conflict_check_stmt.query_row(
                        params![
                            payment.network,
                            payment.txid,
                            pool_str,
                            i64::from(payment.output_index),
                        ],
                        |row| {
                            Ok(ExistingDonationRow {
                                amount_zat: row.get(0)?,
                                block_height: row.get(1)?,
                                detected: row.get(2)?,
                                sender_identified: row.get(3)?,
                                classification: row.get(4)?,
                                limitations: row.get(5)?,
                                memo_status: row.get(6)?,
                                memo_text: row.get(7)?,
                                memo_ciphertext: row.get(8)?,
                                memo_nonce: row.get(9)?,
                            })
                        },
                    )?;
                    let existing_amount_i64 = existing.amount_zat;
                    let existing_height_i64 = existing.block_height;
                    let existing_detected_i64 = existing.detected;
                    let existing_sender_i64 = existing.sender_identified;
                    let existing_classification = existing.classification;
                    let existing_limitations = existing.limitations;
                    let existing_memo_status_str = existing.memo_status;
                    let existing_memo_text = existing.memo_text;
                    let existing_memo_ct = existing.memo_ciphertext;
                    let existing_memo_nonce = existing.memo_nonce;

                    let existing_amount = i64_to_u64(existing_amount_i64, "amount_zat")?;
                    let existing_height = i64_to_u64(existing_height_i64, "block_height")?;
                    let existing_detected = existing_detected_i64 != 0;
                    let existing_sender = existing_sender_i64 != 0;
                    let existing_classification =
                        PaymentClassification::from_str_label(&existing_classification)
                            .ok_or_else(|| {
                                StoreError::InvalidStoredClassification(existing_classification)
                            })?;
                    let existing_memo_status =
                        MemoStatus::from_str_label(&existing_memo_status_str).ok_or_else(|| {
                            StoreError::InvalidStoredMemoStatus(existing_memo_status_str)
                        })?;

                    let mut mismatches = Vec::new();
                    if existing_amount != payment.amount_zat {
                        mismatches.push(format!(
                            "amount_zat (stored {existing_amount}, incoming {})",
                            payment.amount_zat
                        ));
                    }
                    if existing_height != payment.block_height {
                        mismatches.push(format!(
                            "block_height (stored {existing_height}, incoming {})",
                            payment.block_height
                        ));
                    }
                    if existing_detected != payment.detected {
                        mismatches.push(format!(
                            "detected (stored {existing_detected}, incoming {})",
                            payment.detected
                        ));
                    }
                    if existing_sender != payment.sender_identified {
                        mismatches.push(format!(
                            "sender_identified (stored {existing_sender}, incoming {})",
                            payment.sender_identified
                        ));
                    }
                    if existing_classification != payment.classification {
                        mismatches.push(format!(
                            "classification (stored '{}', incoming '{}')",
                            existing_classification, payment.classification
                        ));
                    }

                    let is_not_fetched_upgrade = existing_memo_status == MemoStatus::NotFetched
                        && payment.memo_status != MemoStatus::NotFetched;

                    if is_not_fetched_upgrade {
                        let is_shielded = matches!(
                            payment.pool,
                            DetectedPool::Sapling | DetectedPool::Orchard | DetectedPool::Ironwood
                        );
                        let valid_target_status = matches!(
                            payment.memo_status,
                            MemoStatus::Empty | MemoStatus::Text | MemoStatus::BinaryOrNonUtf8
                        );
                        if !is_shielded || !valid_target_status {
                            mismatches.push(format!(
                                "memo_status (invalid upgrade from 'not_fetched' to '{}')",
                                payment.memo_status.as_str()
                            ));
                        }
                        if existing_memo_ct.is_some() || existing_memo_nonce.is_some() {
                            return Err(StoreError::CorruptMemoStorage {
                                network: payment.network.to_string(),
                                txid: payment.txid.clone(),
                                pool: pool_str.to_string(),
                                output_index: payment.output_index,
                                detail: "stored row has encrypted memo columns alongside memo_status 'not_fetched'".to_string(),
                            });
                        }
                        if existing_memo_text.is_some() {
                            mismatches.push(
                                "memo_text (stored row has unexpected text alongside memo_status 'not_fetched')"
                                    .to_string(),
                            );
                        }
                        if payment.memo_status == MemoStatus::Text
                            && payment.memo_text.as_deref().is_none_or(str::is_empty)
                        {
                            mismatches.push(
                                "memo_text (incoming memo_status 'text' missing or empty memo_text)"
                                    .to_string(),
                            );
                        } else if matches!(
                            payment.memo_status,
                            MemoStatus::Empty | MemoStatus::BinaryOrNonUtf8
                        ) && payment.memo_text.is_some()
                        {
                            mismatches.push(
                                "memo_text (unexpected memo_text for incoming memo_status)"
                                    .to_string(),
                            );
                        }

                        let limitations_ok = if payment.memo_status == MemoStatus::Text {
                            existing_limitations == payment.limitations
                                || (existing_limitations
                                    == crate::scanner::shielded_limitations(payment.pool, false)
                                    && payment.limitations
                                        == crate::scanner::shielded_limitations(payment.pool, true))
                        } else {
                            existing_limitations == payment.limitations
                        };
                        if !limitations_ok {
                            mismatches.push(
                                "limitations (stored differs from incoming on not_fetched upgrade)"
                                    .to_string(),
                            );
                        }

                        if !mismatches.is_empty() {
                            return Err(StoreError::ConflictingDonation {
                                network: payment.network.to_string(),
                                txid: payment.txid.clone(),
                                pool: pool_str.to_string(),
                                output_index: payment.output_index,
                                detail: mismatches.join("; "),
                            });
                        }

                        let (upg_memo_text, upg_memo_ct, upg_memo_nonce) = prepare_memo_storage(
                            self.memo_key.as_ref(),
                            payment.network,
                            &payment.txid,
                            pool_str,
                            payment.output_index,
                            payment.memo_status,
                            payment.memo_text.as_deref(),
                        )?;
                        let updated = upgrade_memo_stmt.execute(params![
                            payment.memo_status.as_str(),
                            upg_memo_text,
                            upg_memo_ct.as_deref(),
                            upg_memo_nonce.as_ref().map(|n| n.as_slice()),
                            payment.limitations,
                            payment.network,
                            payment.txid,
                            pool_str,
                            i64::from(payment.output_index),
                        ])?;
                        if updated != 1 {
                            return Err(StoreError::ConflictingDonation {
                                network: payment.network.to_string(),
                                txid: payment.txid.clone(),
                                pool: pool_str.to_string(),
                                output_index: payment.output_index,
                                detail: "memo upgrade precondition failed".to_string(),
                            });
                        }
                        already_recorded += 1;
                    } else {
                        let existing_memo_plaintext = decode_stored_memo(
                            payment.network,
                            &payment.txid,
                            pool_str,
                            payment.output_index,
                            existing_memo_status,
                            existing_memo_text,
                            existing_memo_ct,
                            existing_memo_nonce,
                            self.memo_key.as_ref(),
                            true,
                        )?;
                        if existing_memo_status != payment.memo_status {
                            mismatches.push(format!(
                                "memo_status (stored '{}', incoming '{}')",
                                existing_memo_status.as_str(),
                                payment.memo_status.as_str()
                            ));
                        }
                        if existing_memo_plaintext != payment.memo_text {
                            mismatches.push("memo_text (stored differs from incoming)".to_string());
                        }
                        if existing_limitations != payment.limitations {
                            mismatches
                                .push("limitations (stored differs from incoming)".to_string());
                        }

                        if !mismatches.is_empty() {
                            return Err(StoreError::ConflictingDonation {
                                network: payment.network.to_string(),
                                txid: payment.txid.clone(),
                                pool: pool_str.to_string(),
                                output_index: payment.output_index,
                                detail: mismatches.join("; "),
                            });
                        }

                        already_recorded += 1;
                    }
                }
            }
        }

        {
            let mut cp_select_stmt = tx.prepare(
                "SELECT block_hash FROM block_checkpoints
                 WHERE network = ?1 AND height = ?2",
            )?;
            let mut run_conflict_stmt = tx.prepare(
                "SELECT DISTINCT end_block_hash FROM scan_runs
                 WHERE network = ?1 AND end_height = ?2 AND id != ?3 AND end_block_hash != ''",
            )?;
            let mut cp_insert_stmt = tx.prepare(
                "INSERT INTO block_checkpoints (network, height, block_hash)
                 VALUES (?1, ?2, ?3)",
            )?;

            let mut entries: Vec<(u64, &str)> = Vec::with_capacity(block_checkpoints.len() + 1);
            for (height, hash) in block_checkpoints {
                if !hash.is_empty() {
                    entries.push((*height, hash.as_str()));
                }
            }
            if !end_block_hash.is_empty() {
                entries.push((end_height, end_block_hash));
            }

            for (height, hash) in entries {
                if height == 0 {
                    return Err(StoreError::InvalidBlockHeight(0));
                }
                let height_i64 = u64_to_i64(height, "checkpoint_height")?;

                let mut existing_rows = cp_select_stmt.query(params![network, height_i64])?;
                if let Some(row) = existing_rows.next()? {
                    let existing_hash: String = row.get(0)?;
                    if existing_hash != hash {
                        return Err(StoreError::CheckpointHashConflict {
                            network: network.to_string(),
                            height,
                            existing_hash,
                            incoming_hash: hash.to_string(),
                        });
                    }
                    continue;
                }
                drop(existing_rows);

                let mut run_rows = run_conflict_stmt.query(params![network, height_i64, run_id])?;
                while let Some(row) = run_rows.next()? {
                    let existing_hash: String = row.get(0)?;
                    if existing_hash != hash {
                        return Err(StoreError::CheckpointHashConflict {
                            network: network.to_string(),
                            height,
                            existing_hash,
                            incoming_hash: hash.to_string(),
                        });
                    }
                }
                drop(run_rows);

                cp_insert_stmt.execute(params![network, height_i64, hash])?;
            }
        }

        let existing_pending: Option<u64> = {
            let mut ns_stmt =
                tx.prepare("SELECT pending_rollback_height FROM network_state WHERE network = ?1")?;
            let mut ns_rows = ns_stmt.query(params![network])?;
            if let Some(row) = ns_rows.next()? {
                let pending: Option<i64> = row.get(0)?;
                pending
                    .map(|h| i64_to_u64(h, "pending_rollback_height"))
                    .transpose()?
            } else {
                None
            }
        };

        if let Some(pending_h) = existing_pending {
            let covers_pending = start_height <= pending_h && end_height >= pending_h;
            match next_pending_rollback_height {
                None => {
                    if !covers_pending || end_block_hash.is_empty() {
                        return Err(StoreError::IncompleteRollbackRecovery {
                            network: network.to_string(),
                            pending_rollback_height: pending_h,
                            scan_start: start_height,
                            scan_end: end_height,
                        });
                    }
                }
                Some(next_h) if next_h > pending_h => {
                    if !covers_pending
                        || next_h > end_height.saturating_add(1)
                        || end_block_hash.is_empty()
                    {
                        return Err(StoreError::IncompleteRollbackRecovery {
                            network: network.to_string(),
                            pending_rollback_height: pending_h,
                            scan_start: start_height,
                            scan_end: end_height,
                        });
                    }
                }
                Some(_) => {}
            }
        }

        let max_tidx_i64 = max_used_transparent_index.map(i64::from);
        let next_pending_i64 = next_pending_rollback_height
            .map(|h| u64_to_i64(h, "next_pending_rollback_height"))
            .transpose()?;
        tx.execute(
            "INSERT INTO network_state (network, pending_rollback_height, max_used_transparent_index)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(network) DO UPDATE SET
                 pending_rollback_height = excluded.pending_rollback_height,
                 max_used_transparent_index = CASE
                     WHEN excluded.max_used_transparent_index IS NULL THEN network_state.max_used_transparent_index
                     WHEN network_state.max_used_transparent_index IS NULL THEN excluded.max_used_transparent_index
                     WHEN excluded.max_used_transparent_index > network_state.max_used_transparent_index THEN excluded.max_used_transparent_index
                     ELSE network_state.max_used_transparent_index
                 END",
            params![network, next_pending_i64, max_tidx_i64],
        )?;

        tx.execute(
            "UPDATE scan_runs
             SET newly_inserted = ?1, already_recorded = ?2
             WHERE id = ?3",
            params![
                usize_to_i64(newly_inserted, "newly_inserted")?,
                usize_to_i64(already_recorded, "already_recorded")?,
                run_id
            ],
        )?;

        tx.commit()?;

        Ok(PersistCounts {
            newly_inserted,
            already_recorded,
        })
    }

    /// Returns the persisted per-network rollback recovery and transparent gap state.
    pub fn get_network_state(&self, network: &str) -> Result<NetworkState, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT pending_rollback_height, max_used_transparent_index
             FROM network_state
             WHERE network = ?1",
        )?;
        let mut rows = stmt.query(params![network])?;
        let Some(row) = rows.next()? else {
            return Ok(NetworkState::default());
        };
        let pending: Option<i64> = row.get(0)?;
        let max_tidx: Option<i64> = row.get(1)?;
        Ok(NetworkState {
            pending_rollback_height: pending
                .map(|h| i64_to_u64(h, "pending_rollback_height"))
                .transpose()?,
            max_used_transparent_index: max_tidx
                .map(|i| i64_to_u32(i, "max_used_transparent_index"))
                .transpose()?,
        })
    }

    /// Returns the stored block hash for `(network, height)` from `block_checkpoints` or `scan_runs`.
    /// Fails closed with `BlockHashConflict` if known sources at that height disagree.
    pub fn stored_block_hash_at(
        &self,
        network: &str,
        height: u64,
    ) -> Result<Option<String>, StoreError> {
        resolve_unique_block_hash_in_tx(&self.conn, network, height, true)
    }

    /// Returns the highest stored checkpoint `(height, block_hash)` at or below `max_height`.
    /// Fails closed with `BlockHashConflict` if known sources at that height disagree.
    pub fn latest_block_checkpoint_at_or_below(
        &self,
        network: &str,
        max_height: u64,
    ) -> Result<Option<(u64, String)>, StoreError> {
        let max_height_i64 = u64_to_i64(max_height, "max_height")?;
        let highest: Option<i64> = self.conn.query_row(
            "SELECT MAX(height) FROM (
                 SELECT height FROM block_checkpoints
                 WHERE network = ?1 AND height <= ?2 AND block_hash != ''
                 UNION ALL
                 SELECT end_height AS height FROM scan_runs
                 WHERE network = ?1 AND end_height <= ?2 AND end_block_hash != ''
             )",
            params![network, max_height_i64],
            |row| row.get(0),
        )?;
        let Some(height_i64) = highest else {
            return Ok(None);
        };
        let height = i64_to_u64(height_i64, "height")?;
        let Some(hash) = resolve_unique_block_hash_in_tx(&self.conn, network, height, true)? else {
            return Ok(None);
        };
        Ok(Some((height, hash)))
    }

    /// Computes merged contiguous scan ranges and any disjoint unscanned gaps across all
    /// scan runs recorded for `network`. Fails closed on inverted or zero-height rows.
    #[cfg(test)]
    pub fn scan_coverage_for_network(
        &self,
        network: &str,
    ) -> Result<Option<ScanCoverage>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, start_height, end_height
             FROM scan_runs
             WHERE network = ?1
             ORDER BY start_height ASC, end_height ASC",
        )?;
        let mut rows = stmt.query(params![network])?;
        let mut ranges = Vec::new();
        while let Some(row) = rows.next()? {
            let run_id: i64 = row.get(0)?;
            let start = i64_to_u64(row.get::<_, i64>(1)?, "start_height")?;
            let end = i64_to_u64(row.get::<_, i64>(2)?, "end_height")?;
            if start == 0 || end == 0 || start > end {
                return Err(StoreError::CorruptScanRunCoverage {
                    network: network.to_string(),
                    run_id,
                    start_height: start,
                    end_height: end,
                });
            }
            ranges.push((start, end));
        }
        Ok(merge_scan_ranges(ranges))
    }

    /// Atomically marks `pending_rollback_height`, invalidates `max_used_transparent_index`,
    /// rolls back donations, checkpoints, and scan runs at or above `rollback_height` for
    /// `network`, restores any unique valid 64-hex hash at `rollback_height - 1`, and recomputes
    /// counters for all affected surviving scan runs.
    /// `pending_rollback_height` remains set until a subsequent scan commit proves coverage of
    /// the pending recovery range with a non-empty `end_block_hash`.
    pub fn rollback_from_height(
        &mut self,
        network: &str,
        rollback_height: u64,
    ) -> Result<RollbackCounts, StoreError> {
        if rollback_height == 0 {
            return Err(StoreError::InvalidBlockHeight(0));
        }
        let rollback_i64 = u64_to_i64(rollback_height, "rollback_height")?;
        let truncated_u64 = rollback_height - 1;
        let truncated_height = u64_to_i64(truncated_u64, "truncated_height")?;
        let tx = self.conn.transaction()?;

        tx.execute(
            "INSERT INTO network_state (network, pending_rollback_height, max_used_transparent_index)
             VALUES (?1, ?2, NULL)
             ON CONFLICT(network) DO UPDATE SET
                 pending_rollback_height = CASE
                     WHEN network_state.pending_rollback_height IS NULL THEN excluded.pending_rollback_height
                     WHEN excluded.pending_rollback_height < network_state.pending_rollback_height THEN excluded.pending_rollback_height
                     ELSE network_state.pending_rollback_height
                 END,
                 max_used_transparent_index = NULL",
            params![network, rollback_i64],
        )?;

        let deleted_donations = tx.execute(
            "DELETE FROM donations WHERE network = ?1 AND block_height >= ?2",
            params![network, rollback_i64],
        )?;

        tx.execute(
            "DELETE FROM block_checkpoints WHERE network = ?1 AND height >= ?2",
            params![network, rollback_i64],
        )?;

        // Reassign surviving FK-linked donations from runs starting at or above `rollback_height`
        // to an earlier covering surviving run so those runs can be deleted cleanly without ever
        // leaving an inverted `start_height > end_height` scan_runs row.
        let runs_to_delete: Vec<i64> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM scan_runs
                 WHERE network = ?1 AND start_height >= ?2
                 ORDER BY id ASC",
            )?;
            let mut rows = stmt.query(params![network, rollback_i64])?;
            let mut ids = Vec::new();
            while let Some(row) = rows.next()? {
                ids.push(row.get(0)?);
            }
            ids
        };

        let mut affected_run_ids: BTreeSet<i64> = BTreeSet::new();

        {
            let mut fk_stmt = tx.prepare(
                "SELECT id, network, block_height
                 FROM donations
                 WHERE first_seen_run_id = ?1
                 ORDER BY id ASC",
            )?;
            let mut covering_stmt = tx.prepare(
                "SELECT id FROM scan_runs
                 WHERE network = ?1
                   AND start_height < ?2
                   AND start_height <= ?3
                   AND end_height >= ?3
                 ORDER BY id ASC
                 LIMIT 1",
            )?;
            let mut reassign_stmt =
                tx.prepare("UPDATE donations SET first_seen_run_id = ?1 WHERE id = ?2")?;

            for run_id in &runs_to_delete {
                let surviving: Vec<(i64, String, i64)> = {
                    let mut rows = fk_stmt.query(params![run_id])?;
                    let mut list = Vec::new();
                    while let Some(row) = rows.next()? {
                        list.push((row.get(0)?, row.get(1)?, row.get(2)?));
                    }
                    list
                };
                let surviving_count = surviving.len();
                for (donation_id, d_network, d_height_i64) in surviving {
                    if d_network != network {
                        return Err(StoreError::RollbackForeignKeyConflict {
                            network: network.to_string(),
                            rollback_height,
                            run_id: *run_id,
                            orphaned_donations: surviving_count,
                        });
                    }
                    let mut cov_rows =
                        covering_stmt.query(params![network, rollback_i64, d_height_i64])?;
                    let Some(cov_row) = cov_rows.next()? else {
                        return Err(StoreError::RollbackForeignKeyConflict {
                            network: network.to_string(),
                            rollback_height,
                            run_id: *run_id,
                            orphaned_donations: surviving_count,
                        });
                    };
                    let target_run_id: i64 = cov_row.get(0)?;
                    drop(cov_rows);
                    reassign_stmt.execute(params![target_run_id, donation_id])?;
                    affected_run_ids.insert(target_run_id);
                }
            }
        }

        let deleted_scan_runs = tx.execute(
            "DELETE FROM scan_runs
             WHERE network = ?1 AND start_height >= ?2",
            params![network, rollback_i64],
        )?;

        let straddling_runs: Vec<i64> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM scan_runs
                 WHERE network = ?1 AND start_height < ?2 AND end_height >= ?2
                 ORDER BY id ASC",
            )?;
            let mut rows = stmt.query(params![network, rollback_i64])?;
            let mut ids = Vec::new();
            while let Some(row) = rows.next()? {
                ids.push(row.get(0)?);
            }
            ids
        };

        let truncated_scan_runs = if !straddling_runs.is_empty() {
            let restored_end_hash: String = if truncated_u64 > 0 {
                match resolve_unique_block_hash_in_tx(&tx, network, truncated_u64, true)? {
                    Some(hash) if crate::report::is_valid_block_hash_hex(&hash) => hash,
                    _ => String::new(),
                }
            } else {
                String::new()
            };

            let updated = tx.execute(
                "UPDATE scan_runs
                 SET end_height = ?1, end_block_hash = ?2
                 WHERE network = ?3 AND start_height < ?4 AND end_height >= ?4",
                params![truncated_height, restored_end_hash, network, rollback_i64],
            )?;
            affected_run_ids.extend(straddling_runs);
            updated
        } else {
            0
        };

        if !affected_run_ids.is_empty() {
            let mut range_stmt =
                tx.prepare("SELECT start_height, end_height FROM scan_runs WHERE id = ?1")?;
            let mut newly_stmt = tx.prepare(
                "SELECT COUNT(*) FROM donations
                 WHERE network = ?1 AND first_seen_run_id = ?2",
            )?;
            let mut already_stmt = tx.prepare(
                "SELECT COUNT(*) FROM donations
                 WHERE network = ?1
                   AND block_height >= ?2
                   AND block_height <= ?3
                   AND first_seen_run_id < ?4",
            )?;
            let mut update_counts_stmt = tx.prepare(
                "UPDATE scan_runs
                 SET detected_count = ?1, newly_inserted = ?2, already_recorded = ?3
                 WHERE id = ?4",
            )?;

            for run_id in affected_run_ids {
                let (r_start_i64, r_end_i64): (i64, i64) =
                    range_stmt.query_row(params![run_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
                let newly_i64: i64 =
                    newly_stmt.query_row(params![network, run_id], |row| row.get(0))?;
                let already_i64: i64 = already_stmt
                    .query_row(params![network, r_start_i64, r_end_i64, run_id], |row| {
                        row.get(0)
                    })?;
                let newly_u = i64_to_usize(newly_i64, "newly_inserted")?;
                let already_u = i64_to_usize(already_i64, "already_recorded")?;
                let detected_u = newly_u
                    .checked_add(already_u)
                    .ok_or_else(|| StoreError::IntegerOverflow("detected_count".to_string()))?;
                update_counts_stmt.execute(params![
                    usize_to_i64(detected_u, "detected_count")?,
                    newly_i64,
                    already_i64,
                    run_id
                ])?;
            }
        }

        tx.commit()?;

        // Immediately truncate WAL frames after rollback deletion so deleted memo plaintext and
        // reverted donation records do not linger in the `-wal` file when no readers are active.
        // Temporarily drop busy_timeout to 0 so an active concurrent reader returns busy=1
        // immediately instead of stalling rollback recovery for 5 seconds.
        let _ = self.conn.busy_timeout(Duration::from_millis(0));
        let ckpt_res = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            });
        let _ = self
            .conn
            .busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS));
        if let Ok((busy, log_frames, checkpointed_frames)) = ckpt_res
            && busy != 0
        {
            eprintln!(
                "warning: WAL checkpoint(TRUNCATE) after rollback could not complete because another reader is active (busy={busy}, checkpointed={checkpointed_frames}/{log_frames}); deleted records may remain in the -wal file until active readers close and a subsequent checkpoint runs"
            );
        }

        Ok(RollbackCounts {
            deleted_donations,
            deleted_scan_runs,
            truncated_scan_runs,
        })
    }

    /// Loads a consistent read snapshot for report generation inside a single `BEGIN DEFERRED`
    /// transaction, requiring memo plaintext (and therefore a valid memo key if any encrypted
    /// memo row exists). When `requested_network` is `None`, fails with `AmbiguousNetwork` if
    /// `scan_runs` contains more than one distinct network.
    #[cfg(test)]
    pub fn load_report_snapshot(
        &self,
        requested_network: Option<&str>,
    ) -> Result<Option<ReportSnapshot>, StoreError> {
        self.load_report_snapshot_for_export(requested_network, true)
    }

    /// Loads a consistent read snapshot for report export inside a single `BEGIN DEFERRED`
    /// transaction. When `require_memo_plaintext` is `false` (redacted export), encrypted memo
    /// rows still undergo structural/XOR/nonce/status checks and are authenticated if a memo key
    /// was explicitly supplied, but plaintext is not required when no key is supplied.
    pub fn load_report_snapshot_for_export(
        &self,
        requested_network: Option<&str>,
        require_memo_plaintext: bool,
    ) -> Result<Option<ReportSnapshot>, StoreError> {
        let tx = self.conn.unchecked_transaction()?;

        let target_network = match requested_network {
            Some(net) => net.to_string(),
            None => {
                let mut stmt =
                    tx.prepare("SELECT DISTINCT network FROM scan_runs ORDER BY network ASC")?;
                let mut rows = stmt.query([])?;
                let mut networks = Vec::new();
                while let Some(row) = rows.next()? {
                    networks.push(row.get::<_, String>(0)?);
                }
                match networks.len() {
                    0 => return Ok(None),
                    1 => networks.pop().unwrap_or_default(),
                    _ => return Err(StoreError::AmbiguousNetwork { networks }),
                }
            }
        };

        let coverage_tip_run = {
            let mut stmt = tx.prepare(
                "SELECT
                    id,
                    network,
                    start_height,
                    end_height,
                    end_block_hash,
                    transparent_gap_limit,
                    scanned_at_unix
                 FROM scan_runs
                 WHERE network = ?1
                 ORDER BY end_height DESC, id DESC
                 LIMIT 1",
            )?;
            let mut rows = stmt.query(params![target_network])?;
            let Some(row) = rows.next()? else {
                return Ok(None);
            };
            StoredScanRun {
                id: row.get(0)?,
                network: row.get(1)?,
                start_height: i64_to_u64(row.get::<_, i64>(2)?, "start_height")?,
                end_height: i64_to_u64(row.get::<_, i64>(3)?, "end_height")?,
                end_block_hash: row.get(4)?,
                transparent_gap_limit: i64_to_u32(row.get::<_, i64>(5)?, "transparent_gap_limit")?,
                scanned_at_unix: i64_to_u64(row.get::<_, i64>(6)?, "scanned_at_unix")?,
            }
        };

        let has_table = |name: &str| -> Result<bool, StoreError> {
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![name],
                |row| row.get(0),
            )?;
            Ok(count > 0)
        };

        let network_state = if has_table("network_state")? {
            let mut stmt = tx.prepare(
                "SELECT pending_rollback_height, max_used_transparent_index
                 FROM network_state
                 WHERE network = ?1",
            )?;
            let mut rows = stmt.query(params![target_network])?;
            if let Some(row) = rows.next()? {
                let pending: Option<i64> = row.get(0)?;
                let max_tidx: Option<i64> = row.get(1)?;
                NetworkState {
                    pending_rollback_height: pending
                        .map(|h| i64_to_u64(h, "pending_rollback_height"))
                        .transpose()?,
                    max_used_transparent_index: max_tidx
                        .map(|i| i64_to_u32(i, "max_used_transparent_index"))
                        .transpose()?,
                }
            } else {
                NetworkState::default()
            }
        } else {
            NetworkState::default()
        };

        let total_scan_runs = {
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM scan_runs WHERE network = ?1",
                params![target_network],
                |row| row.get(0),
            )?;
            i64_to_usize(count, "scan_run_count")?
        };

        let donations = {
            let mut stmt = tx.prepare(
                "SELECT
                    network,
                    txid,
                    pool,
                    output_index,
                    amount_zat,
                    block_height,
                    detected,
                    sender_identified,
                    classification,
                    limitations,
                    memo_status,
                    memo_text,
                    memo_ciphertext,
                    memo_nonce
                 FROM donations
                 WHERE network = ?1
                 ORDER BY block_height ASC, txid ASC, pool ASC, output_index ASC",
            )?;
            let mut rows = stmt.query(params![target_network])?;
            let mut list = Vec::new();
            while let Some(row) = rows.next()? {
                let d_network: String = row.get(0)?;
                let d_txid: String = row.get(1)?;
                let pool_str: String = row.get(2)?;
                let pool = pool_from_str(&pool_str)?;
                let output_index = i64_to_u32(row.get::<_, i64>(3)?, "output_index")?;
                let classification_str: String = row.get(8)?;
                let classification = PaymentClassification::from_str_label(&classification_str)
                    .ok_or_else(|| StoreError::InvalidStoredClassification(classification_str))?;
                let memo_status_str: String = row.get(10)?;
                let memo_status = MemoStatus::from_str_label(&memo_status_str)
                    .ok_or_else(|| StoreError::InvalidStoredMemoStatus(memo_status_str))?;
                let memo_text = decode_stored_memo(
                    &d_network,
                    &d_txid,
                    &pool_str,
                    output_index,
                    memo_status,
                    row.get(11)?,
                    row.get(12)?,
                    row.get(13)?,
                    self.memo_key.as_ref(),
                    require_memo_plaintext,
                )?;
                list.push(StoredDonation {
                    network: d_network,
                    txid: d_txid,
                    pool,
                    output_index,
                    amount_zat: i64_to_u64(row.get::<_, i64>(4)?, "amount_zat")?,
                    block_height: i64_to_u64(row.get::<_, i64>(5)?, "block_height")?,
                    detected: row.get::<_, i64>(6)? != 0,
                    sender_identified: row.get::<_, i64>(7)? != 0,
                    classification,
                    limitations: row.get(9)?,
                    memo_status,
                    memo_text,
                });
            }
            list
        };

        let (coverage, effective_transparent_gap_limit) = {
            let mut stmt = tx.prepare(
                "SELECT id, start_height, end_height, transparent_gap_limit
                 FROM scan_runs
                 WHERE network = ?1
                 ORDER BY start_height ASC, end_height ASC",
            )?;
            let mut rows = stmt.query(params![target_network])?;
            let mut ranges = Vec::new();
            let mut gap_runs = Vec::new();
            while let Some(row) = rows.next()? {
                let run_id: i64 = row.get(0)?;
                let start = i64_to_u64(row.get::<_, i64>(1)?, "start_height")?;
                let end = i64_to_u64(row.get::<_, i64>(2)?, "end_height")?;
                let gap_limit = i64_to_u32(row.get::<_, i64>(3)?, "transparent_gap_limit")?;
                if start == 0 || end == 0 || start > end {
                    return Err(StoreError::CorruptScanRunCoverage {
                        network: target_network,
                        run_id,
                        start_height: start,
                        end_height: end,
                    });
                }
                ranges.push((start, end));
                gap_runs.push((run_id, start, end, gap_limit));
            }
            let coverage =
                merge_scan_ranges(ranges).ok_or_else(|| StoreError::CorruptScanRunCoverage {
                    network: target_network.clone(),
                    run_id: coverage_tip_run.id,
                    start_height: coverage_tip_run.start_height,
                    end_height: coverage_tip_run.end_height,
                })?;
            let effective_gap =
                compute_effective_transparent_gap_limit(&target_network, &gap_runs)?.ok_or_else(
                    || StoreError::CorruptScanRunCoverage {
                        network: target_network.clone(),
                        run_id: coverage_tip_run.id,
                        start_height: coverage_tip_run.start_height,
                        end_height: coverage_tip_run.end_height,
                    },
                )?;
            (coverage, effective_gap)
        };

        let cum_end = coverage.max_end_height;
        let has_checkpoints = has_table("block_checkpoints")?;
        let end_block_hash =
            resolve_unique_block_hash_in_tx(&tx, &target_network, cum_end, has_checkpoints)?
                .unwrap_or_default();

        let (has_allow_col, has_blocks_col, pool_cols_count, integrity_cols_count) = {
            let mut stmt = tx.prepare("PRAGMA table_info(scan_runs)")?;
            let mut rows = stmt.query([])?;
            let mut allow_col = false;
            let mut blocks_col = false;
            let mut p_count = 0usize;
            let mut i_count = 0usize;
            while let Some(row) = rows.next()? {
                let col_name: String = row.get(1)?;
                match col_name.as_str() {
                    "allow_missing_prev_hash" => allow_col = true,
                    "missing_prev_hash_blocks" => blocks_col = true,
                    "scanned_transparent"
                    | "scanned_sapling"
                    | "scanned_orchard"
                    | "scanned_ironwood" => p_count += 1,
                    "quarantined_transparent_txs"
                    | "sapling_activation_override_used"
                    | "sapling_expected_activation_height"
                    | "sapling_reported_activation_height" => i_count += 1,
                    _ => {}
                }
            }
            (allow_col, blocks_col, p_count, i_count)
        };

        let missing_prev_hash_override = if !has_allow_col && !has_blocks_col {
            None
        } else if has_allow_col != has_blocks_col {
            return Err(StoreError::CorruptScanRunMetadata {
                network: target_network,
                run_id: 0,
                detail: "scan_runs has only one of allow_missing_prev_hash or missing_prev_hash_blocks (partially migrated schema)".to_string(),
            });
        } else {
            let mut stmt = tx.prepare(
                "SELECT id, start_height, end_height, allow_missing_prev_hash, missing_prev_hash_blocks
                 FROM scan_runs
                 WHERE network = ?1",
            )?;
            let mut rows = stmt.query(params![target_network])?;
            let mut recorded_runs = 0usize;
            let mut affected_scan_runs = 0usize;
            let mut unrecorded_runs = 0usize;
            let mut total_missing_blocks = 0u64;
            while let Some(row) = rows.next()? {
                let run_id: i64 = row.get(0)?;
                let start = i64_to_u64(row.get::<_, i64>(1)?, "start_height")?;
                let end = i64_to_u64(row.get::<_, i64>(2)?, "end_height")?;
                if !run_overlaps_ranges(start, end, &coverage.scanned_ranges) {
                    continue;
                }
                let flag_opt: Option<i64> = row.get(3)?;
                let blocks_opt: Option<i64> = row.get(4)?;
                match (flag_opt, blocks_opt) {
                    (None, None) => {
                        unrecorded_runs = unrecorded_runs
                            .checked_add(1)
                            .ok_or_else(|| StoreError::IntegerOverflow("unrecorded_runs".into()))?;
                    }
                    (Some(flag), Some(blocks_i64)) => {
                        if flag != 0 && flag != 1 {
                            return Err(StoreError::CorruptScanRunMetadata {
                                network: target_network,
                                run_id,
                                detail: format!(
                                    "invalid allow_missing_prev_hash flag {flag} (expected 0, 1, or NULL)"
                                ),
                            });
                        }
                        let blocks = i64_to_u64(blocks_i64, "missing_prev_hash_blocks")?;
                        if flag == 0 && blocks > 0 {
                            return Err(StoreError::CorruptScanRunMetadata {
                                network: target_network,
                                run_id,
                                detail: format!(
                                    "missing_prev_hash_blocks is {blocks} while allow_missing_prev_hash is 0"
                                ),
                            });
                        }
                        recorded_runs = recorded_runs
                            .checked_add(1)
                            .ok_or_else(|| StoreError::IntegerOverflow("recorded_runs".into()))?;
                        // Strict semantics: only runs that actually accepted >= 1 block lacking
                        // prev_hash count as affected or set used=true.
                        if blocks > 0 {
                            affected_scan_runs =
                                affected_scan_runs.checked_add(1).ok_or_else(|| {
                                    StoreError::IntegerOverflow("affected_scan_runs".into())
                                })?;
                            total_missing_blocks =
                                total_missing_blocks.checked_add(blocks).ok_or_else(|| {
                                    StoreError::IntegerOverflow("missing_prev_hash_blocks".into())
                                })?;
                        }
                    }
                    _ => {
                        return Err(StoreError::CorruptScanRunMetadata {
                            network: target_network,
                            run_id,
                            detail: "allow_missing_prev_hash and missing_prev_hash_blocks must both be NULL or both be non-NULL".to_string(),
                        });
                    }
                }
            }
            if recorded_runs == 0 {
                None
            } else {
                Some(StoredPrevHashOverrideSummary {
                    used: affected_scan_runs > 0,
                    affected_scan_runs,
                    missing_prev_hash_blocks: total_missing_blocks,
                    unrecorded_scan_runs: unrecorded_runs,
                })
            }
        };

        let pool_coverage = if pool_cols_count == 0 {
            let nr = StoredPoolCoverageEntry {
                status: StoredPoolCoverageStatus::NotRecorded,
                scanned_ranges: Vec::new(),
            };
            StoredPoolCoverage {
                transparent: nr.clone(),
                sapling: nr.clone(),
                orchard: nr.clone(),
                ironwood: nr,
            }
        } else if pool_cols_count != 4 {
            return Err(StoreError::CorruptScanRunMetadata {
                network: target_network,
                run_id: 0,
                detail: "scan_runs has only a subset of scanned_* pool coverage columns (partially migrated schema)".to_string(),
            });
        } else {
            let mut stmt = tx.prepare(
                "SELECT id, start_height, end_height,
                        scanned_transparent, scanned_sapling, scanned_orchard, scanned_ironwood
                 FROM scan_runs
                 WHERE network = ?1",
            )?;
            let mut rows = stmt.query(params![target_network])?;
            let mut t_ranges = Vec::new();
            let mut s_ranges = Vec::new();
            let mut o_ranges = Vec::new();
            let mut i_ranges = Vec::new();
            let mut any_unrecorded = false;
            while let Some(row) = rows.next()? {
                let run_id: i64 = row.get(0)?;
                let start = i64_to_u64(row.get::<_, i64>(1)?, "start_height")?;
                let end = i64_to_u64(row.get::<_, i64>(2)?, "end_height")?;
                if !run_overlaps_ranges(start, end, &coverage.scanned_ranges) {
                    continue;
                }
                let st: Option<i64> = row.get(3)?;
                let ss: Option<i64> = row.get(4)?;
                let so: Option<i64> = row.get(5)?;
                let si: Option<i64> = row.get(6)?;
                match (st, ss, so, si) {
                    (None, None, None, None) => {
                        any_unrecorded = true;
                    }
                    (Some(vt), Some(vs), Some(vo), Some(vi)) => {
                        for (col_name, v) in [
                            ("scanned_transparent", vt),
                            ("scanned_sapling", vs),
                            ("scanned_orchard", vo),
                            ("scanned_ironwood", vi),
                        ] {
                            if v != 0 && v != 1 {
                                return Err(StoreError::CorruptScanRunMetadata {
                                    network: target_network,
                                    run_id,
                                    detail: format!(
                                        "invalid {col_name} flag {v} (expected 0, 1, or NULL)"
                                    ),
                                });
                            }
                        }
                        if vt == 1 {
                            t_ranges.push((start, end));
                        }
                        if vs == 1 {
                            s_ranges.push((start, end));
                        }
                        if vo == 1 {
                            o_ranges.push((start, end));
                        }
                        if vi == 1 {
                            i_ranges.push((start, end));
                        }
                    }
                    _ => {
                        return Err(StoreError::CorruptScanRunMetadata {
                            network: target_network,
                            run_id,
                            detail: "scanned_transparent, scanned_sapling, scanned_orchard, and scanned_ironwood must all be NULL or all be non-NULL".to_string(),
                        });
                    }
                }
            }
            let build_entry = |ranges: Vec<(u64, u64)>| -> StoredPoolCoverageEntry {
                if let Some(merged) = merge_scan_ranges(ranges) {
                    if merged.scanned_ranges == coverage.scanned_ranges {
                        StoredPoolCoverageEntry {
                            status: StoredPoolCoverageStatus::Scanned,
                            scanned_ranges: merged.scanned_ranges,
                        }
                    } else {
                        StoredPoolCoverageEntry {
                            status: StoredPoolCoverageStatus::Partial,
                            scanned_ranges: merged.scanned_ranges,
                        }
                    }
                } else if any_unrecorded {
                    StoredPoolCoverageEntry {
                        status: StoredPoolCoverageStatus::NotRecorded,
                        scanned_ranges: Vec::new(),
                    }
                } else {
                    StoredPoolCoverageEntry {
                        status: StoredPoolCoverageStatus::NotScanned,
                        scanned_ranges: Vec::new(),
                    }
                }
            };
            StoredPoolCoverage {
                transparent: build_entry(t_ranges),
                sapling: build_entry(s_ranges),
                orchard: build_entry(o_ranges),
                ironwood: build_entry(i_ranges),
            }
        };

        let scan_integrity = if integrity_cols_count == 0 {
            None
        } else if integrity_cols_count != 4 {
            return Err(StoreError::CorruptScanRunMetadata {
                network: target_network,
                run_id: 0,
                detail: "scan_runs has only a subset of scan integrity columns (partially migrated schema)".to_string(),
            });
        } else {
            let mut stmt = tx.prepare(
                "SELECT id, start_height, end_height,
                        quarantined_transparent_txs,
                        sapling_activation_override_used,
                        sapling_expected_activation_height,
                        sapling_reported_activation_height
                 FROM scan_runs
                 WHERE network = ?1",
            )?;
            let mut rows = stmt.query(params![target_network])?;
            let mut recorded_runs = 0usize;
            let mut unrecorded_runs = 0usize;
            let mut total_quarantined_txs = 0u64;
            let mut quarantine_affected_runs = 0usize;
            let mut quarantine_ranges: Vec<(u64, u64)> = Vec::new();
            let mut sapling_affected_runs = 0usize;
            let mut sapling_expected_height: Option<u64> = None;
            let mut sapling_reported_heights: BTreeSet<u64> = BTreeSet::new();
            while let Some(row) = rows.next()? {
                let run_id: i64 = row.get(0)?;
                let start = i64_to_u64(row.get::<_, i64>(1)?, "start_height")?;
                let end = i64_to_u64(row.get::<_, i64>(2)?, "end_height")?;
                if !run_overlaps_ranges(start, end, &coverage.scanned_ranges) {
                    continue;
                }
                let q_opt: Option<i64> = row.get(3)?;
                let used_opt: Option<i64> = row.get(4)?;
                let exp_opt: Option<i64> = row.get(5)?;
                let rep_opt: Option<i64> = row.get(6)?;
                match (q_opt, used_opt, exp_opt, rep_opt) {
                    (None, None, None, None) => {
                        unrecorded_runs = unrecorded_runs
                            .checked_add(1)
                            .ok_or_else(|| StoreError::IntegerOverflow("unrecorded_runs".into()))?;
                    }
                    (Some(q_i64), Some(used_flag), exp_col, rep_col) => {
                        let q = i64_to_u64(q_i64, "quarantined_transparent_txs")?;
                        if used_flag != 0 && used_flag != 1 {
                            return Err(StoreError::CorruptScanRunMetadata {
                                network: target_network,
                                run_id,
                                detail: format!(
                                    "invalid sapling_activation_override_used flag {used_flag} (expected 0, 1, or NULL)"
                                ),
                            });
                        }
                        if used_flag == 1 {
                            let (Some(e_i64), Some(r_i64)) = (exp_col, rep_col) else {
                                return Err(StoreError::CorruptScanRunMetadata {
                                    network: target_network,
                                    run_id,
                                    detail: "sapling_expected_activation_height and sapling_reported_activation_height must both be non-NULL when sapling_activation_override_used is 1".to_string(),
                                });
                            };
                            let exp_h = i64_to_u64(e_i64, "sapling_expected_activation_height")?;
                            let rep_h = i64_to_u64(r_i64, "sapling_reported_activation_height")?;
                            if exp_h == 0 {
                                return Err(StoreError::CorruptScanRunMetadata {
                                    network: target_network,
                                    run_id,
                                    detail: "sapling_expected_activation_height must be >= 1 when sapling_activation_override_used is 1".to_string(),
                                });
                            }
                            if exp_h == rep_h {
                                return Err(StoreError::CorruptScanRunMetadata {
                                    network: target_network,
                                    run_id,
                                    detail: "sapling_expected_activation_height and sapling_reported_activation_height must differ when sapling_activation_override_used is 1".to_string(),
                                });
                            }
                            if let Some(prev_exp) = sapling_expected_height {
                                if prev_exp != exp_h {
                                    return Err(StoreError::CorruptScanRunMetadata {
                                        network: target_network,
                                        run_id,
                                        detail: format!(
                                            "conflicting sapling_expected_activation_height values across scan runs ({prev_exp} vs {exp_h})"
                                        ),
                                    });
                                }
                            } else {
                                sapling_expected_height = Some(exp_h);
                            }
                            sapling_affected_runs =
                                sapling_affected_runs.checked_add(1).ok_or_else(|| {
                                    StoreError::IntegerOverflow("sapling_affected_runs".into())
                                })?;
                            sapling_reported_heights.insert(rep_h);
                        } else if exp_col.is_some() || rep_col.is_some() {
                            return Err(StoreError::CorruptScanRunMetadata {
                                network: target_network,
                                run_id,
                                detail: "sapling activation heights must be NULL when sapling_activation_override_used is 0".to_string(),
                            });
                        }
                        recorded_runs = recorded_runs
                            .checked_add(1)
                            .ok_or_else(|| StoreError::IntegerOverflow("recorded_runs".into()))?;
                        if q > 0 {
                            total_quarantined_txs =
                                total_quarantined_txs.checked_add(q).ok_or_else(|| {
                                    StoreError::IntegerOverflow(
                                        "quarantined_transparent_txs".into(),
                                    )
                                })?;
                            quarantine_affected_runs =
                                quarantine_affected_runs.checked_add(1).ok_or_else(|| {
                                    StoreError::IntegerOverflow("quarantine_affected_runs".into())
                                })?;
                            quarantine_ranges.push((start, end));
                        }
                    }
                    _ => {
                        return Err(StoreError::CorruptScanRunMetadata {
                            network: target_network,
                            run_id,
                            detail: "quarantined_transparent_txs and sapling_activation_override_used must both be NULL or both be non-NULL (with NULL heights when unused or both heights non-NULL when used)".to_string(),
                        });
                    }
                }
            }
            if recorded_runs == 0 {
                None
            } else {
                let merged_quarantine_ranges = merge_scan_ranges(quarantine_ranges)
                    .map(|c| c.scanned_ranges)
                    .unwrap_or_default();
                Some(StoredScanIntegritySummary {
                    quarantine: StoredTransparentQuarantineSummary {
                        transparent_stream_incomplete: total_quarantined_txs > 0,
                        quarantined_txs: total_quarantined_txs,
                        affected_scan_runs: quarantine_affected_runs,
                        affected_height_ranges: merged_quarantine_ranges,
                    },
                    sapling_activation_override: StoredSaplingActivationOverrideSummary {
                        used: sapling_affected_runs > 0,
                        affected_scan_runs: sapling_affected_runs,
                        expected_height: sapling_expected_height,
                        reported_heights: sapling_reported_heights.into_iter().collect(),
                    },
                    unrecorded_scan_runs: unrecorded_runs,
                })
            }
        };

        Ok(Some(ReportSnapshot {
            coverage_tip_run,
            effective_transparent_gap_limit,
            total_scan_runs,
            donations,
            coverage,
            network_state,
            end_block_hash,
            missing_prev_hash_override,
            pool_coverage,
            scan_integrity,
        }))
    }

    /// Returns the most recent scan run recorded for a specific `network`, if any.
    #[cfg(test)]
    pub fn latest_scan_run_for_network(
        &self,
        network: &str,
    ) -> Result<Option<StoredScanRun>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT
                id,
                network,
                start_height,
                end_height,
                end_block_hash,
                transparent_gap_limit,
                scanned_at_unix
             FROM scan_runs
             WHERE network = ?1
             ORDER BY id DESC
             LIMIT 1",
        )?;

        let mut rows = stmt.query(params![network])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        Ok(Some(StoredScanRun {
            id: row.get(0)?,
            network: row.get(1)?,
            start_height: i64_to_u64(row.get::<_, i64>(2)?, "start_height")?,
            end_height: i64_to_u64(row.get::<_, i64>(3)?, "end_height")?,
            end_block_hash: row.get(4)?,
            transparent_gap_limit: i64_to_u32(row.get::<_, i64>(5)?, "transparent_gap_limit")?,
            scanned_at_unix: i64_to_u64(row.get::<_, i64>(6)?, "scanned_at_unix")?,
        }))
    }

    /// Returns the highest-watermark scan run (ordered by `end_height DESC, id DESC`) for `network`.
    pub fn highest_scan_run_for_network(
        &self,
        network: &str,
    ) -> Result<Option<StoredScanRun>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT
                id,
                network,
                start_height,
                end_height,
                end_block_hash,
                transparent_gap_limit,
                scanned_at_unix
             FROM scan_runs
             WHERE network = ?1
             ORDER BY end_height DESC, id DESC
             LIMIT 1",
        )?;

        let mut rows = stmt.query(params![network])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        Ok(Some(StoredScanRun {
            id: row.get(0)?,
            network: row.get(1)?,
            start_height: i64_to_u64(row.get::<_, i64>(2)?, "start_height")?,
            end_height: i64_to_u64(row.get::<_, i64>(3)?, "end_height")?,
            end_block_hash: row.get(4)?,
            transparent_gap_limit: i64_to_u32(row.get::<_, i64>(5)?, "transparent_gap_limit")?,
            scanned_at_unix: i64_to_u64(row.get::<_, i64>(6)?, "scanned_at_unix")?,
        }))
    }

    #[cfg(test)]
    pub fn scan_run_counters(&self, run_id: i64) -> Result<(usize, usize, usize), StoreError> {
        let (detected, newly, already): (i64, i64, i64) = self.conn.query_row(
            "SELECT detected_count, newly_inserted, already_recorded
             FROM scan_runs
             WHERE id = ?1",
            params![run_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        Ok((
            i64_to_usize(detected, "detected_count")?,
            i64_to_usize(newly, "newly_inserted")?,
            i64_to_usize(already, "already_recorded")?,
        ))
    }

    /// Returns all persisted donations for `network` in deterministic canonical order.
    #[cfg(test)]
    pub fn list_donations(&self, network: &str) -> Result<Vec<StoredDonation>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT
                network,
                txid,
                pool,
                output_index,
                amount_zat,
                block_height,
                detected,
                sender_identified,
                classification,
                limitations,
                memo_status,
                memo_text,
                memo_ciphertext,
                memo_nonce
             FROM donations
             WHERE network = ?1
             ORDER BY block_height ASC, txid ASC, pool ASC, output_index ASC",
        )?;

        let mut rows = stmt.query(params![network])?;
        let mut donations = Vec::new();
        while let Some(row) = rows.next()? {
            let d_network: String = row.get(0)?;
            let d_txid: String = row.get(1)?;
            let pool_str: String = row.get(2)?;
            let pool = pool_from_str(&pool_str)?;
            let output_index = i64_to_u32(row.get::<_, i64>(3)?, "output_index")?;
            let classification_str: String = row.get(8)?;
            let classification = PaymentClassification::from_str_label(&classification_str)
                .ok_or_else(|| StoreError::InvalidStoredClassification(classification_str))?;
            let memo_status_str: String = row.get(10)?;
            let memo_status = MemoStatus::from_str_label(&memo_status_str)
                .ok_or_else(|| StoreError::InvalidStoredMemoStatus(memo_status_str))?;
            let memo_text = decode_stored_memo(
                &d_network,
                &d_txid,
                &pool_str,
                output_index,
                memo_status,
                row.get(11)?,
                row.get(12)?,
                row.get(13)?,
                self.memo_key.as_ref(),
                true,
            )?;
            donations.push(StoredDonation {
                network: d_network,
                txid: d_txid,
                pool,
                output_index,
                amount_zat: i64_to_u64(row.get::<_, i64>(4)?, "amount_zat")?,
                block_height: i64_to_u64(row.get::<_, i64>(5)?, "block_height")?,
                detected: row.get::<_, i64>(6)? != 0,
                sender_identified: row.get::<_, i64>(7)? != 0,
                classification,
                limitations: row.get(9)?,
                memo_status,
                memo_text,
            });
        }

        Ok(donations)
    }

    /// Migrates an existing database to the current schema and encrypts all plaintext
    /// `donations.memo_text` rows in place inside a single `BEGIN IMMEDIATE` transaction,
    /// NULLing plaintext columns and running `PRAGMA wal_checkpoint(TRUNCATE)` afterward.
    /// Reports counts only, never memo content.
    pub fn encrypt_memos_file(
        path: &Path,
        memo_key: &MemoKey,
    ) -> Result<EncryptMemosResult, StoreError> {
        Self::encrypt_memos_file_with_rng(path, memo_key, fill_os_random_bytes)
    }

    fn encrypt_memos_file_with_rng<FR>(
        path: &Path,
        memo_key: &MemoKey,
        mut fill_random: FR,
    ) -> Result<EncryptMemosResult, StoreError>
    where
        FR: FnMut(&mut [u8]) -> Result<(), MemoCryptoError>,
    {
        reject_db_and_sidecar_symlinks(path)?;

        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::SymlinkNotAllowed(path.display().to_string()));
                }
                if !meta.is_file() {
                    return Err(StoreError::NotRegularFile(path.display().to_string()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::DatabaseNotFound(path.display().to_string()));
            }
            Err(err) => {
                return Err(StoreError::SidecarInspectionFailed {
                    path: path.display().to_string(),
                    detail: err.to_string(),
                });
            }
        }

        // Read-only preflight before any chmod, RW open, or WAL switch so foreign or future
        // databases are never modified before rejection.
        {
            let ro_conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            ro_conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
            let user_version: i32 = ro_conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if !(0..=CURRENT_SCHEMA_VERSION).contains(&user_version) {
                return Err(StoreError::UnsupportedSchemaVersion {
                    found: user_version,
                    max_supported: CURRENT_SCHEMA_VERSION,
                });
            }
            let tables = list_user_tables(&ro_conn)?;
            if user_version == 0 && tables.is_empty() {
                return Err(StoreError::InvalidSchema(
                    "database contains no ZecAudit tables".to_string(),
                ));
            }
            validate_pre_migration_schema(&ro_conn, &tables, user_version)?;
            check_foreign_key_integrity(&ro_conn)?;
        }

        tighten_db_file_permissions(path)?;
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA secure_delete = ON;
            PRAGMA journal_mode = WAL;
            ",
        )?;

        let mut encrypted_memos = 0usize;
        let mut already_encrypted_memos = 0usize;
        let mut skipped_without_memo = 0usize;

        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let user_version: i32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if !(0..=CURRENT_SCHEMA_VERSION).contains(&user_version) {
                return Err(StoreError::UnsupportedSchemaVersion {
                    found: user_version,
                    max_supported: CURRENT_SCHEMA_VERSION,
                });
            }
            let tables = list_user_tables(&tx)?;
            if user_version == 0 && tables.is_empty() {
                return Err(StoreError::InvalidSchema(
                    "database contains no ZecAudit tables".to_string(),
                ));
            }
            validate_pre_migration_schema(&tx, &tables, user_version)?;
            run_numbered_migrations(&tx, &tables, user_version)?;
            validate_post_migration_schema(&tx)?;

            struct PendingMemoRow {
                id: i64,
                network: String,
                txid: String,
                pool_str: String,
                output_index: u32,
                memo_status: MemoStatus,
                memo_text: Option<String>,
                memo_ct: Option<Vec<u8>>,
                memo_nonce: Option<Vec<u8>>,
            }
            let pending_rows: Vec<PendingMemoRow> = {
                let mut stmt = tx.prepare(
                    "SELECT id, network, txid, pool, output_index, memo_status,
                            memo_text, memo_ciphertext, memo_nonce
                     FROM donations
                     ORDER BY id ASC",
                )?;
                let mut rows = stmt.query([])?;
                let mut list = Vec::new();
                while let Some(row) = rows.next()? {
                    let id: i64 = row.get(0)?;
                    let network: String = row.get(1)?;
                    let txid: String = row.get(2)?;
                    let pool_str: String = row.get(3)?;
                    let _ = pool_from_str(&pool_str)?;
                    let output_index = i64_to_u32(row.get::<_, i64>(4)?, "output_index")?;
                    let status_str: String = row.get(5)?;
                    let memo_status = MemoStatus::from_str_label(&status_str)
                        .ok_or_else(|| StoreError::InvalidStoredMemoStatus(status_str))?;
                    list.push(PendingMemoRow {
                        id,
                        network,
                        txid,
                        pool_str,
                        output_index,
                        memo_status,
                        memo_text: row.get(6)?,
                        memo_ct: row.get(7)?,
                        memo_nonce: row.get(8)?,
                    });
                }
                list
            };

            let mut update_stmt = tx.prepare(
                "UPDATE donations
                 SET memo_text = NULL, memo_ciphertext = ?1, memo_nonce = ?2
                 WHERE id = ?3",
            )?;

            for PendingMemoRow {
                id,
                network,
                txid,
                pool_str,
                output_index,
                memo_status,
                memo_text,
                memo_ct,
                memo_nonce,
            } in pending_rows
            {
                if memo_text.is_some() && (memo_ct.is_some() || memo_nonce.is_some()) {
                    return Err(StoreError::CorruptMemoStorage {
                        network,
                        txid,
                        pool: pool_str,
                        output_index,
                        detail: "row has both memo_text and encrypted memo columns set".to_string(),
                    });
                }
                if memo_ct.is_some() != memo_nonce.is_some() {
                    return Err(StoreError::CorruptMemoStorage {
                        network,
                        txid,
                        pool: pool_str,
                        output_index,
                        detail: "row has memo_ciphertext without memo_nonce or memo_nonce without memo_ciphertext"
                            .to_string(),
                    });
                }
                match (memo_status, memo_text, memo_ct, memo_nonce) {
                    (MemoStatus::Text, Some(plaintext), None, None) => {
                        if plaintext.is_empty() {
                            return Err(StoreError::CorruptMemoStorage {
                                network,
                                txid,
                                pool: pool_str,
                                output_index,
                                detail: "row with memo_status 'text' has empty memo_text"
                                    .to_string(),
                            });
                        }
                        let (ct, nonce) = encrypt_memo_with_rng(
                            memo_key,
                            &network,
                            &txid,
                            &pool_str,
                            output_index,
                            &plaintext,
                            &mut fill_random,
                        )
                        .map_err(|err| match err {
                            MemoCryptoError::RandomSourceFailed => StoreError::RandomSourceFailed,
                            other => StoreError::MemoEncryptionFailed {
                                network: network.clone(),
                                txid: txid.clone(),
                                pool: pool_str.clone(),
                                output_index,
                                detail: other.to_string(),
                            },
                        })?;
                        let updated = update_stmt.execute(params![ct, nonce.as_slice(), id])?;
                        if updated != 1 {
                            return Err(StoreError::CorruptMemoStorage {
                                network,
                                txid,
                                pool: pool_str,
                                output_index,
                                detail: "failed to update row during memo encryption migration"
                                    .to_string(),
                            });
                        }
                        encrypted_memos = encrypted_memos
                            .checked_add(1)
                            .ok_or_else(|| StoreError::IntegerOverflow("encrypted_memos".into()))?;
                    }
                    (MemoStatus::Text, None, Some(ct), Some(nonce)) => {
                        if nonce.len() != MEMO_NONCE_LEN {
                            return Err(StoreError::CorruptMemoStorage {
                                network,
                                txid,
                                pool: pool_str,
                                output_index,
                                detail: format!(
                                    "row has invalid memo_nonce length {} (expected {MEMO_NONCE_LEN} bytes)",
                                    nonce.len()
                                ),
                            });
                        }
                        if ct.len() < MEMO_TAG_LEN {
                            return Err(StoreError::CorruptMemoStorage {
                                network,
                                txid,
                                pool: pool_str,
                                output_index,
                                detail: format!(
                                    "row has truncated memo_ciphertext length {} (minimum {MEMO_TAG_LEN} bytes)",
                                    ct.len()
                                ),
                            });
                        }
                        // Authenticate existing encrypted rows against the provided key so
                        // a database can never end up encrypted under mixed keys.
                        let _ = decrypt_memo(
                            memo_key,
                            &network,
                            &txid,
                            &pool_str,
                            output_index,
                            &nonce,
                            &ct,
                        )
                        .map_err(|err| {
                            StoreError::MemoDecryptionFailed {
                                network: network.clone(),
                                txid: txid.clone(),
                                pool: pool_str.clone(),
                                output_index,
                                detail: err.to_string(),
                            }
                        })?;
                        already_encrypted_memos =
                            already_encrypted_memos.checked_add(1).ok_or_else(|| {
                                StoreError::IntegerOverflow("already_encrypted_memos".into())
                            })?;
                    }
                    (MemoStatus::Text, None, None, None) => {
                        return Err(StoreError::CorruptMemoStorage {
                            network,
                            txid,
                            pool: pool_str,
                            output_index,
                            detail: "row with memo_status 'text' has no stored memo payload"
                                .to_string(),
                        });
                    }
                    (_, None, None, None) => {
                        skipped_without_memo =
                            skipped_without_memo.checked_add(1).ok_or_else(|| {
                                StoreError::IntegerOverflow("skipped_without_memo".into())
                            })?;
                    }
                    (_, _, _, _) => {
                        return Err(StoreError::CorruptMemoStorage {
                            network,
                            txid,
                            pool: pool_str,
                            output_index,
                            detail: "row with non-text memo_status has unexpected memo payload"
                                .to_string(),
                        });
                    }
                }
            }
            drop(update_stmt);
            validate_donations_memo_invariants(&tx)?;
            tx.commit()?;
        }

        let mut warnings = Vec::new();
        let _ = conn.busy_timeout(Duration::from_millis(0));
        let ckpt_res = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        });
        let _ = conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS));
        let wal_checkpoint_truncated = match ckpt_res {
            Ok((0, _, _)) => true,
            Ok((busy, log_frames, checkpointed_frames)) => {
                warnings.push(format!(
                    "warning: WAL checkpoint(TRUNCATE) after memo encryption could not complete because another reader is active (busy={busy}, checkpointed={checkpointed_frames}/{log_frames}); old plaintext frames may remain in the -wal file until active readers close and a subsequent checkpoint runs"
                ));
                false
            }
            Err(err) => {
                warnings.push(format!(
                    "warning: WAL checkpoint(TRUNCATE) after memo encryption failed ({err}); old plaintext frames may remain in the -wal file until a subsequent checkpoint succeeds"
                ));
                false
            }
        };

        tighten_db_file_permissions(path)?;

        Ok(EncryptMemosResult {
            db_path: path.display().to_string(),
            schema_version: CURRENT_SCHEMA_VERSION,
            encrypted_memos,
            already_encrypted_memos,
            skipped_without_memo,
            wal_checkpoint_truncated,
            warnings,
        })
    }

    #[cfg(test)]
    pub fn donation_count(&self) -> Result<usize, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM donations", [], |row| row.get(0))?;
        i64_to_usize(count, "donation_count")
    }

    #[cfg(test)]
    pub fn scan_run_count(&self) -> Result<usize, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM scan_runs", [], |row| row.get(0))?;
        i64_to_usize(count, "scan_run_count")
    }
}

fn resolve_unique_block_hash_in_tx(
    conn: &Connection,
    network: &str,
    height: u64,
    check_checkpoints_table: bool,
) -> Result<Option<String>, StoreError> {
    let height_i64 = u64_to_i64(height, "height")?;
    let mut hashes = BTreeSet::new();

    if check_checkpoints_table {
        let mut cp_stmt = conn.prepare(
            "SELECT block_hash FROM block_checkpoints
             WHERE network = ?1 AND height = ?2 AND block_hash != ''",
        )?;
        let mut cp_rows = cp_stmt.query(params![network, height_i64])?;
        while let Some(row) = cp_rows.next()? {
            let hash: String = row.get(0)?;
            hashes.insert(hash);
        }
    }

    let mut run_stmt = conn.prepare(
        "SELECT DISTINCT end_block_hash FROM scan_runs
         WHERE network = ?1 AND end_height = ?2 AND end_block_hash != ''",
    )?;
    let mut run_rows = run_stmt.query(params![network, height_i64])?;
    while let Some(row) = run_rows.next()? {
        let hash: String = row.get(0)?;
        hashes.insert(hash);
    }

    if hashes.len() > 1 {
        return Err(StoreError::BlockHashConflict {
            network: network.to_string(),
            height,
            hashes: hashes.into_iter().collect(),
        });
    }

    Ok(hashes.into_iter().next())
}

fn pool_as_str(pool: DetectedPool) -> &'static str {
    match pool {
        DetectedPool::Transparent => "transparent",
        DetectedPool::Sapling => "sapling",
        DetectedPool::Orchard => "orchard",
        DetectedPool::Ironwood => "ironwood",
    }
}

fn pool_from_str(pool: &str) -> Result<DetectedPool, StoreError> {
    match pool {
        "transparent" => Ok(DetectedPool::Transparent),
        "sapling" => Ok(DetectedPool::Sapling),
        "orchard" => Ok(DetectedPool::Orchard),
        "ironwood" => Ok(DetectedPool::Ironwood),
        other => Err(StoreError::InvalidStoredPool(other.to_string())),
    }
}

type PreparedMemoColumns<'a> = (
    Option<&'a str>,
    Option<Vec<u8>>,
    Option<[u8; MEMO_NONCE_LEN]>,
);

fn prepare_memo_storage<'a>(
    memo_key: Option<&MemoKey>,
    network: &str,
    txid: &str,
    pool_str: &str,
    output_index: u32,
    memo_status: MemoStatus,
    memo_text: Option<&'a str>,
) -> Result<PreparedMemoColumns<'a>, StoreError> {
    if memo_status != MemoStatus::Text {
        return Ok((None, None, None));
    }
    let Some(text) = memo_text else {
        return Err(StoreError::PaymentValidationFailed(format!(
            "payment with memo_status 'text' must carry non-empty memo_text for txid '{txid}'"
        )));
    };
    if let Some(key) = memo_key {
        let (ct, nonce) = encrypt_memo(key, network, txid, pool_str, output_index, text).map_err(
            |err| match err {
                MemoCryptoError::RandomSourceFailed => StoreError::RandomSourceFailed,
                other => StoreError::MemoEncryptionFailed {
                    network: network.to_string(),
                    txid: txid.to_string(),
                    pool: pool_str.to_string(),
                    output_index,
                    detail: other.to_string(),
                },
            },
        )?;
        Ok((None, Some(ct), Some(nonce)))
    } else {
        Ok((Some(text), None, None))
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_stored_memo(
    network: &str,
    txid: &str,
    pool_str: &str,
    output_index: u32,
    memo_status: MemoStatus,
    memo_text: Option<String>,
    memo_ct: Option<Vec<u8>>,
    memo_nonce: Option<Vec<u8>>,
    memo_key: Option<&MemoKey>,
    require_plaintext: bool,
) -> Result<Option<String>, StoreError> {
    if memo_text.is_some() && (memo_ct.is_some() || memo_nonce.is_some()) {
        return Err(StoreError::CorruptMemoStorage {
            network: network.to_string(),
            txid: txid.to_string(),
            pool: pool_str.to_string(),
            output_index,
            detail: "row has both memo_text and encrypted memo columns set".to_string(),
        });
    }
    if memo_ct.is_some() != memo_nonce.is_some() {
        return Err(StoreError::CorruptMemoStorage {
            network: network.to_string(),
            txid: txid.to_string(),
            pool: pool_str.to_string(),
            output_index,
            detail:
                "row has memo_ciphertext without memo_nonce or memo_nonce without memo_ciphertext"
                    .to_string(),
        });
    }
    if memo_status == MemoStatus::Text {
        match (memo_text, memo_ct, memo_nonce) {
            (Some(text), None, None) => {
                if text.is_empty() {
                    return Err(StoreError::CorruptMemoStorage {
                        network: network.to_string(),
                        txid: txid.to_string(),
                        pool: pool_str.to_string(),
                        output_index,
                        detail: "row with memo_status 'text' has empty memo_text".to_string(),
                    });
                }
                if require_plaintext {
                    Ok(Some(text))
                } else {
                    Ok(None)
                }
            }
            (None, Some(ct), Some(nonce)) => {
                if nonce.len() != MEMO_NONCE_LEN {
                    return Err(StoreError::CorruptMemoStorage {
                        network: network.to_string(),
                        txid: txid.to_string(),
                        pool: pool_str.to_string(),
                        output_index,
                        detail: format!(
                            "row has invalid memo_nonce length {} (expected {MEMO_NONCE_LEN} bytes)",
                            nonce.len()
                        ),
                    });
                }
                if ct.len() < MEMO_TAG_LEN {
                    return Err(StoreError::CorruptMemoStorage {
                        network: network.to_string(),
                        txid: txid.to_string(),
                        pool: pool_str.to_string(),
                        output_index,
                        detail: format!(
                            "row has truncated memo_ciphertext length {} (minimum {MEMO_TAG_LEN} bytes)",
                            ct.len()
                        ),
                    });
                }
                if require_plaintext {
                    let key = memo_key.ok_or_else(|| StoreError::MemoKeyRequired {
                        network: network.to_string(),
                        txid: txid.to_string(),
                        pool: pool_str.to_string(),
                        output_index,
                    })?;
                    let plaintext =
                        decrypt_memo(key, network, txid, pool_str, output_index, &nonce, &ct)
                            .map_err(|err| StoreError::MemoDecryptionFailed {
                                network: network.to_string(),
                                txid: txid.to_string(),
                                pool: pool_str.to_string(),
                                output_index,
                                detail: err.to_string(),
                            })?;
                    Ok(Some(plaintext))
                } else {
                    if let Some(key) = memo_key {
                        let _ =
                            decrypt_memo(key, network, txid, pool_str, output_index, &nonce, &ct)
                                .map_err(|err| StoreError::MemoDecryptionFailed {
                                network: network.to_string(),
                                txid: txid.to_string(),
                                pool: pool_str.to_string(),
                                output_index,
                                detail: err.to_string(),
                            })?;
                    }
                    Ok(None)
                }
            }
            (None, None, None) => Err(StoreError::CorruptMemoStorage {
                network: network.to_string(),
                txid: txid.to_string(),
                pool: pool_str.to_string(),
                output_index,
                detail: "row with memo_status 'text' has no stored memo payload".to_string(),
            }),
            _ => unreachable!("checked XOR invariants above"),
        }
    } else if memo_text.is_some() || memo_ct.is_some() || memo_nonce.is_some() {
        Err(StoreError::CorruptMemoStorage {
            network: network.to_string(),
            txid: txid.to_string(),
            pool: pool_str.to_string(),
            output_index,
            detail: "row with non-text memo_status has unexpected memo payload".to_string(),
        })
    } else {
        Ok(None)
    }
}

fn validate_donations_memo_invariants(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(
        "SELECT network, txid, pool, output_index,
                memo_text IS NOT NULL,
                memo_ciphertext IS NOT NULL,
                memo_nonce IS NOT NULL,
                length(memo_nonce),
                length(memo_ciphertext)
         FROM donations
         WHERE (memo_text IS NOT NULL AND (memo_ciphertext IS NOT NULL OR memo_nonce IS NOT NULL))
            OR ((memo_ciphertext IS NULL) != (memo_nonce IS NULL))
            OR (memo_nonce IS NOT NULL AND length(memo_nonce) != ?1)
            OR (memo_ciphertext IS NOT NULL AND length(memo_ciphertext) < ?2)
         LIMIT 1",
    )?;
    let mut rows = stmt.query(params![MEMO_NONCE_LEN as i64, MEMO_TAG_LEN as i64])?;
    if let Some(row) = rows.next()? {
        let network: String = row.get(0)?;
        let txid: String = row.get(1)?;
        let pool: String = row.get(2)?;
        let output_index = i64_to_u32(row.get::<_, i64>(3)?, "output_index")?;
        let has_text: bool = row.get(4)?;
        let has_ct: bool = row.get(5)?;
        let has_nonce: bool = row.get(6)?;
        let nonce_len: Option<i64> = row.get(7)?;
        let ct_len: Option<i64> = row.get(8)?;
        let detail = if has_text && (has_ct || has_nonce) {
            "row has both memo_text and encrypted memo columns set".to_string()
        } else if has_ct != has_nonce {
            "row has memo_ciphertext without memo_nonce or memo_nonce without memo_ciphertext"
                .to_string()
        } else if let Some(nl) = nonce_len
            && nl != MEMO_NONCE_LEN as i64
        {
            format!("row has invalid memo_nonce length {nl} (expected {MEMO_NONCE_LEN} bytes)")
        } else if let Some(cl) = ct_len
            && cl < MEMO_TAG_LEN as i64
        {
            format!("row has truncated memo_ciphertext length {cl} (minimum {MEMO_TAG_LEN} bytes)")
        } else {
            "row violates memo storage invariant".to_string()
        };
        return Err(StoreError::CorruptMemoStorage {
            network,
            txid,
            pool,
            output_index,
            detail,
        });
    }
    Ok(())
}

const KNOWN_TABLES: &[&str] = &[
    "scan_runs",
    "donations",
    "network_state",
    "block_checkpoints",
];

const SCAN_RUNS_V1_COLS: &[&str] = &[
    "id",
    "network",
    "endpoint",
    "start_height",
    "end_height",
    "transparent_gap_limit",
    "detected_count",
    "newly_inserted",
    "already_recorded",
    "scanned_at_unix",
];

const DONATIONS_V1_COLS: &[&str] = &[
    "id",
    "network",
    "txid",
    "pool",
    "output_index",
    "amount_zat",
    "block_height",
    "detected",
    "sender_identified",
    "classification",
    "limitations",
    "first_seen_run_id",
];

const NETWORK_STATE_COLS: &[&str] = &[
    "network",
    "pending_rollback_height",
    "max_used_transparent_index",
];
const BLOCK_CHECKPOINTS_COLS: &[&str] = &["network", "height", "block_hash"];

const CREATE_NETWORK_STATE_SQL: &str = "
    CREATE TABLE IF NOT EXISTS network_state (
        network TEXT PRIMARY KEY,
        pending_rollback_height INTEGER,
        max_used_transparent_index INTEGER
    );
";

const CREATE_BLOCK_CHECKPOINTS_SQL: &str = "
    CREATE TABLE IF NOT EXISTS block_checkpoints (
        network TEXT NOT NULL,
        height INTEGER NOT NULL,
        block_hash TEXT NOT NULL,
        PRIMARY KEY (network, height)
    );
";

fn set_user_version(conn: &Connection, version: i32) -> Result<(), StoreError> {
    conn.execute_batch(&format!("PRAGMA user_version = {version};"))?;
    Ok(())
}

fn quote_sqlite_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn create_current_schema(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS scan_runs (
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
            scanned_at_unix INTEGER NOT NULL,
            allow_missing_prev_hash INTEGER,
            missing_prev_hash_blocks INTEGER,
            scanned_transparent INTEGER,
            scanned_sapling INTEGER,
            scanned_orchard INTEGER,
            scanned_ironwood INTEGER,
            quarantined_transparent_txs INTEGER,
            sapling_activation_override_used INTEGER,
            sapling_expected_activation_height INTEGER,
            sapling_reported_activation_height INTEGER
        );

        CREATE TABLE IF NOT EXISTS donations (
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
            memo_ciphertext BLOB,
            memo_nonce BLOB,
            first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
            UNIQUE(network, txid, pool, output_index)
        );
        ",
    )?;
    conn.execute_batch(CREATE_NETWORK_STATE_SQL)?;
    conn.execute_batch(CREATE_BLOCK_CHECKPOINTS_SQL)?;
    Ok(())
}

fn list_user_tables(conn: &Connection) -> Result<BTreeSet<String>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut tables = BTreeSet::new();
    while let Some(row) = rows.next()? {
        tables.insert(row.get::<_, String>(0)?);
    }
    Ok(tables)
}

const SCAN_RUNS_SPECS: &[(&str, &str, bool)] = &[
    ("id", "INTEGER", false),
    ("network", "TEXT", true),
    ("endpoint", "TEXT", true),
    ("start_height", "INTEGER", true),
    ("end_height", "INTEGER", true),
    ("end_block_hash", "TEXT", true),
    ("transparent_gap_limit", "INTEGER", true),
    ("detected_count", "INTEGER", true),
    ("newly_inserted", "INTEGER", true),
    ("already_recorded", "INTEGER", true),
    ("scanned_at_unix", "INTEGER", true),
    ("allow_missing_prev_hash", "INTEGER", false),
    ("missing_prev_hash_blocks", "INTEGER", false),
    ("scanned_transparent", "INTEGER", false),
    ("scanned_sapling", "INTEGER", false),
    ("scanned_orchard", "INTEGER", false),
    ("scanned_ironwood", "INTEGER", false),
    ("quarantined_transparent_txs", "INTEGER", false),
    ("sapling_activation_override_used", "INTEGER", false),
    ("sapling_expected_activation_height", "INTEGER", false),
    ("sapling_reported_activation_height", "INTEGER", false),
];

const DONATIONS_SPECS: &[(&str, &str, bool)] = &[
    ("id", "INTEGER", false),
    ("network", "TEXT", true),
    ("txid", "TEXT", true),
    ("pool", "TEXT", true),
    ("output_index", "INTEGER", true),
    ("amount_zat", "INTEGER", true),
    ("block_height", "INTEGER", true),
    ("detected", "INTEGER", true),
    ("sender_identified", "INTEGER", true),
    ("classification", "TEXT", true),
    ("limitations", "TEXT", true),
    ("memo_status", "TEXT", true),
    ("memo_text", "TEXT", false),
    ("memo_ciphertext", "BLOB", false),
    ("memo_nonce", "BLOB", false),
    ("first_seen_run_id", "INTEGER", true),
];

const NETWORK_STATE_SPECS: &[(&str, &str, bool)] = &[
    ("network", "TEXT", false),
    ("pending_rollback_height", "INTEGER", false),
    ("max_used_transparent_index", "INTEGER", false),
];

const BLOCK_CHECKPOINTS_SPECS: &[(&str, &str, bool)] = &[
    ("network", "TEXT", true),
    ("height", "INTEGER", true),
    ("block_hash", "TEXT", true),
];

struct ColumnSpec {
    col_type: String,
    notnull: bool,
}

struct TableInfo {
    columns: BTreeMap<String, ColumnSpec>,
    pk_columns: BTreeSet<String>,
}

fn table_info(conn: &Connection, table: &str) -> Result<TableInfo, StoreError> {
    let pragma = format!("PRAGMA table_info({})", quote_sqlite_ident(table));
    let mut stmt = conn.prepare(&pragma)?;
    let mut rows = stmt.query([])?;
    let mut columns = BTreeMap::new();
    let mut pk_columns = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        let col_type: String = row.get(2)?;
        let notnull: i64 = row.get(3)?;
        let pk: i64 = row.get(5)?;
        if pk > 0 {
            pk_columns.insert(name.clone());
        }
        columns.insert(
            name,
            ColumnSpec {
                col_type,
                notnull: notnull != 0,
            },
        );
    }
    Ok(TableInfo {
        columns,
        pk_columns,
    })
}

fn reject_views_and_triggers(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(
        "SELECT type, name FROM sqlite_master WHERE type IN ('view', 'trigger') ORDER BY type ASC, name ASC",
    )?;
    let mut rows = stmt.query([])?;
    if let Some(row) = rows.next()? {
        let obj_type: String = row.get(0)?;
        let obj_name: String = row.get(1)?;
        return Err(StoreError::InvalidSchema(format!(
            "unexpected SQLite {obj_type} '{obj_name}' found in database"
        )));
    }
    Ok(())
}

fn ensure_column_specs(
    table: &str,
    actual: &BTreeMap<String, ColumnSpec>,
    specs: &[(&str, &str, bool)],
) -> Result<(), StoreError> {
    for (col_name, spec) in actual {
        let Some(&(_, expected_type, require_notnull)) = specs
            .iter()
            .find(|&&(name, _, _)| name == col_name.as_str())
        else {
            return Err(StoreError::InvalidSchema(format!(
                "table '{table}' contains unexpected column '{col_name}'"
            )));
        };
        if !spec.col_type.trim().eq_ignore_ascii_case(expected_type) {
            return Err(StoreError::InvalidSchema(format!(
                "table '{table}' column '{col_name}' has invalid type '{}' (expected '{expected_type}')",
                spec.col_type
            )));
        }
        if require_notnull && !spec.notnull {
            return Err(StoreError::InvalidSchema(format!(
                "table '{table}' column '{col_name}' must be NOT NULL"
            )));
        }
    }
    Ok(())
}

fn ensure_required_columns(
    table: &str,
    actual: &BTreeMap<String, ColumnSpec>,
    required: &[&str],
) -> Result<(), StoreError> {
    for col in required {
        if !actual.contains_key(*col) {
            return Err(StoreError::InvalidSchema(format!(
                "table '{table}' is missing required column '{col}'"
            )));
        }
    }
    Ok(())
}

fn ensure_primary_key(
    table: &str,
    actual_pk: &BTreeSet<String>,
    expected: &[&str],
) -> Result<(), StoreError> {
    let expected_set: BTreeSet<String> = expected.iter().map(|s| s.to_string()).collect();
    if actual_pk != &expected_set {
        return Err(StoreError::InvalidSchema(format!(
            "table '{table}' has invalid primary key (expected ({}))",
            expected.join(", ")
        )));
    }
    Ok(())
}

fn donations_has_required_unique_constraint(conn: &Connection) -> Result<bool, StoreError> {
    let required: BTreeSet<String> = ["network", "txid", "pool", "output_index"]
        .into_iter()
        .map(str::to_string)
        .collect();

    let mut list_stmt = conn.prepare("PRAGMA index_list(donations)")?;
    let mut rows = list_stmt.query([])?;
    let mut candidate_indexes = Vec::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        let unique: i64 = row.get(2)?;
        let partial: i64 = row.get(4)?;
        if unique == 1 && partial == 0 {
            candidate_indexes.push(name);
        }
    }
    drop(rows);
    drop(list_stmt);

    for index_name in candidate_indexes {
        let pragma = format!("PRAGMA index_xinfo({})", quote_sqlite_ident(&index_name));
        let mut info_stmt = conn.prepare(&pragma)?;
        let mut info_rows = info_stmt.query([])?;
        let mut cols = BTreeSet::new();
        let mut valid = true;
        while let Some(row) = info_rows.next()? {
            let key: i64 = row.get(5)?;
            if key == 0 {
                continue;
            }
            let cid: i64 = row.get(1)?;
            let col_name: Option<String> = row.get(2)?;
            let coll: String = row.get(4)?;
            if cid < 0 || !coll.eq_ignore_ascii_case("BINARY") {
                valid = false;
                break;
            }
            match col_name {
                Some(name) => {
                    cols.insert(name);
                }
                None => {
                    valid = false;
                    break;
                }
            }
        }
        if valid && cols == required {
            return Ok(true);
        }
    }

    Ok(false)
}

fn donations_has_required_fk(conn: &Connection) -> Result<bool, StoreError> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_list(donations)")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let target_table: String = row.get(2)?;
        let from_col: String = row.get(3)?;
        let to_col: Option<String> = row.get(4)?;
        if target_table == "scan_runs"
            && from_col == "first_seen_run_id"
            && to_col.as_deref() == Some("id")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_foreign_key_integrity(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
    let mut rows = stmt.query([])?;
    if let Some(row) = rows.next()? {
        let table: String = row.get(0)?;
        let parent: String = row.get(2)?;
        return Err(StoreError::InvalidSchema(format!(
            "foreign key violation detected in table '{table}' referencing '{parent}'"
        )));
    }
    Ok(())
}

fn ensure_only_known_tables(tables: &BTreeSet<String>) -> Result<(), StoreError> {
    if tables.is_empty() {
        return Err(StoreError::InvalidSchema(
            "database contains no ZecAudit tables".to_string(),
        ));
    }
    for name in tables {
        if !KNOWN_TABLES.contains(&name.as_str()) {
            return Err(StoreError::InvalidSchema(format!(
                "unexpected foreign table '{name}' found in database"
            )));
        }
    }
    for req in ["scan_runs", "donations"] {
        if !tables.contains(req) {
            return Err(StoreError::InvalidSchema(format!(
                "database is missing required table '{req}'"
            )));
        }
    }
    Ok(())
}

fn validate_common_constraints(
    conn: &Connection,
    tables: &BTreeSet<String>,
) -> Result<(), StoreError> {
    ensure_only_known_tables(tables)?;
    reject_views_and_triggers(conn)?;

    let scan_info = table_info(conn, "scan_runs")?;
    ensure_column_specs("scan_runs", &scan_info.columns, SCAN_RUNS_SPECS)?;
    ensure_required_columns("scan_runs", &scan_info.columns, SCAN_RUNS_V1_COLS)?;
    ensure_primary_key("scan_runs", &scan_info.pk_columns, &["id"])?;

    let has_allow = scan_info.columns.contains_key("allow_missing_prev_hash");
    let has_blocks = scan_info.columns.contains_key("missing_prev_hash_blocks");
    if has_allow != has_blocks {
        return Err(StoreError::InvalidSchema(
            "table 'scan_runs' has only one of allow_missing_prev_hash or missing_prev_hash_blocks (partially migrated schema)"
                .to_string(),
        ));
    }

    let pool_cols_present = [
        "scanned_transparent",
        "scanned_sapling",
        "scanned_orchard",
        "scanned_ironwood",
    ]
    .iter()
    .filter(|col| scan_info.columns.contains_key(**col))
    .count();
    if pool_cols_present != 0 && pool_cols_present != 4 {
        return Err(StoreError::InvalidSchema(
            "table 'scan_runs' has only a subset of scanned_* pool coverage columns (partially migrated schema)"
                .to_string(),
        ));
    }

    let integrity_cols_present = [
        "quarantined_transparent_txs",
        "sapling_activation_override_used",
        "sapling_expected_activation_height",
        "sapling_reported_activation_height",
    ]
    .iter()
    .filter(|col| scan_info.columns.contains_key(**col))
    .count();
    if integrity_cols_present != 0 && integrity_cols_present != 4 {
        return Err(StoreError::InvalidSchema(
            "table 'scan_runs' has only a subset of scan integrity columns (partially migrated schema)"
                .to_string(),
        ));
    }

    let don_info = table_info(conn, "donations")?;
    ensure_column_specs("donations", &don_info.columns, DONATIONS_SPECS)?;
    ensure_required_columns("donations", &don_info.columns, DONATIONS_V1_COLS)?;
    ensure_primary_key("donations", &don_info.pk_columns, &["id"])?;

    let has_memo_status = don_info.columns.contains_key("memo_status");
    let has_memo_text = don_info.columns.contains_key("memo_text");
    if has_memo_status != has_memo_text {
        return Err(StoreError::InvalidSchema(
            "table 'donations' has only one of memo_status or memo_text (partially migrated schema)"
                .to_string(),
        ));
    }

    let has_memo_ciphertext = don_info.columns.contains_key("memo_ciphertext");
    let has_memo_nonce = don_info.columns.contains_key("memo_nonce");
    if has_memo_ciphertext != has_memo_nonce {
        return Err(StoreError::InvalidSchema(
            "table 'donations' has only one of memo_ciphertext or memo_nonce (partially migrated schema)"
                .to_string(),
        ));
    }

    if !donations_has_required_unique_constraint(conn)? {
        return Err(StoreError::InvalidSchema(
            "table 'donations' is missing required non-partial BINARY UNIQUE(network, txid, pool, output_index) constraint; refusing to open unguarded legacy database"
                .to_string(),
        ));
    }
    if !donations_has_required_fk(conn)? {
        return Err(StoreError::InvalidSchema(
            "table 'donations' is missing required foreign key first_seen_run_id REFERENCES scan_runs(id)"
                .to_string(),
        ));
    }

    if tables.contains("network_state") {
        let ns_info = table_info(conn, "network_state")?;
        ensure_column_specs("network_state", &ns_info.columns, NETWORK_STATE_SPECS)?;
        ensure_required_columns("network_state", &ns_info.columns, NETWORK_STATE_COLS)?;
        ensure_primary_key("network_state", &ns_info.pk_columns, &["network"])?;
    }

    if tables.contains("block_checkpoints") {
        let cp_info = table_info(conn, "block_checkpoints")?;
        ensure_column_specs(
            "block_checkpoints",
            &cp_info.columns,
            BLOCK_CHECKPOINTS_SPECS,
        )?;
        ensure_required_columns(
            "block_checkpoints",
            &cp_info.columns,
            BLOCK_CHECKPOINTS_COLS,
        )?;
        ensure_primary_key(
            "block_checkpoints",
            &cp_info.pk_columns,
            &["network", "height"],
        )?;
    }

    Ok(())
}

fn validate_claimed_user_version(
    conn: &Connection,
    tables: &BTreeSet<String>,
    user_version: i32,
) -> Result<(), StoreError> {
    if user_version >= 2 {
        let scan_info = table_info(conn, "scan_runs")?;
        ensure_required_columns("scan_runs", &scan_info.columns, &["end_block_hash"])?;
    }
    if user_version >= 3 {
        let don_info = table_info(conn, "donations")?;
        ensure_required_columns(
            "donations",
            &don_info.columns,
            &["memo_status", "memo_text"],
        )?;
    }
    if user_version >= 4 {
        for table in ["network_state", "block_checkpoints"] {
            if !tables.contains(table) {
                return Err(StoreError::InvalidSchema(format!(
                    "schema user_version {user_version} requires table '{table}'"
                )));
            }
        }
    }
    if user_version >= 5 {
        let scan_info = table_info(conn, "scan_runs")?;
        ensure_required_columns(
            "scan_runs",
            &scan_info.columns,
            &["allow_missing_prev_hash", "missing_prev_hash_blocks"],
        )?;
    }
    if user_version >= 6 {
        let scan_info = table_info(conn, "scan_runs")?;
        ensure_required_columns(
            "scan_runs",
            &scan_info.columns,
            &[
                "scanned_transparent",
                "scanned_sapling",
                "scanned_orchard",
                "scanned_ironwood",
            ],
        )?;
    }
    if user_version >= 7 {
        let scan_info = table_info(conn, "scan_runs")?;
        ensure_required_columns(
            "scan_runs",
            &scan_info.columns,
            &[
                "quarantined_transparent_txs",
                "sapling_activation_override_used",
                "sapling_expected_activation_height",
                "sapling_reported_activation_height",
            ],
        )?;
    }
    if user_version >= 8 {
        let don_info = table_info(conn, "donations")?;
        ensure_required_columns(
            "donations",
            &don_info.columns,
            &["memo_ciphertext", "memo_nonce"],
        )?;
    }
    Ok(())
}

fn validate_pre_migration_schema(
    conn: &Connection,
    tables: &BTreeSet<String>,
    user_version: i32,
) -> Result<(), StoreError> {
    validate_common_constraints(conn, tables)?;
    if user_version >= 1 {
        validate_claimed_user_version(conn, tables, user_version)?;
    }
    Ok(())
}

fn run_numbered_migrations(
    conn: &Connection,
    tables: &BTreeSet<String>,
    user_version: i32,
) -> Result<(), StoreError> {
    let scan_info = table_info(conn, "scan_runs")?;
    let don_info = table_info(conn, "donations")?;

    // Migration 2: add scan_runs.end_block_hash (introduced after v1).
    let has_end_block_hash = scan_info.columns.contains_key("end_block_hash");
    if !has_end_block_hash || user_version < 2 {
        if !has_end_block_hash {
            conn.execute(
                "ALTER TABLE scan_runs ADD COLUMN end_block_hash TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        set_user_version(conn, 2)?;
    }

    // Migration 3: add donations.memo_status and donations.memo_text with backfill.
    let has_memo_status = don_info.columns.contains_key("memo_status");
    let has_memo_text = don_info.columns.contains_key("memo_text");
    if !has_memo_status || !has_memo_text || user_version < 3 {
        if !has_memo_status {
            conn.execute(
                "ALTER TABLE donations ADD COLUMN memo_status TEXT NOT NULL DEFAULT 'not_fetched'",
                [],
            )?;
            conn.execute(
                "UPDATE donations SET memo_status = 'not_applicable' WHERE pool = 'transparent'",
                [],
            )?;
        }
        if !has_memo_text {
            conn.execute("ALTER TABLE donations ADD COLUMN memo_text TEXT", [])?;
        }
        set_user_version(conn, 3)?;
    }

    // Migration 4: create network_state and block_checkpoints tables.
    let has_network_state = tables.contains("network_state");
    let has_block_checkpoints = tables.contains("block_checkpoints");
    if !has_network_state || !has_block_checkpoints || user_version < 4 {
        conn.execute_batch(CREATE_NETWORK_STATE_SQL)?;
        conn.execute_batch(CREATE_BLOCK_CHECKPOINTS_SQL)?;
        set_user_version(conn, 4)?;
    }

    // Migration 5: add scan_runs.allow_missing_prev_hash and scan_runs.missing_prev_hash_blocks.
    // Existing rows remain NULL ("not recorded").
    let has_allow_col = scan_info.columns.contains_key("allow_missing_prev_hash");
    let has_blocks_col = scan_info.columns.contains_key("missing_prev_hash_blocks");
    if !has_allow_col || !has_blocks_col || user_version < 5 {
        if !has_allow_col {
            conn.execute(
                "ALTER TABLE scan_runs ADD COLUMN allow_missing_prev_hash INTEGER",
                [],
            )?;
        }
        if !has_blocks_col {
            conn.execute(
                "ALTER TABLE scan_runs ADD COLUMN missing_prev_hash_blocks INTEGER",
                [],
            )?;
        }
        set_user_version(conn, 5)?;
    }

    // Migration 6: add per-run pool coverage columns to scan_runs.
    // Existing rows remain NULL ("not recorded").
    let pool_cols = [
        "scanned_transparent",
        "scanned_sapling",
        "scanned_orchard",
        "scanned_ironwood",
    ];
    let missing_pool_cols: Vec<&str> = pool_cols
        .into_iter()
        .filter(|col| !scan_info.columns.contains_key(*col))
        .collect();
    if !missing_pool_cols.is_empty() || user_version < 6 {
        for col in missing_pool_cols {
            let sql = format!("ALTER TABLE scan_runs ADD COLUMN {col} INTEGER");
            conn.execute(&sql, [])?;
        }
        set_user_version(conn, 6)?;
    }

    // Migration 7: add nullable per-scan-run quarantine and Sapling activation override
    // provenance columns to scan_runs. Pre-existing rows remain NULL ("not recorded", never
    // "did not happen").
    let integrity_cols = [
        "quarantined_transparent_txs",
        "sapling_activation_override_used",
        "sapling_expected_activation_height",
        "sapling_reported_activation_height",
    ];
    let missing_integrity_cols: Vec<&str> = integrity_cols
        .into_iter()
        .filter(|col| !scan_info.columns.contains_key(*col))
        .collect();
    if !missing_integrity_cols.is_empty() || user_version < 7 {
        for col in missing_integrity_cols {
            let sql = format!("ALTER TABLE scan_runs ADD COLUMN {col} INTEGER");
            conn.execute(&sql, [])?;
        }
        set_user_version(conn, 7)?;
    }

    // Migration 8: add nullable donations.memo_ciphertext and donations.memo_nonce BLOB columns
    // for optional XChaCha20-Poly1305 memo encryption at rest. Existing plaintext rows remain
    // untouched until explicitly encrypted via 'encrypt-memos'.
    let has_memo_ct = don_info.columns.contains_key("memo_ciphertext");
    let has_memo_nonce = don_info.columns.contains_key("memo_nonce");
    if !has_memo_ct || !has_memo_nonce || user_version < 8 {
        if !has_memo_ct {
            conn.execute("ALTER TABLE donations ADD COLUMN memo_ciphertext BLOB", [])?;
        }
        if !has_memo_nonce {
            conn.execute("ALTER TABLE donations ADD COLUMN memo_nonce BLOB", [])?;
        }
        set_user_version(conn, CURRENT_SCHEMA_VERSION)?;
    }

    Ok(())
}

fn validate_post_migration_schema(conn: &Connection) -> Result<(), StoreError> {
    let tables = list_user_tables(conn)?;
    validate_common_constraints(conn, &tables)?;
    validate_claimed_user_version(conn, &tables, CURRENT_SCHEMA_VERSION)?;
    let uv: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if uv != CURRENT_SCHEMA_VERSION {
        return Err(StoreError::InvalidSchema(format!(
            "expected schema user_version {CURRENT_SCHEMA_VERSION} after migration, found {uv}"
        )));
    }
    check_foreign_key_integrity(conn)?;
    validate_donations_memo_invariants(conn)?;
    Ok(())
}

fn validate_read_only_schema(conn: &Connection) -> Result<(), StoreError> {
    let user_version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !(0..=CURRENT_SCHEMA_VERSION).contains(&user_version) {
        return Err(StoreError::UnsupportedSchemaVersion {
            found: user_version,
            max_supported: CURRENT_SCHEMA_VERSION,
        });
    }
    let tables = list_user_tables(conn)?;
    validate_common_constraints(conn, &tables)?;
    if user_version >= 1 {
        validate_claimed_user_version(conn, &tables, user_version)?;
    }
    if user_version < CURRENT_SCHEMA_VERSION
        || validate_claimed_user_version(conn, &tables, CURRENT_SCHEMA_VERSION).is_err()
    {
        return Err(StoreError::InvalidSchema(format!(
            "database schema (user_version={user_version}, expected {CURRENT_SCHEMA_VERSION}) requires migration; open the database read-write first to migrate (no writes were performed)"
        )));
    }
    check_foreign_key_integrity(conn)?;
    validate_donations_memo_invariants(conn)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store_test_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zecaudit_store_batch2_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create isolated temp dir");
        dir
    }

    #[cfg(unix)]
    #[test]
    fn f6_open_rejects_existing_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = temp_store_test_dir("symlinks");

        // 1. Dangling symlink must be rejected without creating target.
        let dangling_target = dir.join("should_not_exist.db");
        let dangling_link = dir.join("dangling.db");
        symlink(&dangling_target, &dangling_link).expect("create dangling symlink");
        let err = AuditStore::open(&dangling_link)
            .err()
            .expect("dangling symlink must be rejected");
        assert!(matches!(err, StoreError::SymlinkNotAllowed(_)));
        assert!(
            !dangling_target.exists(),
            "dangling symlink target must not be created"
        );

        // 2. Symlink to an existing file must be rejected.
        let real_db = dir.join("real.db");
        let real_store = AuditStore::open(&real_db).expect("create real db");
        drop(real_store);
        let existing_link = dir.join("existing.db");
        symlink(&real_db, &existing_link).expect("create symlink to existing db");
        let err = AuditStore::open(&existing_link)
            .err()
            .expect("existing symlink must be rejected");
        assert!(matches!(err, StoreError::SymlinkNotAllowed(_)));

        // 3. Symlinked `-wal` sidecar must be rejected.
        let sidecar_db = dir.join("sidecar.db");
        let wal_target = dir.join("wal_target");
        let wal_link = sqlite_sidecar_path(&sidecar_db, "-wal");
        symlink(&wal_target, &wal_link).expect("create symlinked -wal sidecar");
        let err = AuditStore::open(&sidecar_db)
            .err()
            .expect("symlinked -wal sidecar must be rejected");
        assert!(matches!(err, StoreError::SymlinkNotAllowed(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue21_open_read_only_rejects_uncheckpointed_wal_before_immutable_fallback() {
        let dir = temp_store_test_dir("wal_guard");
        let sub = dir.join("ro_dir");
        fs::create_dir_all(&sub).expect("create subdir");
        let db_path = sub.join("audit.db");

        let store = AuditStore::open(&db_path).expect("create db");
        drop(store);

        let readonly_probe_err = || {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
                Some("simulated read-only probe failure".to_string()),
            )
        };
        let busy_probe_err = || {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                Some("simulated busy probe failure".to_string()),
            )
        };

        // 1. Clean DB with injected SQLITE_READONLY probe: default refuses fallback, opt-in succeeds.
        let err_default_clean = AuditStore::open_read_only_with_injected_probe_error(
            &db_path,
            false,
            Some(readonly_probe_err()),
        )
        .err()
        .expect("open_read_only without opt-in must refuse automatic immutable=1 fallback");
        assert!(matches!(
            err_default_clean,
            StoreError::ImmutableFallbackDisabled { .. }
        ));
        let ok_imm = AuditStore::open_read_only_with_injected_probe_error(
            &db_path,
            true,
            Some(readonly_probe_err()),
        )
        .expect("explicit opt-in must permit immutable=1 fallback when sidecars are clean");
        assert_eq!(ok_imm.scan_run_count().unwrap(), 0);
        drop(ok_imm);

        // 2. SQLITE_BUSY probe error must propagate instead of falling back even with opt-in.
        let err_busy = AuditStore::open_read_only_with_injected_probe_error(
            &db_path,
            true,
            Some(busy_probe_err()),
        )
        .err()
        .expect("DatabaseBusy must never fall back to immutable=1");
        assert!(matches!(err_busy, StoreError::Sqlite(_)));

        // 3. Non-empty -wal blocks immutable=1 fallback even with explicit opt-in (root-safe).
        let wal_path = sqlite_sidecar_path(&db_path, "-wal");
        fs::write(&wal_path, b"non-empty-wal-bytes").expect("seed non-empty wal file");
        let err_default = AuditStore::open_read_only_with_injected_probe_error(
            &db_path,
            false,
            Some(readonly_probe_err()),
        )
        .err()
        .expect("open_read_only without opt-in must refuse automatic immutable=1 fallback");
        assert!(matches!(
            err_default,
            StoreError::ImmutableFallbackDisabled { .. }
        ));

        let err = AuditStore::open_read_only_with_injected_probe_error(
            &db_path,
            true,
            Some(readonly_probe_err()),
        )
        .err()
        .expect("non-empty -wal must block immutable=1 fallback even with explicit opt-in");
        assert!(matches!(err, StoreError::UncheckpointedWalReadOnly(_)));

        // 4. Hot rollback -journal blocks immutable=1 fallback even with explicit opt-in.
        let _ = fs::remove_file(&wal_path);
        let journal_path = sqlite_sidecar_path(&db_path, "-journal");
        fs::write(&journal_path, b"hot-rollback-journal-bytes").expect("seed hot journal");
        let err_journal = AuditStore::open_read_only_with_injected_probe_error(
            &db_path,
            true,
            Some(readonly_probe_err()),
        )
        .err()
        .expect("hot -journal must block immutable=1 fallback even with explicit opt-in");
        assert!(matches!(err_journal, StoreError::HotJournalReadOnly(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f7_encode_sqlite_uri_path_normalizes_leading_double_slashes() {
        assert_eq!(
            encode_sqlite_uri_path(Path::new("//tmp/a#b.db")),
            "/tmp/a%23b.db"
        );
        assert_eq!(
            encode_sqlite_uri_path(Path::new("///var/db.sqlite")),
            "/var/db.sqlite"
        );
        assert_eq!(
            encode_sqlite_uri_path(Path::new("/tmp/normal.db")),
            "/tmp/normal.db"
        );
    }

    #[test]
    fn f10a_open_enables_secure_delete_and_migrates_memo_columns_atomically() {
        let dir = temp_store_test_dir("secure_delete_migrate");
        let db_path = dir.join("legacy.db");

        // 1. Seed a legacy database lacking memo_status and memo_text columns.
        {
            let conn = Connection::open(&db_path).expect("open legacy sqlite db");
            conn.execute_batch(
                "
                CREATE TABLE scan_runs (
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
                    first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
                    UNIQUE(network, txid, pool, output_index)
                );
                INSERT INTO scan_runs (
                    network, endpoint, start_height, end_height, end_block_hash,
                    transparent_gap_limit, detected_count, newly_inserted, already_recorded,
                    scanned_at_unix
                ) VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, '', 20, 2, 2, 0, 1700000000);
                INSERT INTO donations (
                    network, txid, pool, output_index, amount_zat, block_height,
                    detected, sender_identified, classification, limitations, first_seen_run_id
                ) VALUES
                    ('regtest', 'aa', 'transparent', 0, 1000, 5, 1, 0, 'Insufficient information / Unverifiable', 'none', 1),
                    ('regtest', 'bb', 'sapling', 0, 2000, 6, 1, 0, 'Insufficient information / Unverifiable', 'none', 1);
                ",
            )
            .expect("seed legacy schema");
        }

        // 2. Reopen via AuditStore::open and verify PRAGMA secure_delete = 1 and memo migration.
        let store = AuditStore::open(&db_path).expect("open and migrate legacy db");
        let secure_delete: i64 = store
            .conn
            .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
            .expect("query PRAGMA secure_delete");
        assert_eq!(secure_delete, 1, "PRAGMA secure_delete must be ON");

        let donations = store.list_donations("regtest").expect("list migrated rows");
        assert_eq!(donations.len(), 2);
        assert_eq!(donations[0].pool, DetectedPool::Transparent);
        assert_eq!(donations[0].memo_status, MemoStatus::NotApplicable);
        assert_eq!(donations[0].memo_text, None);
        assert_eq!(donations[1].pool, DetectedPool::Sapling);
        assert_eq!(donations[1].memo_status, MemoStatus::NotFetched);
        assert_eq!(donations[1].memo_text, None);

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v026_payment_validation_and_conflicting_donation_rollback() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let base_payment = DetectedPayment {
            network: "regtest",
            txid: "aa".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: 10,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Sapling shielded transaction.",
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };

        // 1. Mismatched payment.network fails before writing anything.
        let mut bad_net = base_payment.clone();
        bad_net.network = "mainnet";
        let err = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[bad_net],
            )
            .expect_err("mismatched payment network must fail");
        assert!(matches!(err, StoreError::PaymentValidationFailed(_)));
        assert_eq!(store.scan_run_count().unwrap(), 0);
        assert_eq!(store.donation_count().unwrap(), 0);

        // 2. Out-of-range block_height (0, below start_height, above end_height) fails before write.
        for bad_height in [0u64, 4, 21] {
            let mut bad_h = base_payment.clone();
            bad_h.block_height = bad_height;
            let err = store
                .record_scan_run(
                    "regtest",
                    "http://127.0.0.1:28137",
                    5,
                    20,
                    &"11".repeat(32),
                    20,
                    &[bad_h],
                )
                .expect_err("out-of-range block_height must fail");
            assert!(matches!(err, StoreError::PaymentValidationFailed(_)));
        }
        assert_eq!(store.scan_run_count().unwrap(), 0);
        assert_eq!(store.donation_count().unwrap(), 0);

        // Seed valid initial scan run with base_payment.
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                std::slice::from_ref(&base_payment),
            )
            .expect("seed valid scan run");
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(store.donation_count().unwrap(), 1);

        // 3. Conflicting rows (amount_zat, block_height, classification) must roll back entire tx.
        let innocent_new = DetectedPayment {
            network: "regtest",
            txid: "bb".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 0,
            amount_zat: 10_000_000,
            block_height: 15,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Ironwood shielded transaction.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };

        let mut bad_amount = base_payment.clone();
        bad_amount.amount_zat = 99_999_999;
        let mut bad_height = base_payment.clone();
        bad_height.block_height = 12;
        let mut bad_class = base_payment.clone();
        bad_class.classification = PaymentClassification::NoRiskIndicators;

        for (label, conflicting) in [
            ("amount_zat", bad_amount),
            ("block_height", bad_height),
            ("classification", bad_class),
        ] {
            let err = store
                .record_scan_run(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    20,
                    &"22".repeat(32),
                    20,
                    &[innocent_new.clone(), conflicting],
                )
                .expect_err(&format!("conflicting {label} must fail and roll back"));
            assert!(
                matches!(err, StoreError::ConflictingDonation { .. }),
                "expected ConflictingDonation for {label}, got {err}"
            );
            assert!(
                err.to_string().contains(label),
                "error detail must name conflicting field '{label}': {err}"
            );
            assert_eq!(store.scan_run_count().unwrap(), 1);
            assert_eq!(store.donation_count().unwrap(), 1);
            let stored = store.list_donations("regtest").unwrap();
            assert_eq!(stored[0].amount_zat, base_payment.amount_zat);
            assert_eq!(stored[0].block_height, base_payment.block_height);
            assert_eq!(stored[0].classification, base_payment.classification);
        }
    }

    #[test]
    fn v026_rollback_restores_checkpoint_hash_and_leaves_empty_when_absent() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let hash_99 = "99".repeat(32);
        let hash_110 = "aa".repeat(32);
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &hash_110,
                20,
                &[],
                &[(99, hash_99.clone())],
                None,
            )
            .expect("record run with checkpoint at 99");

        store
            .rollback_from_height("regtest", 100)
            .expect("rollback with checkpoint");
        let run = store
            .latest_scan_run_for_network("regtest")
            .unwrap()
            .expect("truncated run exists");
        assert_eq!(run.end_height, 99);
        assert_eq!(run.end_block_hash, hash_99);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(100)
        );

        // Rolling back to height 50 where no checkpoint exists at 49 sets end_block_hash = ''.
        store
            .rollback_from_height("regtest", 50)
            .expect("rollback without checkpoint");
        let run2 = store
            .latest_scan_run_for_network("regtest")
            .unwrap()
            .expect("truncated run exists");
        assert_eq!(run2.end_height, 49);
        assert_eq!(run2.end_block_hash, "");
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(50)
        );
    }

    #[test]
    fn issue3_checkpoint_conflict_is_error() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let hash_a = "aa".repeat(32);
        let hash_b = "bb".repeat(32);
        let hash_c = "cc".repeat(32);

        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                100,
                &hash_a,
                20,
                &[],
                &[(50, hash_b.clone())],
                None,
            )
            .expect("seed run and checkpoint");

        // 1. Conflicting hash at existing block_checkpoints row fails closed and leaves stored hash intact.
        let err_cp = store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                40,
                60,
                &hash_c,
                20,
                &[],
                &[(50, hash_c.clone())],
                None,
            )
            .expect_err("conflicting checkpoint hash must fail");
        assert!(matches!(
            err_cp,
            StoreError::CheckpointHashConflict {
                height: 50,
                ref existing_hash,
                ref incoming_hash,
                ..
            } if existing_hash == &hash_b && incoming_hash == &hash_c
        ));
        assert_eq!(
            store.stored_block_hash_at("regtest", 50).unwrap(),
            Some(hash_b.clone())
        );
        assert_eq!(store.scan_run_count().unwrap(), 1);

        // 2. Conflicting end_block_hash against existing scan_runs row also fails closed.
        store
            .conn
            .execute(
                "DELETE FROM block_checkpoints WHERE network = 'regtest' AND height = 100",
                [],
            )
            .expect("remove checkpoint row to test scan_runs conflict");
        let err_run = store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                90,
                100,
                &hash_c,
                20,
                &[],
                &[],
                None,
            )
            .expect_err("conflicting scan_runs end_block_hash must fail");
        assert!(matches!(
            err_run,
            StoreError::CheckpointHashConflict {
                height: 100,
                ref existing_hash,
                ref incoming_hash,
                ..
            } if existing_hash == &hash_a && incoming_hash == &hash_c
        ));
        assert_eq!(
            store.stored_block_hash_at("regtest", 100).unwrap(),
            Some(hash_a.clone())
        );
        assert_eq!(store.scan_run_count().unwrap(), 1);

        // 3. Matching hash at existing checkpoint height remains idempotent.
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                50,
                100,
                &hash_a,
                20,
                &[],
                &[(50, hash_b.clone())],
                None,
            )
            .expect("identical checkpoint hash must succeed");
        assert_eq!(store.scan_run_count().unwrap(), 2);
    }

    #[test]
    fn issue3_pending_rollback_not_cleared_without_recovery_coverage() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let hash_100 = "aa".repeat(32);
        let hash_90 = "bb".repeat(32);
        let hash_110 = "cc".repeat(32);
        let hash_120 = "dd".repeat(32);

        store
            .record_scan_run_with_state(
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
            .expect("seed run");
        store
            .rollback_from_height("regtest", 95)
            .expect("set pending rollback at 95");
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(95)
        );

        // 1. Scan strictly below pending_rollback_height (1..=90) must fail to clear it.
        let err_below = store
            .record_scan_run_with_recovery_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                90,
                &hash_90,
                20,
                &[],
                &[],
                None,
                None,
            )
            .expect_err("clearing pending rollback without covering height 95 must fail");
        assert!(matches!(
            err_below,
            StoreError::IncompleteRollbackRecovery {
                pending_rollback_height: 95,
                scan_start: 1,
                scan_end: 90,
                ..
            }
        ));

        // 2. Scan strictly above pending_rollback_height (96..=110) must fail to clear it.
        let err_above = store
            .record_scan_run_with_recovery_state(
                "regtest",
                "http://127.0.0.1:28137",
                96,
                110,
                &hash_110,
                20,
                &[],
                &[],
                None,
                None,
            )
            .expect_err("clearing pending rollback starting above height 95 must fail");
        assert!(matches!(
            err_above,
            StoreError::IncompleteRollbackRecovery {
                pending_rollback_height: 95,
                scan_start: 96,
                scan_end: 110,
                ..
            }
        ));

        // 3. Advancing pending_rollback_height without covering height 95 must fail.
        let err_adv = store
            .record_scan_run_with_recovery_state(
                "regtest",
                "http://127.0.0.1:28137",
                96,
                110,
                &hash_110,
                20,
                &[],
                &[],
                None,
                Some(111),
            )
            .expect_err("advancing pending rollback without covering height 95 must fail");
        assert!(matches!(
            err_adv,
            StoreError::IncompleteRollbackRecovery {
                pending_rollback_height: 95,
                ..
            }
        ));

        // 4. Covering scan with empty end_block_hash must fail to clear pending rollback.
        let err_empty = store
            .record_scan_run_with_recovery_state(
                "regtest",
                "http://127.0.0.1:28137",
                95,
                110,
                "",
                20,
                &[],
                &[],
                None,
                None,
            )
            .expect_err("clearing pending rollback with empty end_block_hash must fail");
        assert!(matches!(
            err_empty,
            StoreError::IncompleteRollbackRecovery {
                pending_rollback_height: 95,
                ..
            }
        ));

        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(95)
        );

        // 5. Covering scan with non-empty end_block_hash advances and then clears cleanly.
        store
            .record_scan_run_with_recovery_state(
                "regtest",
                "http://127.0.0.1:28137",
                95,
                105,
                &"ee".repeat(32),
                20,
                &[],
                &[],
                None,
                Some(106),
            )
            .expect("advance pending rollback to 106");
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(106)
        );

        store
            .record_scan_run_with_recovery_state(
                "regtest",
                "http://127.0.0.1:28137",
                106,
                120,
                &hash_120,
                20,
                &[],
                &[],
                None,
                None,
            )
            .expect("clear pending rollback after covering 106..=120");
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );
    }

    #[test]
    fn issue3_rollback_never_creates_inverted_scan_runs_with_fk_donations() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let p_50 = DetectedPayment {
            network: "regtest",
            txid: "11".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 100_000,
            block_height: 50,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Sapling shielded transaction.",
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };
        let p_105 = DetectedPayment {
            network: "regtest",
            txid: "22".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 0,
            amount_zat: 200_000,
            block_height: 105,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Ironwood shielded transaction.",
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };

        // Case A: Run 1 covers 1..=99, Run 2 covers 100..=110 with FK-linked surviving donation at 50.
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                99,
                &"99".repeat(32),
                20,
                &[],
                &[],
                None,
            )
            .expect("seed run 1");
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                100,
                110,
                &"aa".repeat(32),
                20,
                &[p_105],
                &[],
                None,
            )
            .expect("seed run 2");

        // Force a surviving donation at height 50 whose FK points to run 2 (start_height 100 >= rollback 100).
        store
            .conn
            .execute(
                "INSERT INTO donations (
                    network, txid, pool, output_index, amount_zat, block_height,
                    detected, sender_identified, classification, limitations,
                    memo_status, memo_text, first_seen_run_id
                ) VALUES ('regtest', ?1, 'sapling', 0, 100000, 50, 1, 0, 'Insufficient information / Unverifiable', 'none', 'not_fetched', NULL, 2)",
                params![p_50.txid],
            )
            .expect("seed FK-linked surviving donation on run 2");

        let counts = store
            .rollback_from_height("regtest", 100)
            .expect("rollback must reassign FK and delete post-rollback run");
        assert_eq!(counts.deleted_donations, 1);
        assert_eq!(counts.deleted_scan_runs, 1);
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(store.donation_count().unwrap(), 1);

        let inverted: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM scan_runs WHERE start_height > end_height",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(inverted, 0, "no scan_runs row may be inverted");

        let fk_run_id: i64 = store
            .conn
            .query_row(
                "SELECT first_seen_run_id FROM donations WHERE block_height = 50",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fk_run_id, 1);
        assert_eq!(store.scan_run_counters(1).unwrap(), (1, 1, 0));

        // Case B: Run starting at >= rollback_height with surviving FK donation and NO covering earlier run fails closed.
        let mut store2 = AuditStore::open_in_memory().expect("open second in-memory db");
        store2
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                100,
                110,
                &"aa".repeat(32),
                20,
                &[],
                &[],
                None,
            )
            .expect("seed isolated run");
        store2
            .conn
            .execute(
                "INSERT INTO donations (
                    network, txid, pool, output_index, amount_zat, block_height,
                    detected, sender_identified, classification, limitations,
                    memo_status, memo_text, first_seen_run_id
                ) VALUES ('regtest', ?1, 'sapling', 0, 100000, 50, 1, 0, 'Insufficient information / Unverifiable', 'none', 'not_fetched', NULL, 1)",
                params![p_50.txid],
            )
            .expect("seed un-covered FK donation");

        let err = store2
            .rollback_from_height("regtest", 100)
            .expect_err("rollback without covering run for surviving FK donation must fail closed");
        assert!(matches!(
            err,
            StoreError::RollbackForeignKeyConflict {
                rollback_height: 100,
                run_id: 1,
                orphaned_donations: 1,
                ..
            }
        ));
        assert_eq!(store2.scan_run_count().unwrap(), 1);
        assert_eq!(store2.donation_count().unwrap(), 1);
    }

    #[test]
    fn issue24_rollback_restores_hash_from_scan_run_and_fails_on_conflict() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let hash_99 = "99".repeat(32);
        let hash_110 = "aa".repeat(32);
        let hash_conflict = "ff".repeat(32);

        // Run 1 ends at height 99 with valid 64-hex hash; Run 2 straddles 1..=110.
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                99,
                &hash_99,
                20,
                &[],
                &[],
                None,
            )
            .expect("seed run 1");
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &hash_110,
                20,
                &[],
                &[],
                None,
            )
            .expect("seed run 2");

        // Remove block_checkpoints row at 99 so rollback MUST restore hash from scan_runs row 1.
        store
            .conn
            .execute(
                "DELETE FROM block_checkpoints WHERE network = 'regtest' AND height = 99",
                [],
            )
            .expect("delete checkpoint at 99");

        store
            .rollback_from_height("regtest", 100)
            .expect("rollback must restore hash from scan_runs");
        let truncated = store
            .latest_scan_run_for_network("regtest")
            .unwrap()
            .expect("truncated run 2");
        assert_eq!(truncated.end_height, 99);
        assert_eq!(truncated.end_block_hash, hash_99);

        // Now inject a conflicting block_checkpoints row at height 99 and verify rollback fails closed.
        store
            .conn
            .execute(
                "INSERT INTO block_checkpoints (network, height, block_hash) VALUES ('regtest', 99, ?1)",
                params![hash_conflict],
            )
            .expect("inject conflicting checkpoint");
        store
            .conn
            .execute(
                "UPDATE scan_runs SET end_height = 105, end_block_hash = ?1 WHERE id = 2",
                params![hash_110],
            )
            .expect("extend run 2 for conflict rollback test");

        let err = store
            .rollback_from_height("regtest", 100)
            .expect_err("disagreeing hash sources at truncated height must fail closed");
        assert!(matches!(
            err,
            StoreError::BlockHashConflict { height: 99, .. }
        ));
    }

    #[test]
    fn issue4_memo_and_limitations_conflicts_roll_back_and_upgrade_validates() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let sapling_no_memo = crate::scanner::shielded_limitations(DetectedPool::Sapling, false);
        let sapling_with_memo = crate::scanner::shielded_limitations(DetectedPool::Sapling, true);
        let ironwood_no_memo = crate::scanner::shielded_limitations(DetectedPool::Ironwood, false);

        let innocent_new = DetectedPayment {
            network: "regtest",
            txid: "fe".repeat(32),
            pool: DetectedPool::Orchard,
            output_index: 0,
            amount_zat: 10_000_000,
            block_height: 15,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: crate::scanner::shielded_limitations(DetectedPool::Orchard, false),
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };

        // 1. Seed a shielded payment with memo text ALPHA.
        let alpha_memo = "TOP-SECRET-MEMO-ALPHA";
        let beta_memo = "TOP-SECRET-MEMO-BETA";
        let tx_alpha = DetectedPayment {
            network: "regtest",
            txid: "aa".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: 10,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: sapling_with_memo,
            memo_status: MemoStatus::Text,
            memo_text: Some(alpha_memo.to_string()),
        };
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                std::slice::from_ref(&tx_alpha),
            )
            .expect("seed alpha memo payment");
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(store.donation_count().unwrap(), 1);

        // 1a. Conflicting memo_text (ALPHA vs BETA) rolls back and never leaks memo plaintext.
        let mut conflict_beta = tx_alpha.clone();
        conflict_beta.memo_text = Some(beta_memo.to_string());
        let err_beta = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[innocent_new.clone(), conflict_beta],
            )
            .expect_err("conflicting memo_text must fail closed");
        assert!(matches!(err_beta, StoreError::ConflictingDonation { .. }));
        let msg_beta = err_beta.to_string();
        assert!(msg_beta.contains("memo_text"), "error: {msg_beta}");
        assert!(!msg_beta.contains(alpha_memo), "must not leak stored memo");
        assert!(!msg_beta.contains(beta_memo), "must not leak incoming memo");
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(store.donation_count().unwrap(), 1);

        // 1b. Conflicting memo_status (Text vs Empty) rolls back without leaking memo plaintext.
        let mut conflict_empty = tx_alpha.clone();
        conflict_empty.memo_status = MemoStatus::Empty;
        conflict_empty.memo_text = None;
        conflict_empty.limitations = sapling_no_memo;
        let err_empty = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[innocent_new.clone(), conflict_empty],
            )
            .expect_err("conflicting memo_status Text->Empty must fail closed");
        assert!(matches!(err_empty, StoreError::ConflictingDonation { .. }));
        assert!(!err_empty.to_string().contains(alpha_memo));
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(store.donation_count().unwrap(), 1);

        // 1c. Conflicting memo_status (Text vs NotFetched) rolls back without leaking memo plaintext.
        let mut conflict_unfetched = tx_alpha.clone();
        conflict_unfetched.memo_status = MemoStatus::NotFetched;
        conflict_unfetched.memo_text = None;
        conflict_unfetched.limitations = sapling_no_memo;
        let err_unfetched = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[innocent_new.clone(), conflict_unfetched],
            )
            .expect_err("conflicting memo_status Text->NotFetched must fail closed");
        assert!(matches!(
            err_unfetched,
            StoreError::ConflictingDonation { .. }
        ));
        assert!(!err_unfetched.to_string().contains(alpha_memo));
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(store.donation_count().unwrap(), 1);

        // 1d. Identical memo_text with altered limitations rolls back.
        let mut conflict_lim = tx_alpha.clone();
        conflict_lim.limitations = "Altered limitations text.";
        let err_lim = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[innocent_new.clone(), conflict_lim],
            )
            .expect_err("conflicting limitations must fail closed");
        assert!(matches!(err_lim, StoreError::ConflictingDonation { .. }));
        assert!(err_lim.to_string().contains("limitations"));
        assert!(!err_lim.to_string().contains(alpha_memo));
        assert_eq!(store.scan_run_count().unwrap(), 1);
        assert_eq!(store.donation_count().unwrap(), 1);

        // Stored row must remain untouched.
        let stored_alpha = store
            .list_donations("regtest")
            .unwrap()
            .into_iter()
            .find(|d| d.txid == tx_alpha.txid)
            .unwrap();
        assert_eq!(stored_alpha.memo_status, MemoStatus::Text);
        assert_eq!(stored_alpha.memo_text.as_deref(), Some(alpha_memo));
        assert_eq!(stored_alpha.limitations, sapling_with_memo);

        // 2. Seed NotFetched Sapling and Ironwood rows to validate the upgrade path.
        let tx_nf_sapling = DetectedPayment {
            network: "regtest",
            txid: "bb".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 25_000_000,
            block_height: 11,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: sapling_no_memo,
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };
        let tx_nf_ironwood = DetectedPayment {
            network: "regtest",
            txid: "cc".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 0,
            amount_zat: 35_000_000,
            block_height: 12,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: ironwood_no_memo,
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[tx_nf_sapling.clone(), tx_nf_ironwood.clone()],
            )
            .expect("seed not_fetched rows");
        let runs_after_seed = store.scan_run_count().unwrap();
        let donations_after_seed = store.donation_count().unwrap();

        // 2a. Invalid upgrade NotFetched -> NotApplicable fails closed before write.
        let mut bad_na = tx_nf_sapling.clone();
        bad_na.memo_status = MemoStatus::NotApplicable;
        let err_na = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[innocent_new.clone(), bad_na],
            )
            .expect_err("NotFetched -> NotApplicable must fail closed");
        assert!(matches!(err_na, StoreError::PaymentValidationFailed(_)));
        assert_eq!(store.scan_run_count().unwrap(), runs_after_seed);
        assert_eq!(store.donation_count().unwrap(), donations_after_seed);

        // 2b. Invalid upgrade NotFetched -> Empty with mismatched limitations fails closed.
        let mut bad_empty_lim = tx_nf_sapling.clone();
        bad_empty_lim.memo_status = MemoStatus::Empty;
        bad_empty_lim.limitations = "Mismatched empty limitations.";
        let err_el = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[innocent_new.clone(), bad_empty_lim],
            )
            .expect_err("NotFetched -> Empty with mismatched limitations must fail");
        assert!(matches!(err_el, StoreError::ConflictingDonation { .. }));
        assert_eq!(store.scan_run_count().unwrap(), runs_after_seed);

        // 2c. Invalid upgrade NotFetched -> Text with mismatched limitations fails closed.
        let mut bad_text_lim = tx_nf_sapling.clone();
        bad_text_lim.memo_status = MemoStatus::Text;
        bad_text_lim.memo_text = Some("grant-memo-1".to_string());
        bad_text_lim.limitations = "Wrong text limitations.";
        let err_tl = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[innocent_new.clone(), bad_text_lim],
            )
            .expect_err("NotFetched -> Text with mismatched limitations must fail");
        assert!(matches!(err_tl, StoreError::ConflictingDonation { .. }));
        assert_eq!(store.scan_run_count().unwrap(), runs_after_seed);

        // 2d. Corrupt stored row with non-NULL memo_text alongside not_fetched refuses upgrade
        // without leaking the corrupt text.
        store
            .conn
            .execute(
                "UPDATE donations SET memo_text = 'CORRUPT-LEAK-CHECK' WHERE txid = ?1",
                params![tx_nf_sapling.txid],
            )
            .expect("inject corrupt memo_text on not_fetched row");
        let mut empty_upgrade = tx_nf_sapling.clone();
        empty_upgrade.memo_status = MemoStatus::Empty;
        empty_upgrade.memo_text = None;
        let err_corrupt = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[innocent_new, empty_upgrade],
            )
            .expect_err("corrupt non-NULL memo_text on not_fetched row must fail upgrade");
        assert!(matches!(
            err_corrupt,
            StoreError::ConflictingDonation { .. }
        ));
        assert!(!err_corrupt.to_string().contains("CORRUPT-LEAK-CHECK"));
        store
            .conn
            .execute(
                "UPDATE donations SET memo_text = NULL WHERE txid = ?1",
                params![tx_nf_sapling.txid],
            )
            .expect("reset corrupt memo_text to NULL");

        // 2e. Valid upgrade NotFetched -> Text succeeds with canonical shielded_limitations(Sapling, true).
        let mut valid_text_upgrade = tx_nf_sapling.clone();
        valid_text_upgrade.memo_status = MemoStatus::Text;
        valid_text_upgrade.memo_text = Some("grant-memo-1".to_string());
        valid_text_upgrade.limitations = sapling_with_memo;
        let counts_sap = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[valid_text_upgrade],
            )
            .expect("valid NotFetched -> Text upgrade must succeed");
        assert_eq!(
            counts_sap,
            PersistCounts {
                newly_inserted: 0,
                already_recorded: 1,
            }
        );

        let updated_sap = store
            .list_donations("regtest")
            .unwrap()
            .into_iter()
            .find(|d| d.txid == tx_nf_sapling.txid)
            .unwrap();
        assert_eq!(updated_sap.memo_status, MemoStatus::Text);
        assert_eq!(updated_sap.memo_text.as_deref(), Some("grant-memo-1"));
        assert_eq!(updated_sap.limitations, sapling_with_memo);

        // 2f. Valid upgrade NotFetched -> Empty succeeds with matching limitations.
        let mut valid_empty_upgrade = tx_nf_ironwood.clone();
        valid_empty_upgrade.memo_status = MemoStatus::Empty;
        valid_empty_upgrade.memo_text = None;
        let counts_iw = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[valid_empty_upgrade],
            )
            .expect("valid NotFetched -> Empty upgrade must succeed");
        assert_eq!(
            counts_iw,
            PersistCounts {
                newly_inserted: 0,
                already_recorded: 1,
            }
        );
        let updated_iw = store
            .list_donations("regtest")
            .unwrap()
            .into_iter()
            .find(|d| d.txid == tx_nf_ironwood.txid)
            .unwrap();
        assert_eq!(updated_iw.memo_status, MemoStatus::Empty);
        assert_eq!(updated_iw.memo_text, None);
        assert_eq!(updated_iw.limitations, ironwood_no_memo);
    }

    #[test]
    fn issue4_fresh_insert_enforces_memo_and_pool_consistency() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");
        let secret = "SECRET-FRESH-MEMO-NO-LEAK";

        let shielded_base =
            |pool: DetectedPool, status: MemoStatus, text: Option<&str>| DetectedPayment {
                network: "regtest",
                txid: "aa".repeat(32),
                pool,
                output_index: 0,
                amount_zat: 10_000_000,
                block_height: 10,
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: crate::scanner::shielded_limitations(pool, status == MemoStatus::Text),
                memo_status: status,
                memo_text: text.map(ToString::to_string),
            };
        let transparent_base = |status: MemoStatus, text: Option<&str>| DetectedPayment {
            network: "regtest",
            txid: "bb".repeat(32),
            pool: DetectedPool::Transparent,
            output_index: 0,
            amount_zat: 20_000_000,
            block_height: 10,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: crate::scanner::shielded_limitations(DetectedPool::Transparent, false),
            memo_status: status,
            memo_text: text.map(ToString::to_string),
        };

        let invalid_cases = vec![
            // 1. Shielded Text with None
            shielded_base(DetectedPool::Sapling, MemoStatus::Text, None),
            // 2. Shielded Text with Some("")
            shielded_base(DetectedPool::Ironwood, MemoStatus::Text, Some("")),
            // 3. Shielded non-Text statuses carrying memo_text
            shielded_base(DetectedPool::Sapling, MemoStatus::Empty, Some(secret)),
            shielded_base(
                DetectedPool::Orchard,
                MemoStatus::BinaryOrNonUtf8,
                Some(secret),
            ),
            shielded_base(DetectedPool::Ironwood, MemoStatus::NotFetched, Some(secret)),
            // 4. Transparent NotApplicable carrying memo_text
            transparent_base(MemoStatus::NotApplicable, Some(secret)),
            // 5. Transparent carrying shielded memo statuses
            transparent_base(MemoStatus::NotFetched, None),
            transparent_base(MemoStatus::Empty, None),
            transparent_base(MemoStatus::Text, Some(secret)),
            transparent_base(MemoStatus::BinaryOrNonUtf8, None),
            // 6. Shielded pools carrying NotApplicable
            shielded_base(DetectedPool::Sapling, MemoStatus::NotApplicable, None),
            shielded_base(DetectedPool::Orchard, MemoStatus::NotApplicable, None),
            shielded_base(DetectedPool::Ironwood, MemoStatus::NotApplicable, None),
        ];

        for bad in invalid_cases {
            let err = store
                .record_scan_run(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    20,
                    &"11".repeat(32),
                    20,
                    &[bad],
                )
                .expect_err("invalid fresh insert memo/pool combination must fail closed");
            assert!(
                matches!(err, StoreError::PaymentValidationFailed(_)),
                "expected PaymentValidationFailed, got {err}"
            );
            assert!(
                !err.to_string().contains(secret),
                "error must not leak memo_text: {err}"
            );
            assert_eq!(store.scan_run_count().unwrap(), 0);
            assert_eq!(store.donation_count().unwrap(), 0);
        }

        // Valid fresh inserts across transparent and shielded statuses succeed.
        let mut p_text = shielded_base(DetectedPool::Sapling, MemoStatus::Text, Some("valid-memo"));
        p_text.txid = "01".repeat(32);
        let mut p_empty = shielded_base(DetectedPool::Orchard, MemoStatus::Empty, None);
        p_empty.txid = "02".repeat(32);
        let mut p_bin = shielded_base(DetectedPool::Ironwood, MemoStatus::BinaryOrNonUtf8, None);
        p_bin.txid = "03".repeat(32);
        let mut p_nf = shielded_base(DetectedPool::Sapling, MemoStatus::NotFetched, None);
        p_nf.txid = "04".repeat(32);
        let p_t = transparent_base(MemoStatus::NotApplicable, None);

        let counts = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"11".repeat(32),
                20,
                &[p_text, p_empty, p_bin, p_nf, p_t],
            )
            .expect("valid fresh inserts must succeed");
        assert_eq!(
            counts,
            PersistCounts {
                newly_inserted: 5,
                already_recorded: 0,
            }
        );
    }

    #[test]
    fn issue1_effective_gap_limit_rejects_corrupt_run_and_handles_u64_max() {
        for corrupt in [(1, 200, 100, 20), (2, 0, 10, 20), (3, 10, 0, 20)] {
            let err = compute_effective_transparent_gap_limit("regtest", &[corrupt])
                .expect_err("corrupt run must fail closed instead of being skipped");
            assert!(matches!(err, StoreError::CorruptScanRunCoverage { .. }));
        }

        // Widened u128 sweep handles u64::MAX without saturating overflow.
        let two_runs = [(1, 1, u64::MAX - 2, 20), (2, u64::MAX - 1, u64::MAX, 40)];
        assert_eq!(
            compute_effective_transparent_gap_limit("regtest", &two_runs).unwrap(),
            Some(20)
        );
        let single_max = [(1, u64::MAX - 1, u64::MAX, 40)];
        assert_eq!(
            compute_effective_transparent_gap_limit("regtest", &single_max).unwrap(),
            Some(40)
        );
        assert_eq!(
            compute_effective_transparent_gap_limit("regtest", &[]).unwrap(),
            None
        );
    }

    fn seed_v1_schema(conn: &Connection) {
        conn.execute_batch(
            "
            CREATE TABLE scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                start_height INTEGER NOT NULL,
                end_height INTEGER NOT NULL,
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
                first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
                UNIQUE(network, txid, pool, output_index)
            );
            INSERT INTO scan_runs (
                network, endpoint, start_height, end_height,
                transparent_gap_limit, detected_count, newly_inserted, already_recorded,
                scanned_at_unix
            ) VALUES ('regtest', 'http://127.0.0.1:28137', 1, 20, 20, 2, 2, 0, 1700000000);
            INSERT INTO donations (
                network, txid, pool, output_index, amount_zat, block_height,
                detected, sender_identified, classification, limitations, first_seen_run_id
            ) VALUES
                ('regtest', 'aa', 'transparent', 0, 1000, 5, 1, 0, 'Insufficient information / Unverifiable', 'none', 1),
                ('regtest', 'bb', 'sapling', 0, 2000, 6, 1, 0, 'Insufficient information / Unverifiable', 'none', 1);
            ",
        )
        .expect("seed v1 schema");
    }

    #[test]
    fn issue2_locked_db_fails_without_immutable_fallback() {
        let dir = temp_store_test_dir("ro_locked");
        let db_path = dir.join("locked.db");
        let mut store = AuditStore::open(&db_path).expect("create db");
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
            .expect("record scan run");
        drop(store);

        let lock_conn = Connection::open(&db_path).expect("open lock conn");
        lock_conn
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; UPDATE scan_runs SET detected_count = 0;")
            .expect("acquire exclusive lock");

        for allow_immutable in [false, true] {
            let err = AuditStore::open_read_only_with_timeout(&db_path, allow_immutable, 100)
                .err()
                .expect("locked DB must fail closed and never fall back to immutable=1");
            assert!(
                matches!(
                    err,
                    StoreError::Sqlite(rusqlite::Error::SqliteFailure(f, _))
                        if matches!(
                            f.code,
                            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                        )
                ),
                "expected busy/locked error (allow_immutable={allow_immutable}), got: {err}"
            );
        }

        lock_conn.execute_batch("ROLLBACK;").ok();
        drop(lock_conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue2_busy_timeout_waits_before_probe_and_succeeds() {
        let dir = temp_store_test_dir("ro_busy_wait");
        let db_path = dir.join("busy_wait.db");
        let mut store = AuditStore::open(&db_path).expect("create db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"bb".repeat(32),
                20,
                &[],
            )
            .expect("record scan run");
        drop(store);

        let lock_path = db_path.clone();
        let ready = std::sync::Arc::new(std::sync::Barrier::new(2));
        let ready_bg = std::sync::Arc::clone(&ready);
        let holder = std::thread::spawn(move || {
            let conn = Connection::open(&lock_path).expect("open holder");
            conn.execute_batch(
                "PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; UPDATE scan_runs SET detected_count = 0;",
            )
            .expect("lock db");
            ready_bg.wait();
            std::thread::sleep(Duration::from_millis(200));
            conn.execute_batch("ROLLBACK; PRAGMA locking_mode = NORMAL;")
                .expect("unlock db");
            drop(conn);
        });

        ready.wait();
        let ro = AuditStore::open_read_only(&db_path).expect(
            "open_read_only must set busy_timeout before probing and wait for lock release",
        );
        let timeout_ms: i64 = ro
            .conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .expect("query busy_timeout");
        assert_eq!(timeout_ms, DEFAULT_BUSY_TIMEOUT_MS as i64);
        assert_eq!(ro.scan_run_count().unwrap(), 1);
        drop(ro);
        holder.join().expect("join lock holder");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue2_requires_explicit_opt_in_for_immutable_fallback() {
        let dir = temp_store_test_dir("ro_opt_in");
        let sub = dir.join("static_ro");
        fs::create_dir_all(&sub).expect("create subdir");
        let db_path = sub.join("audit.db");
        let store = AuditStore::open(&db_path).expect("create db");
        drop(store);

        let ro_err = || {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
                Some("simulated read-only probe failure".to_string()),
            )
        };

        let err =
            AuditStore::open_read_only_with_injected_probe_error(&db_path, false, Some(ro_err()))
                .err()
                .expect("default open_read_only must refuse immutable=1 fallback");
        assert!(matches!(err, StoreError::ImmutableFallbackDisabled { .. }));

        let ro =
            AuditStore::open_read_only_with_injected_probe_error(&db_path, true, Some(ro_err()))
                .expect("explicit opt-in must permit immutable=1 fallback on static read-only dir");
        assert_eq!(ro.scan_run_count().unwrap(), 0);
        drop(ro);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue2_refuses_immutable_fallback_on_hot_journal_and_wal() {
        let dir = temp_store_test_dir("ro_hot_journal");
        let sub = dir.join("static_ro");
        fs::create_dir_all(&sub).expect("create subdir");
        let db_path = sub.join("audit.db");
        let store = AuditStore::open(&db_path).expect("create db");
        drop(store);

        let ro_err = || {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
                Some("simulated read-only probe failure".to_string()),
            )
        };

        let journal_path = sqlite_sidecar_path(&db_path, "-journal");
        fs::write(&journal_path, b"hot-rollback-journal-bytes").expect("seed hot journal");

        let err_default =
            AuditStore::open_read_only_with_injected_probe_error(&db_path, false, Some(ro_err()))
                .err()
                .expect("default open_read_only must refuse immutable fallback");
        assert!(matches!(
            err_default,
            StoreError::ImmutableFallbackDisabled { .. }
        ));

        let err_journal =
            AuditStore::open_read_only_with_injected_probe_error(&db_path, true, Some(ro_err()))
                .err()
                .expect("hot -journal must block immutable=1 fallback even with explicit opt-in");
        assert!(matches!(err_journal, StoreError::HotJournalReadOnly(_)));

        // Replace hot journal with non-empty WAL and confirm refusal persists.
        let _ = fs::remove_file(&journal_path);
        let wal_path = sqlite_sidecar_path(&db_path, "-wal");
        fs::write(&wal_path, b"uncheckpointed-wal-bytes").expect("seed wal");

        let err_wal =
            AuditStore::open_read_only_with_injected_probe_error(&db_path, true, Some(ro_err()))
                .err()
                .expect("non-empty -wal must block immutable=1 fallback even with explicit opt-in");
        assert!(matches!(err_wal, StoreError::UncheckpointedWalReadOnly(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue2_rejects_db_ancestor_and_sidecar_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = temp_store_test_dir("ro_symlinks");
        let real_dir = dir.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let real_db = real_dir.join("real.db");
        let store = AuditStore::open(&real_db).expect("create real db");
        drop(store);

        // 1. Symlinked DB file.
        let link_db = dir.join("link.db");
        symlink(&real_db, &link_db).unwrap();
        for allow_imm in [false, true] {
            let err = AuditStore::open_read_only_with_options(&link_db, allow_imm)
                .err()
                .expect("symlinked DB must be rejected in read-only mode");
            assert!(matches!(err, StoreError::SymlinkNotAllowed(_)));
        }

        // 2. Dangling symlink DB.
        let dangling_db = dir.join("dangling.db");
        symlink(dir.join("missing.db"), &dangling_db).unwrap();
        let err = AuditStore::open_read_only(&dangling_db)
            .err()
            .expect("dangling symlink must return SymlinkNotAllowed");
        assert!(matches!(err, StoreError::SymlinkNotAllowed(_)));

        // 3. Symlinked ancestor directory.
        let sym_parent = dir.join("sym_parent");
        symlink(&real_dir, &sym_parent).unwrap();
        let err = AuditStore::open_read_only(&sym_parent.join("real.db"))
            .err()
            .expect("symlinked ancestor must be rejected in read-only mode");
        assert!(matches!(err, StoreError::SymlinkNotAllowed(_)));

        // 4. Symlinked -wal, -shm, and -journal sidecars.
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar_db = dir.join(format!("sc_{}.db", suffix.trim_start_matches('-')));
            let s = AuditStore::open(&sidecar_db).unwrap();
            drop(s);
            let target = dir.join(format!("target{suffix}"));
            fs::write(&target, b"x").unwrap();
            let sidecar = sqlite_sidecar_path(&sidecar_db, suffix);
            let _ = fs::remove_file(&sidecar);
            symlink(&target, &sidecar).unwrap();
            let err = AuditStore::open_read_only_with_options(&sidecar_db, true)
                .err()
                .expect("symlinked sidecar must be rejected in read-only mode");
            assert!(matches!(err, StoreError::SymlinkNotAllowed(_)));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue12_upgrades_all_historical_schema_fixtures_to_current_user_version() {
        let dir = temp_store_test_dir("mig_historical");

        // v1 (e1a2360) with user_version = 0
        let v1_path = dir.join("v1.db");
        {
            let conn = Connection::open(&v1_path).unwrap();
            seed_v1_schema(&conn);
        }
        let s1 = AuditStore::open(&v1_path).expect("migrate v1");
        let uv1: i32 = s1
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv1, CURRENT_SCHEMA_VERSION);
        let d1 = s1.list_donations("regtest").unwrap();
        assert_eq!(d1.len(), 2);
        assert_eq!(d1[0].memo_status, MemoStatus::NotApplicable);
        assert_eq!(d1[1].memo_status, MemoStatus::NotFetched);
        drop(s1);
        // Reopening is idempotent.
        let s1_re = AuditStore::open(&v1_path).expect("reopen migrated v1");
        assert_eq!(s1_re.donation_count().unwrap(), 2);
        drop(s1_re);

        // v2 (c0624b7): adds scan_runs.end_block_hash (user_version = 0, matching historical DBs).
        let v2_path = dir.join("v2.db");
        {
            let conn = Connection::open(&v2_path).unwrap();
            seed_v1_schema(&conn);
            conn.execute_batch(
                "ALTER TABLE scan_runs ADD COLUMN end_block_hash TEXT NOT NULL DEFAULT '';",
            )
            .unwrap();
        }
        let s2 = AuditStore::open(&v2_path).expect("migrate v2");
        let uv2: i32 = s2
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv2, CURRENT_SCHEMA_VERSION);
        assert_eq!(
            s2.list_donations("regtest").unwrap()[0].memo_status,
            MemoStatus::NotApplicable
        );
        drop(s2);

        // v3 (6a93710): adds memo_status and memo_text (user_version = 0, matching historical DBs).
        let v3_path = dir.join("v3.db");
        {
            let conn = Connection::open(&v3_path).unwrap();
            seed_v1_schema(&conn);
            conn.execute_batch(
                "ALTER TABLE scan_runs ADD COLUMN end_block_hash TEXT NOT NULL DEFAULT '';
                 ALTER TABLE donations ADD COLUMN memo_status TEXT NOT NULL DEFAULT 'not_fetched';
                 UPDATE donations SET memo_status = 'not_applicable' WHERE pool = 'transparent';
                 ALTER TABLE donations ADD COLUMN memo_text TEXT;",
            )
            .unwrap();
        }
        let s3 = AuditStore::open(&v3_path).expect("migrate v3");
        let uv3: i32 = s3
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv3, CURRENT_SCHEMA_VERSION);
        assert_eq!(s3.donation_count().unwrap(), 2);
        drop(s3);

        // v4 (b18b17c..v0.2.7): adds network_state and block_checkpoints (user_version = 0 or 4)
        for uv in [0, 4] {
            let v4_path = dir.join(format!("v4_uv{uv}.db"));
            {
                let conn = Connection::open(&v4_path).unwrap();
                seed_v1_schema(&conn);
                conn.execute_batch(&format!(
                    "ALTER TABLE scan_runs ADD COLUMN end_block_hash TEXT NOT NULL DEFAULT '';
                     ALTER TABLE donations ADD COLUMN memo_status TEXT NOT NULL DEFAULT 'not_fetched';
                     UPDATE donations SET memo_status = 'not_applicable' WHERE pool = 'transparent';
                     ALTER TABLE donations ADD COLUMN memo_text TEXT;
                     {CREATE_NETWORK_STATE_SQL}
                     {CREATE_BLOCK_CHECKPOINTS_SQL}
                     PRAGMA user_version = {uv};"
                ))
                .unwrap();
            }
            let s4 = AuditStore::open(&v4_path).expect("migrate v4");
            let uv_after: i32 = s4
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(uv_after, CURRENT_SCHEMA_VERSION);
            assert_eq!(s4.donation_count().unwrap(), 2);
        }

        // Full current v5 schema with user_version = 0 (real PR #17 DB state).
        let v5_uv0_path = dir.join("v5_uv0.db");
        {
            let conn = Connection::open(&v5_uv0_path).unwrap();
            create_current_schema(&conn).unwrap();
            conn.execute(
                "INSERT INTO scan_runs (
                    network, endpoint, start_height, end_height, end_block_hash,
                    transparent_gap_limit, detected_count, newly_inserted, already_recorded,
                    scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks
                ) VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, ?1, 20, 0, 0, 0, 1700000000, NULL, NULL)",
                params!["ab".repeat(32)],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO scan_runs (
                    network, endpoint, start_height, end_height, end_block_hash,
                    transparent_gap_limit, detected_count, newly_inserted, already_recorded,
                    scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks
                ) VALUES ('regtest', 'http://127.0.0.1:28137', 11, 20, ?1, 20, 0, 0, 0, 1700000001, 1, 3)",
                params!["cd".repeat(32)],
            )
            .unwrap();
        }
        let s5 =
            AuditStore::open(&v5_uv0_path).expect("migrate full v5 schema with user_version=0");
        let uv5: i32 = s5
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv5, CURRENT_SCHEMA_VERSION);
        let snap5 = s5.load_report_snapshot(Some("regtest")).unwrap().unwrap();
        assert_eq!(
            snap5.missing_prev_hash_override,
            Some(StoredPrevHashOverrideSummary {
                used: true,
                affected_scan_runs: 1,
                missing_prev_hash_blocks: 3,
                unrecorded_scan_runs: 1,
            })
        );
        drop(s5);

        // Brand-new DB starts at CURRENT_SCHEMA_VERSION.
        let fresh_path = dir.join("fresh.db");
        let s_fresh = AuditStore::open(&fresh_path).expect("create fresh db");
        let uv_fresh: i32 = s_fresh
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv_fresh, CURRENT_SCHEMA_VERSION);
        drop(s_fresh);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue12_rejects_partial_foreign_future_and_missing_unique_or_fk_dbs() {
        let dir = temp_store_test_dir("mig_reject");

        // 1. Foreign DB.
        let foreign_db = dir.join("foreign.db");
        {
            let conn = Connection::open(&foreign_db).unwrap();
            conn.execute_batch("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);")
                .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&foreign_db).err(),
            Some(StoreError::InvalidSchema(_))
        ));

        // 2. Partial DB: only scan_runs (missing donations).
        let only_runs = dir.join("only_runs.db");
        {
            let conn = Connection::open(&only_runs).unwrap();
            conn.execute_batch(
                "CREATE TABLE scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    start_height INTEGER NOT NULL,
                    end_height INTEGER NOT NULL,
                    transparent_gap_limit INTEGER NOT NULL,
                    detected_count INTEGER NOT NULL,
                    newly_inserted INTEGER NOT NULL,
                    already_recorded INTEGER NOT NULL,
                    scanned_at_unix INTEGER NOT NULL
                );",
            )
            .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&only_runs).err(),
            Some(StoreError::InvalidSchema(_))
        ));

        // 3. Missing UNIQUE(network, txid, pool, output_index) constraint.
        let no_unique = dir.join("no_unique.db");
        {
            let conn = Connection::open(&no_unique).unwrap();
            conn.execute_batch(
                "CREATE TABLE scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    start_height INTEGER NOT NULL,
                    end_height INTEGER NOT NULL,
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
                    first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id)
                );",
            )
            .unwrap();
        }
        let err = AuditStore::open(&no_unique)
            .err()
            .expect("missing UNIQUE must fail closed");
        assert!(matches!(err, StoreError::InvalidSchema(msg) if msg.contains("UNIQUE")));

        // 4. Partial UNIQUE index only (not full constraint).
        let partial_unique = dir.join("partial_unique.db");
        {
            let conn = Connection::open(&partial_unique).unwrap();
            conn.execute_batch(
                "CREATE TABLE scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    start_height INTEGER NOT NULL,
                    end_height INTEGER NOT NULL,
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
                    first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id)
                );
                CREATE UNIQUE INDEX idx_partial ON donations(network, txid, pool, output_index) WHERE pool = 'sapling';",
            )
            .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&partial_unique).err(),
            Some(StoreError::InvalidSchema(_))
        ));

        // 5. Missing foreign key on donations.first_seen_run_id.
        let no_fk = dir.join("no_fk.db");
        {
            let conn = Connection::open(&no_fk).unwrap();
            conn.execute_batch(
                "CREATE TABLE scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    start_height INTEGER NOT NULL,
                    end_height INTEGER NOT NULL,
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
                    first_seen_run_id INTEGER NOT NULL,
                    UNIQUE(network, txid, pool, output_index)
                );",
            )
            .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&no_fk).err(),
            Some(StoreError::InvalidSchema(msg)) if msg.contains("foreign key")
        ));

        // 6. Half-migrated memo columns.
        let half_memo = dir.join("half_memo.db");
        {
            let conn = Connection::open(&half_memo).unwrap();
            seed_v1_schema(&conn);
            conn.execute_batch(
                "ALTER TABLE scan_runs ADD COLUMN end_block_hash TEXT NOT NULL DEFAULT '';
                 ALTER TABLE donations ADD COLUMN memo_status TEXT NOT NULL DEFAULT 'not_fetched';",
            )
            .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&half_memo).err(),
            Some(StoreError::InvalidSchema(_))
        ));

        // 7. Future user_version rejected on both read-write and read-only open.
        let future_db = dir.join("future.db");
        {
            let s = AuditStore::open(&future_db).unwrap();
            s.conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }
        assert!(matches!(
            AuditStore::open(&future_db).err(),
            Some(StoreError::UnsupportedSchemaVersion { found: 99, .. })
        ));
        assert!(matches!(
            AuditStore::open_read_only(&future_db).err(),
            Some(StoreError::UnsupportedSchemaVersion { found: 99, .. })
        ));

        // 8. Legacy v1 DB opened directly read-only fails cleanly requesting migration.
        let v1_ro = dir.join("v1_ro.db");
        {
            let conn = Connection::open(&v1_ro).unwrap();
            seed_v1_schema(&conn);
        }
        assert!(matches!(
            AuditStore::open_read_only(&v1_ro).err(),
            Some(StoreError::InvalidSchema(msg)) if msg.contains("read-write first")
        ));

        // 9. Empty DB opened read-only fails cleanly.
        let empty_ro = dir.join("empty.db");
        {
            let conn = Connection::open(&empty_ro).unwrap();
            drop(conn);
        }
        assert!(matches!(
            AuditStore::open_read_only(&empty_ro).err(),
            Some(StoreError::InvalidSchema(_))
        ));

        // 10. Orphaned FK violation caught by PRAGMA foreign_key_check.
        let fk_viol = dir.join("fk_viol.db");
        {
            let s = AuditStore::open(&fk_viol).unwrap();
            s.conn
                .execute_batch(
                    "PRAGMA foreign_keys = OFF;
                     INSERT INTO donations (
                         network, txid, pool, output_index, amount_zat, block_height,
                         detected, sender_identified, classification, limitations,
                         memo_status, memo_text, first_seen_run_id
                     ) VALUES (
                         'regtest', 'cc', 'sapling', 0, 1000, 1, 1, 0,
                         'Insufficient information / Unverifiable', 'none', 'not_fetched', NULL, 999
                     );",
                )
                .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&fk_viol).err(),
            Some(StoreError::InvalidSchema(msg)) if msg.contains("foreign key violation")
        ));

        // 11. Wrong column type (amount_zat TEXT instead of INTEGER).
        let bad_type_db = dir.join("bad_type.db");
        {
            let conn = Connection::open(&bad_type_db).unwrap();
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
                    scanned_at_unix INTEGER NOT NULL,
                    allow_missing_prev_hash INTEGER,
                    missing_prev_hash_blocks INTEGER
                );
                CREATE TABLE donations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network TEXT NOT NULL,
                    txid TEXT NOT NULL,
                    pool TEXT NOT NULL,
                    output_index INTEGER NOT NULL,
                    amount_zat TEXT NOT NULL,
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
        }
        assert!(matches!(
            AuditStore::open(&bad_type_db).err(),
            Some(StoreError::InvalidSchema(msg)) if msg.contains("invalid type")
        ));

        // 12. Missing NOT NULL constraint on required column (amount_zat nullable).
        let bad_null_db = dir.join("bad_null.db");
        {
            let conn = Connection::open(&bad_null_db).unwrap();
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
                    scanned_at_unix INTEGER NOT NULL,
                    allow_missing_prev_hash INTEGER,
                    missing_prev_hash_blocks INTEGER
                );
                CREATE TABLE donations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network TEXT NOT NULL,
                    txid TEXT NOT NULL,
                    pool TEXT NOT NULL,
                    output_index INTEGER NOT NULL,
                    amount_zat INTEGER,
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
        }
        assert!(matches!(
            AuditStore::open(&bad_null_db).err(),
            Some(StoreError::InvalidSchema(msg)) if msg.contains("NOT NULL")
        ));

        // 13. UNIQUE index with COLLATE NOCASE on txid must be rejected.
        let nocase_unique_db = dir.join("nocase_unique.db");
        {
            let conn = Connection::open(&nocase_unique_db).unwrap();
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
                    scanned_at_unix INTEGER NOT NULL,
                    allow_missing_prev_hash INTEGER,
                    missing_prev_hash_blocks INTEGER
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
                    UNIQUE(network, txid COLLATE NOCASE, pool, output_index)
                );",
            )
            .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&nocase_unique_db).err(),
            Some(StoreError::InvalidSchema(msg)) if msg.contains("BINARY UNIQUE")
        ));

        // 14. Unexpected SQLite VIEW must be rejected.
        let view_db = dir.join("with_view.db");
        {
            let s = AuditStore::open(&view_db).unwrap();
            s.conn
                .execute_batch("CREATE VIEW v_extra AS SELECT id FROM scan_runs;")
                .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&view_db).err(),
            Some(StoreError::InvalidSchema(msg)) if msg.contains("view")
        ));

        // 15. Unexpected SQLite TRIGGER must be rejected.
        let trigger_db = dir.join("with_trigger.db");
        {
            let s = AuditStore::open(&trigger_db).unwrap();
            s.conn
                .execute_batch(
                    "CREATE TRIGGER t_extra AFTER INSERT ON donations BEGIN SELECT 1; END;",
                )
                .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&trigger_db).err(),
            Some(StoreError::InvalidSchema(msg)) if msg.contains("trigger")
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue12_concurrent_opens_serialize_without_alter_table_race() {
        let dir = temp_store_test_dir("mig_concurrent");
        let db_path = dir.join("concurrent_v1.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            seed_v1_schema(&conn);
        }

        let thread_count = 8usize;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);
        for _ in 0..thread_count {
            let p = db_path.clone();
            let b = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let store = AuditStore::open(&p)?;
                let uv: i32 = store
                    .conn
                    .query_row("PRAGMA user_version", [], |r| r.get(0))?;
                let count = store.donation_count()?;
                Ok::<(i32, usize), StoreError>((uv, count))
            }));
        }

        for h in handles {
            let (uv, count) = h
                .join()
                .expect("migration thread panicked")
                .expect("concurrent open/migration must serialize cleanly");
            assert_eq!(uv, CURRENT_SCHEMA_VERSION);
            assert_eq!(count, 2);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue13_db_permissions_created_0600_tightened_on_open_and_checked_readonly() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_store_test_dir("db_perms");
        let db_path = dir.join("audit.db");
        let store = AuditStore::open(&db_path).expect("create db");
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "newly created DB must have mode 0600");
        assert!(check_permissive_db_files(&db_path).is_empty());
        drop(store);

        // Relax permissions on DB and sidecars to 0644.
        let journal_path = sqlite_sidecar_path(&db_path, "-journal");
        let wal_path = sqlite_sidecar_path(&db_path, "-wal");
        fs::write(&journal_path, b"").unwrap();
        if !wal_path.exists() {
            fs::write(&wal_path, b"").unwrap();
        }
        for target in [&db_path, &journal_path, &wal_path] {
            fs::set_permissions(target, fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Read-only open warns/detects without mutating existing permissions (preserves 0444/ro mounts).
        let warnings = check_permissive_db_files(&db_path);
        assert!(
            warnings.len() >= 3 && warnings.iter().all(|w| w.contains("overly permissive")),
            "expected permissive permission warnings on DB and sidecars, got: {warnings:?}"
        );
        let ro = AuditStore::open_read_only(&db_path).expect("open read-only succeeds");
        assert_eq!(ro.scan_run_count().unwrap(), 0);
        drop(ro);
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o644,
            "open_read_only must not mutate DB file permissions"
        );

        // Failure tightening permissive permissions fails closed with PermissiveDbPermissions.
        let err = tighten_db_file_permissions_with_hook(&db_path, |_| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        })
        .expect_err("tightening failure must fail closed");
        assert!(matches!(
            err,
            StoreError::PermissiveDbPermissions { mode: 0o644, .. }
        ));

        // Read-write open tightens DB and sidecars back to 0600.
        let rw = AuditStore::open(&db_path).expect("open read-write tightens permissions");
        assert_eq!(rw.scan_run_count().unwrap(), 0);
        drop(rw);
        for target in [&db_path, &journal_path, &wal_path] {
            if target.exists() {
                assert_eq!(
                    fs::metadata(target).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "read-write open must tighten '{}' to 0600",
                    target.display()
                );
            }
        }
        assert!(check_permissive_db_files(&db_path).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue12_open_read_only_rejects_unmigrated_v3_v4_and_uv0_without_disk_writes() {
        let dir = temp_store_test_dir("ro_unmigrated");

        let cases = [
            ("v3_uv0.db", 0, false, false),
            ("v4_uv0.db", 0, true, false),
            ("v4_uv4.db", 4, true, false),
            ("v5_uv0.db", 0, true, true),
        ];

        for (name, uv, has_v4_tables, has_v5_cols) in cases {
            let db_path = dir.join(name);
            let conn = Connection::open(&db_path).unwrap();
            if has_v5_cols {
                create_current_schema(&conn).unwrap();
            } else {
                seed_v1_schema(&conn);
                conn.execute_batch(
                    "ALTER TABLE scan_runs ADD COLUMN end_block_hash TEXT NOT NULL DEFAULT '';
                     ALTER TABLE donations ADD COLUMN memo_status TEXT NOT NULL DEFAULT 'not_fetched';
                     UPDATE donations SET memo_status = 'not_applicable' WHERE pool = 'transparent';
                     ALTER TABLE donations ADD COLUMN memo_text TEXT;",
                )
                .unwrap();
                if has_v4_tables {
                    conn.execute_batch(CREATE_NETWORK_STATE_SQL).unwrap();
                    conn.execute_batch(CREATE_BLOCK_CHECKPOINTS_SQL).unwrap();
                }
            }
            conn.execute_batch(&format!("PRAGMA user_version = {uv};"))
                .unwrap();
            drop(conn);

            let bytes_before = fs::read(&db_path).unwrap();
            let mtime_before = fs::metadata(&db_path).unwrap().modified().unwrap();

            let err = AuditStore::open_read_only(&db_path)
                .err()
                .expect("unmigrated DB must fail read-only open");
            assert!(
                matches!(&err, StoreError::InvalidSchema(msg) if msg.contains("open the database read-write first to migrate")),
                "case {name}: unexpected error: {err}"
            );

            assert_eq!(
                fs::read(&db_path).unwrap(),
                bytes_before,
                "case {name}: bytes changed"
            );
            assert_eq!(
                fs::metadata(&db_path).unwrap().modified().unwrap(),
                mtime_before,
                "case {name}: mtime changed"
            );
            assert!(
                !sqlite_sidecar_path(&db_path, "-wal").exists(),
                "case {name}: read-only open must not create -wal"
            );
            assert!(
                !sqlite_sidecar_path(&db_path, "-shm").exists(),
                "case {name}: read-only open must not create -shm"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue13_rollback_truncates_wal_after_sensitive_memo_deletion() {
        let dir = temp_store_test_dir("rollback_wal_truncate");
        let db_path = dir.join("memo_wal.db");
        let mut store = AuditStore::open(&db_path).expect("create db");
        let secret_memo = "SENSITIVE_MEMO_SENTINEL_994411";

        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"11".repeat(32),
                20,
                &[],
            )
            .unwrap();
        let payment = DetectedPayment {
            network: "regtest",
            txid: "aa".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: 15,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Sapling shielded transaction.",
            memo_status: MemoStatus::Text,
            memo_text: Some(secret_memo.to_string()),
        };
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                11,
                20,
                &"22".repeat(32),
                20,
                &[payment],
            )
            .unwrap();

        let wal_path = sqlite_sidecar_path(&db_path, "-wal");
        assert!(
            fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) > 0,
            "WAL must be non-empty before rollback"
        );

        let rolled = store.rollback_from_height("regtest", 11).expect("rollback");
        assert_eq!(rolled.deleted_donations, 1);

        let wal_len_after = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert_eq!(
            wal_len_after, 0,
            "WAL must be truncated to 0 bytes after rollback commit"
        );
        let wal_bytes = fs::read(&wal_path).unwrap_or_default();
        assert!(
            !wal_bytes
                .windows(secret_memo.len())
                .any(|w| w == secret_memo.as_bytes()),
            "deleted memo sentinel must not remain in -wal"
        );

        // Concurrent reader case: rollback still succeeds while a reader holds a snapshot.
        let payment2 = DetectedPayment {
            network: "regtest",
            txid: "bb".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 25_000_000,
            block_height: 18,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Sapling shielded transaction.",
            memo_status: MemoStatus::Text,
            memo_text: Some("CONCURRENT_MEMO_SENTINEL".to_string()),
        };
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                11,
                20,
                &"33".repeat(32),
                20,
                &[payment2],
            )
            .unwrap();
        let reader = AuditStore::open_read_only(&db_path).expect("open reader");
        let rtx = reader.conn.unchecked_transaction().unwrap();
        let _cnt: i64 = rtx
            .query_row("SELECT COUNT(*) FROM donations", [], |r| r.get(0))
            .unwrap();

        let rolled_busy = store
            .rollback_from_height("regtest", 11)
            .expect("rollback must succeed even with concurrent reader");
        assert_eq!(rolled_busy.deleted_donations, 1);

        drop(rtx);
        drop(reader);
        // Once reader closes, a subsequent checkpoint truncates WAL cleanly.
        let (busy, _, _): (i64, i64, i64) = store
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(busy, 0);
        assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue13_db_parent_dir_new_is_0700_and_existing_is_preserved() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_store_test_dir("db_parent_0700");
        let existing_parent = dir.join("existing_0755");
        fs::create_dir_all(&existing_parent).unwrap();
        fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o755)).unwrap();

        let db_path = existing_parent
            .join("new_sub_a")
            .join("new_sub_b")
            .join("audit.db");
        let store = AuditStore::open(&db_path).expect("create db in nested new dirs");
        drop(store);

        assert_eq!(
            fs::metadata(&existing_parent).unwrap().permissions().mode() & 0o777,
            0o755,
            "existing parent directory mode must be preserved"
        );
        assert_eq!(
            fs::metadata(existing_parent.join("new_sub_a"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "newly created intermediate DB parent dir must be 0700"
        );
        assert_eq!(
            fs::metadata(existing_parent.join("new_sub_a").join("new_sub_b"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "newly created leaf DB parent dir must be 0700"
        );
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "newly created DB file must be 0600"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue12_open_rw_does_not_modify_foreign_or_future_db_bytes_mtime_or_mode() {
        let dir = temp_store_test_dir("rw_no_touch_foreign_future");

        let foreign_db = dir.join("foreign.db");
        {
            let conn = Connection::open(&foreign_db).unwrap();
            conn.execute_batch("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);")
                .unwrap();
        }
        let future_db = dir.join("future.db");
        {
            let conn = Connection::open(&future_db).unwrap();
            create_current_schema(&conn).unwrap();
            conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }

        for (db_path, expect_future) in [(&foreign_db, false), (&future_db, true)] {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(db_path, fs::Permissions::from_mode(0o644)).unwrap();
            }
            let bytes_before = fs::read(db_path).unwrap();
            let mtime_before = fs::metadata(db_path).unwrap().modified().unwrap();

            let err = AuditStore::open(db_path)
                .err()
                .expect("foreign/future DB must fail closed");
            if expect_future {
                assert!(matches!(
                    err,
                    StoreError::UnsupportedSchemaVersion { found: 99, .. }
                ));
            } else {
                assert!(matches!(err, StoreError::InvalidSchema(_)));
            }

            assert_eq!(
                fs::read(db_path).unwrap(),
                bytes_before,
                "bytes must not change"
            );
            assert_eq!(
                fs::metadata(db_path).unwrap().modified().unwrap(),
                mtime_before,
                "mtime must not change"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(db_path).unwrap().permissions().mode() & 0o777,
                    0o644,
                    "mode must not be tightened on rejected foreign/future DB"
                );
            }
            assert!(
                !sqlite_sidecar_path(db_path, "-wal").exists(),
                "must not create -wal on rejected foreign/future DB"
            );
            assert!(
                !sqlite_sidecar_path(db_path, "-shm").exists(),
                "must not create -shm on rejected foreign/future DB"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue5_unknown_db_classification_fails_closed() {
        for bad_label in ["No known risk indicators detected", "Unknown custom label"] {
            let mut store = AuditStore::open_in_memory().expect("open in-memory db");
            let payment = DetectedPayment {
                network: "regtest",
                txid: "cc".repeat(32),
                pool: DetectedPool::Transparent,
                output_index: 0,
                amount_zat: 10_000,
                block_height: 10,
                detected: true,
                sender_identified: true,
                classification: PaymentClassification::NoRiskIndicators,
                limitations: "Transparent inputs are observable on-chain.",
                memo_status: MemoStatus::NotApplicable,
                memo_text: None,
            };
            store
                .record_scan_run(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    20,
                    &"11".repeat(32),
                    20,
                    std::slice::from_ref(&payment),
                )
                .expect("seed baseline row");

            store
                .conn
                .execute(
                    "UPDATE donations SET classification = ?1",
                    params![bad_label],
                )
                .expect("inject unknown classification");

            assert!(matches!(
                store.list_donations("regtest"),
                Err(StoreError::InvalidStoredClassification(ref v)) if v == bad_label
            ));
            assert!(matches!(
                store.load_report_snapshot(Some("regtest")),
                Err(StoreError::InvalidStoredClassification(ref v)) if v == bad_label
            ));
            assert!(matches!(
                store.record_scan_run(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    20,
                    &"11".repeat(32),
                    20,
                    std::slice::from_ref(&payment),
                ),
                Err(StoreError::InvalidStoredClassification(ref v)) if v == bad_label
            ));
        }
    }

    #[test]
    fn issue15_migration_v5_to_v6_and_pool_coverage_aggregation() {
        let dir = temp_store_test_dir("issue15_v5_to_v6");
        let db_path = dir.join("v5.db");
        {
            let conn = Connection::open(&db_path).expect("seed v5 db");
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
                    scanned_at_unix INTEGER NOT NULL,
                    allow_missing_prev_hash INTEGER,
                    missing_prev_hash_blocks INTEGER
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
                );
                CREATE TABLE network_state (
                    network TEXT PRIMARY KEY,
                    pending_rollback_height INTEGER,
                    max_used_transparent_index INTEGER
                );
                CREATE TABLE block_checkpoints (
                    network TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    block_hash TEXT NOT NULL,
                    PRIMARY KEY (network, height)
                );
                PRAGMA user_version = 5;",
            )
            .expect("create v5 schema");
            conn.execute(
                "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks)
                 VALUES ('regtest', 'http://127.0.0.1:28137', 1, 50, ?1, 20, 0, 0, 0, 1700000000, 0, 0)",
                params!["aa".repeat(32)],
            )
            .expect("insert v5 run");
        }

        // Opening read-only refuses unmigrated v5 DB without disk writes.
        assert!(matches!(
            AuditStore::open_read_only(&db_path),
            Err(StoreError::InvalidSchema(_))
        ));

        // Opening read-write migrates v5 -> v6 while keeping legacy pool flags NULL (not_recorded).
        let store = AuditStore::open(&db_path).expect("migrate v5 to v6");
        let uv: i32 = store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv, CURRENT_SCHEMA_VERSION);
        let snap_legacy = store
            .load_report_snapshot(Some("regtest"))
            .unwrap()
            .expect("snapshot exists");
        assert_eq!(
            snap_legacy.pool_coverage.transparent.status,
            StoredPoolCoverageStatus::NotRecorded
        );
        assert_eq!(
            snap_legacy.pool_coverage.sapling.status,
            StoredPoolCoverageStatus::NotRecorded
        );

        // Recording a run with explicit pool flags produces partial / scanned / not_scanned.
        let mut store2 = AuditStore::open_in_memory().expect("open mem db");
        store2
            .record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                50,
                &"bb".repeat(32),
                20,
                &[],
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
                Some(ScanRunIntegrity::default()),
            )
            .expect("record run 1");
        store2
            .record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                51,
                100,
                &"cc".repeat(32),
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
                Some(ScanRunIntegrity::default()),
            )
            .expect("record run 2");
        let snap = store2
            .load_report_snapshot(Some("regtest"))
            .unwrap()
            .expect("snapshot");
        assert_eq!(
            snap.pool_coverage.transparent.status,
            StoredPoolCoverageStatus::Scanned
        );
        assert_eq!(
            snap.pool_coverage.transparent.scanned_ranges,
            vec![(1, 100)]
        );
        assert_eq!(
            snap.pool_coverage.sapling.status,
            StoredPoolCoverageStatus::Partial
        );
        assert_eq!(snap.pool_coverage.sapling.scanned_ranges, vec![(1, 50)]);
        assert_eq!(
            snap.pool_coverage.orchard.status,
            StoredPoolCoverageStatus::NotScanned
        );
        assert_eq!(
            snap.pool_coverage.ironwood.status,
            StoredPoolCoverageStatus::NotScanned
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue8_issue22_migration_6_to_7_preserves_rows_null_semantics_and_downgrade_safety() {
        let dir = temp_store_test_dir("issue8_22_mig_6_to_7");
        let db_path = dir.join("audit.db");

        // 1. Seed a v6 database with one existing scan_run and no v7 scan-integrity columns.
        {
            let conn = Connection::open(&db_path).expect("create v6 db");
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
                    scanned_at_unix INTEGER NOT NULL,
                    allow_missing_prev_hash INTEGER,
                    missing_prev_hash_blocks INTEGER,
                    scanned_transparent INTEGER,
                    scanned_sapling INTEGER,
                    scanned_orchard INTEGER,
                    scanned_ironwood INTEGER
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
                );
                CREATE TABLE network_state (
                    network TEXT PRIMARY KEY,
                    pending_rollback_height INTEGER,
                    max_used_transparent_index INTEGER
                );
                CREATE TABLE block_checkpoints (
                    network TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    block_hash TEXT NOT NULL,
                    PRIMARY KEY (network, height)
                );
                PRAGMA user_version = 6;",
            )
            .expect("create v6 schema");
            conn.execute(
                "INSERT INTO scan_runs (
                    network, endpoint, start_height, end_height, end_block_hash,
                    transparent_gap_limit, detected_count, newly_inserted, already_recorded,
                    scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks,
                    scanned_transparent, scanned_sapling, scanned_orchard, scanned_ironwood
                 ) VALUES ('regtest', 'http://127.0.0.1:28137', 1, 50, ?1, 20, 0, 0, 0, 1700000000, 0, 0, 1, 1, 1, 1)",
                params!["aa".repeat(32)],
            )
            .expect("insert v6 run");
        }

        // 2. Read-only open refuses unmigrated v6 DB without writing or migrating.
        assert!(matches!(
            AuditStore::open_read_only(&db_path),
            Err(StoreError::InvalidSchema(_))
        ));
        {
            let ro = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .expect("raw ro open");
            let uv_still_6: i32 = ro
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(uv_still_6, 6);
        }

        // 3. Read-write open migrates v6 -> v7 preserving rows and leaving v7 columns NULL.
        let mut store = AuditStore::open(&db_path).expect("migrate v6 to v7");
        let uv: i32 = store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv, CURRENT_SCHEMA_VERSION);

        let (q, u, e, r): (Option<i64>, Option<i64>, Option<i64>, Option<i64>) = store
            .conn
            .query_row(
                "SELECT quarantined_transparent_txs, sapling_activation_override_used,
                        sapling_expected_activation_height, sapling_reported_activation_height
                 FROM scan_runs WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!((q, u, e, r), (None, None, None, None));

        let snap_only_legacy = store
            .load_report_snapshot(Some("regtest"))
            .unwrap()
            .expect("snapshot exists");
        assert!(
            snap_only_legacy.scan_integrity.is_none(),
            "all-NULL legacy rows must yield scan_integrity = None (not recorded)"
        );

        // 4. Adding a recorded v7 run produces Some(scan_integrity) with unrecorded_scan_runs = 1.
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
                    sapling: true,
                    orchard: true,
                    ironwood: true,
                }),
                Some(ScanRunIntegrity {
                    quarantined_transparent_txs: 2,
                    sapling_activation_override: SaplingActivationOverrideRecord {
                        used: true,
                        expected_height: Some(280_000),
                        reported_height: Some(123),
                    },
                }),
            )
            .expect("record v7 run");
        let snap_mixed = store
            .load_report_snapshot(Some("regtest"))
            .unwrap()
            .expect("mixed snapshot");
        let si = snap_mixed
            .scan_integrity
            .expect("mixed snapshot has recorded run");
        assert!(si.quarantine.transparent_stream_incomplete);
        assert_eq!(si.quarantine.quarantined_txs, 2);
        assert_eq!(si.quarantine.affected_scan_runs, 1);
        assert_eq!(si.quarantine.affected_height_ranges, vec![(51, 100)]);
        assert!(si.sapling_activation_override.used);
        assert_eq!(si.sapling_activation_override.affected_scan_runs, 1);
        assert_eq!(
            si.sapling_activation_override.expected_height,
            Some(280_000)
        );
        assert_eq!(si.sapling_activation_override.reported_heights, vec![123]);
        assert_eq!(si.unrecorded_scan_runs, 1);

        // 5. Downgrade safety: refuse newer user_version on both RW and RO without mutating DB.
        drop(store);
        let future_version = CURRENT_SCHEMA_VERSION + 1;
        let future_path = dir.join("future_next.db");
        {
            let conn = Connection::open(&future_path).expect("create future db");
            conn.execute_batch(&format!("PRAGMA user_version = {future_version};"))
                .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&future_path),
            Err(StoreError::UnsupportedSchemaVersion {
                found,
                max_supported,
            }) if found == future_version && max_supported == CURRENT_SCHEMA_VERSION
        ));
        assert!(matches!(
            AuditStore::open_read_only(&future_path),
            Err(StoreError::UnsupportedSchemaVersion {
                found,
                max_supported,
            }) if found == future_version && max_supported == CURRENT_SCHEMA_VERSION
        ));

        // 6. Corrupt partial v7 schema (only one integrity column) fails closed.
        let partial_path = dir.join("partial_v7.db");
        {
            let conn = Connection::open(&partial_path).expect("create partial db");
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
                    scanned_at_unix INTEGER NOT NULL,
                    quarantined_transparent_txs INTEGER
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
                    first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
                    UNIQUE(network, txid, pool, output_index)
                );
                PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        assert!(matches!(
            AuditStore::open(&partial_path),
            Err(StoreError::InvalidSchema(_))
        ));

        // 7. Reject writing contradictory Sapling override metadata (used=true with equal heights
        //    or used=false with heights present).
        let mut mem = AuditStore::open_in_memory().expect("open mem");
        assert!(matches!(
            mem.record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"cc".repeat(32),
                20,
                &[],
                &[],
                None,
                None,
                Some((false, 0)),
                None,
                Some(ScanRunIntegrity {
                    quarantined_transparent_txs: 0,
                    sapling_activation_override: SaplingActivationOverrideRecord {
                        used: true,
                        expected_height: Some(280_000),
                        reported_height: Some(280_000),
                    },
                }),
            ),
            Err(StoreError::CorruptScanRunMetadata { .. })
        ));
        assert!(matches!(
            mem.record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                10,
                &"cc".repeat(32),
                20,
                &[],
                &[],
                None,
                None,
                Some((false, 0)),
                None,
                Some(ScanRunIntegrity {
                    quarantined_transparent_txs: 0,
                    sapling_activation_override: SaplingActivationOverrideRecord {
                        used: false,
                        expected_height: Some(280_000),
                        reported_height: None,
                    },
                }),
            ),
            Err(StoreError::CorruptScanRunMetadata { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue8_issue22_scan_integrity_aggregation_rescans_and_rollback() {
        let mut store = AuditStore::open_in_memory().expect("open mem");
        let pools = Some(ScannedPools {
            transparent: true,
            sapling: true,
            orchard: true,
            ironwood: true,
        });

        // Run 1: clean heights 1..=50.
        store
            .record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                50,
                &"11".repeat(32),
                20,
                &[],
                &[(50, "11".repeat(32))],
                None,
                None,
                Some((false, 0)),
                pools,
                Some(ScanRunIntegrity::default()),
            )
            .expect("run 1");

        // Run 2: heights 51..=100 with 1 quarantined tx and Sapling override.
        store
            .record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                51,
                100,
                &"22".repeat(32),
                20,
                &[],
                &[(100, "22".repeat(32))],
                None,
                None,
                Some((false, 0)),
                pools,
                Some(ScanRunIntegrity {
                    quarantined_transparent_txs: 1,
                    sapling_activation_override: SaplingActivationOverrideRecord {
                        used: true,
                        expected_height: Some(280_000),
                        reported_height: Some(123),
                    },
                }),
            )
            .expect("run 2");

        // Overlapping clean rescan over 51..=100 does not double-count quarantine or override.
        store
            .record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                51,
                100,
                &"22".repeat(32),
                20,
                &[],
                &[],
                None,
                None,
                Some((false, 0)),
                pools,
                Some(ScanRunIntegrity::default()),
            )
            .expect("clean rescan run 3");

        let snap_before = store
            .load_report_snapshot(Some("regtest"))
            .unwrap()
            .unwrap();
        let si_before = snap_before.scan_integrity.unwrap();
        assert_eq!(si_before.quarantine.quarantined_txs, 1);
        assert_eq!(si_before.quarantine.affected_scan_runs, 1);
        assert_eq!(si_before.quarantine.affected_height_ranges, vec![(51, 100)]);
        assert!(si_before.sapling_activation_override.used);
        assert_eq!(si_before.sapling_activation_override.affected_scan_runs, 1);

        // Rollback from height 51 removes run 2 & run 3 completely (non-surviving).
        let rb = store.rollback_from_height("regtest", 51).expect("rollback");
        assert_eq!(rb.deleted_scan_runs, 2);

        // Complete recovery with a clean run covering 51..=100.
        store
            .record_scan_run_full(
                "regtest",
                "http://127.0.0.1:28137",
                51,
                100,
                &"33".repeat(32),
                20,
                &[],
                &[(100, "33".repeat(32))],
                None,
                None,
                Some((false, 0)),
                pools,
                Some(ScanRunIntegrity::default()),
            )
            .expect("recovery run 4");

        let snap_after = store
            .load_report_snapshot(Some("regtest"))
            .unwrap()
            .unwrap();
        let si_after = snap_after.scan_integrity.unwrap();
        assert!(!si_after.quarantine.transparent_stream_incomplete);
        assert_eq!(si_after.quarantine.quarantined_txs, 0);
        assert_eq!(si_after.quarantine.affected_scan_runs, 0);
        assert!(si_after.quarantine.affected_height_ranges.is_empty());
        assert!(!si_after.sapling_activation_override.used);
        assert_eq!(si_after.sapling_activation_override.affected_scan_runs, 0);
        assert_eq!(si_after.sapling_activation_override.expected_height, None);
        assert!(
            si_after
                .sapling_activation_override
                .reported_heights
                .is_empty()
        );
        assert_eq!(si_after.unrecorded_scan_runs, 0);
    }

    fn issue13_sample_memo_payments(memo_a: &str, memo_b: &str) -> Vec<DetectedPayment> {
        vec![
            DetectedPayment {
                network: "regtest",
                txid: "11".repeat(32),
                pool: DetectedPool::Sapling,
                output_index: 0,
                amount_zat: 50_000_000,
                block_height: 10,
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: crate::scanner::shielded_limitations(DetectedPool::Sapling, true),
                memo_status: MemoStatus::Text,
                memo_text: Some(memo_a.to_string()),
            },
            DetectedPayment {
                network: "regtest",
                txid: "22".repeat(32),
                pool: DetectedPool::Ironwood,
                output_index: 2,
                amount_zat: 100_000_000,
                block_height: 11,
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: crate::scanner::shielded_limitations(DetectedPool::Ironwood, true),
                memo_status: MemoStatus::Text,
                memo_text: Some(memo_b.to_string()),
            },
            DetectedPayment {
                network: "regtest",
                txid: "33".repeat(32),
                pool: DetectedPool::Transparent,
                output_index: 0,
                amount_zat: 25_000_000,
                block_height: 12,
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: "Transparent output funded from a shielded pool.",
                memo_status: MemoStatus::NotApplicable,
                memo_text: None,
            },
        ]
    }

    fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn issue13_fail_closed_matrix_encrypted_memos_never_leak() {
        let dir = temp_store_test_dir("issue13_matrix");
        let db_path = dir.join("enc.db");
        let key = MemoKey::from_bytes([0x41u8; 32]);
        let wrong_key = MemoKey::from_bytes([0x42u8; 32]);
        let memo_a = "SECRET_MEMO_ALPHA_9981";
        let memo_b = "SECRET_MEMO_BETA_7742";
        let payments = issue13_sample_memo_payments(memo_a, memo_b);

        {
            let mut store = AuditStore::open(&db_path).expect("open db");
            store.set_memo_key(MemoKey::from_bytes(*key.as_bytes()));
            store
                .record_scan_run(
                    "regtest",
                    "http://127.0.0.1:28137",
                    1,
                    20,
                    &"aa".repeat(32),
                    20,
                    &payments,
                )
                .expect("record encrypted payments");
            let _: (i64, i64, i64) = store
                .conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .expect("checkpoint");
        }

        // Raw DB bytes must not contain either plaintext memo, and memo_text column must be NULL.
        let raw_db = fs::read(&db_path).expect("read raw db");
        assert!(!bytes_contain(&raw_db, memo_a.as_bytes()));
        assert!(!bytes_contain(&raw_db, memo_b.as_bytes()));
        {
            let conn = Connection::open(&db_path).unwrap();
            let non_null_text: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM donations WHERE memo_text IS NOT NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(non_null_text, 0);
            let enc_rows: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM donations WHERE memo_ciphertext IS NOT NULL AND memo_nonce IS NOT NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(enc_rows, 2);
        }

        // 1. Encrypted rows + no key -> MemoKeyRequired (no leakage).
        {
            let store = AuditStore::open_read_only(&db_path).expect("ro open");
            let err = store
                .load_report_snapshot(Some("regtest"))
                .expect_err("no key must fail closed");
            assert!(matches!(err, StoreError::MemoKeyRequired { .. }), "{err}");
            assert!(!err.to_string().contains(memo_a));
            assert!(!err.to_string().contains(memo_b));
        }

        // 2. Encrypted rows + wrong key -> MemoDecryptionFailed (no leakage).
        {
            let mut store = AuditStore::open_read_only(&db_path).expect("ro open");
            store.set_memo_key(MemoKey::from_bytes(*wrong_key.as_bytes()));
            let err = store
                .load_report_snapshot(Some("regtest"))
                .expect_err("wrong key must fail closed");
            assert!(
                matches!(err, StoreError::MemoDecryptionFailed { .. }),
                "{err}"
            );
            assert!(!err.to_string().contains(memo_a));
            // Also fails closed when redacted export is given an explicit wrong key.
            let red_err = store
                .load_report_snapshot_for_export(Some("regtest"), false)
                .expect_err("wrong key on redacted export must fail closed");
            assert!(
                matches!(red_err, StoreError::MemoDecryptionFailed { .. }),
                "{red_err}"
            );
        }

        // Helper to clone DB for destructive mutation cases.
        let clone_db = |name: &str| -> PathBuf {
            let p = dir.join(name);
            fs::copy(&db_path, &p).expect("clone db");
            p
        };

        // 3. Tampered ciphertext byte -> MemoDecryptionFailed.
        let tampered_db = clone_db("tampered.db");
        {
            let conn = Connection::open(&tampered_db).unwrap();
            let mut ct: Vec<u8> = conn
                .query_row(
                    "SELECT memo_ciphertext FROM donations WHERE txid = ?1",
                    params!["11".repeat(32)],
                    |r| r.get(0),
                )
                .unwrap();
            ct[0] ^= 0x5a;
            conn.execute(
                "UPDATE donations SET memo_ciphertext = ?1 WHERE txid = ?2",
                params![ct, "11".repeat(32)],
            )
            .unwrap();
        }
        {
            let mut store = AuditStore::open_read_only(&tampered_db).unwrap();
            store.set_memo_key(MemoKey::from_bytes(*key.as_bytes()));
            let err = store
                .load_report_snapshot(Some("regtest"))
                .expect_err("tampered ciphertext must fail closed");
            assert!(
                matches!(err, StoreError::MemoDecryptionFailed { .. }),
                "{err}"
            );
            assert!(!err.to_string().contains(memo_a));
        }

        // 4. Transplanted ciphertext + nonce to another row -> MemoDecryptionFailed (AAD mismatch).
        let transplant_db = clone_db("transplant.db");
        {
            let conn = Connection::open(&transplant_db).unwrap();
            let (ct_b, nonce_b): (Vec<u8>, Vec<u8>) = conn
                .query_row(
                    "SELECT memo_ciphertext, memo_nonce FROM donations WHERE txid = ?1",
                    params!["22".repeat(32)],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            conn.execute(
                "UPDATE donations SET memo_ciphertext = ?1, memo_nonce = ?2 WHERE txid = ?3",
                params![ct_b, nonce_b, "11".repeat(32)],
            )
            .unwrap();
        }
        {
            let mut store = AuditStore::open_read_only(&transplant_db).unwrap();
            store.set_memo_key(MemoKey::from_bytes(*key.as_bytes()));
            let err = store
                .load_report_snapshot(Some("regtest"))
                .expect_err("transplanted ciphertext must fail closed");
            assert!(
                matches!(err, StoreError::MemoDecryptionFailed { .. }),
                "{err}"
            );
            assert!(!err.to_string().contains(memo_b));
        }

        // 5. Missing nonce -> CorruptMemoStorage (rejected on open and snapshot load).
        let missing_nonce_db = clone_db("missing_nonce.db");
        {
            let conn = Connection::open(&missing_nonce_db).unwrap();
            conn.execute(
                "UPDATE donations SET memo_nonce = NULL WHERE txid = ?1",
                params!["11".repeat(32)],
            )
            .unwrap();
        }
        assert!(matches!(
            AuditStore::open_read_only(&missing_nonce_db),
            Err(StoreError::CorruptMemoStorage { .. })
        ));
        assert!(matches!(
            AuditStore::open(&missing_nonce_db),
            Err(StoreError::CorruptMemoStorage { .. })
        ));

        // 6. Both memo_text AND encrypted columns set -> CorruptMemoStorage.
        let both_db = clone_db("both_cols.db");
        {
            let conn = Connection::open(&both_db).unwrap();
            conn.execute(
                "UPDATE donations SET memo_text = 'LEAK_GUARD' WHERE txid = ?1",
                params!["11".repeat(32)],
            )
            .unwrap();
        }
        let both_err = AuditStore::open_read_only(&both_db)
            .err()
            .expect("both-columns row must fail closed");
        assert!(matches!(both_err, StoreError::CorruptMemoStorage { .. }));
        assert!(!both_err.to_string().contains("LEAK_GUARD"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue13_rescan_idempotency_not_fetched_upgrade_and_conflict_detection_encrypted() {
        let mut store = AuditStore::open_in_memory().expect("open mem db");
        let key = MemoKey::from_bytes([0x55u8; 32]);
        let wrong_key = MemoKey::from_bytes([0x66u8; 32]);
        let memo_a = "ENCRYPTED_CONFLICT_ALPHA";
        let memo_b = "ENCRYPTED_CONFLICT_BETA";
        let payments = issue13_sample_memo_payments(memo_a, memo_b);

        store.set_memo_key(MemoKey::from_bytes(*key.as_bytes()));
        let first = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"aa".repeat(32),
                20,
                &payments,
            )
            .expect("first encrypted scan");
        assert_eq!(
            first,
            PersistCounts {
                newly_inserted: 3,
                already_recorded: 0,
            }
        );

        // Rescan with same key is idempotent.
        let second = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"aa".repeat(32),
                20,
                &payments,
            )
            .expect("idempotent encrypted rescan");
        assert_eq!(
            second,
            PersistCounts {
                newly_inserted: 0,
                already_recorded: 3,
            }
        );

        // Rescan with conflicting memo fails closed without leaking plaintext.
        let mut conflicting = payments.clone();
        conflicting[0].memo_text = Some("DIFFERENT_INCOMING_MEMO".to_string());
        let conflict_err = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"aa".repeat(32),
                20,
                &conflicting,
            )
            .expect_err("memo conflict must fail closed");
        assert!(matches!(
            conflict_err,
            StoreError::ConflictingDonation { .. }
        ));
        assert!(!conflict_err.to_string().contains(memo_a));
        assert!(!conflict_err.to_string().contains("DIFFERENT_INCOMING_MEMO"));

        // Rescan without key fails closed with MemoKeyRequired.
        store.clear_memo_key();
        let no_key_err = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"aa".repeat(32),
                20,
                &payments,
            )
            .expect_err("rescan without key must fail closed");
        assert!(matches!(no_key_err, StoreError::MemoKeyRequired { .. }));

        // Rescan with wrong key fails closed with MemoDecryptionFailed.
        store.set_memo_key(wrong_key);
        let wrong_err = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"aa".repeat(32),
                20,
                &payments,
            )
            .expect_err("rescan with wrong key must fail closed");
        assert!(matches!(wrong_err, StoreError::MemoDecryptionFailed { .. }));

        // Upgrade from not_fetched -> Text stores encrypted when memo_key is configured.
        store.set_memo_key(key);
        let tx_upg = "44".repeat(32);
        let nf = DetectedPayment {
            network: "regtest",
            txid: tx_upg.clone(),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 10_000_000,
            block_height: 15,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: crate::scanner::shielded_limitations(DetectedPool::Sapling, false),
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"aa".repeat(32),
                20,
                &[nf],
            )
            .expect("insert not_fetched");
        let upg = DetectedPayment {
            network: "regtest",
            txid: tx_upg.clone(),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 10_000_000,
            block_height: 15,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: crate::scanner::shielded_limitations(DetectedPool::Sapling, true),
            memo_status: MemoStatus::Text,
            memo_text: Some("UPGRADED_SECRET_MEMO".to_string()),
        };
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                20,
                &"aa".repeat(32),
                20,
                &[upg],
            )
            .expect("upgrade to encrypted memo");
        let (pt_col, ct_len, nonce_len): (Option<String>, i64, i64) = store
            .conn
            .query_row(
                "SELECT memo_text, length(memo_ciphertext), length(memo_nonce) FROM donations WHERE txid = ?1",
                params![tx_upg],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(pt_col, None);
        assert!(ct_len >= MEMO_TAG_LEN as i64);
        assert_eq!(nonce_len, MEMO_NONCE_LEN as i64);
    }

    #[test]
    fn issue13_scan_refuses_mixed_memo_modes_and_mixed_keys_on_new_text_memos() {
        let mut store = AuditStore::open_in_memory().expect("open mem db");
        let key = MemoKey::from_bytes([0x71u8; 32]);
        let wrong_key = MemoKey::from_bytes([0x72u8; 32]);
        let existing_memo = "EXISTING_ENCRYPTED_DONOR_NOTE_101";
        let new_memo = "NEW_DISTINCT_DONOR_NOTE_202";

        let initial_payment = DetectedPayment {
            network: "regtest",
            txid: "a1".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: 10,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: crate::scanner::shielded_limitations(DetectedPool::Sapling, true),
            memo_status: MemoStatus::Text,
            memo_text: Some(existing_memo.to_string()),
        };

        store.set_memo_key(MemoKey::from_bytes(*key.as_bytes()));
        let first = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                15,
                &"aa".repeat(32),
                20,
                &[initial_payment],
            )
            .expect("initial encrypted scan");
        assert_eq!(first.newly_inserted, 1);

        let new_distinct_text_payment = DetectedPayment {
            network: "regtest",
            txid: "b2".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 1,
            amount_zat: 75_000_000,
            block_height: 18,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: crate::scanner::shielded_limitations(DetectedPool::Ironwood, true),
            memo_status: MemoStatus::Text,
            memo_text: Some(new_memo.to_string()),
        };

        let count_rows = |store: &AuditStore| -> (i64, i64) {
            let donations: i64 = store
                .conn
                .query_row("SELECT COUNT(*) FROM donations", [], |r| r.get(0))
                .unwrap();
            let runs: i64 = store
                .conn
                .query_row("SELECT COUNT(*) FROM scan_runs", [], |r| r.get(0))
                .unwrap();
            (donations, runs)
        };

        // 1. Encrypted DB + new distinct text memo + no key -> fails closed and inserts nothing.
        store.clear_memo_key();
        let no_key_err = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                16,
                25,
                &"bb".repeat(32),
                20,
                std::slice::from_ref(&new_distinct_text_payment),
            )
            .expect_err("scanning new text memo without key into encrypted DB must fail closed");
        assert!(
            matches!(no_key_err, StoreError::MemoKeyRequired { .. }),
            "unexpected error: {no_key_err}"
        );
        let no_key_msg = no_key_err.to_string();
        assert!(no_key_msg.contains("--memo-key"));
        assert!(!no_key_msg.contains(existing_memo));
        assert!(!no_key_msg.contains(new_memo));
        assert_eq!(count_rows(&store), (1, 1));

        // 2. Encrypted DB + new distinct text memo + wrong key -> fails closed and inserts nothing.
        store.set_memo_key(wrong_key);
        let wrong_key_err = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                16,
                25,
                &"bb".repeat(32),
                20,
                std::slice::from_ref(&new_distinct_text_payment),
            )
            .expect_err("scanning new text memo with wrong key into encrypted DB must fail closed");
        assert!(
            matches!(wrong_key_err, StoreError::MemoDecryptionFailed { .. }),
            "unexpected error: {wrong_key_err}"
        );
        let wrong_key_msg = wrong_key_err.to_string();
        assert!(!wrong_key_msg.contains(existing_memo));
        assert!(!wrong_key_msg.contains(new_memo));
        assert_eq!(count_rows(&store), (1, 1));

        // 3. Encrypted DB + new distinct non-text memo + no key -> still succeeds.
        store.clear_memo_key();
        let non_text_payment = DetectedPayment {
            network: "regtest",
            txid: "c3".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 12_000_000,
            block_height: 17,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: crate::scanner::shielded_limitations(DetectedPool::Sapling, false),
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };
        let non_text_res = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                16,
                17,
                &"cc".repeat(32),
                20,
                &[non_text_payment],
            )
            .expect("scanning not_fetched payment without key into encrypted DB must succeed");
        assert_eq!(non_text_res.newly_inserted, 1);
        assert_eq!(count_rows(&store), (2, 2));

        // 4. Encrypted DB + new distinct text memo + correct key -> succeeds and both memos decrypt.
        store.set_memo_key(key);
        let ok_res = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                18,
                25,
                &"dd".repeat(32),
                20,
                &[new_distinct_text_payment],
            )
            .expect("scanning new text memo with matching key must succeed");
        assert_eq!(ok_res.newly_inserted, 1);
        assert_eq!(count_rows(&store), (3, 3));

        let non_null_text: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM donations WHERE memo_text IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(non_null_text, 0);

        let snap = store
            .load_report_snapshot(Some("regtest"))
            .expect("load snapshot with correct key")
            .expect("snapshot present");
        let memos: Vec<Option<&str>> = snap
            .donations
            .iter()
            .map(|d| d.memo_text.as_deref())
            .collect();
        assert!(memos.contains(&Some(existing_memo)));
        assert!(memos.contains(&Some(new_memo)));
    }

    #[test]
    fn issue13_migration_v7_to_v8_encrypt_in_place_checkpoint_and_rollback() {
        let dir = temp_store_test_dir("issue13_v7_v8");
        let db_path = dir.join("legacy_v7.db");
        let memo_1 = "V7_PLAINTEXT_MEMO_ONE_5531";
        let memo_2 = "V7_PLAINTEXT_MEMO_TWO_8849";
        let key = MemoKey::from_bytes([0x77u8; 32]);
        let wrong_key = MemoKey::from_bytes([0x88u8; 32]);

        {
            let conn = Connection::open(&db_path).expect("create v7 fixture");
            conn.execute_batch(
                "PRAGMA secure_delete = ON;
                CREATE TABLE scan_runs (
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
                    scanned_at_unix INTEGER NOT NULL,
                    allow_missing_prev_hash INTEGER,
                    missing_prev_hash_blocks INTEGER,
                    scanned_transparent INTEGER,
                    scanned_sapling INTEGER,
                    scanned_orchard INTEGER,
                    scanned_ironwood INTEGER,
                    quarantined_transparent_txs INTEGER,
                    sapling_activation_override_used INTEGER,
                    sapling_expected_activation_height INTEGER,
                    sapling_reported_activation_height INTEGER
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
                );
                CREATE TABLE network_state (
                    network TEXT PRIMARY KEY,
                    pending_rollback_height INTEGER,
                    max_used_transparent_index INTEGER
                );
                CREATE TABLE block_checkpoints (
                    network TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    block_hash TEXT NOT NULL,
                    PRIMARY KEY (network, height)
                );
                PRAGMA user_version = 7;",
            )
            .expect("create v7 schema");
            conn.execute(
                "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks, scanned_transparent, scanned_sapling, scanned_orchard, scanned_ironwood, quarantined_transparent_txs, sapling_activation_override_used)
                 VALUES ('regtest', 'http://127.0.0.1:28137', 1, 20, ?1, 20, 3, 3, 0, 1700000000, 0, 0, 1, 1, 1, 1, 0, 0)",
                params!["aa".repeat(32)],
            )
            .unwrap();
            for p in issue13_sample_memo_payments(memo_1, memo_2) {
                conn.execute(
                    "INSERT INTO donations (network, txid, pool, output_index, amount_zat, block_height, detected, sender_identified, classification, limitations, memo_status, memo_text, first_seen_run_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1)",
                    params![
                        p.network,
                        p.txid,
                        pool_as_str(p.pool),
                        i64::from(p.output_index),
                        p.amount_zat as i64,
                        p.block_height as i64,
                        i64::from(p.detected),
                        i64::from(p.sender_identified),
                        p.classification.as_str(),
                        p.limitations,
                        p.memo_status.as_str(),
                        p.memo_text.as_deref(),
                    ],
                )
                .unwrap();
            }
        }

        // 1. open_read_only on v7 refuses without modifying user_version.
        let ro_err = AuditStore::open_read_only(&db_path)
            .err()
            .expect("open_read_only on v7 must fail");
        assert!(
            matches!(&ro_err, StoreError::InvalidSchema(msg) if msg.contains("open the database read-write first to migrate")),
            "unexpected error: {ro_err}"
        );
        {
            let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .expect("raw ro open");
            let uv: i32 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(uv, 7);
        }

        // 2. Interrupted/failed migration mid-way (RNG fails on row 2) rolls back completely.
        let mut rng_calls = 0usize;
        let fail_err = AuditStore::encrypt_memos_file_with_rng(&db_path, &key, |buf| {
            rng_calls += 1;
            if rng_calls == 1 {
                buf.fill(0x9a);
                Ok(())
            } else {
                Err(MemoCryptoError::RandomSourceFailed)
            }
        })
        .expect_err("mid-way RNG failure must roll back migration");
        assert!(matches!(fail_err, StoreError::RandomSourceFailed));
        {
            let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .expect("raw ro open after rollback");
            let uv: i32 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(uv, 7, "failed migration must leave user_version=7");
            let plain_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM donations WHERE memo_text IS NOT NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                plain_count, 2,
                "failed migration must leave plaintext intact"
            );
        }

        // 3. Successful in-place migration upgrades v7 -> v8, NULLs plaintext, checkpoints WAL.
        let res = AuditStore::encrypt_memos_file(&db_path, &key).expect("encrypt memos in place");
        assert_eq!(res.schema_version, 8);
        assert_eq!(res.encrypted_memos, 2);
        assert_eq!(res.already_encrypted_memos, 0);
        assert_eq!(res.skipped_without_memo, 1);
        assert!(res.wal_checkpoint_truncated);

        let raw_db = fs::read(&db_path).expect("read migrated db bytes");
        assert!(
            !bytes_contain(&raw_db, memo_1.as_bytes()),
            "plaintext memo_1 must not remain in DB file bytes"
        );
        assert!(
            !bytes_contain(&raw_db, memo_2.as_bytes()),
            "plaintext memo_2 must not remain in DB file bytes"
        );
        let wal_path = sqlite_sidecar_path(&db_path, "-wal");
        if wal_path.exists() {
            let raw_wal = fs::read(&wal_path).expect("read wal bytes");
            assert!(!bytes_contain(&raw_wal, memo_1.as_bytes()));
            assert!(!bytes_contain(&raw_wal, memo_2.as_bytes()));
        }

        // 4. Reopening with key decrypts exact memos.
        {
            let mut store = AuditStore::open_read_only(&db_path).expect("ro open v8");
            store.set_memo_key(MemoKey::from_bytes(*key.as_bytes()));
            let list = store.list_donations("regtest").expect("list decrypted");
            assert_eq!(list[0].memo_text.as_deref(), Some(memo_1));
            assert_eq!(list[1].memo_text.as_deref(), Some(memo_2));
            assert_eq!(list[2].memo_text, None);
        }

        // 5. Re-running encrypt-memos with same key is idempotent (0 newly encrypted).
        let res2 = AuditStore::encrypt_memos_file(&db_path, &key).expect("idempotent re-encrypt");
        assert_eq!(res2.encrypted_memos, 0);
        assert_eq!(res2.already_encrypted_memos, 2);
        assert_eq!(res2.skipped_without_memo, 1);

        // 6. Re-running encrypt-memos with wrong key fails closed.
        let wrong_res = AuditStore::encrypt_memos_file(&db_path, &wrong_key)
            .expect_err("wrong key re-encrypt must fail closed");
        assert!(matches!(wrong_res, StoreError::MemoDecryptionFailed { .. }));

        let _ = fs::remove_dir_all(&dir);
    }
}
