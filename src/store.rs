use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, params};

use crate::scanner::{DetectedPayment, DetectedPool, MemoStatus};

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
    pub classification: String,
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
}

#[derive(Debug)]
pub enum StoreError {
    DatabaseNotFound(String),
    CreateParentDirFailed(String),
    CreateDbFileFailed(String),
    SymlinkNotAllowed(String),
    UncheckpointedWalReadOnly(String),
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
    InvalidStoredMemoStatus(String),
    InvalidHeightRange {
        start_height: u64,
        end_height: u64,
    },
    InvalidBlockHeight(u64),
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
            StoreError::UncheckpointedWalReadOnly(path) => {
                write!(
                    f,
                    "refusing immutable read-only fallback because non-empty WAL sidecar exists at '{path}'; open the database read-write or run a checkpoint first to avoid omitting uncheckpointed transactions"
                )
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
            StoreError::IntegerOverflow(field) => {
                write!(f, "integer conversion overflow for SQLite field '{field}'")
            }
            StoreError::TimeError => write!(f, "system clock error while recording scan timestamp"),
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

/// Rejects `path` if `symlink_metadata` identifies it as a symbolic link (including dangling links).
fn reject_if_symlink(path: &Path) -> Result<(), StoreError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(StoreError::SymlinkNotAllowed(path.display().to_string()));
    }
    Ok(())
}

/// Emits a warning to `stderr` if an existing regular database or sidecar file has group or
/// world permission bits enabled (`mode & 0o077 != 0`), without modifying existing permissions.
#[cfg(unix)]
fn warn_if_permissive_db_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_file()
        && (meta.permissions().mode() & 0o077) != 0
    {
        eprintln!(
            "warning: SQLite file '{}' has overly permissive permissions (group/other accessible); run 'chmod 600' to protect audit data",
            path.display()
        );
    }
}

/// Prevents silent `immutable=1` read-only fallback when a symlinked or non-empty `-wal` file
/// exists, avoiding silent omission of uncheckpointed transactions.
fn check_uncheckpointed_wal_before_immutable(path: &Path) -> Result<(), StoreError> {
    let wal_path = sqlite_sidecar_path(path, "-wal");
    if let Ok(meta) = fs::symlink_metadata(&wal_path) {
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
}

impl AuditStore {
    /// Opens (or creates) a local SQLite audit database at `path` and initializes schema.
    /// On Unix, newly created database files are pre-created atomically with `0600` permissions
    /// before SQLite opens them so no umask exposure window exists.
    /// Viewing keys (UIVK/UFVK) are never stored in the database.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let wal_path = sqlite_sidecar_path(path, "-wal");
        let shm_path = sqlite_sidecar_path(path, "-shm");
        reject_if_symlink(path)?;
        reject_if_symlink(&wal_path)?;
        reject_if_symlink(&shm_path)?;

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| StoreError::CreateParentDirFailed(e.to_string()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(_file) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(StoreError::CreateDbFileFailed(e.to_string())),
            }
        }
        let conn = Connection::open(path)?;
        let mut store = Self { conn };
        store.init_schema()?;
        #[cfg(unix)]
        {
            warn_if_permissive_db_file(path);
            warn_if_permissive_db_file(&wal_path);
            warn_if_permissive_db_file(&shm_path);
        }
        Ok(store)
    }

    /// Opens an existing local SQLite audit database strictly in read-only mode
    /// (`SQLITE_OPEN_READ_ONLY`), supporting `0444` read-only database files without
    /// attempting schema writes or WAL sidecar creation.
    pub fn open_read_only(path: &Path) -> Result<Self, StoreError> {
        if !path.exists() {
            return Err(StoreError::DatabaseNotFound(path.display().to_string()));
        }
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
        let conn = match Connection::open_with_flags(path, flags) {
            Ok(c) => {
                c.busy_timeout(Duration::from_millis(5000))?;
                // Probe readability (a WAL-mode DB on a read-only filesystem may need immutable=1).
                match c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                }) {
                    Ok(_) => c,
                    Err(err) if is_busy_or_locked(&err) => {
                        return Err(StoreError::Sqlite(err));
                    }
                    Err(_) => {
                        check_uncheckpointed_wal_before_immutable(path)?;
                        let uri =
                            format!("file:{}?mode=ro&immutable=1", encode_sqlite_uri_path(path));
                        Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI)?
                    }
                }
            }
            Err(err) if is_busy_or_locked(&err) => {
                return Err(StoreError::Sqlite(err));
            }
            Err(_) => {
                check_uncheckpointed_wal_before_immutable(path)?;
                let uri = format!("file:{}?mode=ro&immutable=1", encode_sqlite_uri_path(path));
                Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI)?
            }
        };
        conn.busy_timeout(Duration::from_millis(5000))?;
        Ok(Self { conn })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let mut store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&mut self) -> Result<(), StoreError> {
        self.conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA secure_delete = ON;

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
                missing_prev_hash_blocks INTEGER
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
                first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
                UNIQUE(network, txid, pool, output_index)
            );

            CREATE TABLE IF NOT EXISTS network_state (
                network TEXT PRIMARY KEY,
                pending_rollback_height INTEGER,
                max_used_transparent_index INTEGER
            );

            CREATE TABLE IF NOT EXISTS block_checkpoints (
                network TEXT NOT NULL,
                height INTEGER NOT NULL,
                block_hash TEXT NOT NULL,
                PRIMARY KEY (network, height)
            );
            ",
        )?;
        self.migrate_scan_runs_end_block_hash()?;
        self.migrate_scan_runs_prev_hash_override()?;
        self.migrate_donations_memo_columns()?;
        Ok(())
    }

    /// Safely migrates existing databases created before `allow_missing_prev_hash` and
    /// `missing_prev_hash_blocks` were introduced. Existing rows remain `NULL` ("not recorded").
    fn migrate_scan_runs_prev_hash_override(&mut self) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(scan_runs)")?;
        let mut rows = stmt.query([])?;
        let mut has_allow_col = false;
        let mut has_blocks_col = false;
        while let Some(row) = rows.next()? {
            let col_name: String = row.get(1)?;
            if col_name == "allow_missing_prev_hash" {
                has_allow_col = true;
            } else if col_name == "missing_prev_hash_blocks" {
                has_blocks_col = true;
            }
        }
        drop(rows);
        drop(stmt);

        if !has_allow_col || !has_blocks_col {
            let tx = self.conn.transaction()?;
            if !has_allow_col {
                tx.execute(
                    "ALTER TABLE scan_runs ADD COLUMN allow_missing_prev_hash INTEGER",
                    [],
                )?;
            }
            if !has_blocks_col {
                tx.execute(
                    "ALTER TABLE scan_runs ADD COLUMN missing_prev_hash_blocks INTEGER",
                    [],
                )?;
            }
            tx.commit()?;
        }
        Ok(())
    }

    /// Safely migrates existing databases created before `end_block_hash` was introduced.
    fn migrate_scan_runs_end_block_hash(&self) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(scan_runs)")?;
        let mut rows = stmt.query([])?;
        let mut has_end_block_hash = false;
        while let Some(row) = rows.next()? {
            let col_name: String = row.get(1)?;
            if col_name == "end_block_hash" {
                has_end_block_hash = true;
                break;
            }
        }
        drop(rows);
        drop(stmt);

        if !has_end_block_hash {
            self.conn.execute(
                "ALTER TABLE scan_runs ADD COLUMN end_block_hash TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        Ok(())
    }

    /// Safely migrates existing databases created before `memo_status` and `memo_text` existed.
    fn migrate_donations_memo_columns(&mut self) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(donations)")?;
        let mut rows = stmt.query([])?;
        let mut has_memo_status = false;
        let mut has_memo_text = false;
        while let Some(row) = rows.next()? {
            let col_name: String = row.get(1)?;
            if col_name == "memo_status" {
                has_memo_status = true;
            } else if col_name == "memo_text" {
                has_memo_text = true;
            }
        }
        drop(rows);
        drop(stmt);

        if !has_memo_status || !has_memo_text {
            let tx = self.conn.transaction()?;
            if !has_memo_status {
                tx.execute(
                    "ALTER TABLE donations ADD COLUMN memo_status TEXT NOT NULL DEFAULT 'not_fetched'",
                    [],
                )?;
                tx.execute(
                    "UPDATE donations SET memo_status = 'not_applicable' WHERE pool = 'transparent'",
                    [],
                )?;
            }
            if !has_memo_text {
                tx.execute("ALTER TABLE donations ADD COLUMN memo_text TEXT", [])?;
            }
            tx.commit()?;
        }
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

    /// Persists a scan chunk atomically along with its anchor checkpoints, optional transparent
    /// high-water index, `next_pending_rollback_height`, and optional `--allow-missing-prev-hash`
    /// override state (`None` stores SQL `NULL` meaning "not recorded", e.g., legacy simulation).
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
                missing_prev_hash_blocks
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8, ?9, ?10)",
            params![
                network,
                endpoint,
                start_height_i64,
                end_height_i64,
                end_block_hash,
                i64::from(transparent_gap_limit),
                detected_count_i64,
                now_unix,
                allow_missing_col,
                missing_blocks_col,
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
                    first_seen_run_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?;

            let mut upgrade_memo_stmt = tx.prepare(
                "UPDATE donations
                 SET memo_status = ?1, memo_text = ?2, limitations = ?3
                 WHERE network = ?4
                   AND txid = ?5
                   AND pool = ?6
                   AND output_index = ?7
                   AND memo_status = 'not_fetched'",
            )?;

            let mut conflict_check_stmt = tx.prepare(
                "SELECT amount_zat, block_height, detected, sender_identified, classification,
                        limitations, memo_status, memo_text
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
                let inserted = stmt.execute(params![
                    payment.network,
                    payment.txid,
                    pool_str,
                    i64::from(payment.output_index),
                    amount_i64,
                    height_i64,
                    i64::from(payment.detected),
                    i64::from(payment.sender_identified),
                    payment.classification,
                    payment.limitations,
                    payment.memo_status.as_str(),
                    payment.memo_text.as_deref(),
                    run_id,
                ])?;
                if inserted == 1 {
                    newly_inserted += 1;
                } else {
                    let (
                        existing_amount_i64,
                        existing_height_i64,
                        existing_detected_i64,
                        existing_sender_i64,
                        existing_classification,
                        existing_limitations,
                        existing_memo_status_str,
                        existing_memo_text,
                    ): (
                        i64,
                        i64,
                        i64,
                        i64,
                        String,
                        String,
                        String,
                        Option<String>,
                    ) = conflict_check_stmt.query_row(
                        params![
                            payment.network,
                            payment.txid,
                            pool_str,
                            i64::from(payment.output_index),
                        ],
                        |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                                row.get(5)?,
                                row.get(6)?,
                                row.get(7)?,
                            ))
                        },
                    )?;

                    let existing_amount = i64_to_u64(existing_amount_i64, "amount_zat")?;
                    let existing_height = i64_to_u64(existing_height_i64, "block_height")?;
                    let existing_detected = existing_detected_i64 != 0;
                    let existing_sender = existing_sender_i64 != 0;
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

                        let updated = upgrade_memo_stmt.execute(params![
                            payment.memo_status.as_str(),
                            payment.memo_text.as_deref(),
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
                        if existing_memo_status != payment.memo_status {
                            mismatches.push(format!(
                                "memo_status (stored '{}', incoming '{}')",
                                existing_memo_status.as_str(),
                                payment.memo_status.as_str()
                            ));
                        }
                        if existing_memo_text != payment.memo_text {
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

        Ok(RollbackCounts {
            deleted_donations,
            deleted_scan_runs,
            truncated_scan_runs,
        })
    }

    /// Loads a consistent read snapshot for report generation inside a single `BEGIN DEFERRED`
    /// transaction. When `requested_network` is `None`, fails with `AmbiguousNetwork` if
    /// `scan_runs` contains more than one distinct network.
    pub fn load_report_snapshot(
        &self,
        requested_network: Option<&str>,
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
                    memo_text
                 FROM donations
                 WHERE network = ?1
                 ORDER BY block_height ASC, txid ASC, pool ASC, output_index ASC",
            )?;
            let mut rows = stmt.query(params![target_network])?;
            let mut list = Vec::new();
            while let Some(row) = rows.next()? {
                let pool_str: String = row.get(2)?;
                let pool = pool_from_str(&pool_str)?;
                let memo_status_str: String = row.get(10)?;
                let memo_status = MemoStatus::from_str_label(&memo_status_str)
                    .ok_or_else(|| StoreError::InvalidStoredMemoStatus(memo_status_str))?;
                list.push(StoredDonation {
                    network: row.get(0)?,
                    txid: row.get(1)?,
                    pool,
                    output_index: i64_to_u32(row.get::<_, i64>(3)?, "output_index")?,
                    amount_zat: i64_to_u64(row.get::<_, i64>(4)?, "amount_zat")?,
                    block_height: i64_to_u64(row.get::<_, i64>(5)?, "block_height")?,
                    detected: row.get::<_, i64>(6)? != 0,
                    sender_identified: row.get::<_, i64>(7)? != 0,
                    classification: row.get(8)?,
                    limitations: row.get(9)?,
                    memo_status,
                    memo_text: row.get(11)?,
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

        let (has_allow_col, has_blocks_col) = {
            let mut stmt = tx.prepare("PRAGMA table_info(scan_runs)")?;
            let mut rows = stmt.query([])?;
            let mut allow_col = false;
            let mut blocks_col = false;
            while let Some(row) = rows.next()? {
                let col_name: String = row.get(1)?;
                if col_name == "allow_missing_prev_hash" {
                    allow_col = true;
                } else if col_name == "missing_prev_hash_blocks" {
                    blocks_col = true;
                }
            }
            (allow_col, blocks_col)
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

        Ok(Some(ReportSnapshot {
            coverage_tip_run,
            effective_transparent_gap_limit,
            total_scan_runs,
            donations,
            coverage,
            network_state,
            end_block_hash,
            missing_prev_hash_override,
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
                memo_text
             FROM donations
             WHERE network = ?1
             ORDER BY block_height ASC, txid ASC, pool ASC, output_index ASC",
        )?;

        let mut rows = stmt.query(params![network])?;
        let mut donations = Vec::new();
        while let Some(row) = rows.next()? {
            let pool_str: String = row.get(2)?;
            let pool = pool_from_str(&pool_str)?;
            let memo_status_str: String = row.get(10)?;
            let memo_status = MemoStatus::from_str_label(&memo_status_str)
                .ok_or_else(|| StoreError::InvalidStoredMemoStatus(memo_status_str))?;
            donations.push(StoredDonation {
                network: row.get(0)?,
                txid: row.get(1)?,
                pool,
                output_index: i64_to_u32(row.get::<_, i64>(3)?, "output_index")?,
                amount_zat: i64_to_u64(row.get::<_, i64>(4)?, "amount_zat")?,
                block_height: i64_to_u64(row.get::<_, i64>(5)?, "block_height")?,
                detected: row.get::<_, i64>(6)? != 0,
                sender_identified: row.get::<_, i64>(7)? != 0,
                classification: row.get(8)?,
                limitations: row.get(9)?,
                memo_status,
                memo_text: row.get(11)?,
            });
        }

        Ok(donations)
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

    #[cfg(unix)]
    #[test]
    fn f7_open_read_only_rejects_uncheckpointed_wal_before_immutable_fallback() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_store_test_dir("wal_guard");
        let sub = dir.join("ro_dir");
        fs::create_dir_all(&sub).expect("create subdir");
        let db_path = sub.join("audit.db");

        let store = AuditStore::open(&db_path).expect("create db");
        drop(store);

        let wal_path = sqlite_sidecar_path(&db_path, "-wal");
        fs::write(&wal_path, b"non-empty-wal-bytes").expect("seed non-empty wal file");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).expect("chmod db 0444");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).expect("chmod dir 0555");

        let err = AuditStore::open_read_only(&db_path)
            .err()
            .expect("non-empty -wal must block silent immutable=1 fallback");
        assert!(matches!(err, StoreError::UncheckpointedWalReadOnly(_)));

        // Restore permissions so temp directory cleanup succeeds.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).expect("restore dir 0755");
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
            classification: "Insufficient information / Unverifiable",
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
            classification: "Insufficient information / Unverifiable",
            limitations: "Ironwood shielded transaction.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };

        let mut bad_amount = base_payment.clone();
        bad_amount.amount_zat = 99_999_999;
        let mut bad_height = base_payment.clone();
        bad_height.block_height = 12;
        let mut bad_class = base_payment.clone();
        bad_class.classification =
            "No automated risk flags triggered (not an AML/compliance clearance)";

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
            classification: "Insufficient information / Unverifiable",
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
            classification: "Insufficient information / Unverifiable",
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
            classification: "Insufficient information / Unverifiable",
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
            classification: "Insufficient information / Unverifiable",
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
            classification: "Insufficient information / Unverifiable",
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
            classification: "Insufficient information / Unverifiable",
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
                classification: "Insufficient information / Unverifiable",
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
            classification: "Insufficient information / Unverifiable",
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
}
