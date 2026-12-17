use std::fmt;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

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

#[derive(Debug)]
pub enum StoreError {
    DatabaseNotFound(String),
    CreateParentDirFailed(String),
    CreateDbFileFailed(String),
    Sqlite(rusqlite::Error),
    InvalidStoredPool(String),
    InvalidStoredMemoStatus(String),
    InvalidHeightRange { start_height: u64, end_height: u64 },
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
            StoreError::Sqlite(err) => write!(f, "SQLite error: {err}"),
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

/// Percent-encodes a filesystem path for safe embedding inside a SQLite `file:<path>?...` URI.
/// Encodes `%` (`%25`), `?` (`%3f`), `#` (`%23`), and any other URI-unsafe bytes while
/// preserving `/` path separators.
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
        let store = Self { conn };
        store.init_schema()?;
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
        let conn = match Connection::open_with_flags(path, flags) {
            Ok(c) => {
                // Probe readability (a WAL-mode DB on a read-only filesystem may need immutable=1).
                let probe = c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                });
                if probe.is_ok() {
                    c
                } else {
                    let uri = format!("file:{}?mode=ro&immutable=1", encode_sqlite_uri_path(path));
                    Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI)?
                }
            }
            Err(_) => {
                let uri = format!("file:{}?mode=ro&immutable=1", encode_sqlite_uri_path(path));
                Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI)?
            }
        };
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        Ok(Self { conn })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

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
                scanned_at_unix INTEGER NOT NULL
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
        self.migrate_donations_memo_columns()?;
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
    fn migrate_donations_memo_columns(&self) -> Result<(), StoreError> {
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

        if !has_memo_status {
            self.conn.execute(
                "ALTER TABLE donations ADD COLUMN memo_status TEXT NOT NULL DEFAULT 'not_fetched'",
                [],
            )?;
            self.conn.execute(
                "UPDATE donations SET memo_status = 'not_applicable' WHERE pool = 'transparent'",
                [],
            )?;
        }
        if !has_memo_text {
            self.conn
                .execute("ALTER TABLE donations ADD COLUMN memo_text TEXT", [])?;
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
        if start_height > end_height {
            return Err(StoreError::InvalidHeightRange {
                start_height,
                end_height,
            });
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
                scanned_at_unix
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8)",
            params![
                network,
                endpoint,
                start_height_i64,
                end_height_i64,
                end_block_hash,
                i64::from(transparent_gap_limit),
                detected_count_i64,
                now_unix,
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

            for payment in payments {
                let amount_i64 = u64_to_i64(payment.amount_zat, "amount_zat")?;
                let height_i64 = u64_to_i64(payment.block_height, "block_height")?;
                let inserted = stmt.execute(params![
                    payment.network,
                    payment.txid,
                    pool_as_str(payment.pool),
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
                    already_recorded += 1;
                    if payment.memo_status != MemoStatus::NotFetched {
                        upgrade_memo_stmt.execute(params![
                            payment.memo_status.as_str(),
                            payment.memo_text.as_deref(),
                            payment.limitations,
                            payment.network,
                            payment.txid,
                            pool_as_str(payment.pool),
                            i64::from(payment.output_index),
                        ])?;
                    }
                }
            }
        }

        {
            let mut cp_stmt = tx.prepare(
                "INSERT INTO block_checkpoints (network, height, block_hash)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(network, height) DO UPDATE SET block_hash = excluded.block_hash",
            )?;
            for (height, hash) in block_checkpoints {
                if !hash.is_empty() {
                    cp_stmt.execute(params![
                        network,
                        u64_to_i64(*height, "checkpoint_height")?,
                        hash
                    ])?;
                }
            }
            if !end_block_hash.is_empty() {
                cp_stmt.execute(params![network, end_height_i64, end_block_hash])?;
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
    pub fn stored_block_hash_at(
        &self,
        network: &str,
        height: u64,
    ) -> Result<Option<String>, StoreError> {
        let height_i64 = u64_to_i64(height, "height")?;
        let mut cp_stmt = self.conn.prepare(
            "SELECT block_hash FROM block_checkpoints
             WHERE network = ?1 AND height = ?2 AND block_hash != ''",
        )?;
        let mut cp_rows = cp_stmt.query(params![network, height_i64])?;
        if let Some(row) = cp_rows.next()? {
            let hash: String = row.get(0)?;
            return Ok(Some(hash));
        }

        let mut run_stmt = self.conn.prepare(
            "SELECT end_block_hash FROM scan_runs
             WHERE network = ?1 AND end_height = ?2 AND end_block_hash != ''
             ORDER BY id DESC
             LIMIT 1",
        )?;
        let mut run_rows = run_stmt.query(params![network, height_i64])?;
        if let Some(row) = run_rows.next()? {
            let hash: String = row.get(0)?;
            return Ok(Some(hash));
        }

        Ok(None)
    }

    /// Returns the highest stored checkpoint `(height, block_hash)` at or below `max_height`.
    pub fn latest_block_checkpoint_at_or_below(
        &self,
        network: &str,
        max_height: u64,
    ) -> Result<Option<(u64, String)>, StoreError> {
        let max_height_i64 = u64_to_i64(max_height, "max_height")?;
        let mut stmt = self.conn.prepare(
            "SELECT height, block_hash FROM (
                 SELECT height, block_hash FROM block_checkpoints
                 WHERE network = ?1 AND height <= ?2 AND block_hash != ''
                 UNION ALL
                 SELECT end_height AS height, end_block_hash AS block_hash FROM scan_runs
                 WHERE network = ?1 AND end_height <= ?2 AND end_block_hash != ''
             )
             ORDER BY height DESC
             LIMIT 1",
        )?;
        let mut rows = stmt.query(params![network, max_height_i64])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let height: i64 = row.get(0)?;
        let hash: String = row.get(1)?;
        Ok(Some((i64_to_u64(height, "height")?, hash)))
    }

    /// Computes merged contiguous scan ranges and any disjoint unscanned gaps across all valid
    /// scan runs recorded for `network`.
    pub fn scan_coverage_for_network(
        &self,
        network: &str,
    ) -> Result<Option<ScanCoverage>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT start_height, end_height
             FROM scan_runs
             WHERE network = ?1 AND start_height <= end_height
             ORDER BY start_height ASC, end_height ASC",
        )?;
        let mut rows = stmt.query(params![network])?;
        let mut ranges = Vec::new();
        while let Some(row) = rows.next()? {
            let start = i64_to_u64(row.get::<_, i64>(0)?, "start_height")?;
            let end = i64_to_u64(row.get::<_, i64>(1)?, "end_height")?;
            ranges.push((start, end));
        }
        Ok(merge_scan_ranges(ranges))
    }

    /// Atomically marks `pending_rollback_height` and rolls back donations, checkpoints, and
    /// scan runs at or above `rollback_height` for `network`.
    /// `pending_rollback_height` remains set until a subsequent `record_scan_run_with_state`
    /// succeeds and commits a fresh canonical `end_block_hash`.
    pub fn rollback_from_height(
        &mut self,
        network: &str,
        rollback_height: u64,
    ) -> Result<RollbackCounts, StoreError> {
        let rollback_i64 = u64_to_i64(rollback_height, "rollback_height")?;
        let truncated_height = u64_to_i64(rollback_height.saturating_sub(1), "truncated_height")?;
        let tx = self.conn.transaction()?;

        tx.execute(
            "INSERT INTO network_state (network, pending_rollback_height, max_used_transparent_index)
             VALUES (?1, ?2, NULL)
             ON CONFLICT(network) DO UPDATE SET
                 pending_rollback_height = CASE
                     WHEN network_state.pending_rollback_height IS NULL THEN excluded.pending_rollback_height
                     WHEN excluded.pending_rollback_height < network_state.pending_rollback_height THEN excluded.pending_rollback_height
                     ELSE network_state.pending_rollback_height
                 END",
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

        // Delete runs starting at or above `rollback_height` (with no surviving FK references),
        // while truncating runs that straddle `rollback_height` (`start_height < rollback_height`)
        // so already-verified canonical coverage below `rollback_height` is preserved.
        let deleted_scan_runs = tx.execute(
            "DELETE FROM scan_runs
             WHERE network = ?1
               AND start_height >= ?2
               AND NOT EXISTS (
                   SELECT 1 FROM donations WHERE donations.first_seen_run_id = scan_runs.id
               )",
            params![network, rollback_i64],
        )?;

        let truncated_scan_runs = tx.execute(
            "UPDATE scan_runs
             SET end_height = ?1, end_block_hash = ''
             WHERE network = ?2 AND end_height >= ?3",
            params![truncated_height, network, rollback_i64],
        )?;

        tx.commit()?;

        Ok(RollbackCounts {
            deleted_donations,
            deleted_scan_runs,
            truncated_scan_runs,
        })
    }

    /// Returns the most recent scan run recorded in `scan_runs`, if any.
    pub fn latest_scan_run(&self) -> Result<Option<StoredScanRun>, StoreError> {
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
             ORDER BY id DESC
             LIMIT 1",
        )?;

        let mut rows = stmt.query([])?;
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

    /// Returns the most recent scan run recorded for a specific `network`, if any.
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

    /// Counts the total number of scan runs recorded for a network.
    pub fn scan_run_count_for_network(&self, network: &str) -> Result<usize, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM scan_runs WHERE network = ?1",
            params![network],
            |row| row.get(0),
        )?;
        i64_to_usize(count, "scan_run_count")
    }

    /// Returns all persisted donations for `network` in deterministic canonical order.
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
