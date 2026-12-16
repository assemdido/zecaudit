use std::fmt;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};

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
    Sqlite(rusqlite::Error),
    InvalidStoredPool(String),
    InvalidStoredMemoStatus(String),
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
            StoreError::TimeError => write!(f, "system clock error while recording scan timestamp"),
        }
    }
}

pub struct AuditStore {
    conn: Connection,
}

impl AuditStore {
    /// Opens (or creates) a local SQLite audit database at `path` and initializes schema.
    /// Viewing keys (UIVK/UFVK) are never stored in the database.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| StoreError::CreateParentDirFailed(e.to_string()))?;
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    /// Opens an existing local SQLite audit database without creating an empty file.
    pub fn open_existing(path: &Path) -> Result<Self, StoreError> {
        if !path.exists() {
            return Err(StoreError::DatabaseNotFound(path.display().to_string()));
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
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
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StoreError::TimeError)?
            .as_secs() as i64;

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
                start_height as i64,
                end_height as i64,
                end_block_hash,
                i64::from(transparent_gap_limit),
                payments.len() as i64,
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
                let inserted = stmt.execute(params![
                    payment.network,
                    payment.txid,
                    pool_as_str(payment.pool),
                    i64::from(payment.output_index),
                    payment.amount_zat as i64,
                    payment.block_height as i64,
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

        tx.execute(
            "UPDATE scan_runs
             SET newly_inserted = ?1, already_recorded = ?2
             WHERE id = ?3",
            params![newly_inserted as i64, already_recorded as i64, run_id],
        )?;

        tx.commit()?;

        Ok(PersistCounts {
            newly_inserted,
            already_recorded,
        })
    }

    /// Atomically rolls back donations and scan runs at or above `rollback_height` for `network`.
    /// Scan runs that still own finalized donations below `rollback_height` have their watermark
    /// truncated to `rollback_height - 1` (clearing `end_block_hash`) to preserve FK integrity.
    pub fn rollback_from_height(
        &mut self,
        network: &str,
        rollback_height: u64,
    ) -> Result<RollbackCounts, StoreError> {
        let tx = self.conn.transaction()?;

        let deleted_donations = tx.execute(
            "DELETE FROM donations WHERE network = ?1 AND block_height >= ?2",
            params![network, rollback_height as i64],
        )?;

        let deleted_scan_runs = tx.execute(
            "DELETE FROM scan_runs
             WHERE network = ?1
               AND end_height >= ?2
               AND NOT EXISTS (
                   SELECT 1 FROM donations WHERE donations.first_seen_run_id = scan_runs.id
               )",
            params![network, rollback_height as i64],
        )?;

        let truncated_height = rollback_height.saturating_sub(1) as i64;
        let truncated_scan_runs = tx.execute(
            "UPDATE scan_runs
             SET end_height = ?1, end_block_hash = ''
             WHERE network = ?2 AND end_height >= ?3",
            params![truncated_height, network, rollback_height as i64],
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
            start_height: row.get::<_, i64>(2)? as u64,
            end_height: row.get::<_, i64>(3)? as u64,
            end_block_hash: row.get(4)?,
            transparent_gap_limit: row.get::<_, i64>(5)? as u32,
            scanned_at_unix: row.get::<_, i64>(6)? as u64,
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
            start_height: row.get::<_, i64>(2)? as u64,
            end_height: row.get::<_, i64>(3)? as u64,
            end_block_hash: row.get(4)?,
            transparent_gap_limit: row.get::<_, i64>(5)? as u32,
            scanned_at_unix: row.get::<_, i64>(6)? as u64,
        }))
    }

    /// Counts the total number of scan runs recorded for a network.
    pub fn scan_run_count_for_network(&self, network: &str) -> Result<usize, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM scan_runs WHERE network = ?1",
            params![network],
            |row| row.get(0),
        )?;
        Ok(count as usize)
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
                output_index: row.get::<_, i64>(3)? as u32,
                amount_zat: row.get::<_, i64>(4)? as u64,
                block_height: row.get::<_, i64>(5)? as u64,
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
        Ok(count as usize)
    }

    #[cfg(test)]
    pub fn scan_run_count(&self) -> Result<usize, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM scan_runs", [], |row| row.get(0))?;
        Ok(count as usize)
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
