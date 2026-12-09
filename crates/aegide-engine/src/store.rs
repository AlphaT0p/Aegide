//! SQLite storage: verdict cache, quarantine index, allowlist and event log.

use aegide_ipc::{LogEntry, QuarantineItem};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS verdict_cache (
    path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime INTEGER NOT NULL, sig_version INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY, original_path TEXT NOT NULL, sha256 TEXT NOT NULL,
    threat TEXT NOT NULL, size INTEGER NOT NULL, quarantined_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS allowlist (sha256 TEXT PRIMARY KEY, added_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
    kind TEXT NOT NULL, message TEXT NOT NULL, path TEXT
);
";

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub struct Store {
    conn: Mutex<Connection>,
}

/// One clean file for the verdict cache: (path, size, mtime).
pub type CacheRow = (String, i64, i64);

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        // A panic in a scan thread must not lock the database forever.
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_clean(&self, path: &str, size: i64, mtime: i64, sig_version: i64) -> bool {
        self.db()
            .query_row(
                "SELECT 1 FROM verdict_cache WHERE path = ?1 AND size = ?2 AND mtime = ?3 AND sig_version = ?4",
                params![path, size, mtime, sig_version],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    pub fn mark_clean(&self, rows: &[CacheRow], sig_version: i64) -> rusqlite::Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO verdict_cache (path, size, mtime, sig_version) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (path, size, mtime) in rows {
                stmt.execute(params![path, size, mtime, sig_version])?;
            }
        }
        tx.commit()
    }

    pub fn add_event(&self, kind: &str, message: &str, path: Option<&str>) {
        // Logging must never break a scan or a quarantine action.
        let _ = self.db().execute(
            "INSERT INTO events (ts, kind, message, path) VALUES (?1, ?2, ?3, ?4)",
            params![now(), kind, message, path],
        );
    }

    /// Most recent events first.
    pub fn events(&self, limit: u32) -> rusqlite::Result<Vec<LogEntry>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT id, ts, kind, message, path FROM events ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| {
            Ok(LogEntry { id: r.get(0)?, ts: r.get(1)?, kind: r.get(2)?, message: r.get(3)?, path: r.get(4)? })
        })?;
        rows.collect()
    }

    pub fn add_quarantine(&self, item: &QuarantineItem) -> rusqlite::Result<()> {
        self.db().execute(
            "INSERT INTO quarantine (id, original_path, sha256, threat, size, quarantined_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![item.id, item.original_path, item.sha256, item.threat, item.size as i64, item.quarantined_at],
        )?;
        Ok(())
    }

    pub fn quarantine_items(&self) -> rusqlite::Result<Vec<QuarantineItem>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT id, original_path, sha256, threat, size, quarantined_at FROM quarantine ORDER BY quarantined_at DESC",
        )?;
        let rows = stmt.query_map([], row_to_item)?;
        rows.collect()
    }

    pub fn quarantine_item(&self, id: &str) -> rusqlite::Result<Option<QuarantineItem>> {
        self.db()
            .query_row(
                "SELECT id, original_path, sha256, threat, size, quarantined_at FROM quarantine WHERE id = ?1",
                [id],
                row_to_item,
            )
            .optional()
    }

    pub fn remove_quarantine(&self, id: &str) -> rusqlite::Result<()> {
        self.db().execute("DELETE FROM quarantine WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn allow(&self, sha256: &str) -> rusqlite::Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO allowlist (sha256, added_at) VALUES (?1, ?2)",
            params![sha256, now()],
        )?;
        Ok(())
    }

    pub fn is_allowed(&self, sha256: &str) -> bool {
        self.db()
            .query_row("SELECT 1 FROM allowlist WHERE sha256 = ?1", [sha256], |_| Ok(()))
            .optional()
            .ok()
            .flatten()
            .is_some()
    }
}

fn row_to_item(r: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineItem> {
    Ok(QuarantineItem {
        id: r.get(0)?,
        original_path: r.get(1)?,
        sha256: r.get(2)?,
        threat: r.get(3)?,
        size: r.get::<_, i64>(4)? as u64,
        quarantined_at: r.get(5)?,
    })
}
