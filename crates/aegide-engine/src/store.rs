//! SQLite storage: hash cache, quarantine index, allowlist, event log, settings.

use aegide_ipc::{AllowlistItem, BehaviorAlert, LogEntry, QuarantineItem};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
DROP TABLE IF EXISTS verdict_cache;
CREATE TABLE IF NOT EXISTS hash_cache (
    path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime INTEGER NOT NULL, sha256 BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY, original_path TEXT NOT NULL, sha256 TEXT NOT NULL,
    threat TEXT NOT NULL, size INTEGER NOT NULL, quarantined_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS allowlist (sha256 TEXT PRIMARY KEY, added_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS behavior_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, alert TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
    kind TEXT NOT NULL, message TEXT NOT NULL, path TEXT
);
";

/// Current time, Unix seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The engine SQLite database (one connection behind a mutex, WAL mode).
pub struct Store {
    conn: Mutex<Connection>,
}

/// A hashed file: (path, size, mtime, sha256, YARA generation it was found clean with,
/// 0 if never matched). Unchanged files are never re-read: their hash is looked up again in
/// the current signature database, and YARA runs again only when the rules changed.
pub type CacheRow = (String, i64, i64, [u8; 32], i64);

/// Alerts kept in the database; older ones are pruned.
const MAX_ALERTS: i64 = 1000;

impl Store {
    /// Opens or creates the database and migrates its schema.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        // v0.3.1: the allowlist remembers which file was trusted. Fails harmlessly once added.
        let _ = conn.execute_batch("ALTER TABLE allowlist ADD COLUMN path TEXT; ALTER TABLE allowlist ADD COLUMN threat TEXT;");
        // v0.4: YARA generation per cached file.
        let _ = conn.execute_batch("ALTER TABLE hash_cache ADD COLUMN yara INTEGER NOT NULL DEFAULT 0;");
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        // A panic in a scan thread must not lock the database forever.
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hash and YARA generation of an unchanged file (same path, size and modification time).
    pub fn cached_hash(&self, path: &str, size: i64, mtime: i64) -> Option<([u8; 32], i64)> {
        self.db()
            .query_row(
                "SELECT sha256, yara FROM hash_cache WHERE path = ?1 AND size = ?2 AND mtime = ?3",
                params![path, size, mtime],
                |r| Ok((r.get::<_, [u8; 32]>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Stores file hashes in one transaction.
    pub fn cache_hashes(&self, rows: &[CacheRow]) -> rusqlite::Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO hash_cache (path, size, mtime, sha256, yara) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (path, size, mtime, hash, yara) in rows {
                stmt.execute(params![path, size, mtime, hash, yara])?;
            }
        }
        tx.commit()
    }

    pub fn meta(&self, key: &str) -> Option<String> {
        self.db().query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional().ok().flatten()
    }

    pub fn set_meta(&self, key: &str, value: Option<&str>) -> rusqlite::Result<()> {
        match value {
            Some(v) => self.db().execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)", [key, v])?,
            None => self.db().execute("DELETE FROM meta WHERE key = ?1", [key])?,
        };
        Ok(())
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
        let rows = stmt.query_map([limit], row_to_event)?;
        rows.collect()
    }

    /// Events newer than `after_id`, oldest first.
    pub fn events_after(&self, after_id: i64, limit: u32) -> rusqlite::Result<Vec<LogEntry>> {
        let db = self.db();
        let mut stmt =
            db.prepare("SELECT id, ts, kind, message, path FROM events WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        let rows = stmt.query_map(params![after_id, limit], row_to_event)?;
        rows.collect()
    }

    /// Stores a behavior alert (as JSON) and returns its id.
    pub fn add_alert(&self, alert: &BehaviorAlert) -> rusqlite::Result<i64> {
        let json = serde_json::to_string(alert).expect("alert serializes");
        let db = self.db();
        db.execute("INSERT INTO behavior_alerts (ts, alert) VALUES (?1, ?2)", params![alert.ts, json])?;
        let id = db.last_insert_rowid();
        db.execute("DELETE FROM behavior_alerts WHERE id <= ?1", [id - MAX_ALERTS])?;
        Ok(id)
    }

    /// Most recent alerts first.
    pub fn alerts(&self, limit: u32) -> rusqlite::Result<Vec<BehaviorAlert>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT id, alert FROM behavior_alerts ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, json) = row?;
            // A row written by a future version with another shape is skipped, not fatal.
            if let Ok(mut a) = serde_json::from_str::<BehaviorAlert>(&json) {
                a.id = id;
                out.push(a);
            }
        }
        Ok(out)
    }

    /// Indexes a file stored in the vault.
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

    /// Trusts a hash (restored file): it is never reported again.
    pub fn allow(&self, sha256: &str, path: &str, threat: &str) -> rusqlite::Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO allowlist (sha256, added_at, path, threat) VALUES (?1, ?2, ?3, ?4)",
            params![sha256, now(), path, threat],
        )?;
        Ok(())
    }

    /// Most recently trusted first.
    pub fn allowlist(&self) -> rusqlite::Result<Vec<AllowlistItem>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT sha256, path, threat, added_at FROM allowlist ORDER BY added_at DESC")?;
        let rows = stmt.query_map([], |r| {
            Ok(AllowlistItem { sha256: r.get(0)?, path: r.get(1)?, threat: r.get(2)?, added_at: r.get(3)? })
        })?;
        rows.collect()
    }

    /// Returns the removed entry, if it existed.
    pub fn disallow(&self, sha256: &str) -> rusqlite::Result<Option<AllowlistItem>> {
        let item = self.allowlist()?.into_iter().find(|i| i.sha256 == sha256);
        self.db().execute("DELETE FROM allowlist WHERE sha256 = ?1", [sha256])?;
        Ok(item)
    }

    /// True if this hash was trusted by the user.
    pub fn is_allowed(&self, sha256: &str) -> bool {
        self.db()
            .query_row("SELECT 1 FROM allowlist WHERE sha256 = ?1", [sha256], |_| Ok(()))
            .optional()
            .ok()
            .flatten()
            .is_some()
    }
}

fn row_to_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<LogEntry> {
    Ok(LogEntry { id: r.get(0)?, ts: r.get(1)?, kind: r.get(2)?, message: r.get(3)?, path: r.get(4)? })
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
