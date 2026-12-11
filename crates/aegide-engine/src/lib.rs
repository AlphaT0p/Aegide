//! Aegide scan engine: SHA-256 signatures, YARA-X rules, hash cache, encrypted quarantine,
//! allowlist, event log and behavior alerts.

/// Anti-ransomware primitives: canary files, entropy, burst detection.
pub mod netintel;
mod quarantine_fs;
pub mod ransomware;
/// File enumeration (scan roots, directory walker) and streaming SHA-256.
pub mod scan;
/// Memory-mapped signature database (sorted SHA-256 hashes, binary search).
pub mod sigdb;
mod store;
mod vault;
/// Thin Win32 helpers: priorities, EcoQoS, DPAPI, directory ACL.
pub mod win;
/// YARA-X rule sets: built-in and custom rules, compiled and hot-reloaded.
pub mod yara;

use aegide_ipc::{
    AllowlistItem, BehaviorAlert, ExportFormat, LogEntry, NetRule, NetRuleKind, QuarantineItem, ScanKind, ScanOutcome,
    ScanStatus, Threat,
};
use rayon::iter::{ParallelBridge, ParallelIterator};
use quarantine_fs::Directory;
use scan::{Entry, Walker};
use sigdb::{Hash, SigDb};
use std::fmt;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;
use store::{CacheRow, Store};
pub use store::now;
use vault::Vault;

/// Larger files are skipped: malware is rarely this big, and hashing game assets would
/// only cost I/O. Also bounds the memory used to encrypt a quarantined file.
pub const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;
const CACHE_BATCH: usize = 512;
const MAX_LOG_EXPORT: u32 = 100_000;

/// Engine failure, mapped to an IPC error code by the service.
#[derive(Debug)]
pub enum EngineError {
    Busy,
    NotFound(String),
    Invalid(String),
    Failed(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::Busy => write!(f, "un scan est déjà en cours"),
            EngineError::NotFound(m) | EngineError::Invalid(m) | EngineError::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<io::Error> for EngineError {
    fn from(e: io::Error) -> Self {
        EngineError::Failed(e.to_string())
    }
}

impl From<rusqlite::Error> for EngineError {
    fn from(e: rusqlite::Error) -> Self {
        EngineError::Failed(format!("base de données : {e}"))
    }
}

pub type Result<T> = std::result::Result<T, EngineError>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct ScanRun {
    status: ScanStatus,
    total_bytes: u64,
    done_bytes: u64,
}

/// Result of checking one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    /// Clean, hash taken from the cache (file not read).
    Cached,
    /// Empty, too large, not a regular file.
    Skipped,
    /// Locked or access denied.
    Unreadable,
    Malicious { name: String, sha256: String },
}

/// The scan engine: signatures, hash cache, encrypted quarantine, allowlist and event log, all
/// in one data directory. Shared by the service threads (`Arc<Engine>`).
pub struct Engine {
    data_dir: PathBuf,
    /// Swapped whole on update: readers keep the old mapping until they drop it.
    sigs: RwLock<Arc<SigDb>>,
    sig_update: Mutex<()>,
    quarantine_update: Mutex<()>,
    store: Store,
    vault: Vault,
    run: Mutex<ScanRun>,
    cancel: AtomicBool,
    /// Game mode: running scans wait between files.
    suspended: AtomicBool,
    pending_hashes: Mutex<Vec<CacheRow>>,
    /// Swapped whole on reload, like the signatures.
    yara: RwLock<Arc<yara::RuleSet>>,
    /// Network reputation, swapped whole after each feed update.
    net: RwLock<Arc<netintel::Indicators>>,
}

const SIG_FILE_KEY: &str = "sig_file";

impl Engine {
    /// Opens (and creates on first start) the engine's data directory:
    /// `signatures.bin`, `aegide.db`, `quarantine.key`, `quarantine\`.
    /// `secure`: lock the directory to SYSTEM + Administrators (service mode).
    pub fn open(data_dir: &Path, secure: bool) -> Result<Arc<Self>> {
        if secure {
            win::create_secure_dir(data_dir)?;
        } else {
            fs::create_dir_all(data_dir)?;
        }
        let vault = Vault::open(data_dir)?;
        // Custom YARA rules: inside the data directory, so only administrators can add some.
        fs::create_dir_all(data_dir.join("rules"))?;
        let (rules, rule_errors) = yara::RuleSet::compile(&data_dir.join("rules"));
        let store = Store::open(&data_dir.join("aegide.db"))?;
        let net = netintel::Indicators::new(store.iocs()?);
        let sig_name = store.meta(SIG_FILE_KEY).unwrap_or_else(|| "signatures.bin".into());
        let sig_path = data_dir.join(&sig_name);
        if !sig_path.exists() {
            fs::write(&sig_path, sigdb::compile(sigdb::DEFAULT_SOURCE).map_err(EngineError::Failed)?)?;
        }
        // Old databases a scan still had mapped during a hot swap.
        for e in fs::read_dir(data_dir)?.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("signatures") && n.ends_with(".bin") && n != sig_name {
                let _ = fs::remove_file(e.path());
            }
        }
        let engine = Arc::new(Self {
            data_dir: data_dir.to_path_buf(),
            sigs: RwLock::new(Arc::new(SigDb::open(&sig_path)?)),
            sig_update: Mutex::new(()),
            quarantine_update: Mutex::new(()),
            store,
            vault,
            run: Mutex::new(ScanRun::default()),
            cancel: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            pending_hashes: Mutex::new(Vec::new()),
            yara: RwLock::new(Arc::new(rules)),
            net: RwLock::new(Arc::new(net)),
        });
        for id in engine.store.pending_quarantine_cleanup()? {
            engine.cleanup_quarantine(&id);
        }
        for e in rule_errors {
            engine.log("yara_rule_error", &format!("Règle YARA ignorée : {e}"), None);
        }
        // Built-in signatures added by a newer version of Aegide.
        engine.merge_signatures(sigdb::parse_source(sigdb::DEFAULT_SOURCE).map_err(EngineError::Failed)?)?;
        Ok(engine)
    }

    fn sigs(&self) -> Arc<SigDb> {
        self.sigs.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn yara(&self) -> Arc<yara::RuleSet> {
        self.yara.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Number of compiled YARA-X rules (built-in and custom).
    pub fn yara_rule_count(&self) -> u64 {
        self.yara().len() as u64
    }

    /// Recompiles the YARA rules if a file of `<data dir>\rules` was added, changed or
    /// removed. Scans in progress keep the old rules until their next file. Returns true
    /// if the rules were reloaded.
    pub fn reload_rules_if_changed(&self) -> bool {
        let dir = self.data_dir.join("rules");
        if yara::fingerprint(&dir) == self.yara().generation {
            return false;
        }
        let (rules, errors) = yara::RuleSet::compile(&dir);
        let count = rules.len();
        *self.yara.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(rules);
        for e in &errors {
            self.log("yara_rule_error", &format!("Règle YARA ignorée : {e}"), None);
        }
        self.log("yara_reloaded", &format!("Règles YARA-X rechargées : {count} règle(s), {} erreur(s)", errors.len()), None);
        true
    }

    /// Number of hashes in the loaded signature database.
    pub fn signature_count(&self) -> u64 {
        self.sigs().len() as u64
    }

    /// Adds unknown hashes: writes a new database file, maps it, then swaps it in.
    /// Protection never stops: lookups use the old mapping until the swap.
    pub fn merge_signatures(&self, new: Vec<(Hash, String)>) -> Result<usize> {
        let _one_at_a_time = lock(&self.sig_update);
        let current = self.sigs();
        let fresh: Vec<_> = new.into_iter().filter(|(h, _)| current.lookup(h).is_none()).collect();
        if fresh.is_empty() {
            return Ok(0);
        }
        let mut all: Vec<(Hash, String)> = current.iter().map(|(h, n)| (h, n.to_string())).collect();
        let before = all.len();
        all.extend(fresh);
        let image = sigdb::build(all).map_err(EngineError::Failed)?;
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let name = format!("signatures-{nanos}.bin");
        let path = self.data_dir.join(&name);
        fs::write(&path, &image)?;
        let db = Arc::new(SigDb::open(&path)?);
        let added = db.len() - before;
        let old = self.data_dir.join(self.store.meta(SIG_FILE_KEY).unwrap_or_else(|| "signatures.bin".into()));
        *self.sigs.write().unwrap_or_else(PoisonError::into_inner) = db;
        self.store.set_meta(SIG_FILE_KEY, Some(&name))?;
        drop(current);
        let _ = fs::remove_file(old); // still mapped by a running scan: removed at next start
        Ok(added)
    }

    /// Current network reputation set (cheap to clone, swapped on update).
    pub fn net_indicators(&self) -> Arc<netintel::Indicators> {
        self.net.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Stores feed indicators and hot-reloads the reputation set. Returns how many are new.
    pub fn merge_net_iocs(&self, iocs: &[(String, String)]) -> Result<usize> {
        let added = self.store.merge_iocs(iocs)?;
        let fresh = netintel::Indicators::new(self.store.iocs()?);
        *self.net.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(fresh);
        Ok(added)
    }

    /// Network block rules saved by the user, most recent first.
    pub fn net_rules(&self) -> Result<Vec<NetRule>> {
        Ok(self.store.net_rules()?)
    }

    /// Saves a network block rule (the caller validated the target).
    pub fn add_net_rule(&self, kind: NetRuleKind, target: &str) -> Result<NetRule> {
        Ok(self.store.add_net_rule(kind, target)?)
    }

    pub fn remove_net_rule(&self, id: i64) -> Result<NetRule> {
        self.store.remove_net_rule(id)?.ok_or_else(|| EngineError::NotFound(format!("règle réseau {id}")))
    }

    /// Reads a persisted setting (SQLite `meta` table).
    pub fn setting(&self, key: &str) -> Option<String> {
        self.store.meta(key)
    }

    /// Writes a persisted setting; `None` removes it.
    pub fn set_setting(&self, key: &str, value: Option<&str>) -> Result<()> {
        Ok(self.store.set_meta(key, value)?)
    }

    /// Game mode: running scans pause between files until resumed.
    pub fn set_suspended(&self, on: bool) {
        self.suspended.store(on, Ordering::SeqCst);
    }

    /// Real-time entry point: checks one file (hash cache first). Does not quarantine.
    pub fn check_path(&self, path: &Path) -> Verdict {
        let Some(e) = scan::entry_for(path.to_path_buf()) else { return Verdict::Skipped };
        let v = self.check_file(&e, &e.path.to_string_lossy());
        self.flush_cache();
        v
    }

    /// Appends an event to the log (never fails).
    pub fn log(&self, kind: &str, message: &str, path: Option<&str>) {
        self.store.add_event(kind, message, path);
    }

    // ---------- scanning ----------

    /// Starts a quick, full or custom scan on a background thread. One scan at a time.
    pub fn start_scan(self: &Arc<Self>, kind: ScanKind) -> Result<()> {
        let roots = match &kind {
            ScanKind::Quick => scan::quick_roots(),
            ScanKind::Full => scan::full_roots(),
            ScanKind::Custom { path } => {
                let p = PathBuf::from(path);
                if !p.is_absolute() || !p.exists() {
                    return Err(EngineError::Invalid(format!("chemin introuvable : {path}")));
                }
                vec![p]
            }
        };
        {
            let mut run = lock(&self.run);
            if run.status.running {
                return Err(EngineError::Busy);
            }
            *run = ScanRun {
                status: ScanStatus { running: true, kind: Some(kind.clone()), started_at: Some(now()), ..Default::default() },
                ..Default::default()
            };
        }
        self.cancel.store(false, Ordering::SeqCst);
        let target = match &kind {
            ScanKind::Custom { path } => Some(path.as_str()),
            _ => None,
        };
        self.log("scan_started", &format!("Scan {} lancé", kind.label()), target);

        let me = self.clone();
        let spawned = std::thread::Builder::new()
            .name("scan".into())
            .spawn(move || me.run_scan(kind, roots));
        if let Err(e) = spawned {
            self.finish(ScanOutcome::Failed, Some(e.to_string()));
            return Err(e.into());
        }
        Ok(())
    }

    /// Asks the running scan to stop (it finishes the files in flight).
    pub fn cancel_scan(&self) {
        if lock(&self.run).status.running {
            self.cancel.store(true, Ordering::SeqCst);
        }
    }

    /// Progress of the running scan, or the result of the last one.
    pub fn scan_status(&self) -> ScanStatus {
        let run = lock(&self.run);
        let mut s = run.status.clone();
        s.suspended = s.running && self.suspended.load(Ordering::Relaxed);
        if s.running {
            s.progress = if run.total_bytes == 0 {
                0.0
            } else {
                // Full-scan totals are an estimate (disk usage): never claim 100 % early.
                (run.done_bytes as f64 / run.total_bytes as f64).min(0.99)
            };
        }
        s
    }

    fn run_scan(&self, kind: ScanKind, roots: Vec<PathBuf>) {
        win::enter_background_mode();
        let exclude = self.data_dir.as_path();
        let total = match kind {
            ScanKind::Full => roots.first().and_then(|r| win::disk_used_bytes(r)).unwrap_or(0),
            _ => Walker::new(&roots, exclude, &self.cancel).map(|e| e.size).sum(),
        };
        lock(&self.run).total_bytes = total;

        let threads = std::thread::available_parallelism().map_or(2, |n| n.get() / 2).clamp(1, 4);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("scan-{i}"))
            .start_handler(|_| win::enter_background_mode())
            .build();
        match pool {
            Ok(pool) => pool.install(|| {
                Walker::new(&roots, exclude, &self.cancel)
                    .par_bridge()
                    .for_each(|entry| self.scan_entry(entry))
            }),
            Err(e) => return self.finish(ScanOutcome::Failed, Some(e.to_string())),
        }
        self.flush_cache();
        let outcome = if self.cancel.load(Ordering::SeqCst) { ScanOutcome::Cancelled } else { ScanOutcome::Completed };
        self.finish(outcome, None);
    }

    fn finish(&self, outcome: ScanOutcome, error: Option<String>) {
        let mut run = lock(&self.run);
        let s = &mut run.status;
        s.running = false;
        s.outcome = Some(outcome);
        s.finished_at = Some(now());
        s.current_file = None;
        s.error = error;
        if outcome == ScanOutcome::Completed {
            s.progress = 1.0;
        }
        let verb = match outcome {
            ScanOutcome::Completed => "terminé",
            ScanOutcome::Cancelled => "annulé",
            ScanOutcome::Failed => "échoué",
        };
        let msg = format!(
            "Scan {} {verb} : {} fichiers ({} en cache, {} ignorés), {} menace(s)",
            s.kind.as_ref().map_or("", ScanKind::label),
            s.files_scanned,
            s.files_from_cache,
            s.files_skipped,
            s.threats.len()
        );
        drop(run);
        self.log("scan_finished", &msg, None);
    }

    fn scan_entry(&self, entry: Entry) {
        while self.suspended.load(Ordering::Relaxed) && !self.cancel.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(300));
        }
        if self.cancel.load(Ordering::Relaxed) {
            return;
        }
        let path = entry.path.to_string_lossy().into_owned();
        lock(&self.run).status.current_file = Some(path.clone());
        let verdict = self.check_file(&entry, &path);
        let threat = match &verdict {
            Verdict::Malicious { name, sha256 } => Some(self.neutralize(&entry.path, name, sha256, "scan")),
            _ => None,
        };

        let mut run = lock(&self.run);
        run.done_bytes += entry.size;
        let s = &mut run.status;
        match verdict {
            Verdict::Skipped | Verdict::Unreadable => s.files_skipped += 1,
            Verdict::Cached => {
                s.files_scanned += 1;
                s.files_from_cache += 1;
            }
            Verdict::Clean => s.files_scanned += 1,
            Verdict::Malicious { .. } => {
                s.files_scanned += 1;
                s.threats.extend(threat);
            }
        }
    }

    fn check_file(&self, e: &Entry, path: &str) -> Verdict {
        if e.size == 0 {
            return Verdict::Clean;
        }
        if e.size > MAX_FILE_SIZE {
            return Verdict::Skipped;
        }
        let rules = self.yara();
        let wants_yara = e.size <= yara::MAX_SIZE;
        // Without a change time (attributes unreadable) the cache is neither read nor written.
        let ctime = scan::change_time(&e.path);
        let cached = ctime.and_then(|c| self.store.cached_hash(path, e.size as i64, e.mtime, c));
        let from_cache = cached.is_some();
        let old_gen = cached.map_or(0, |c| c.1);
        // Small files are read once, for both the hash and the rules.
        let data = if wants_yara && old_gen != rules.generation {
            match fs::read(&e.path) {
                Ok(d) => Some(d),
                Err(_) => return Verdict::Unreadable,
            }
        } else {
            None
        };
        let hash = match (cached, &data) {
            (Some((h, _)), _) => h,
            (None, Some(d)) => sigdb::sha256(d),
            (None, None) => match scan::sha256_file(&e.path) {
                Ok(h) => h,
                Err(_) => return Verdict::Unreadable,
            },
        };
        // SHA-256 signatures first; YARA only for files no signature matched.
        let mut found = self.sigs().lookup(&hash).map(str::to_string);
        let mut new_gen = old_gen;
        if let Some(d) = &data {
            if found.is_none() {
                found = rules.scan(d);
            }
            // A YARA hit is matched again on every scan, so it still shows once the
            // file leaves the allowlist; a signature hit is rechecked from the hash anyway.
            if found.is_none() || self.sigs().lookup(&hash).is_some() {
                new_gen = rules.generation;
            }
        }
        if let Some(c) = ctime.filter(|_| !from_cache || new_gen != old_gen) {
            self.queue_hash((path.to_string(), e.size as i64, e.mtime, c, hash, new_gen));
        }
        if let Some(name) = found {
            let hex = sigdb::to_hex(&hash);
            if !self.store.is_allowed(&hex) {
                return Verdict::Malicious { name, sha256: hex };
            }
        }
        if from_cache && data.is_none() { Verdict::Cached } else { Verdict::Clean }
    }

    /// Deep check of one file, for suspicious processes: no cache, signatures and YARA rules
    /// on files up to `MAX_FILE_SIZE`. Does not quarantine.
    pub fn deep_check(&self, path: &Path) -> Verdict {
        let Some(e) = scan::entry_for(path.to_path_buf()) else { return Verdict::Skipped };
        if e.size == 0 {
            return Verdict::Clean;
        }
        if e.size > MAX_FILE_SIZE {
            return Verdict::Skipped;
        }
        let Ok(data) = fs::read(path) else { return Verdict::Unreadable };
        let hash = sigdb::sha256(&data);
        let found = self.sigs().lookup(&hash).map(str::to_string).or_else(|| self.yara().scan(&data));
        let hex = sigdb::to_hex(&hash);
        match found {
            Some(name) if !self.store.is_allowed(&hex) => Verdict::Malicious { name, sha256: hex },
            _ => Verdict::Clean,
        }
    }

    /// Logs a detection and moves the file to quarantine. `origin` is shown in the log (French UI text: "scan", "temps réel", "processus").
    pub fn neutralize(&self, path: &Path, name: &str, sha256: &str, origin: &str) -> Threat {
        let shown = path.to_string_lossy().into_owned();
        self.log("threat_detected", &format!("Menace détectée ({origin}) : {name}"), Some(&shown));
        if is_windows_file(path) {
            let error = "fichier système Windows : non isolé par sécurité".to_string();
            self.log("quarantine_failed", &format!("{name} : {error}"), Some(&shown));
            return Threat { path: shown, name: name.into(), sha256: sha256.into(), quarantine_id: None, error: Some(error) };
        }
        // Unattended detections never remove an installed program: a false positive would
        // break it silently. The alert stays; the user decides.
        if is_installed_program(path) {
            let error = "programme installé (Program Files) : non isolé automatiquement, à vérifier".to_string();
            self.log("quarantine_failed", &format!("{name} : {error}"), Some(&shown));
            return Threat { path: shown, name: name.into(), sha256: sha256.into(), quarantine_id: None, error: Some(error) };
        }
        let (quarantine_id, error) = match self.quarantine_file_checked(path, name, Some(sha256)) {
            Ok(item) => (Some(item.id), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Threat { path: shown, name: name.to_string(), sha256: sha256.to_string(), quarantine_id, error }
    }

    fn queue_hash(&self, row: CacheRow) {
        let mut pending = lock(&self.pending_hashes);
        pending.push(row);
        if pending.len() >= CACHE_BATCH {
            let rows = std::mem::take(&mut *pending);
            drop(pending);
            let _ = self.store.cache_hashes(&rows);
        }
    }

    fn flush_cache(&self) {
        let rows = std::mem::take(&mut *lock(&self.pending_hashes));
        if !rows.is_empty() {
            let _ = self.store.cache_hashes(&rows);
        }
    }

    // ---------- quarantine ----------

    /// Encrypts the file into the vault, then deletes the original. If the original
    /// cannot be deleted (locked, running), the vault copy is dropped and an error returned.
    pub fn quarantine_file(&self, path: &Path, threat: &str) -> Result<QuarantineItem> {
        self.quarantine_file_checked(path, threat, None)
    }

    fn quarantine_file_checked(&self, path: &Path, threat: &str, expected_hash: Option<&str>) -> Result<QuarantineItem> {
        let _update = lock(&self.quarantine_update);
        let path = std::path::absolute(path)?;
        let shown = path.to_str().ok_or_else(|| EngineError::Invalid("nom de fichier non Unicode".into()))?.to_owned();
        let fail = |e: io::Error| {
            self.log("quarantine_failed", &format!("Mise en quarantaine impossible ({threat}) : {e}"), Some(&shown));
            EngineError::Failed(format!("mise en quarantaine impossible : {e}"))
        };
        let (parent, name) = Directory::parent(&path, false).map_err(fail)?;
        let mut file = parent.read(&name, true).map_err(fail)?;
        if expected_hash.is_some() {
            let resolved = quarantine_fs::resolved_path(&file).map_err(fail)?;
            if is_windows_file(&resolved) || is_installed_program(&resolved) {
                return Err(fail(io::Error::other("fichier protégé : non isolé automatiquement")));
            }
        }
        let size = file.metadata().map_err(fail)?.len();
        if size > MAX_FILE_SIZE {
            return Err(fail(io::Error::other("fichier trop volumineux")));
        }
        let mut data = Vec::new();
        (&mut file).take(MAX_FILE_SIZE + 1).read_to_end(&mut data).map_err(fail)?;
        if data.len() as u64 > MAX_FILE_SIZE {
            return Err(fail(io::Error::other("fichier trop volumineux")));
        }
        let sha256 = sigdb::to_hex(&sigdb::sha256(&data));
        if expected_hash.is_some_and(|expected| sha256 != expected) {
            return Err(fail(io::Error::other("fichier modifié depuis la détection")));
        }
        let id = vault::random_id().map_err(fail)?;
        self.store.schedule_quarantine_cleanup(&id)?;
        if let Err(error) = self.vault.store(&id, &data) {
            if error.kind() == io::ErrorKind::AlreadyExists {
                self.store.clear_quarantine_cleanup(&id)?;
            } else {
                self.cleanup_quarantine(&id);
            }
            return Err(fail(error));
        }
        let item = QuarantineItem {
            id,
            original_path: shown.clone(),
            sha256,
            threat: threat.to_string(),
            size: data.len() as u64,
            quarantined_at: now(),
        };
        // Make the encrypted copy discoverable before removing the source.
        if let Err(e) = self.store.add_quarantine(&item) {
            self.cleanup_quarantine(&item.id);
            return Err(e.into());
        }
        if let Err(e) = quarantine_fs::remove(&file) {
            // Preserve a tracked copy if the metadata rollback fails.
            if self.store.finish_quarantine(&item, false).is_ok() {
                self.cleanup_quarantine(&item.id);
            }
            return Err(fail(e));
        }
        drop(file);
        self.log("quarantined", &format!("Mis en quarantaine : {threat}"), Some(&shown));
        Ok(item)
    }

    /// Quarantined files, most recent first.
    pub fn list_quarantine(&self) -> Result<Vec<QuarantineItem>> {
        let _update = lock(&self.quarantine_update);
        Ok(self.store.quarantine_items()?)
    }

    fn item(&self, id: &str) -> Result<QuarantineItem> {
        self.store
            .quarantine_item(id)?
            .ok_or_else(|| EngineError::NotFound(format!("élément de quarantaine inconnu : {id}")))
    }

    fn cleanup_quarantine(&self, id: &str) {
        let result = (|| -> Result<()> {
            if self.store.can_cleanup_quarantine(id)? {
                self.vault.remove(id)?;
                self.store.clear_quarantine_cleanup(id)?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.log("quarantine_cleanup_pending", &format!("Nettoyage du coffre en attente ({id}) : {error}"), None);
        }
    }

    /// Puts the file back where it was and trusts its hash from now on.
    pub fn restore(&self, id: &str) -> Result<QuarantineItem> {
        let _update = lock(&self.quarantine_update);
        let item = self.item(id)?;
        let dest = Path::new(&item.original_path);
        let data = self.vault.load(id)?;
        if data.len() as u64 != item.size || sigdb::to_hex(&sigdb::sha256(&data)) != item.sha256 {
            return Err(EngineError::Invalid("intégrité de la quarantaine invalide".into()));
        }
        let (parent, name) = Directory::parent(dest, true)?;
        let temp = format!(".aegide-restore-{}.tmp", vault::random_id()?);
        let mut file = parent.create(OsStr::new(&temp), true)?;
        file.write_all(&data)?;
        file.sync_all()?;
        if let Err(error) = quarantine_fs::publish(&file, &name) {
            if error.kind() == io::ErrorKind::AlreadyExists {
                return Err(EngineError::Invalid(format!("un fichier existe déjà à {}", item.original_path)));
            }
            return Err(error.into());
        }
        // A crash before this commit can leave a complete file at the destination
        // and a recoverable vault entry. Replay never deletes or trusts user paths.
        let commit = file.sync_all().map_err(EngineError::from)
            .and_then(|()| self.store.finish_quarantine(&item, true).map_err(EngineError::from));
        if let Err(error) = commit {
            // A failed commit leaves the encrypted copy and index intact.
            if let Err(rollback) = quarantine_fs::remove(&file) {
                self.log("restore_rollback_failed", &rollback.to_string(), Some(&item.original_path));
            }
            return Err(error);
        }
        drop(file);
        self.cleanup_quarantine(id);
        self.log("restored", &format!("Restauré et ajouté à la liste de confiance : {}", item.threat), Some(&item.original_path));
        Ok(item)
    }

    /// Permanently deletes the encrypted copy.
    pub fn delete_quarantined(&self, id: &str) -> Result<QuarantineItem> {
        let _update = lock(&self.quarantine_update);
        let item = self.item(id)?;
        self.store.finish_quarantine(&item, false)?;
        self.cleanup_quarantine(id);
        self.log("deleted", &format!("Élément retiré de la quarantaine : {}", item.threat), Some(&item.original_path));
        Ok(item)
    }

    // ---------- allowlist ----------

    /// Trusted hashes, most recent first.
    pub fn list_allowlist(&self) -> Result<Vec<AllowlistItem>> {
        Ok(self.store.allowlist()?)
    }

    /// The hash is detected again from now on (next scan, or next change of the file).
    pub fn remove_allowlist(&self, sha256: &str) -> Result<AllowlistItem> {
        let item = self
            .store
            .disallow(sha256)?
            .ok_or_else(|| EngineError::NotFound(format!("hash absent de la liste de confiance : {sha256}")))?;
        let label = item.threat.as_deref().unwrap_or("?");
        self.log("allowlist_removed", &format!("Retiré de la liste de confiance : {label}"), item.path.as_deref());
        Ok(item)
    }

    // ---------- behavior alerts ----------

    /// Stores a behavior alert and returns it with its id.
    pub fn record_alert(&self, mut alert: BehaviorAlert) -> Result<BehaviorAlert> {
        alert.id = self.store.add_alert(&alert)?;
        Ok(alert)
    }

    /// Most recent behavior alerts first.
    pub fn behavior_alerts(&self, limit: u32) -> Result<Vec<BehaviorAlert>> {
        Ok(self.store.alerts(limit.min(1000))?)
    }

    // ---------- logs ----------

    /// Most recent first, or with `after_id` the newer events oldest first.
    pub fn logs(&self, limit: u32, after_id: Option<i64>) -> Result<Vec<LogEntry>> {
        let limit = limit.min(10_000);
        Ok(match after_id {
            Some(id) => self.store.events_after(id, limit)?,
            None => self.store.events(limit)?,
        })
    }

    /// Last 100 000 events as CSV (spreadsheet-safe) or JSON.
    pub fn export_logs(&self, format: ExportFormat) -> Result<String> {
        let events = self.store.events(MAX_LOG_EXPORT)?;
        Ok(match format {
            ExportFormat::Json => serde_json::to_string_pretty(&events).map_err(|e| EngineError::Failed(e.to_string()))?,
            ExportFormat::Csv => {
                let mut out = String::from("id,horodatage_utc,type,message,chemin\r\n");
                for e in &events {
                    let cells = [
                        e.id.to_string(),
                        iso8601(e.ts),
                        csv_cell(&e.kind),
                        csv_cell(&e.message),
                        csv_cell(e.path.as_deref().unwrap_or("")),
                    ];
                    out.push_str(&cells.join(","));
                    out.push_str("\r\n");
                }
                out
            }
        })
    }
}

/// Files of Windows itself (outside its Temp folder) are never quarantined or killed:
/// a bad feed entry must not be able to break the system.
pub fn is_windows_file(path: &Path) -> bool {
    let Ok(root) = std::env::var("SystemRoot") else { return false };
    let lower = |p: &Path| p.to_string_lossy().to_lowercase();
    let (p, root) = (lower(path), lower(Path::new(&root)));
    p.starts_with(&format!("{root}\\")) && !p.starts_with(&format!("{root}\\temp\\"))
}

/// An executable or library under a Program Files folder (admin-writable only).
pub fn is_installed_program(path: &Path) -> bool {
    let p = path.to_string_lossy().to_lowercase();
    let binary = p.ends_with(".exe") || p.ends_with(".dll");
    binary
        && ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
            .iter()
            .filter_map(|v| std::env::var(v).ok())
            .any(|pf| p.starts_with(&format!("{}\\", pf.trim_end_matches('\\').to_lowercase())))
}

/// Quotes a CSV cell and defuses spreadsheet formulas: file names are attacker-controlled.
fn csv_cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
}

/// Unix seconds to `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days, H. Hinnant).
pub fn iso8601(ts: i64) -> String {
    let (days, secs) = (ts.div_euclid(86_400), ts.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const TEST_FILE: &[u8] = b"AEGIDE-TEST-FILE-7c1d: harmless test file for the Aegide antivirus";

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aegide-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn scan_and_wait(engine: &Arc<Engine>, dir: &Path) -> ScanStatus {
        engine.start_scan(ScanKind::Custom { path: dir.to_string_lossy().into() }).unwrap();
        for _ in 0..400 {
            let s = engine.scan_status();
            if !s.running {
                return s;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("scan did not finish");
    }

    #[test]
    fn detect_quarantine_restore_delete() {
        let root = temp_dir("flow");
        let data = root.join("data");
        let target = root.join("target");
        fs::create_dir_all(target.join("sub")).unwrap();
        let bad = target.join("sub").join("sample.txt");
        fs::write(&bad, TEST_FILE).unwrap();
        fs::write(target.join("clean.txt"), b"hello").unwrap();

        let engine = Engine::open(&data, false).unwrap();
        let s = scan_and_wait(&engine, &target);
        assert_eq!(s.outcome, Some(ScanOutcome::Completed));
        assert_eq!(s.progress, 1.0);
        assert_eq!(s.files_scanned, 2);
        assert_eq!(s.threats.len(), 1);
        assert_eq!(s.threats[0].name, "Aegide-Test-File");
        assert!(s.threats[0].quarantine_id.is_some(), "{:?}", s.threats[0].error);
        assert!(!bad.exists());

        let items = engine.list_quarantine().unwrap();
        assert_eq!(items.len(), 1);
        let stored = fs::read(data.join("quarantine").join(format!("{}.bin", items[0].id))).unwrap();
        assert!(!stored.windows(TEST_FILE.len()).any(|w| w == TEST_FILE), "stored in clear");

        assert!(matches!(engine.restore("..\\x"), Err(EngineError::NotFound(_))));

        // Simulate a cache write from an earlier scan of the same path. Verify
        // invalidation directly so this regression does not rely on NTFS timing.
        let cached_path = bad.to_string_lossy().into_owned();
        let key = (TEST_FILE.len() as i64, 101, 102);
        engine.store.cache_hashes(&[(cached_path.clone(), key.0, key.1, key.2, [0; 32], 0)]).unwrap();
        assert!(engine.store.cached_hash(&cached_path, key.0, key.1, key.2).is_some());
        engine.restore(&items[0].id).unwrap();
        assert!(engine.store.cached_hash(&cached_path, key.0, key.1, key.2).is_none());
        assert_eq!(fs::read(&bad).unwrap(), TEST_FILE);
        assert!(engine.list_quarantine().unwrap().is_empty());
        let allowed = engine.list_allowlist().unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].path.as_deref(), Some(bad.to_string_lossy().as_ref()));
        assert_eq!(allowed[0].threat.as_deref(), Some("Aegide-Test-File"));

        // Restored file is trusted; clean.txt now comes from the verdict cache.
        let s = scan_and_wait(&engine, &target);
        assert!(s.threats.is_empty());
        assert_eq!(s.files_from_cache, 1);
        let s = scan_and_wait(&engine, &target);
        assert_eq!(s.files_from_cache, 2);

        // Untrusted again: detected from the cached hash, without re-reading the file.
        let sha = allowed[0].sha256.clone();
        engine.remove_allowlist(&sha).unwrap();
        assert!(matches!(engine.remove_allowlist(&sha), Err(EngineError::NotFound(_))));
        assert!(matches!(engine.check_path(&bad), Verdict::Malicious { .. }));

        // Quarantine survives a restart (DPAPI key reloaded), then permanent delete.
        let item = engine.quarantine_file(&bad, "Manual").unwrap();
        drop(engine);
        let engine = Engine::open(&data, false).unwrap();
        assert_eq!(engine.list_quarantine().unwrap().len(), 1);
        engine.delete_quarantined(&item.id).unwrap();
        assert!(engine.list_quarantine().unwrap().is_empty());
        assert!(!data.join("quarantine").join(format!("{}.bin", item.id)).exists());

        let kinds: Vec<String> = engine.logs(100, None).unwrap().into_iter().map(|e| e.kind).collect();
        for k in ["scan_started", "threat_detected", "quarantined", "restored", "allowlist_removed", "deleted", "scan_finished"] {
            assert!(kinds.iter().any(|x| x == k), "missing event {k}");
        }
        let csv = engine.export_logs(ExportFormat::Csv).unwrap();
        assert!(csv.starts_with("id,horodatage_utc,type,message,chemin\r\n"));
        let json: Vec<LogEntry> = serde_json::from_str(&engine.export_logs(ExportFormat::Json).unwrap()).unwrap();
        assert_eq!(json.len(), kinds.len());
        drop(engine);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupted_quarantine_is_not_restored() {
        let root = temp_dir("corrupted-vault");
        let engine = Engine::open(&root.join("data"), false).unwrap();
        let original = root.join("sample.txt");
        fs::write(&original, b"harmless sample").unwrap();
        let item = engine.quarantine_file(&original, "Test").unwrap();
        fs::write(root.join("data").join("quarantine").join(format!("{}.bin", item.id)), b"corrupt").unwrap();
        assert!(engine.restore(&item.id).is_err());
        assert!(!original.exists());
        assert_eq!(engine.list_quarantine().unwrap().len(), 1);
        drop(engine);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn installed_programs_are_never_auto_quarantined() {
        let root = temp_dir("pf");
        let engine = Engine::open(&root.join("data"), false).unwrap();
        let pf = std::env::var("ProgramFiles").unwrap();
        let app = Path::new(&pf).join(r"Vendor\app.exe");
        assert!(is_installed_program(&app));
        let t = engine.neutralize(&app, "Test", "00", "temps réel");
        assert!(t.quarantine_id.is_none() && t.error.as_deref().is_some_and(|e| e.contains("Program Files")));
        let t = engine.neutralize(&app, "Test", "00", "scan");
        assert!(t.quarantine_id.is_none() && t.error.as_deref().is_some_and(|e| e.contains("Program Files")));
        assert!(!is_installed_program(&Path::new(&pf).join("readme.txt")));
        assert!(!is_installed_program(Path::new(r"C:\Users\bob\Downloads\app.exe")));
        drop(engine);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_index_failure_preserves_the_original() {
        let root = temp_dir("quarantine-index");
        let data = root.join("data");
        let original = root.join("example.txt");
        fs::write(&original, b"harmless fixture").unwrap();
        let engine = Engine::open(&data, false).unwrap();
        let db = rusqlite::Connection::open(data.join("aegide.db")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER reject_quarantine BEFORE INSERT ON quarantine
             BEGIN SELECT RAISE(FAIL, 'test index failure'); END;",
        ).unwrap();
        assert!(engine.quarantine_file(&original, "Test").is_err());
        assert_eq!(fs::read(&original).unwrap(), b"harmless fixture");
        assert!(engine.list_quarantine().unwrap().is_empty());
        assert!(fs::read_dir(data.join("quarantine")).unwrap().all(|entry| entry.unwrap().file_name() == ".lock"));
        drop(db);
        drop(engine);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_replays_interrupted_blob_cleanup() {
        let root = temp_dir("quarantine-replay");
        let data = root.join("data");
        let engine = Engine::open(&data, false).unwrap();
        let original = root.join("original.txt");
        fs::write(&original, b"preserve source").unwrap();

        let incomplete = vault::random_id().unwrap();
        engine.store.schedule_quarantine_cleanup(&incomplete).unwrap();
        let blob = |id: &str| data.join("quarantine").join(format!("{id}.bin"));
        fs::write(blob(&incomplete), b"partial ciphertext").unwrap();

        let quarantined = |name: &str| {
            let path = root.join(name);
            fs::write(&path, name.as_bytes()).unwrap();
            engine.quarantine_file(&path, "Test").unwrap()
        };
        let deleted = quarantined("deleted.txt");
        let retained = quarantined("retained.txt");
        engine.store.finish_quarantine(&deleted, false).unwrap();
        assert!(blob(&deleted.id).exists());
        drop(engine);

        let engine = Engine::open(&data, false).unwrap();
        assert!(engine.store.pending_quarantine_cleanup().unwrap().is_empty());
        assert!(!blob(&incomplete).exists());
        assert!(!blob(&deleted.id).exists());
        assert_eq!(fs::read(original).unwrap(), b"preserve source");
        assert_eq!(engine.list_quarantine().unwrap()[0].id, retained.id);
        assert_eq!(engine.vault.load(&retained.id).unwrap(), b"retained.txt");
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_keeps_existing_destination_and_rolls_back_if_index_commit_fails() {
        let root = temp_dir("quarantine-restore");
        let data = root.join("data");
        let engine = Engine::open(&data, false).unwrap();
        let source = root.join("source.txt");
        fs::write(&source, b"quarantined").unwrap();
        let item = engine.quarantine_file(&source, "Test").unwrap();
        fs::write(&source, b"new contents").unwrap();
        assert!(engine.restore(&item.id).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"new contents");
        fs::remove_file(&source).unwrap();

        let db = rusqlite::Connection::open(data.join("aegide.db")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER reject_restore BEFORE DELETE ON quarantine
             BEGIN SELECT RAISE(FAIL, 'test restore failure'); END;",
        ).unwrap();
        assert!(engine.restore(&item.id).is_err());
        assert!(!source.exists());
        assert!(!engine.store.is_allowed(&item.sha256));
        assert_eq!(engine.vault.load(&item.id).unwrap(), b"quarantined");
        assert!(engine.store.pending_quarantine_cleanup().unwrap().is_empty());
        db.execute_batch("DROP TRIGGER reject_restore").unwrap();
        engine.restore(&item.id).unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"quarantined");
        assert!(fs::read_dir(&root).unwrap().all(|entry| {
            !entry.unwrap().file_name().to_string_lossy().starts_with(".aegide-restore-")
        }));
        drop(db);
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn quarantine_pins_the_open_source_and_its_parent() {
        let root = temp_dir("quarantine-path");
        let directory = root.join("input");
        fs::create_dir(&directory).unwrap();
        let source = directory.join("source.txt");
        fs::write(&source, b"original").unwrap();
        let alias = directory.join("hardlink.txt");
        let (parent, name) = Directory::parent(&source, false).unwrap();
        let file = parent.read(&name, true).unwrap();
        assert!(fs::rename(&source, &alias).is_err());
        assert!(fs::rename(&directory, root.join("moved")).is_err());
        assert!(fs::write(&source, b"changed").is_err());
        quarantine_fs::remove(&file).unwrap();
        drop(file);
        assert!(!source.exists());
        drop(parent);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn quarantine_refuses_a_file_replaced_after_detection() {
        let root = temp_dir("quarantine-replaced");
        let engine = Engine::open(&root.join("data"), false).unwrap();
        let path = root.join("sample.txt");
        fs::write(&path, b"replacement").unwrap();
        let detected = sigdb::to_hex(&sigdb::sha256(b"previous contents"));
        let result = engine.neutralize(&path, "Test", &detected, "scan");
        assert!(result.error.as_deref().is_some_and(|error| error.contains("modifié depuis la détection")));
        assert_eq!(fs::read(path).unwrap(), b"replacement");
        assert!(engine.list_quarantine().unwrap().is_empty());
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn hot_signature_update_uses_hash_cache() {
        let root = temp_dir("hot");
        let data = root.join("data");
        let file = root.join("sample.bin");
        fs::write(&file, b"brand new malware sample").unwrap();
        let engine = Engine::open(&data, false).unwrap();
        let base = engine.signature_count();
        assert_eq!(engine.check_path(&file), Verdict::Clean);
        assert_eq!(engine.check_path(&file), Verdict::Cached);

        let hash = sigdb::sha256(b"brand new malware sample");
        assert_eq!(engine.merge_signatures(vec![(hash, "Feed.Test".into())]).unwrap(), 1);
        assert_eq!(engine.merge_signatures(vec![(hash, "Feed.Test".into())]).unwrap(), 0);
        assert_eq!(engine.signature_count(), base + 1);
        // Detected from the cached hash, without re-reading the file.
        let v = engine.check_path(&file);
        assert!(matches!(&v, Verdict::Malicious { name, .. } if name == "Feed.Test"), "{v:?}");

        // Same size, mtime put back (timestomping): the change time still invalidates the cache.
        let mtime = fs::metadata(&file).unwrap().modified().unwrap();
        fs::write(&file, b"brand new malware sampl3").unwrap();
        fs::File::options().write(true).open(&file).unwrap().set_modified(mtime).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), mtime);
        assert_eq!(engine.check_path(&file), Verdict::Clean);

        // The merged database survives a restart; the old file was removed.
        drop(engine);
        let engine = Engine::open(&data, false).unwrap();
        assert_eq!(engine.signature_count(), base + 1);
        let sig_files = fs::read_dir(&data).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("signatures")).count();
        assert_eq!(sig_files, 1);
        assert_eq!(engine.logs(10, Some(i64::MAX)).unwrap().len(), 0);
        drop(engine);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn yara_pipeline_hot_reload_and_alerts() {
        let root = temp_dir("yara");
        let data = root.join("data");
        let test_file = root.join("yara-test.txt");
        let marker = ["AEGIDE", "YARA", "TEST", "FILE"].join("-");
        fs::write(&test_file, format!("{marker} harmless")).unwrap();
        let engine = Engine::open(&data, false).unwrap();
        assert!(engine.yara_rule_count() >= 6);
        let v = engine.check_path(&test_file);
        assert!(matches!(&v, Verdict::Malicious { name, .. } if name == "YARA.Aegide_Yara_Test"), "{v:?}");
        assert!(matches!(engine.deep_check(&test_file), Verdict::Malicious { .. }));

        // A clean file is pattern-matched once, then served from the cache...
        let other = root.join("other.txt");
        fs::write(&other, "zz-hot-reload-zz").unwrap();
        assert_eq!(engine.check_path(&other), Verdict::Clean);
        assert_eq!(engine.check_path(&other), Verdict::Cached);
        assert!(!engine.reload_rules_if_changed());
        // ...until a custom rule is dropped in: reloaded without restart, file matched again.
        fs::write(data.join("rules").join("mine.yar"), "rule Hot { strings: $a = \"zz-hot-reload-zz\" condition: $a }").unwrap();
        assert!(engine.reload_rules_if_changed());
        assert!(matches!(engine.check_path(&other), Verdict::Malicious { name, .. } if name == "YARA.Hot"));

        let alert = BehaviorAlert {
            id: 0,
            ts: 5,
            pid: 42,
            name: "powershell.exe".into(),
            path: None,
            command_line: Some("powershell -enc x".into()),
            chain: vec!["winword.exe".into(), "powershell.exe".into()],
            score: 90,
            critical: true,
            reasons: vec![aegide_ipc::BehaviorReason { rule: "encoded_command".into(), points: 50, evidence: "-enc".into() }],
        };
        let stored = engine.record_alert(alert).unwrap();
        assert!(stored.id > 0);
        assert_eq!(engine.behavior_alerts(10).unwrap(), vec![stored]);
        drop(engine);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn network_rules_and_indicators_persist() {
        let root = temp_dir("netpersist");
        let data = root.join("data");
        {
            let engine = Engine::open(&data, false).unwrap();
            let ip = engine.add_net_rule(NetRuleKind::Ip, "203.0.113.5").unwrap();
            let app = engine.add_net_rule(NetRuleKind::App, r"c:\users\bob\downloads\tool.exe").unwrap();
            // Same target twice: one rule.
            assert_eq!(engine.add_net_rule(NetRuleKind::Ip, "203.0.113.5").unwrap().id, ip.id);
            assert_ne!(ip.id, app.id);
            let added = engine.merge_net_iocs(&[("198.51.100.9".into(), "URLhaus".into())]).unwrap();
            assert_eq!(added, 1);
            assert_eq!(engine.merge_net_iocs(&[("198.51.100.9".into(), "URLhaus".into())]).unwrap(), 0);
            // Hot reload: visible without reopening.
            assert_eq!(engine.net_indicators().lookup("198.51.100.9".parse().unwrap(), None), Some("URLhaus"));
        }
        let engine = Engine::open(&data, false).unwrap();
        let rules = engine.net_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].kind, NetRuleKind::App, "most recent first");
        assert_eq!(rules[1].target, "203.0.113.5");
        assert_eq!(engine.net_indicators().lookup("198.51.100.9".parse().unwrap(), None), Some("URLhaus"));
        assert_eq!(engine.net_indicators().len(), 3, "feed indicator + the two test indicators");
        let removed = engine.remove_net_rule(rules[1].id).unwrap();
        assert_eq!(removed.target, "203.0.113.5");
        assert!(matches!(engine.remove_net_rule(rules[1].id), Err(EngineError::NotFound(_))));
        assert_eq!(engine.net_rules().unwrap().len(), 1);
    }

    #[test]
    fn missing_custom_path_is_rejected() {
        let root = temp_dir("missing");
        let engine = Engine::open(&root.join("data"), false).unwrap();
        let r = engine.start_scan(ScanKind::Custom { path: root.join("nope").to_string_lossy().into() });
        assert!(matches!(r, Err(EngineError::Invalid(_))));
        assert!(!engine.scan_status().running);
    }

    #[test]
    fn csv_and_dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_796_837_901), "2026-12-09T17:38:21Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,\"b\""), "\"a,\"\"b\"\"\"");
        assert_eq!(csv_cell("=cmd()"), "'=cmd()");
        let win = std::env::var("SystemRoot").unwrap();
        assert!(is_windows_file(&Path::new(&win).join(r"System32\notepad.exe")));
        assert!(!is_windows_file(&Path::new(&win).join(r"Temp\x.exe")));
        assert!(!is_windows_file(Path::new(r"C:\Users\x\Downloads\a.exe")));
    }
}
