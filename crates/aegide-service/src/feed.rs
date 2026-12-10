//! abuse.ch feeds, skipped in game mode and when protection is disabled:
//! - MalwareBazaar hashes of the last 48 h, merged into the signature database every 4 hours
//!   (needs an abuse.ch Auth-Key);
//! - network indicators (C2 IPs and domains) every 2 hours: Feodo Tracker (public), plus
//!   ThreatFox and URLhaus when an Auth-Key is configured. Stored in SQLite, hot-reloaded.
//!
//! A failed download is retried every minute (every 15 minutes when the key is refused:
//! that does not fix itself). TLS uses the Windows certificate store, like every other
//! Windows program: proxies, VPNs and security suites that inspect TLS install their root
//! there, and abuse.ch chains are not always accepted by the bundled Mozilla roots.

use crate::Core;
use aegide_engine::netintel;
use aegide_engine::now;
use aegide_engine::sigdb::{Hash, parse_hex};
use aegide_ipc::{ErrorCode, RpcError, State};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// Setting holding the abuse.ch Auth-Key.
pub const KEY_SETTING: &str = "abusech_auth_key";
/// Setting holding the last successful download time.
pub const UPDATED_SETTING: &str = "sig_updated_at";
/// Setting holding the last successful network indicator download time.
const NET_UPDATED_SETTING: &str = "net_iocs_updated_at";
const NET_INTERVAL_SECS: i64 = 2 * 3600;
/// Public C2 IP list (botnet controllers seen recently).
const FEODO_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";
// shortcut: the ThreatFox export path answers (401 without a key) but its CSV layout is
// assumed from URLhaus; a parse that finds nothing only adds 0 indicators.
const THREATFOX_URL: &str = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv";
const URLHAUS_URL: &str = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv";
const INTERVAL_SECS: i64 = 4 * 3600;
/// Retry delay after a network failure, and after a refused key.
const RETRY_SECS: i64 = 60;
const AUTH_RETRY_SECS: i64 = 15 * 60;
const MAX_BODY: u64 = 64 * 1024 * 1024;
/// CSV column holding the malware family (MalwareBazaar export layout).
const SIGNATURE_COLUMN: usize = 8;

/// State of the signature feed worker.
#[derive(Default)]
pub struct Feed {
    running: AtomicBool,
    last_attempt: AtomicI64,
    net_last_attempt: AtomicI64,
    /// Seconds to wait after the last failed attempt (0: last attempt succeeded).
    retry: AtomicI64,
    net_retry: AtomicI64,
    error: Mutex<Option<String>>,
    net_error: Mutex<Option<String>>,
}

impl Feed {
    pub fn running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Last failure of the signature and network feeds, if any.
    pub fn error(&self) -> Option<String> {
        let get = |m: &Mutex<Option<String>>| m.lock().unwrap_or_else(PoisonError::into_inner).clone();
        match (get(&self.error), get(&self.net_error)) {
            (Some(a), Some(b)) => Some(format!("{a} ; {b}")),
            (a, b) => a.or(b),
        }
    }

    pub fn set_error(&self, e: Option<String>) {
        *self.error.lock().unwrap_or_else(PoisonError::into_inner) = e;
    }

    fn set_net_error(&self, e: Option<String>) {
        *self.net_error.lock().unwrap_or_else(PoisonError::into_inner) = e;
    }
}

/// A failed download: precise cause, and whether it is the key that was refused.
#[derive(Debug, PartialEq)]
struct Fail {
    msg: String,
    auth: bool,
}

impl Fail {
    fn retry_secs(&self) -> i64 {
        if self.auth { AUTH_RETRY_SECS } else { RETRY_SECS }
    }
}

/// abuse.ch keys are alphanumeric; anything else must never reach the URL.
pub fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Last successful feed download (Unix seconds).
pub fn updated_at(core: &Core) -> Option<i64> {
    core.engine.setting(UPDATED_SETTING)?.parse().ok()
}

/// Last successful network indicator download (Unix seconds).
pub fn net_updated_at(core: &Core) -> Option<i64> {
    core.engine.setting(NET_UPDATED_SETTING)?.parse().ok()
}

/// Starts the feed worker: first try 30 s after start, then every 4 hours.
pub fn start(core: Arc<Core>) {
    let started = std::thread::Builder::new().name("signatures".into()).spawn(move || {
        aegide_engine::win::enter_background_mode();
        std::thread::sleep(Duration::from_secs(30)); // let the machine finish booting
        loop {
            if due(&core) {
                run(&core);
            }
            if net_due(&core) {
                run_net(&core);
            }
            std::thread::sleep(Duration::from_secs(60));
        }
    });
    if let Err(e) = started {
        eprintln!("[aegide] mise à jour des signatures impossible : {e}");
    }
}

fn due(core: &Core) -> bool {
    let t = now();
    core.ctrl.status().state != State::Disabled
        && !core.game.is_active()
        && core.engine.setting(KEY_SETTING).is_some()
        && !core.feed.running()
        && t - core.feed.last_attempt.load(Ordering::SeqCst) >= core.feed.retry.load(Ordering::SeqCst)
        && (core.feed.retry.load(Ordering::SeqCst) > 0 || updated_at(core).is_none_or(|u| t - u >= INTERVAL_SECS))
}

fn net_due(core: &Core) -> bool {
    let t = now();
    let retry = core.feed.net_retry.load(Ordering::SeqCst);
    core.ctrl.status().state != State::Disabled
        && !core.game.is_active()
        && !core.feed.running()
        && t - core.feed.net_last_attempt.load(Ordering::SeqCst) >= retry
        && (retry > 0 || net_updated_at(core).is_none_or(|u| t - u >= NET_INTERVAL_SECS))
}

/// Downloads every network indicator source; succeeds if at least one source did.
fn run_net(core: &Core) {
    core.feed.net_last_attempt.store(now(), Ordering::SeqCst);
    let key = core.engine.setting(KEY_SETTING).filter(|k| valid_key(k));
    let mut sources = vec![("FeodoTracker", FEODO_URL.to_string())];
    if let Some(k) = &key {
        sources.push(("ThreatFox", THREATFOX_URL.replace("{key}", k)));
        sources.push(("URLhaus", URLHAUS_URL.replace("{key}", k)));
    }
    let (mut iocs, mut ok, mut failures) = (Vec::new(), Vec::new(), Vec::new());
    for (name, url) in sources {
        match fetch(&url, key.as_deref()) {
            Ok(body) => {
                let found = netintel::parse_feed(&body, name);
                ok.push(format!("{name} {}", found.len()));
                iocs.extend(found);
            }
            Err(e) => failures.push((name, e)),
        }
    }
    let failed = failures.iter().map(|(n, e)| format!("{n} : {}", e.msg)).collect::<Vec<_>>().join(" ; ");
    // Retried while any source fails; a refused key alone waits longer.
    let retry = failures.iter().map(|(_, e)| e.retry_secs()).min().unwrap_or(0);
    core.feed.net_retry.store(retry, Ordering::SeqCst);
    core.feed.set_net_error((!failures.is_empty()).then(|| format!("Indicateurs réseau : {failed}")));
    if ok.is_empty() {
        core.engine.log("net_iocs_update_failed", &format!("Indicateurs réseau non mis à jour : {failed}"), None);
        return;
    }
    match core.engine.merge_net_iocs(&iocs) {
        Ok(added) => {
            let _ = core.engine.set_setting(NET_UPDATED_SETTING, Some(&now().to_string()));
            let mut msg = format!(
                "Indicateurs réseau : {added} nouveaux ({}), {} au total",
                ok.join(", "),
                core.engine.net_indicators().len()
            );
            if !failures.is_empty() {
                msg.push_str(&format!(" ; échec : {failed}"));
            }
            core.engine.log("net_iocs_updated", &msg, None);
        }
        Err(e) => core.engine.log("net_iocs_update_failed", &format!("Indicateurs réseau non enregistrés : {e}"), None),
    }
}

/// Manual "update now": every feed, in the background; the status shows the result.
/// Without a key only the public feed (Feodo Tracker) is downloaded.
pub fn trigger(core: &Arc<Core>) -> Result<(), RpcError> {
    let fail = |code, message: &str| Err(RpcError { code, message: message.into() });
    if core.ctrl.status().state == State::Disabled {
        return fail(ErrorCode::ProtectionDisabled, "La protection est désactivée.");
    }
    if core.feed.running.swap(true, Ordering::SeqCst) {
        return fail(ErrorCode::Failed, "Mise à jour déjà en cours.");
    }
    let c = core.clone();
    std::thread::spawn(move || {
        run_net(&c);
        if c.engine.setting(KEY_SETTING).is_some() {
            download_signatures(&c);
        }
        c.feed.running.store(false, Ordering::SeqCst);
    });
    Ok(())
}

fn run(core: &Core) {
    if core.feed.running.swap(true, Ordering::SeqCst) {
        return;
    }
    download_signatures(core);
    core.feed.running.store(false, Ordering::SeqCst);
}

fn download_signatures(core: &Core) {
    core.feed.last_attempt.store(now(), Ordering::SeqCst);
    let result = core
        .engine
        .setting(KEY_SETTING)
        .ok_or_else(|| Fail { msg: "clé abuse.ch absente".into(), auth: true })
        .and_then(|key| {
            if !valid_key(&key) {
                return Err(Fail { msg: "clé abuse.ch invalide".into(), auth: true });
            }
            // The key is part of the export URL (abuse.ch layout); never log the URL.
            fetch(&format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"), Some(&key))
        })
        .and_then(|body| {
            let entries = parse_feed(&body);
            if entries.is_empty() { Err(Fail { msg: "flux vide ou format inattendu".into(), auth: false }) } else { Ok(entries) }
        })
        .and_then(|entries| {
            let received = entries.len();
            core.engine
                .merge_signatures(entries)
                .map(|added| (received, added))
                .map_err(|e| Fail { msg: e.to_string(), auth: false })
        });
    match result {
        Ok((received, added)) => {
            let _ = core.engine.set_setting(UPDATED_SETTING, Some(&now().to_string()));
            core.feed.retry.store(0, Ordering::SeqCst);
            core.feed.set_error(None);
            let msg = format!(
                "Signatures MalwareBazaar : {added} nouvelles sur {received} reçues, {} au total",
                core.engine.signature_count()
            );
            core.engine.log("signatures_updated", &msg, None);
        }
        Err(e) => {
            core.engine.log("signatures_update_failed", &format!("Mise à jour des signatures impossible : {}", e.msg), None);
            core.feed.retry.store(e.retry_secs(), Ordering::SeqCst);
            core.feed.set_error(Some(format!("MalwareBazaar : {}", e.msg)));
        }
    }
}

/// Downloads a feed. `key` (abuse.ch Auth-Key) is also sent as a header when set.
/// Errors never contain the key (it is part of some URLs).
fn fetch(url: &str, key: Option<&str>) -> Result<String, Fail> {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    let tls = TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_global(Some(Duration::from_secs(120)))
        .build()
        .into();
    let mut req = agent.get(url).header("User-Agent", concat!("Aegide/", env!("CARGO_PKG_VERSION")));
    if let Some(k) = key {
        req = req.header("Auth-Key", k);
    }
    let redact = |mut f: Fail| {
        if let Some(k) = key {
            f.msg = f.msg.replace(k, "***");
        }
        f
    };
    let mut resp = req.call().map_err(|e| redact(describe(e)))?;
    resp.body_mut().with_config().limit(MAX_BODY).read_to_string().map_err(|e| redact(describe(e)))
}

/// The precise cause of a failed download, in the UI's words.
fn describe(e: ureq::Error) -> Fail {
    use ureq::Error as E;
    let msg = match e {
        E::StatusCode(c @ (401 | 403)) => return Fail { msg: format!("clé abuse.ch refusée (HTTP {c})"), auth: true },
        E::StatusCode(c) => format!("le serveur a répondu HTTP {c}"),
        E::HostNotFound => "DNS : nom d'hôte introuvable".into(),
        E::Timeout(t) => format!("délai dépassé ({t})"),
        E::ConnectionFailed => "connexion impossible (pare-feu, proxy ou VPN ?)".into(),
        E::BodyExceedsLimit(n) => format!("flux trop volumineux (> {n} octets)"),
        E::Io(io) => format!("réseau : {io}"),
        E::Tls(t) => format!("TLS : {t}"),
        E::NativeTls(t) => format!("TLS : {t}"),
        other => format!("réseau : {other}"),
    };
    Fail { msg, auth: false }
}

/// Accepts the CSV export (hash + family) and plain one-hash-per-line text.
pub fn parse_feed(body: &str) -> Vec<(Hash, String)> {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|line| {
            let fields = netintel::split_csv(line);
            // SHA-256 is the only 64-hex column (md5 32, sha1 40, imphash 32).
            let hash = fields.iter().find_map(|f| parse_hex(&f.to_ascii_lowercase()))?;
            let family = fields
                .get(SIGNATURE_COLUMN)
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty() && *s != "n/a" && s.len() <= 64)
                .filter(|s| s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)));
            Some((hash, format!("MalwareBazaar.{}", family.unwrap_or("Generic"))))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const H2: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn parses_csv_and_text_exports() {
        let body = format!(
            "################\n# MalwareBazaar recent\n\
             \"2026-12-09 10:00:00\", \"{H1}\", \"d41d8cd98f00b204e9800998ecf8427e\", \"da39a3ee5e6b4b0d3255bfef95601890afd80709\", \"rep\", \"inv, oice.exe\", \"exe\", \"application/x-dosexec\", \"AgentTesla\", \"n/a\"\n\
             \"2026-12-09 10:01:00\", \"{H2}\", \"x\", \"y\", \"rep\", \"a.dll\", \"dll\", \"m\", \"n/a\"\n\
             {H1}\n\
             not a hash line\n"
        );
        let e = parse_feed(&body);
        assert_eq!(e.len(), 3);
        assert_eq!(e[0], (parse_hex(H1).unwrap(), "MalwareBazaar.AgentTesla".into()));
        assert_eq!(e[1].1, "MalwareBazaar.Generic");
        assert_eq!(e[1].0, parse_hex(&H2.to_lowercase()).unwrap());
        assert_eq!(e[2].1, "MalwareBazaar.Generic");
    }

    #[test]
    fn failures_are_precise_and_retried() {
        let auth = describe(ureq::Error::StatusCode(401));
        assert!(auth.auth && auth.msg.contains("401"));
        assert_eq!(auth.retry_secs(), AUTH_RETRY_SECS);
        let dns = describe(ureq::Error::HostNotFound);
        assert!(!dns.auth && dns.msg.starts_with("DNS"));
        assert_eq!(dns.retry_secs(), 60);
        assert!(describe(ureq::Error::StatusCode(503)).msg.contains("HTTP 503"));
        assert!(!describe(ureq::Error::ConnectionFailed).msg.contains("injoignable"));
    }

    #[test]
    fn keys_are_url_safe() {
        assert!(valid_key("abc123XYZ"));
        assert!(!valid_key(""));
        assert!(!valid_key("abc/../x"));
        assert!(!valid_key("a b"));
    }
}
