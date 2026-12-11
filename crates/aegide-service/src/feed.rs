//! abuse.ch feeds refreshed independently while protection is enabled.
//! Automatic downloads pause in game mode. Native TLS uses the Windows certificate store.

use crate::Core;
use aegide_engine::netintel;
use aegide_engine::now;
use aegide_engine::sigdb::{Hash, parse_hex};
use aegide_ipc::{ErrorCode, FeedError, FeedSourceStatus, RpcError, State};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub const KEY_SETTING: &str = "abusech_auth_key";
const UPDATED_SETTING: &str = "sig_updated_at";
const NET_UPDATED_SETTING: &str = "net_iocs_updated_at";
const RETRY_SECS: i64 = 60;
const AUTH_RETRY_SECS: i64 = 15 * 60;
const MAX_BODY: u64 = 64 * 1024 * 1024;
/// CSV column holding the malware family.
const SIGNATURE_COLUMN: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    MalwareBazaar,
    Feodo,
    ThreatFox,
    Urlhaus,
}

// At most one download per source can run, for a maximum of four concurrent downloads.
const SOURCES: [Source; 4] = [Source::MalwareBazaar, Source::Feodo, Source::ThreatFox, Source::Urlhaus];

impl Source {
    fn name(self) -> &'static str {
        match self {
            Self::MalwareBazaar => "MalwareBazaar",
            Self::Feodo => "FeodoTracker",
            Self::ThreatFox => "ThreatFox",
            Self::Urlhaus => "URLhaus",
        }
    }

    fn timestamp(self) -> &'static str {
        match self {
            Self::MalwareBazaar => UPDATED_SETTING,
            Self::Feodo => "feed_feodo_updated_at",
            Self::ThreatFox => "feed_threatfox_updated_at",
            Self::Urlhaus => "feed_urlhaus_updated_at",
        }
    }

    fn requires_key(self) -> bool {
        self != Self::Feodo
    }

    fn request_key<'a>(self, configured: Option<&'a str>) -> Option<&'a str> {
        configured.filter(|_| self.requires_key())
    }

    fn interval(self) -> i64 {
        if self == Self::MalwareBazaar { 4 * 3600 } else { 2 * 3600 }
    }

    fn timeout(self) -> Duration {
        Duration::from_secs(if self == Self::Urlhaus { 300 } else { 120 })
    }

    fn url(self, key: Option<&str>) -> Result<String, FeedError> {
        let template = match self {
            Self::MalwareBazaar => "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
            Self::Feodo => return Ok("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt".into()),
            Self::ThreatFox => "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv",
            Self::Urlhaus => "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        };
        let key = key.filter(|k| valid_key(k)).ok_or(FeedError::Auth)?;
        Ok(template.replace("{key}", key))
    }
}

#[derive(Default)]
struct Attempt {
    updating: bool,
    error: Option<FeedError>,
    retry_at: i64,
    refresh: bool,
}

impl Attempt {
    fn due(&self, source: Source, updated: Option<i64>, time: i64) -> bool {
        if self.error.is_some() {
            return time >= self.retry_at;
        }
        self.refresh || updated.is_none_or(|last| time - last >= source.interval())
    }

    fn finish(&mut self, result: Result<(), FeedError>, time: i64) {
        self.updating = false;
        self.refresh = false;
        self.error = result.err();
        if let Some(error) = self.error {
            self.retry_at = time + if error == FeedError::Auth { AUTH_RETRY_SECS } else { RETRY_SECS };
        }
    }
}

#[derive(Default)]
struct FeedState {
    attempts: [Attempt; SOURCES.len()],
    key_revision: u64,
}

#[derive(Default)]
pub struct Feed {
    running: AtomicBool,
    state: Mutex<FeedState>,
}

impl Feed {
    pub fn running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    fn reserve(&self) -> bool {
        self.running.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    fn state(&self) -> MutexGuard<'_, FeedState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct UpdateGuard<'a>(&'a Feed);

impl Drop for UpdateGuard<'_> {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
    }
}

pub struct FeedStatus {
    pub configured: bool,
    pub error: Option<String>,
    pub sources: Vec<FeedSourceStatus>,
}

pub fn status(core: &Core) -> FeedStatus {
    let state = core.feed.state();
    let configured = core.engine.setting(KEY_SETTING).is_some();
    let sources: Vec<_> = SOURCES
        .iter()
        .zip(&state.attempts)
        .map(|(&source, attempt)| {
            let enabled = configured || !source.requires_key();
            FeedSourceStatus {
                name: source.name().into(),
                enabled,
                updating: enabled && attempt.updating,
                updated_at: timestamp(core, source.timestamp()),
                error: attempt.error.filter(|_| enabled),
            }
        })
        .collect();
    let errors: Vec<_> = sources.iter().filter_map(|s| s.error.map(|e| format!("{} : {}", s.name, describe(e)))).collect();
    FeedStatus { configured, error: (!errors.is_empty()).then(|| errors.join(" ; ")), sources }
}

pub fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn set_key(core: &Core, key: Option<&str>) -> aegide_engine::Result<()> {
    let mut state = core.feed.state();
    core.engine.set_setting(KEY_SETTING, key)?;
    state.key_revision += 1;
    for (source, attempt) in SOURCES.iter().zip(&mut state.attempts) {
        if source.requires_key() {
            *attempt = Attempt { refresh: key.is_some(), ..Default::default() };
        }
    }
    Ok(())
}

fn timestamp(core: &Core, setting: &str) -> Option<i64> {
    core.engine.setting(setting)?.parse().ok()
}

pub fn updated_at(core: &Core) -> Option<i64> {
    timestamp(core, UPDATED_SETTING)
}

pub fn net_updated_at(core: &Core) -> Option<i64> {
    timestamp(core, NET_UPDATED_SETTING)
}

pub fn start(core: Arc<Core>) {
    let started = std::thread::Builder::new().name("signatures".into()).spawn(move || {
        aegide_engine::win::enter_background_mode();
        std::thread::sleep(Duration::from_secs(30));
        loop {
            if core.ctrl.status().state != State::Disabled && !core.game.is_active() && core.feed.reserve() {
                let _guard = UpdateGuard(&core.feed);
                update(&core, false);
            }
            std::thread::sleep(Duration::from_secs(60));
        }
    });
    if let Err(e) = started {
        eprintln!("[aegide] mise à jour des signatures impossible : {e}");
    }
}

pub fn trigger(core: &Arc<Core>) -> Result<(), RpcError> {
    let fail = |code, message: &str| Err(RpcError { code, message: message.into() });
    if core.ctrl.status().state == State::Disabled {
        return fail(ErrorCode::ProtectionDisabled, "La protection est désactivée.");
    }
    if !core.feed.reserve() {
        return fail(ErrorCode::Failed, "Mise à jour déjà en cours.");
    }
    let c = core.clone();
    if std::thread::Builder::new()
        .name("feed-update".into())
        .spawn(move || {
            let _guard = UpdateGuard(&c.feed);
            update(&c, true);
        })
        .is_err()
    {
        drop(UpdateGuard(&core.feed));
        return fail(ErrorCode::Failed, "Mise à jour impossible à démarrer.");
    }
    Ok(())
}

fn selected(attempt: &Attempt, manual: bool, retry_only: bool, due: bool) -> bool {
    if manual { !retry_only || attempt.error.is_some() || attempt.refresh } else { due }
}

fn update(core: &Core, manual: bool) {
    if core.ctrl.status().state == State::Disabled || (!manual && core.game.is_active()) {
        return;
    }
    let mut state = core.feed.state();
    let key = core.engine.setting(KEY_SETTING);
    let revision = state.key_revision;
    let retry_only = state.attempts.iter().any(|attempt| attempt.error.is_some());
    let time = now();
    let mut pending = Vec::new();
    for (index, (&source, attempt)) in SOURCES.iter().zip(&mut state.attempts).enumerate() {
        if key.is_none() && source.requires_key() {
            continue;
        }
        let due = attempt.due(source, timestamp(core, source.timestamp()), time);
        if selected(attempt, manual, retry_only, due) {
            attempt.updating = true;
            pending.push((index, source));
        }
    }
    drop(state);

    std::thread::scope(|scope| {
        for (index, source) in pending {
            let key = key.as_deref().filter(|_| source.requires_key());
            if std::thread::Builder::new()
                .name(source.name().into())
                .spawn_scoped(scope, move || {
                    let result = download(source, key);
                    complete(core, index, source, revision, result);
                })
                .is_err()
            {
                complete(core, index, source, revision, Err(FeedError::Worker));
            }
        }
    });
}

enum Download {
    Signatures(Vec<(Hash, String)>),
    Indicators(Vec<(String, String)>),
}

fn download(source: Source, key: Option<&str>) -> Result<Download, FeedError> {
    let key = source.request_key(key);
    let url = source.url(key)?;
    let body = fetch(&url, key, source.timeout())?;
    if source == Source::MalwareBazaar {
        let entries = parse_feed(&body);
        if entries.is_empty() {
            return Err(FeedError::Format);
        }
        Ok(Download::Signatures(entries))
    } else {
        Ok(Download::Indicators(netintel::parse_feed(&body, source.name())))
    }
}

fn complete(core: &Core, index: usize, source: Source, revision: u64, result: Result<Download, FeedError>) {
    // Serialize writes and hot reloads so a slower reload cannot replace a newer snapshot.
    let mut state = core.feed.state();
    if source.requires_key() && state.key_revision != revision {
        return;
    }
    let (success_event, failure_event) = if source == Source::MalwareBazaar {
        ("signatures_updated", "signatures_update_failed")
    } else {
        ("net_iocs_updated", "net_iocs_update_failed")
    };
    let result = result.and_then(|data| {
        let (received, added, total) = match data {
            Download::Signatures(entries) => {
                let received = entries.len();
                let added = core.engine.merge_signatures(entries).map_err(|_| FeedError::Storage)?;
                (received, added, core.engine.signature_count())
            }
            Download::Indicators(entries) => {
                let added = core.engine.merge_net_iocs(&entries).map_err(|_| FeedError::Storage)?;
                (entries.len(), added, core.engine.net_indicators().len() as u64)
            }
        };
        let time = now().to_string();
        core.engine.set_setting(source.timestamp(), Some(&time)).map_err(|_| FeedError::Storage)?;
        if source != Source::MalwareBazaar {
            let _ = core.engine.set_setting(NET_UPDATED_SETTING, Some(&time));
        }
        core.engine.log(
            success_event,
            &format!("{} : {added} nouveaux sur {received} reçus, {total} au total", source.name()),
            None,
        );
        Ok(())
    });
    if let Err(error) = result {
        core.engine.log(failure_event, &format!("{} : {}", source.name(), describe(error)), None);
    }
    state.attempts[index].finish(result, now());
}

fn fetch(url: &str, key: Option<&str>, timeout: Duration) -> Result<String, FeedError> {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    let tls = TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_global(Some(timeout))
        .build()
        .into();
    let mut req = agent.get(url).header("User-Agent", concat!("Aegide/", env!("CARGO_PKG_VERSION")));
    if let Some(k) = key {
        let mut header = ureq::http::HeaderValue::from_str(k).map_err(|_| FeedError::Auth)?;
        header.set_sensitive(true);
        req = req.header("Auth-Key", header);
    }
    let mut response = req.call().map_err(classify)?;
    if !response.status().is_success() {
        return Err(FeedError::Http);
    }
    response.body_mut().with_config().limit(MAX_BODY).read_to_string().map_err(classify)
}

/// Keep raw HTTP errors out of IPC and logs because request URLs can contain the key.
fn classify(error: ureq::Error) -> FeedError {
    use ureq::Error as E;
    match error {
        E::StatusCode(401 | 403) => FeedError::Auth,
        E::StatusCode(_) => FeedError::Http,
        E::HostNotFound => FeedError::Dns,
        E::Timeout(_) => FeedError::Timeout,
        E::BodyExceedsLimit(_) => FeedError::TooLarge,
        E::Tls(_) | E::NativeTls(_) => FeedError::Tls,
        _ => FeedError::Network,
    }
}

fn describe(error: FeedError) -> &'static str {
    match error {
        FeedError::Auth => "clé abuse.ch invalide ou refusée",
        FeedError::Dns => "nom d’hôte introuvable",
        FeedError::Timeout => "délai de téléchargement dépassé",
        FeedError::Tls => "échec de la connexion TLS",
        FeedError::Http => "le serveur a renvoyé une erreur HTTP",
        FeedError::TooLarge => "flux trop volumineux",
        FeedError::Network => "connexion réseau impossible",
        FeedError::Format => "flux vide ou format inattendu",
        FeedError::Storage => "enregistrement local impossible",
        FeedError::Worker => "téléchargement impossible à démarrer",
    }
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
    fn only_urlhaus_has_the_long_timeout() {
        for source in SOURCES {
            let expected = if source == Source::Urlhaus { 300 } else { 120 };
            assert_eq!(source.timeout(), Duration::from_secs(expected));
        }
    }

    #[test]
    fn failed_sources_retry_independently_of_successes() {
        let t = 10_000;
        let mut failed = Attempt::default();
        let healthy = Attempt::default();
        failed.finish(Err(FeedError::Network), t);
        assert!(!failed.due(Source::Urlhaus, None, t + 59));
        assert!(failed.due(Source::Urlhaus, None, t + 60));
        assert!(!healthy.due(Source::Feodo, Some(t), t + 60));
        assert!(selected(&failed, true, true, false));
        assert!(!selected(&healthy, true, true, false));
        assert!(selected(&healthy, true, false, false));

        failed.finish(Err(FeedError::Auth), t);
        assert!(!failed.due(Source::ThreatFox, None, t + AUTH_RETRY_SECS - 1));
        assert!(failed.due(Source::ThreatFox, None, t + AUTH_RETRY_SECS));
        failed.finish(Ok(()), t);
        assert!(!failed.due(Source::ThreatFox, Some(t), t + AUTH_RETRY_SECS));
        assert!(failed.due(Source::ThreatFox, Some(t), t + Source::ThreatFox.interval()));
    }

    #[test]
    fn update_reservation_excludes_other_callers_and_releases_on_drop() {
        let feed = Feed::default();
        assert!(feed.reserve());
        let guard = UpdateGuard(&feed);
        std::thread::scope(|scope| {
            assert!(!scope.spawn(|| feed.reserve()).join().unwrap());
        });
        drop(guard);
        assert!(!feed.running());
        assert!(feed.reserve());
    }

    #[test]
    fn request_errors_do_not_surface_urls_or_keys() {
        let key = "PRIVATE123";
        let url = Source::Urlhaus.url(Some(key)).unwrap();
        let err = ureq::Error::Io(std::io::Error::other(url));
        assert_eq!(classify(err), FeedError::Network);
        assert!(!describe(FeedError::Network).contains(key));
        assert_eq!(classify(ureq::Error::StatusCode(401)), FeedError::Auth);
        assert_eq!(classify(ureq::Error::StatusCode(503)), FeedError::Http);
        assert_eq!(classify(ureq::Error::HostNotFound), FeedError::Dns);
        assert!(!Source::Feodo.url(Some(key)).unwrap().contains(key));
    }

    #[test]
    fn keys_are_url_safe() {
        assert!(valid_key("abc123XYZ"));
        assert!(!valid_key(""));
        assert!(!valid_key("abc/../x"));
        assert!(!valid_key("a b"));
    }

    #[test]
    fn public_feodo_requests_do_not_receive_authentication() {
        let configured = Some("SyntheticKey123");
        assert_eq!(Source::Feodo.request_key(configured), None);
        for source in [Source::MalwareBazaar, Source::ThreatFox, Source::Urlhaus] {
            assert_eq!(source.request_key(configured), configured);
        }
    }
}
