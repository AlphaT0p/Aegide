//! Aegide protection service.
//!
//! aegide-service                     started by the Service Control Manager
//! aegide-service --console           run in the foreground (development)
//! aegide-service --install           install (or update) + start the Windows service (admin)
//! aegide-service --stop              stop the Windows service and wait (admin)
//! aegide-service --uninstall         stop + remove the Windows service (admin)
//! Other commands talk to the running service: see USAGE.

mod behavior;
mod controller;
mod feed;
mod freeze;
mod network;
mod game;
mod pipe;
mod realtime;
mod shield;
mod wfp;

use aegide_engine::Engine;
use aegide_ipc::{
    Call, ExportFormat, GameModeSetting, LogEntry, NetConnection, NetRule, QuarantineItem, ScanKind, ScanStatus, State,
    Status, Target,
};
use controller::Controller;
use std::error::Error;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, mpsc};
use std::time::Duration;
use windows_service::service::{
    Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const SERVICE_NAME: &str = "Aegide";
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_EXISTS: i32 = 1073;

type Res = Result<(), Box<dyn Error>>;

/// Everything the pipe dispatcher and the background workers share.
pub struct Core {
    pub ctrl: Arc<Controller>,
    pub engine: Arc<Engine>,
    pub game: game::GameMode,
    pub feed: feed::Feed,
    pub data_dir: PathBuf,
    /// Live process tree, shared by the process monitor and the ransomware shield.
    pub tree: std::sync::Mutex<behavior::ProcessTree>,
    pub frozen: freeze::Frozen,
    pub shield: shield::Shield,
    /// Trusted locations: Windows folder, Program Files, games (behavior guards).
    pub env: Arc<behavior::Env>,
    pub net: network::NetMonitor,
    pub wfp: wfp::Wfp,
}

/// Applies game mode effects when it flips: scans wait, the whole service drops to
/// background priority + EcoQoS (the feed checks `game.is_active()` itself).
pub fn apply_game_mode(core: &Core) {
    if let Some(on) = core.game.transition() {
        core.engine.set_suspended(on);
        aegide_engine::win::set_process_background(on);
        let msg = match core.game.status().reason {
            Some(r) if on => format!("Mode Jeu activé ({r})"),
            _ => "Mode Jeu désactivé".to_string(),
        };
        core.engine.log("game_mode", &msg, None);
    }
}

/// Status with engine, feed and game mode fields.
pub fn full_status(core: &Core) -> Status {
    let feed = feed::status(core);
    Status {
        signatures: core.engine.signature_count(),
        signatures_updated_at: feed::updated_at(core),
        signatures_updating: core.feed.running(),
        feed_configured: feed.configured,
        feed_error: feed.error,
        feed_sources: feed.sources,
        net_feed_updated_at: feed::net_updated_at(core),
        game_mode: core.game.status(),
        yara_rules: core.engine.yara_rule_count(),
        ransomware_shield: core.shield.active.load(std::sync::atomic::Ordering::Relaxed),
        canaries: core.shield.canaries.load(std::sync::atomic::Ordering::Relaxed),
        net_rules: core.engine.net_rules().map_or(0, |r| r.len() as u32),
        net_indicators: core.engine.net_indicators().len() as u64,
        ..core.ctrl.status()
    }
}

/// NUL-terminated UTF-16 for Win32 calls.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

const USAGE: &str = "\
Usage : aegide-service <commande>
  Service
    --console                 lance le moteur au premier plan (Ctrl+C pour quitter)
    --install                 installe/met à jour et démarre le service (administrateur)
    --stop                    arrête le service (administrateur)
    --restart                 redémarre le service (administrateur)
    --uninstall               arrête et supprime le service (administrateur)
  Protection
    --status                  état de la protection
    --set-state <état>        active | disabled | pause:<minutes>  (pause/disabled : admin)
  Scan
    --scan <quick|full|chemin>  lance un scan et affiche la progression
    --cancel-scan             annule le scan en cours
  Mode Jeu
    --game-mode <auto|on|off> détection automatique, ou forcé
  Quarantaine
    --quarantine              liste les fichiers isolés
    --restore <id>            restaure un fichier (administrateur)
    --delete <id>             supprime définitivement un fichier (administrateur)
    --behavior                dernières alertes comportementales (score de risque)
    --frozen                  processus gelés en attente de décision
    --resume <pid>            dégèle un processus (administrateur)
    --kill-quarantine <pid>   termine un processus gelé, exécutable en quarantaine (administrateur)
    --net-connections         connexions sortantes actives et leur réputation
    --net-rules               règles de blocage réseau (WFP)
    --net-block <exe|ip>      bloque le trafic sortant d'un exécutable ou vers une IP (administrateur)
    --net-unblock <id>        supprime une règle de blocage réseau (administrateur)
    --allowlist               liste les hashs de confiance (fichiers restaurés)
    --unallow <sha256>        retire un hash de la liste de confiance (administrateur)
  Journaux
    --logs [n]                affiche les n derniers événements (50 par défaut)
    --export <csv|json>       exporte le journal sur la sortie standard
  Signatures
    --update-signatures       télécharge maintenant le flux MalwareBazaar
    --set-feed-key <clé>      clé abuse.ch du flux, \"\" pour la retirer (administrateur)
    --compile-signatures <entrée.txt> <sortie.bin>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        [] => run_dispatcher(),
        ["--console"] => run_console(),
        ["--install"] => install(),
        ["--stop"] => stop(),
        ["--restart"] => restart(),
        ["--uninstall"] => uninstall(),
        ["--status"] => rpc::<Status>(Call::GetStatus).map(|s| print_status(&s)),
        ["--set-state", t] => parse_target(t).and_then(|t| rpc::<Status>(Call::SetState(t))).map(|s| print_status(&s)),
        ["--scan", what] => scan(what),
        ["--game-mode", m] => parse_game_mode(m)
            .and_then(|mode| rpc::<Status>(Call::SetGameMode { mode }))
            .map(|s| print_status(&s)),
        ["--update-signatures"] => rpc::<serde_json::Value>(Call::UpdateSignatures)
            .map(|_| println!("Mise à jour lancée en arrière-plan : voir --status et --logs.")),
        ["--set-feed-key", key] => rpc::<serde_json::Value>(Call::SetFeedKey { key: key.to_string() })
            .map(|_| println!("Clé abuse.ch enregistrée.")),
        ["--cancel-scan"] => rpc::<ScanStatus>(Call::CancelScan).map(|_| println!("Annulation demandée.")),
        ["--quarantine"] => rpc::<Vec<QuarantineItem>>(Call::ListQuarantine).map(|v| print_quarantine(&v)),
        ["--restore", id] => rpc::<QuarantineItem>(Call::RestoreQuarantine { id: id.to_string() })
            .map(|i| println!("Restauré : {}", i.original_path)),
        ["--delete", id] => rpc::<QuarantineItem>(Call::DeleteQuarantine { id: id.to_string() })
            .map(|i| println!("Supprimé définitivement : {} ({})", i.original_path, i.threat)),
        ["--frozen"] => rpc::<Vec<aegide_ipc::FrozenProcess>>(Call::ListFrozen).map(|v| print_frozen(&v)),
        ["--resume", pid] => parse_pid(pid)
            .and_then(|pid| rpc::<aegide_ipc::FrozenProcess>(Call::ResumeProcess { pid }))
            .map(|f| println!("Processus repris : {} (PID {})", f.alert.name, f.pid)),
        ["--kill-quarantine", pid] => parse_pid(pid)
            .and_then(|pid| rpc::<aegide_ipc::FrozenProcess>(Call::KillQuarantine { pid }))
            .map(|f| println!("Processus terminé, exécutable mis en quarantaine : {} (PID {})", f.alert.name, f.pid)),
        ["--net-connections"] => rpc::<Vec<NetConnection>>(Call::ListConnections).map(|v| print_connections(&v)),
        ["--net-rules"] => rpc::<Vec<NetRule>>(Call::ListNetRules).map(|v| print_net_rules(&v)),
        ["--net-block", target] => rpc::<NetRule>(Call::NetBlock { target: target.to_string() })
            .map(|r| println!("Bloqué (règle {}) : {}{}", r.id, r.target, if r.active { "" } else { " (appliqué quand la protection sera active)" })),
        ["--net-unblock", id] => id
            .parse::<i64>()
            .map_err(|_| format!("identifiant invalide : {id}").into())
            .and_then(|id| rpc::<NetRule>(Call::NetUnblock { id }))
            .map(|r| println!("Débloqué : {}", r.target)),
        ["--behavior"] => rpc::<Vec<aegide_ipc::BehaviorAlert>>(Call::ListBehaviorAlerts { limit: 20 }).map(|v| print_alerts(&v)),
        ["--allowlist"] => rpc::<Vec<aegide_ipc::AllowlistItem>>(Call::ListAllowlist).map(|v| print_allowlist(&v)),
        ["--unallow", sha] => rpc::<aegide_ipc::AllowlistItem>(Call::RemoveAllowlist { sha256: sha.to_string() })
            .map(|i| println!("Retiré de la liste de confiance : {}", i.path.as_deref().unwrap_or(&i.sha256))),
        ["--logs"] => logs(50),
        ["--logs", n] => n.parse().map_err(|_| "nombre invalide".into()).and_then(logs),
        ["--export", f] => export(f),
        ["--compile-signatures", input, output] => compile_signatures(input, output),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

fn rpc<T: serde::de::DeserializeOwned>(call: Call) -> Result<T, Box<dyn Error>> {
    Ok(aegide_ipc::call(call)?)
}

fn parse_target(s: &str) -> Result<Target, Box<dyn Error>> {
    match s {
        "active" => Ok(Target::Active),
        "disabled" => Ok(Target::Disabled),
        _ => match s.strip_prefix("pause:").map(str::parse) {
            Some(Ok(minutes)) => Ok(Target::Paused { minutes }),
            _ => Err(format!("état inconnu « {s} » (active | disabled | pause:<minutes>)").into()),
        },
    }
}

fn parse_game_mode(s: &str) -> Result<GameModeSetting, Box<dyn Error>> {
    match s {
        "auto" => Ok(GameModeSetting::Auto),
        "on" => Ok(GameModeSetting::On),
        "off" => Ok(GameModeSetting::Off),
        _ => Err("mode inconnu (auto | on | off)".into()),
    }
}

fn parse_scan(s: &str) -> Result<ScanKind, Box<dyn Error>> {
    Ok(match s {
        "quick" => ScanKind::Quick,
        "full" => ScanKind::Full,
        path => ScanKind::Custom { path: std::path::absolute(path)?.to_string_lossy().into_owned() },
    })
}

fn print_status(s: &Status) {
    let state = match (s.state, s.pause_remaining_secs) {
        (State::Active, _) => "ACTIVE".to_string(),
        (State::Paused, Some(left)) => format!("EN PAUSE (reprise dans {} min {:02} s)", left / 60, left % 60),
        (State::Paused, None) => "EN PAUSE".to_string(),
        (State::Disabled, _) => "DÉSACTIVÉE".to_string(),
    };
    println!("Protection : {state}");
    if s.emergency_off {
        println!("Coupure d'urgence : OUI (registre HKLM\\{}\\{})", controller::EMERGENCY_KEY, controller::EMERGENCY_VALUE);
    }
    let gm = &s.game_mode;
    let setting = match gm.setting {
        GameModeSetting::Auto => "auto",
        GameModeSetting::On => "forcé",
        GameModeSetting::Off => "désactivé",
    };
    match (&gm.reason, gm.active) {
        (Some(r), true) => println!("Mode Jeu : ACTIF ({r}) [réglage : {setting}]"),
        _ => println!("Mode Jeu : inactif [réglage : {setting}]"),
    }
    let updated = s.signatures_updated_at.map_or("jamais".into(), aegide_engine::iso8601);
    println!("Signatures : {} (flux MalwareBazaar : {updated}{})", s.signatures, if s.signatures_updating { ", en cours" } else { "" });
    println!("Règles YARA-X : {}", s.yara_rules);
    println!("Bouclier anti-ransomware : {} ({} canaris)", if s.ransomware_shield { "actif" } else { "inactif" }, s.canaries);
    println!("Réseau : {} règle(s) de blocage, {} indicateurs malveillants", s.net_rules, s.net_indicators);
    if !s.feed_configured {
        println!("  Clé abuse.ch absente : aegide-service --set-feed-key <clé>");
    }
    if let Some(e) = &s.feed_error {
        println!("  Dernière erreur du flux : {e}");
    }
    println!("Version : {}", s.version);
}

fn scan(what: &str) -> Res {
    rpc::<ScanStatus>(Call::StartScan(parse_scan(what)?))?;
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let s: ScanStatus = rpc(Call::GetScanStatus)?;
        eprint!("\r{:5.1} %  {} fichiers  {} menace(s)   ", s.progress * 100.0, s.files_scanned, s.threats.len());
        if !s.running {
            eprintln!();
            println!(
                "Résultat : {:?} — {} fichiers ({} en cache, {} ignorés)",
                s.outcome, s.files_scanned, s.files_from_cache, s.files_skipped
            );
            for t in &s.threats {
                match (&t.quarantine_id, &t.error) {
                    (Some(id), _) => println!("  MENACE {} : {} -> quarantaine {id}", t.name, t.path),
                    (None, err) => println!("  MENACE {} : {} -> NON isolée ({})", t.name, t.path, err.as_deref().unwrap_or("?")),
                }
            }
            return Ok(());
        }
    }
}

fn print_quarantine(items: &[QuarantineItem]) {
    if items.is_empty() {
        println!("Quarantaine vide.");
    }
    for i in items {
        println!("{}  {}  {} octets  {}", i.id, i.threat, i.size, i.original_path);
    }
}

fn print_connections(list: &[NetConnection]) {
    if list.is_empty() {
        println!("Aucune connexion sortante (ou protection inactive).");
    }
    for c in list {
        let verdict = match c.verdict {
            aegide_ipc::NetVerdict::Safe => "sain",
            aegide_ipc::NetVerdict::Suspect => "SUSPECT",
            aegide_ipc::NetVerdict::Malicious => "MALVEILLANT",
        };
        let host = c.domain.as_ref().map(|d| format!("{d} ")).unwrap_or_default();
        let why = c.reason.as_ref().map(|r| format!("  ({r})")).unwrap_or_default();
        println!("{verdict:<11} {:<24} PID {:<6} → {host}{}:{}{why}", c.process, c.pid, c.remote_ip, c.remote_port);
    }
}

fn print_net_rules(list: &[NetRule]) {
    if list.is_empty() {
        println!("Aucune règle de blocage réseau.");
    }
    for r in list {
        let kind = if r.kind == aegide_ipc::NetRuleKind::App { "app" } else { "ip " };
        let state = if r.active { "actif  " } else { "inactif" };
        println!("#{:<4} {kind} {state} ajoutée le {}  {}", r.id, aegide_engine::iso8601(r.added_at), r.target);
    }
}

fn parse_pid(s: &str) -> Result<u32, Box<dyn Error>> {
    s.parse().map_err(|_| format!("PID invalide : {s}").into())
}

fn print_frozen(list: &[aegide_ipc::FrozenProcess]) {
    if list.is_empty() {
        println!("Aucun processus gelé.");
    }
    for f in list {
        let a = &f.alert;
        println!("PID {}  score {}/100  gelé le {}  {}", f.pid, a.score, aegide_engine::iso8601(f.frozen_at), a.chain.join(" → "));
        for r in &a.reasons {
            println!("    +{:<3} {:<18} {}", r.points, r.rule, r.evidence);
        }
    }
}

fn print_alerts(alerts: &[aegide_ipc::BehaviorAlert]) {
    if alerts.is_empty() {
        println!("Aucune alerte comportementale.");
    }
    for a in alerts {
        let level = if a.critical { "CRITIQUE" } else { "suspect" };
        println!("{}  {level} {}/100  PID {}  {}", aegide_engine::iso8601(a.ts), a.score, a.pid, a.chain.join(" → "));
        for r in &a.reasons {
            println!("    +{:<3} {:<18} {}", r.points, r.rule, r.evidence);
        }
    }
}

fn print_allowlist(items: &[aegide_ipc::AllowlistItem]) {
    if items.is_empty() {
        println!("Liste de confiance vide.");
    }
    for i in items {
        println!("{}  {}  {}", i.sha256, i.threat.as_deref().unwrap_or("?"), i.path.as_deref().unwrap_or(""));
    }
}

fn logs(n: u32) -> Res {
    let entries: Vec<LogEntry> = rpc(Call::GetLogs { limit: n, after_id: None })?;
    for e in entries.iter().rev() {
        println!("#{} [{}] {} {}", e.id, e.kind, e.message, e.path.as_deref().unwrap_or(""));
    }
    Ok(())
}

fn export(format: &str) -> Res {
    let format = match format {
        "csv" => ExportFormat::Csv,
        "json" => ExportFormat::Json,
        _ => return Err("format inconnu (csv | json)".into()),
    };
    print!("{}", rpc::<String>(Call::ExportLogs { format })?);
    Ok(())
}

fn compile_signatures(input: &str, output: &str) -> Res {
    let image = aegide_engine::sigdb::compile(&std::fs::read_to_string(input)?)?;
    std::fs::write(output, &image)?;
    println!("{output} écrit ({} octets).", image.len());
    Ok(())
}

/// Service: %ProgramData%\Aegide (locked to SYSTEM + Administrators).
/// Console: <exe dir>\aegide-data, so development never touches the real data.
fn data_dir(service: bool) -> Result<PathBuf, Box<dyn Error>> {
    Ok(if service {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("Aegide")
    } else {
        std::env::current_exe()?.with_file_name("aegide-data")
    })
}

/// Starts the engine, the state controller and the pipe server (background threads).
fn start_core(service: bool) -> Res {
    let emergency = controller::emergency_off_from_registry();
    if emergency {
        eprintln!("[aegide] coupure d'urgence détectée dans le registre : protection désactivée");
    }
    let dir = data_dir(service)?;
    let engine = Engine::open(&dir, service).map_err(|e| format!("moteur ({}) : {e}", dir.display()))?;
    engine.log("service_started", &format!("Moteur démarré, {} signatures", engine.signature_count()), None);
    let core = Arc::new(Core {
        ctrl: Controller::new(emergency),
        engine,
        game: game::GameMode::default(),
        feed: feed::Feed::default(),
        data_dir: dir.clone(),
        tree: Default::default(),
        frozen: Default::default(),
        shield: Default::default(),
        env: Arc::new(behavior::Env::current(&game::load_game_list(&dir))),
        net: Default::default(),
        wfp: Default::default(),
    });
    pipe::serve(core.clone())
        .map_err(|e| format!("impossible d'ouvrir {} ({e}). Le service tourne-t-il déjà ?", aegide_ipc::pipe_name()))?;
    realtime::start(core.clone());
    feed::start(core);
    eprintln!("[aegide] données : {}", dir.display());
    Ok(())
}

fn run_console() -> Res {
    start_core(false)?;
    eprintln!("[aegide] mode console, écoute sur {}. Ctrl+C pour quitter.", aegide_ipc::pipe_name());
    loop {
        std::thread::park();
    }
}

fn run_dispatcher() -> Res {
    // Fails with error 1063 when launched by hand instead of by the SCM.
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| format!("{e}\n\n{USAGE}").into())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        eprintln!("[aegide] erreur du service : {e}");
    }
}

fn run_service() -> windows_service::Result<()> {
    let (stop_tx, stop_rx) = mpsc::channel();
    let handle = service_control_handler::register(SERVICE_NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state, accept, code| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };

    if start_core(true).is_err() {
        return handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), 1));
    }
    handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    ))?;
    let _ = stop_rx.recv();
    handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), 0))
}

fn os_code(e: &windows_service::Error) -> Option<i32> {
    match e {
        windows_service::Error::Winapi(io) => io.raw_os_error(),
        _ => None,
    }
}

/// Install, or update the binary path of an existing service (installer upgrades), then start.
fn install() -> Res {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "Aegide Protection".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let service = match manager.create_service(&info, access) {
        Ok(s) => s,
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_EXISTS) => {
            let s = manager.open_service(SERVICE_NAME, access)?;
            s.change_config(&info)?;
            s
        }
        Err(e) => return Err(e.into()),
    };
    service.set_description("Moteur de protection Aegide. Peut être arrêté à tout moment (sc stop Aegide).")?;
    if service.query_status()?.current_state != ServiceState::Running {
        service.start::<&str>(&[])?;
    }
    wait_running(&service)?;
    println!("Service « {SERVICE_NAME} » installé et démarré.");
    Ok(())
}

fn wait_stopped(service: &Service) -> Res {
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
    }
    for _ in 0..100 {
        if service.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("le service ne s'est pas arrêté dans les 10 s".into())
}

fn open_existing(access: ServiceAccess) -> Result<Option<Service>, Box<dyn Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(SERVICE_NAME, access) {
        Ok(s) => Ok(Some(s)),
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn stop() -> Res {
    match open_existing(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)? {
        Some(s) => wait_stopped(&s).map(|()| println!("Service « {SERVICE_NAME} » arrêté.")),
        None => Ok(println!("Service « {SERVICE_NAME} » non installé.")),
    }
}

/// Stops then starts the service and waits until it runs again.
fn restart() -> Res {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START;
    let Some(service) = open_existing(access)? else {
        return Err(format!("service « {SERVICE_NAME} » non installé").into());
    };
    wait_stopped(&service)?;
    service.start::<&str>(&[])?;
    wait_running(&service)?;
    println!("Service « {SERVICE_NAME} » redémarré.");
    Ok(())
}

fn wait_running(service: &Service) -> Res {
    for _ in 0..300 {
        let status = service.query_status()?;
        match status.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => {
                return Err(format!("Le service s'est arrêté au démarrage ({:?}).", status.exit_code).into());
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("le service n'a pas démarré dans les 30 s".into())
}

fn uninstall() -> Res {
    let Some(service) = open_existing(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)? else {
        println!("Service « {SERVICE_NAME} » non installé.");
        return Ok(());
    };
    // Marked for deletion now, removed by the SCM once stopped.
    service.delete()?;
    wait_stopped(&service)?;
    println!("Service « {SERVICE_NAME} » arrêté et supprimé.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_targets() {
        assert_eq!(parse_target("active").unwrap(), Target::Active);
        assert_eq!(parse_target("disabled").unwrap(), Target::Disabled);
        assert_eq!(parse_target("pause:15").unwrap(), Target::Paused { minutes: 15 });
        assert!(parse_target("pause:abc").is_err());
        assert!(parse_target("off").is_err());
    }

    #[test]
    fn cli_scan_kinds() {
        assert_eq!(parse_scan("quick").unwrap(), ScanKind::Quick);
        assert_eq!(parse_scan("full").unwrap(), ScanKind::Full);
        let ScanKind::Custom { path } = parse_scan("some\\dir").unwrap() else { panic!() };
        assert!(std::path::Path::new(&path).is_absolute());
        assert_eq!(parse_game_mode("on").unwrap(), GameModeSetting::On);
        assert!(parse_game_mode("maybe").is_err());
    }
}
