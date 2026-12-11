//! Updates from GitHub Releases (signed `latest.json`), driven by the tray so they also
//! run while the window is closed: first check 15 s after start, then every 6 hours, never
//! while Game Mode is active. With the window open (or on "Check for updates") the update
//! is downloaded and installed at once; otherwise it is downloaded and a toast offers to
//! install it, since the per-machine installer asks for UAC. The installer restarts the UI
//! with the same arguments, so a tray-only start stays tray-only.

use crate::watch::{APP_ID, tr};
use aegide_ipc::{Call, Status};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_autostart::ManagerExt as _;
use tauri_plugin_updater::{Update, UpdaterExt};

const FIRST_CHECK: Duration = Duration::from_secs(15);
const INTERVAL: Duration = Duration::from_secs(6 * 3600);
const GAME_RETRY: Duration = Duration::from_secs(60);

/// Shown on the "Check for updates" button; sent to the window as `update-state`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpdateState {
    #[default]
    Idle,
    Checking,
    Downloading { percent: u8 },
    Installing,
    UpToDate { version: String },
    NoRelease,
    /// Downloaded, waiting for the user (UAC).
    Ready { version: String },
    Error { message: String },
}

#[derive(Default)]
pub struct Updates {
    state: Mutex<UpdateState>,
    pending: Mutex<Option<(Update, Vec<u8>)>>,
    running: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn set(app: &AppHandle, s: UpdateState) {
    *lock(&app.state::<Updates>().state) = s.clone();
    let _ = app.emit("update-state", s);
}

/// Download progress in percent, 0 when the size is unknown.
fn percent(done: u64, total: Option<u64>) -> u8 {
    total.filter(|&t| t > 0).map_or(0, |t| (done.saturating_mul(100) / t).min(100) as u8)
}

fn gaming() -> bool {
    aegide_ipc::call::<Status>(Call::GetStatus).is_ok_and(|s| s.game_mode.active)
}

fn wait_while_gaming() {
    while gaming() {
        std::thread::sleep(GAME_RETRY);
    }
}

/// One check. `interactive`: the user asked (or the window is open): install right away.
async fn run(app: &AppHandle, interactive: bool) {
    let st = app.state::<Updates>();
    if st.running.swap(true, Ordering::SeqCst) {
        return;
    }
    check(app, interactive || app.get_webview_window("main").is_some()).await;
    st.running.store(false, Ordering::SeqCst);
}

async fn check(app: &AppHandle, install_now: bool) {
    if lock(&app.state::<Updates>().pending).is_some() {
        if install_now { install_pending(app) } else { remind(app) }
        return;
    }
    set(app, UpdateState::Checking);
    let found = match app.updater() {
        Ok(u) => u.check().await,
        Err(e) => Err(e),
    };
    let update = match found {
        Ok(Some(u)) => u,
        Ok(None) => return set(app, UpdateState::UpToDate { version: app.package_info().version.to_string() }),
        Err(tauri_plugin_updater::Error::ReleaseNotFound) => return set(app, UpdateState::NoRelease),
        Err(e) => return set(app, UpdateState::Error { message: e.to_string() }),
    };
    if !install_now {
        wait_while_gaming();
    }
    set(app, UpdateState::Downloading { percent: 0 });
    let (mut done, mut shown) = (0u64, 0u8);
    let bytes = update
        .download(
            |chunk, total| {
                done += chunk as u64;
                let p = percent(done, total);
                if p != shown {
                    shown = p;
                    set(app, UpdateState::Downloading { percent: p });
                }
            },
            || {},
        )
        .await;
    let bytes = match bytes {
        Ok(b) => b,
        Err(e) => return set(app, UpdateState::Error { message: e.to_string() }),
    };
    let version = update.version.clone();
    *lock(&app.state::<Updates>().pending) = Some((update, bytes));
    set(app, UpdateState::Ready { version });
    if install_now || app.get_webview_window("main").is_some() {
        install_pending(app);
    } else {
        wait_while_gaming();
        remind(app);
    }
}

/// Runs the downloaded installer; on success the process exits and the installer restarts it.
pub fn install_pending(app: &AppHandle) {
    let Some((update, bytes)) = lock(&app.state::<Updates>().pending).take() else { return };
    set(app, UpdateState::Installing);
    if let Err(e) = update.install(&bytes) {
        set(app, UpdateState::Error { message: e.to_string() });
    }
}

/// Toast offering to install now (body or button click).
fn remind(app: &AppHandle) {
    let Some(version) = lock(&app.state::<Updates>().pending).as_ref().map(|(u, _)| u.version.clone()) else { return };
    let handle = app.clone();
    let shown = tauri_winrt_notification::Toast::new(APP_ID)
        .title(tr("Mise à jour Aegide disponible", "Aegide update available"))
        .text1(&format!(
            "v{version} — {}",
            tr("cliquez pour l'installer (droits administrateur).", "click to install it (administrator rights).")
        ))
        .add_button(tr("Installer maintenant", "Install now"), "install")
        .on_activated(move |_| {
            let app = handle.clone();
            std::thread::spawn(move || install_pending(&app));
            Ok(())
        })
        .show();
    if let Err(e) = shown {
        eprintln!("[aegide-ui] update notification failed: {e:?}");
    }
}

/// Starts the background schedule.
pub fn start(app: AppHandle) {
    std::thread::Builder::new()
        .name("aegide-update".into())
        .spawn(move || {
            std::thread::sleep(FIRST_CHECK);
            loop {
                if prefs(&app).auto_update {
                    wait_while_gaming();
                    tauri::async_runtime::block_on(run(&app, false));
                }
                std::thread::sleep(INTERVAL);
            }
        })
        .expect("update thread");
}

// ---------- local settings ----------

#[derive(Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    auto_update: bool,
    /// Autostart was turned on once (first run): the user's later choice is kept.
    autostart_initialized: bool,
}

impl Default for Stored {
    fn default() -> Self {
        Self { auto_update: true, autostart_initialized: false }
    }
}

fn settings_path(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("settings.json"))
}

fn load(app: &AppHandle) -> Stored {
    settings_path(app)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save(app: &AppHandle, s: &Stored) -> Result<(), String> {
    let path = settings_path(app).ok_or("dossier de configuration introuvable")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, serde_json::to_string(s).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// Turns autostart on at the first run of an installed build (not in dev builds).
pub fn init_autostart(app: &AppHandle) {
    let mut s = load(app);
    if s.autostart_initialized || cfg!(debug_assertions) {
        return;
    }
    if app.autolaunch().enable().is_ok() {
        s.autostart_initialized = true;
        let _ = save(app, &s);
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Prefs {
    pub auto_update: bool,
    pub autostart: bool,
}

pub fn prefs(app: &AppHandle) -> Prefs {
    Prefs { auto_update: load(app).auto_update, autostart: app.autolaunch().is_enabled().unwrap_or(false) }
}

// ---------- commands ----------

#[tauri::command]
pub fn update_state(app: AppHandle) -> UpdateState {
    lock(&app.state::<Updates>().state).clone()
}

/// "Check for updates": checks, downloads and installs (or installs the one waiting).
#[tauri::command]
pub fn check_updates(app: AppHandle) {
    tauri::async_runtime::spawn(async move { run(&app, true).await });
}

#[tauri::command]
pub fn get_prefs(app: AppHandle) -> Prefs {
    prefs(&app)
}

#[tauri::command]
pub fn set_auto_update(app: AppHandle, on: bool) -> Result<Prefs, String> {
    let mut s = load(&app);
    s.auto_update = on;
    save(&app, &s)?;
    Ok(prefs(&app))
}

#[tauri::command]
pub fn set_autostart(app: AppHandle, on: bool) -> Result<Prefs, String> {
    let a = app.autolaunch();
    if on { a.enable() } else { a.disable() }.map_err(|e| e.to_string())?;
    let mut s = load(&app);
    s.autostart_initialized = true;
    save(&app, &s)?;
    Ok(prefs(&app))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_and_state_serialization() {
        assert_eq!(percent(50, Some(200)), 25);
        assert_eq!(percent(300, Some(200)), 100);
        assert_eq!(percent(10, None), 0);
        assert_eq!(percent(10, Some(0)), 0);
        let s = serde_json::to_value(UpdateState::Downloading { percent: 42 }).unwrap();
        assert_eq!(s, serde_json::json!({"kind": "downloading", "percent": 42}));
        let s: Stored = serde_json::from_str("{}").unwrap();
        assert!(s.auto_update && !s.autostart_initialized);
    }
}
