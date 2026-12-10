//! Aegide dashboard and tray (Tauri v2). Every protection action goes through the
//! service's named pipe; admin-only calls are replayed through UAC (see `elevate`).
//! Closing the window frees its WebView; the tray process stays for notifications and
//! updates. Started with `--minimized` (Windows logon), only the tray is created.

mod elevate;
mod update;
mod watch;

use aegide_ipc::{Call, ClientError, ErrorCode, ExportFormat};
use serde::Serialize;
use serde_json::Value;
use std::path::PathBuf;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};

/// Error sent to the dashboard: `code` drives the UI, `message` is shown to the user.
#[derive(Debug, Serialize)]
pub struct UiError {
    code: &'static str,
    message: String,
}

impl UiError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl From<ClientError> for UiError {
    fn from(e: ClientError) -> Self {
        let code = match &e {
            ClientError::ServiceUnavailable => "offline",
            ClientError::Rpc(r) => match r.code {
                ErrorCode::AdminRequired => "admin_required",
                ErrorCode::EmergencyOff => "emergency_off",
                ErrorCode::ScanRunning => "scan_running",
                ErrorCode::ProtectionDisabled => "protection_disabled",
                ErrorCode::NotFound => "not_found",
                _ => "rejected",
            },
            _ => "error",
        };
        Self::new(code, e.to_string())
    }
}

/// Pipe calls block: keep them off the UI thread.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, UiError> + Send + 'static,
) -> Result<T, UiError> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| UiError::new("error", e.to_string()))?
}

/// Forwards any protocol call to the service. The service checks rights itself; when it
/// answers "admin required", the same action is replayed through UAC and `null` returned
/// (the dashboard then re-reads the state it needs).
#[tauri::command]
async fn rpc(call: Call) -> Result<Value, UiError> {
    blocking(move || match aegide_ipc::call::<Value>(call.clone()) {
        Err(ClientError::Rpc(e)) if e.code == ErrorCode::AdminRequired => {
            elevate::run(&call)?;
            Ok(Value::Null)
        }
        other => Ok(other?),
    })
    .await
}

/// Fetches the log export from the service and writes it where the user chose,
/// with the user's own rights (the SYSTEM service never writes user-chosen paths).
#[tauri::command]
async fn export_logs(format: ExportFormat, path: PathBuf) -> Result<(), UiError> {
    blocking(move || {
        let text: String = aegide_ipc::call(Call::ExportLogs { format })?;
        std::fs::write(&path, text).map_err(|e| UiError::new("error", format!("écriture impossible : {e}")))
    })
    .await
}

/// "Restart service" button: `aegide-service --restart` through UAC; returns once the
/// service runs again (the dashboard then reconnects).
#[tauri::command]
async fn restart_service() -> Result<(), UiError> {
    blocking(|| elevate::run_args("--restart")).await
}

/// "Test notifications" button: shows a toast and reports Windows' error, if any.
#[tauri::command]
fn test_notification(title: String, body: String) -> Result<(), UiError> {
    watch::notify(&title, &body).map_err(|e| UiError::new("error", e))
}

/// The dashboard's language choice, for the toasts sent while its window is closed.
#[tauri::command]
fn set_language(lang: String) {
    watch::set_french(lang == "fr");
}

/// Argument the logon entry starts the UI with.
const MINIMIZED: &str = "--minimized";

/// Shows the dashboard, recreating its WebView if it was closed.
fn open_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let built = WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
        .title("Aegide")
        .inner_size(960.0, 640.0)
        .min_inner_size(820.0, 560.0)
        .theme(Some(tauri::Theme::Dark))
        .background_color(tauri::window::Color(7, 9, 13, 255))
        .build();
    if let Err(e) = built {
        eprintln!("[aegide-ui] ouverture de la fenêtre impossible : {e}");
    }
}

/// Builds the Tauri app: plugins, commands, tray, then the event loop.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        // First: a second launch (Start menu, toast) only opens this instance's window.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| open_main(app)))
        .plugin(tauri_plugin_dialog::init())
        // Value name "Aegide" under HKCU\...\Run: the uninstaller removes it (windows/hooks.nsh).
        .plugin(tauri_plugin_autostart::Builder::new().app_name("Aegide").arg(MINIMIZED).build())
        .manage(update::Updates::default())
        .invoke_handler(tauri::generate_handler![
            rpc,
            export_logs,
            test_notification,
            set_language,
            restart_service,
            update::update_state,
            update::check_updates,
            update::get_prefs,
            update::set_auto_update,
            update::set_autostart
        ])
        .setup(|app| {
            app.handle().plugin(tauri_plugin_updater::Builder::new().build())?;
            update::init_autostart(app.handle());
            update::start(app.handle().clone());
            watch::start(); // sets the OS language first, used by the tray menu below
            let open = MenuItem::with_id(app, "open", watch::tr("Ouvrir Aegide", "Open Aegide"), true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", watch::tr("Quitter l'interface", "Quit the interface"), true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().cloned().expect("icône de l'application"))
                .tooltip("Aegide")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => open_main(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        open_main(tray.app_handle());
                    }
                })
                .build(app)?;
            // Logon start: tray only, no WebView (no RAM) until the user opens the dashboard.
            if !std::env::args().any(|a| a == MINIMIZED) {
                open_main(app.handle());
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|_, event| {
            // Closing the window destroys its WebView (RAM freed) but must not quit:
            // the tray stays. Only "Quitter" (exit code set) really exits.
            if let RunEvent::ExitRequested { code: None, api, .. } = event {
                api.prevent_exit();
            }
        });
}
