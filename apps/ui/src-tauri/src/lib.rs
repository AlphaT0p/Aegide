mod elevate;

use aegide_ipc::{Call, ClientError, ErrorCode, Status, Target};
use serde::Serialize;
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
            ClientError::Rpc(r) if r.code == ErrorCode::AdminRequired => "admin_required",
            ClientError::Rpc(r) if r.code == ErrorCode::EmergencyOff => "emergency_off",
            ClientError::Rpc(_) => "rejected",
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

#[tauri::command]
async fn get_status() -> Result<Status, UiError> {
    blocking(|| Ok(aegide_ipc::call(Call::GetStatus)?)).await
}

#[tauri::command]
async fn set_state(target: Target) -> Result<Status, UiError> {
    blocking(move || match aegide_ipc::call(Call::SetState(target.clone())) {
        // Lowering protection needs admin: ask UAC to run the CLI elevated, then re-read.
        Err(ClientError::Rpc(e)) if e.code == ErrorCode::AdminRequired => {
            elevate::set_state(&target)?;
            Ok(aegide_ipc::call(Call::GetStatus)?)
        }
        other => Ok(other?),
    })
    .await
}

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
        .inner_size(440.0, 640.0)
        .resizable(false)
        .maximizable(false)
        .theme(Some(tauri::Theme::Dark))
        .background_color(tauri::window::Color(7, 9, 13, 255))
        .build();
    if let Err(e) = built {
        eprintln!("[aegide-ui] ouverture de la fenêtre impossible : {e}");
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_status, set_state])
        .setup(|app| {
            let open = MenuItem::with_id(app, "open", "Ouvrir Aegide", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quitter l'interface", true, None::<&str>)?;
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
            open_main(app.handle());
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
