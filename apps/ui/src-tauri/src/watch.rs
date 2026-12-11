//! Tray-side background loop (runs even when the window is closed):
//! - tells the service when a fullscreen app runs (only this session can see it);
//! - turns new threat and critical behavior events into Windows notifications, held back
//!   during game mode.

use aegide_ipc::{Call, Notifications, Status};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const TICK: Duration = Duration::from_secs(3);

/// AppUserModelID the installer sets on the Start menu shortcut (= tauri.conf `identifier`).
/// Windows only shows toasts for an AUMID registered by such a shortcut.
pub const APP_ID: &str = "fr.aegide.app";

/// UI language for tray-side texts: the OS language until the dashboard sets it.
static FRENCH: AtomicBool = AtomicBool::new(false);

/// Sets the language of tray texts (notifications, menu).
pub fn set_french(on: bool) {
    FRENCH.store(on, Ordering::Relaxed);
}

/// Picks the French or English text.
pub fn tr(fr: &'static str, en: &'static str) -> &'static str {
    if FRENCH.load(Ordering::Relaxed) { fr } else { en }
}

/// Shows a toast now. Errors are returned (not swallowed) so the UI can report them.
pub fn notify(title: &str, body: &str) -> Result<(), String> {
    tauri_winrt_notification::Toast::new(APP_ID).title(title).text1(body).show().map_err(|e| format!("{e:?}"))
}

/// Starts the background loop (fullscreen reports and notifications).
pub fn start() {
    set_french(os_is_french());
    std::thread::Builder::new().name("aegide-watch".into()).spawn(run).expect("watch thread");
}

fn os_is_french() -> bool {
    // LANG_FRENCH = 0x0C in the low 10 bits of the UI language id.
    unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == 0x0c }
}

fn toast(title: &str, body: &str) {
    if let Err(e) = notify(title, body) {
        eprintln!("[aegide-ui] notification failed: {e}");
    }
}

fn run() {
    let mut cursor: Option<i64> = None;
    let mut held: usize = 0;
    loop {
        std::thread::sleep(TICK);
        if fullscreen::detected() {
            let _ = aegide_ipc::call::<serde_json::Value>(Call::ReportFullscreen { active: true });
        }
        let Ok(status) = aegide_ipc::call::<Status>(Call::GetStatus) else { continue };
        let Ok(batch) = aegide_ipc::call::<Notifications>(Call::GetNotifications { after_id: cursor }) else {
            continue;
        };
        cursor = Some(batch.cursor);
        let gaming = status.game_mode.active;
        let details = tr("Consultez Aegide avec les droits administrateur.", "Open Aegide with administrator rights for details.");
        for e in batch.events {
            match e.kind.as_str() {
                // Not isolated: the user must act, even in the middle of a game.
                "quarantine_failed" => toast(tr("Menace NON isolée", "Threat NOT isolated"), details),
                "quarantined" | "behavior_critical" | "process_frozen_pending" if gaming => held = held.saturating_add(1),
                "quarantined" => toast(tr("Menace neutralisée", "Threat neutralized"), details),
                "behavior_critical" => toast(tr("Comportement dangereux détecté", "Dangerous behavior detected"), details),
                "process_frozen_pending" => toast(tr("Processus gelé : votre décision", "Process frozen: your decision"), details),
                _ => {}
            }
        }
        if !gaming && held > 0 {
            let text = if FRENCH.load(Ordering::Relaxed) {
                format!("Alertes pendant la partie ({held}).")
            } else {
                format!("Alerts while you were playing ({held}).")
            };
            toast(tr("Aegide : pendant votre partie", "Aegide: while you were playing"), &text);
            held = 0;
        }
    }
}

mod fullscreen {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow};
    use windows_sys::Win32::UI::Shell::{
        QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN, SHQueryUserNotificationState,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClassNameW, GetDesktopWindow, GetForegroundWindow, GetShellWindow, GetWindowRect,
    };

    /// Exclusive D3D fullscreen / presentation mode, or a foreground window covering its
    /// whole monitor (borderless games). The desktop itself does not count.
    pub fn detected() -> bool {
        unsafe {
            let mut state = 0;
            if SHQueryUserNotificationState(&mut state) == 0
                && (state == QUNS_RUNNING_D3D_FULL_SCREEN || state == QUNS_PRESENTATION_MODE)
            {
                return true;
            }
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() || hwnd == GetShellWindow() || hwnd == GetDesktopWindow() {
                return false;
            }
            let mut class = [0u16; 64];
            let len = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32).max(0) as usize;
            let class = String::from_utf16_lossy(&class[..len]);
            if class == "Progman" || class == "WorkerW" {
                return false;
            }
            let mut r: RECT = std::mem::zeroed();
            let mut mi: MONITORINFO = std::mem::zeroed();
            mi.cbSize = size_of::<MONITORINFO>() as u32;
            if GetWindowRect(hwnd, &mut r) == 0
                || GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut mi) == 0
            {
                return false;
            }
            let m = mi.rcMonitor;
            r.left <= m.left && r.top <= m.top && r.right >= m.right && r.bottom >= m.bottom
        }
    }
}
