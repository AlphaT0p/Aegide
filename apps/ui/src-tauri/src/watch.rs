//! Tray-side background loop (runs even when the window is closed):
//! - tells the service when a fullscreen app runs (only this session can see it);
//! - turns new threat events into Windows notifications, held back during game mode.

use aegide_ipc::{Call, LogEntry, Status};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

const TICK: Duration = Duration::from_secs(3);

pub fn start(app: AppHandle) {
    std::thread::Builder::new()
        .name("aegide-watch".into())
        .spawn(move || run(&app))
        .expect("thread de surveillance");
}

fn run(app: &AppHandle) {
    let mut cursor: Option<i64> = None;
    let mut held: Vec<LogEntry> = Vec::new();
    loop {
        std::thread::sleep(TICK);
        if fullscreen::detected() {
            let _ = aegide_ipc::call::<serde_json::Value>(Call::ReportFullscreen { active: true });
        }
        let Ok(status) = aegide_ipc::call::<Status>(Call::GetStatus) else { continue };
        let Some(after) = cursor else {
            // Start after the latest event: only what happens from now on is notified.
            let latest: Result<Vec<LogEntry>, _> = aegide_ipc::call(Call::GetLogs { limit: 1, after_id: None });
            cursor = latest.ok().map(|v| v.first().map_or(0, |e| e.id));
            continue;
        };
        let Ok(events) = aegide_ipc::call::<Vec<LogEntry>>(Call::GetLogs { limit: 100, after_id: Some(after) }) else {
            continue;
        };
        if let Some(last) = events.last() {
            cursor = Some(last.id);
        }
        let gaming = status.game_mode.active;
        for e in events {
            match e.kind.as_str() {
                // Not isolated: the user must act, even in the middle of a game.
                "quarantine_failed" => notify(app, "Menace NON isolée", &body(&e)),
                "quarantined" if gaming => held.push(e),
                "quarantined" => notify(app, "Menace neutralisée", &body(&e)),
                _ => {}
            }
        }
        if !gaming && !held.is_empty() {
            let n = held.len();
            let text = if n == 1 { body(&held[0]) } else { format!("{n} menaces mises en quarantaine pendant la partie.") };
            notify(app, "Aegide : pendant votre partie", &text);
            held.clear();
        }
    }
}

fn body(e: &LogEntry) -> String {
    let file = e.path.as_deref().and_then(|p| p.rsplit('\\').next()).unwrap_or("");
    format!("{}\n{file}", e.message)
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    let _ = app.notification().builder().title(title).body(body).show();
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
