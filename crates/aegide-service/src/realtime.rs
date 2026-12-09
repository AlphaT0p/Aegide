//! Real-time protection: watches the folders malware lands in (ReadDirectoryChangesW via
//! `notify`) and every new process (1 s snapshot diff). Files go through the engine's hash
//! cache, so an unchanged file is never read twice.

use crate::{Core, apply_game_mode, game};
use aegide_engine::{Verdict, scan, win};
use aegide_ipc::State;
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// A file must be quiet this long before it is checked (downloads write in many chunks).
const SETTLE: Duration = Duration::from_millis(1500);
const MAX_PENDING: usize = 10_000;
/// Still locked by its writer: try again a few times.
const MAX_RETRIES: u8 = 5;
const PROCESS_POLL: Duration = Duration::from_secs(1);

fn protecting(core: &Core) -> bool {
    core.ctrl.status().state == State::Active
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    let started = std::thread::Builder::new().name(name.into()).spawn(move || {
        win::enter_background_mode();
        f()
    });
    if let Err(e) = started {
        eprintln!("[aegide] thread {name} impossible : {e}");
    }
}

/// Starts the folder watchers and the process monitor (background priority threads).
pub fn start(core: Arc<Core>) {
    let (tx, rx) = mpsc::channel::<PathBuf>();
    let mut watchers = Vec::new();
    // shortcut: folders are listed once at start; a profile created later is watched
    // after the next service restart.
    for root in scan::quick_roots() {
        let tx = tx.clone();
        let watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res
                && matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_))
            {
                for p in ev.paths {
                    let _ = tx.send(p);
                }
            }
        });
        match watcher.and_then(|mut w| w.watch(&root, RecursiveMode::Recursive).map(|()| w)) {
            Ok(w) => watchers.push(w),
            Err(e) => eprintln!("[aegide] surveillance impossible de {} : {e}", root.display()),
        }
    }
    drop(tx);
    let msg = format!("Protection en temps réel : {} dossiers surveillés + lancements de processus", watchers.len());
    core.engine.log("realtime_started", &msg, None);

    let c = core.clone();
    spawn("realtime-files", move || {
        let _keep_alive = watchers;
        file_worker(&c, rx)
    });
    spawn("realtime-procs", move || process_worker(&core));
}

fn file_worker(core: &Core, rx: Receiver<PathBuf>) {
    let mut pending: HashMap<PathBuf, (Instant, u8)> = HashMap::new();
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(p) => {
                for p in std::iter::once(p).chain(rx.try_iter()) {
                    if pending.len() < MAX_PENDING || pending.contains_key(&p) {
                        let tries = pending.get(&p).map_or(0, |e| e.1);
                        pending.insert(p, (Instant::now(), tries));
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let ready: Vec<PathBuf> = pending.iter().filter(|(_, (t, _))| t.elapsed() >= SETTLE).map(|(p, _)| p.clone()).collect();
        for path in ready {
            let Some((_, tries)) = pending.remove(&path) else { continue };
            if !protecting(core) {
                continue;
            }
            match core.engine.check_path(&path) {
                Verdict::Malicious { name, sha256 } => {
                    core.engine.neutralize(&path, &name, &sha256, "temps réel");
                }
                Verdict::Unreadable if tries < MAX_RETRIES => {
                    pending.insert(path, (Instant::now(), tries + 1));
                }
                _ => {}
            }
        }
    }
}

fn process_worker(core: &Core) {
    let games = game::load_game_list(&core.data_dir);
    let mut seen: HashSet<u32> = HashSet::new();
    loop {
        let procs = process::list();
        let game = procs.iter().find(|(_, exe)| games.contains(&exe.to_lowercase())).map(|(_, exe)| exe.clone());
        core.game.set_game_process(game);
        apply_game_mode(core); // also expires stale fullscreen reports
        // shortcut: 1 s polling misses processes that live less than a second (their file
        // is still caught by the folder watcher); switch to the ETW kernel provider later.
        if protecting(core) {
            for &(pid, _) in &procs {
                if !seen.contains(&pid) {
                    check_process(core, pid);
                }
            }
            seen = procs.iter().map(|p| p.0).collect();
        }
        std::thread::sleep(PROCESS_POLL);
    }
}

fn check_process(core: &Core, pid: u32) {
    let Some(proc) = process::Process::open(pid) else { return };
    let Some(path) = proc.image_path() else { return };
    let Verdict::Malicious { name, sha256 } = core.engine.check_path(&path) else { return };
    let shown = path.to_string_lossy().into_owned();
    // The image file stays locked until the process has fully exited.
    if !aegide_engine::is_windows_file(&path) && proc.terminate_and_wait() {
        core.engine.log("process_blocked", &format!("Processus malveillant arrêté : {name} (PID {pid})"), Some(&shown));
    }
    core.engine.neutralize(&path, &name, &sha256, "processus");
}

mod process {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    /// (pid, executable name) of every running process.
    pub fn list() -> Vec<(u32, String)> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e);
            while ok != 0 {
                let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
                out.push((e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..len])));
                ok = Process32NextW(snap, &mut e);
            }
            CloseHandle(snap);
        }
        out
    }

    /// An open process handle: path and termination act on the same process, even if
    /// its PID is reused meanwhile.
    pub struct Process(HANDLE);

    impl Process {
        /// Opens a process to read its image path and, if malicious, terminate it.
        pub fn open(pid: u32) -> Option<Self> {
            if pid <= 4 {
                return None; // Idle and System
            }
            let h = unsafe {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
                if h.is_null() { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) } else { h }
            };
            (!h.is_null()).then_some(Self(h))
        }

        /// Full path of the process executable.
        pub fn image_path(&self) -> Option<PathBuf> {
            let mut buf = vec![0u16; 32_768];
            let mut len = buf.len() as u32;
            let ok = unsafe { QueryFullProcessImageNameW(self.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
            (ok != 0).then(|| PathBuf::from(OsString::from_wide(&buf[..len as usize])))
        }

        /// Kills the process and waits (5 s max) until it is gone.
        pub fn terminate_and_wait(&self) -> bool {
            unsafe { TerminateProcess(self.0, 1) != 0 && WaitForSingleObject(self.0, 5000) == 0 }
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn sees_itself() {
            let me = std::process::id();
            assert!(super::list().iter().any(|(pid, _)| *pid == me));
            let p = super::Process::open(me).unwrap();
            assert_eq!(p.image_path().unwrap(), std::env::current_exe().unwrap());
        }
    }
}
