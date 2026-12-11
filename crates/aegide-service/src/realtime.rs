//! Real-time protection: watches the folders malware lands in (ReadDirectoryChangesW via
//! `notify`) and every new process (1 s snapshot diff). Files go through the engine's hash
//! cache, so an unchanged file is never read twice. New processes are also placed in a
//! process tree and scored by the behavior engine (`behavior.rs`).

use crate::behavior::{self, Assessment, Env, ProcNode, ProcessTree};
use crate::{Core, apply_game_mode, freeze, game, network, shield};
use aegide_engine::{Verdict, scan, win};
use aegide_ipc::{BehaviorAlert, State};
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// A file must be quiet this long before it is checked (downloads write in many chunks).
const SETTLE: Duration = Duration::from_millis(1500);
const MAX_PENDING: usize = 10_000;
/// Still locked by its writer: try again a few times.
const MAX_RETRIES: u8 = 5;
const PROCESS_POLL: Duration = Duration::from_secs(1);
/// Custom YARA rules folder checked for changes every this many process polls.
const RULES_POLL: u32 = 30;
/// Longest command line kept in an alert.
const MAX_CMDLINE: usize = 1024;

fn protecting(core: &Core) -> bool {
    core.ctrl.status().state == State::Active
}

/// Work for the background analysis thread.
pub enum Job {
    /// Deep-scan these files (executable of a suspicious process, files on its command line).
    Files(Vec<PathBuf>),
    /// Deep-scan the executable of this frozen process, then kill it or wait for the user.
    Decide(u32),
}

/// Starts a background-priority thread.
pub fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    let started = std::thread::Builder::new().name(name.into()).spawn(move || {
        win::enter_background_mode();
        f()
    });
    if let Err(e) = started {
        eprintln!("[aegide] thread {name} impossible : {e}");
    }
}

/// Starts the folder watchers, the process monitor and the anti-ransomware shield
/// (background priority threads).
pub fn start(core: Arc<Core>) {
    let env = core.env.clone();
    let jobs = analysis_worker(core.clone());
    freeze::restore(&core);
    shield::start(core.clone(), env.clone(), jobs.clone());
    network::start(core.clone(), jobs.clone());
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
    spawn("realtime-procs", move || process_worker(core, env, jobs));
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

fn process_worker(core: Arc<Core>, env: Arc<Env>, jobs: Sender<Job>) {
    let games = game::load_game_list(&core.data_dir);
    let mut seen: HashSet<u32> = HashSet::new();
    let mut tick = 0u32;
    loop {
        let procs = process::list();
        let game = procs.iter().find(|p| games.contains(&p.2.to_lowercase())).map(|p| p.2.clone());
        core.game.set_game_process(game);
        apply_game_mode(&core); // also expires stale fullscreen reports
        tick = tick.wrapping_add(1);
        if tick % RULES_POLL == 0 {
            core.engine.reload_rules_if_changed();
        }
        // shortcut: 1 s polling misses processes that live less than a second (their file
        // is still caught by the folder watcher); switch to the ETW kernel provider later.
        if protecting(&core) {
            let mut fresh: Vec<ProcNode> = procs
                .iter()
                .filter(|p| !seen.contains(&p.0))
                .filter_map(|&(pid, ppid, ref name)| inspect(&core, pid, ppid, name))
                .collect();
            // Parents first, so a chain started within one poll is complete.
            fresh.sort_by_key(|n| n.started);
            let mut tree = core.tree.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            for n in &fresh {
                tree.insert(n.clone());
            }
            for n in &fresh {
                let a = behavior::assess(n, tree.parent(n), &env);
                react(&core, &tree, n, a, &jobs, &env);
            }
            seen = procs.iter().map(|p| p.0).collect();
        }
        core.tree.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain_running(&procs.iter().map(|p| p.0).collect());
        std::thread::sleep(PROCESS_POLL);
    }
}

/// Opens a new process: kills it if its image is malicious (signature or YARA rule),
/// otherwise returns it for the behavior engine. `None` once killed.
fn inspect(core: &Core, pid: u32, ppid: u32, name: &str) -> Option<ProcNode> {
    let mut node = ProcNode { pid, ppid, name: name.to_string(), ..Default::default() };
    let Some(proc) = process::Process::open(pid) else { return Some(node) }; // protected process
    node.started = proc.creation_time();
    node.cmdline = proc.command_line().unwrap_or_default();
    let Some(path) = proc.image_path() else { return Some(node) };
    node.path = path.to_string_lossy().into_owned();
    let Verdict::Malicious { name, sha256 } = core.engine.check_path(&path) else { return Some(node) };
    // The image file stays locked until the process has fully exited.
    if !aegide_engine::is_windows_file(&path) && proc.terminate_and_wait() {
        core.engine.log("process_blocked", &format!("Processus malveillant arrêté : {name} (PID {pid})"), Some(&node.path));
    }
    core.engine.neutralize(&path, &name, &sha256, "processus");
    None
}

/// Graded reaction. Below 40: nothing. 40 to 69 (suspect): logged with its process chain
/// and evidence, then the executable and the files on its command line are deep-scanned
/// with YARA-X in the background. 70 and more (critical): same, as a high priority alert
/// (the tray shows a notification, held during Game Mode), then `on_critical_behavior`.
pub fn react(core: &Core, tree: &ProcessTree, node: &ProcNode, a: Assessment, jobs: &Sender<Job>, env: &Env) {
    if a.score < behavior::SUSPECT {
        return;
    }
    let critical = a.score >= behavior::CRITICAL;
    let chain = tree.chain(node);
    let reasons: Vec<String> = a.reasons.iter().map(|r| format!("{} +{}", r.rule, r.points)).collect();
    let (kind, level) = if critical { ("behavior_critical", "critique") } else { ("behavior_suspect", "suspect") };
    let path = (!node.path.is_empty()).then(|| node.path.clone());
    let msg = format!("Comportement {level} (score {}/100) : {} [{}]", a.score, chain.join(" → "), reasons.join(", "));
    core.engine.log(kind, &msg, path.as_deref());

    let alert = BehaviorAlert {
        id: 0,
        ts: aegide_engine::now(),
        pid: node.pid,
        name: node.name.clone(),
        path: path.clone(),
        command_line: (!node.cmdline.is_empty()).then(|| node.cmdline.chars().take(MAX_CMDLINE).collect()),
        chain,
        score: a.score,
        critical,
        reasons: a.reasons,
    };
    let alert = match core.engine.record_alert(alert.clone()) {
        Ok(stored) => stored,
        Err(e) => {
            eprintln!("[aegide] alerte comportementale non enregistrée : {e}");
            alert
        }
    };
    let mut files: Vec<PathBuf> = path.into_iter().map(PathBuf::from).collect();
    files.extend(behavior::cmdline_paths(&node.cmdline).into_iter().map(PathBuf::from));
    if critical && on_critical_behavior(core, node, &alert, env) {
        // Frozen: the decision scan covers the executable; the command line files still need one.
        files.retain(|f| Some(f.to_string_lossy().as_ref()) != node_path(node));
        let _ = jobs.send(Job::Decide(node.pid));
    }
    if !files.is_empty() {
        let _ = jobs.send(Job::Files(files));
    }
}

fn node_path(node: &ProcNode) -> Option<&str> {
    (!node.path.is_empty()).then_some(node.path.as_str())
}

/// Critical behavior (score 70+): freezes the process ("freeze & analyze") unless a guard
/// forbids it. Returns true if it was frozen.
fn on_critical_behavior(core: &Core, node: &ProcNode, alert: &BehaviorAlert, env: &Env) -> bool {
    node.pid != 0 && freeze::freeze(core, node, alert, env)
}

/// One background thread for deep scans and freeze decisions, so a burst of alerts never
/// blocks process polling.
fn analysis_worker(core: Arc<Core>) -> Sender<Job> {
    let (tx, rx) = mpsc::channel::<Job>();
    spawn("behavior-analysis", move || {
        for job in rx {
            match job {
                Job::Decide(pid) => freeze::decide(&core, pid),
                Job::Files(files) => {
                    for f in files {
                        if let Verdict::Malicious { name, sha256 } = core.engine.deep_check(&f) {
                            core.engine.neutralize(&f, &name, &sha256, "comportement");
                        }
                    }
                }
            }
        }
    });
    tx
}

pub(crate) mod process {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, GetProcessTimes, IO_COUNTERS, OpenProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    // Undocumented but stable since Windows XP; not exposed by windows-sys.
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSuspendProcess(process: HANDLE) -> i32;
        fn NtResumeProcess(process: HANDLE) -> i32;
    }

    /// `ProcessCommandLineInformation` (Windows 8.1+): needs only PROCESS_QUERY_LIMITED_INFORMATION.
    const PROCESS_COMMAND_LINE_INFORMATION: i32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

    /// (pid, parent pid, executable name) of every running process.
    pub fn list() -> Vec<(u32, u32, String)> {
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
                out.push((e.th32ProcessID, e.th32ParentProcessID, String::from_utf16_lossy(&e.szExeFile[..len])));
                ok = Process32NextW(snap, &mut e);
            }
            CloseHandle(snap);
        }
        out
    }

    /// An open process handle: path and termination act on the same process, even if
    /// its PID is reused meanwhile.
    pub struct Process(HANDLE);

    // SAFETY: a process handle is a kernel object reference, usable from any thread.
    unsafe impl Send for Process {}

    impl Process {
        /// Opens a process to read its image path and, if malicious, terminate it.
        pub fn open(pid: u32) -> Option<Self> {
            if pid <= 4 {
                return None; // Idle and System
            }
            let h = unsafe {
                let full = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_SUSPEND_RESUME;
                let h = OpenProcess(full, 0, pid);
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

        /// Full command line, as the process was started.
        pub fn command_line(&self) -> Option<String> {
            // u64 elements: the buffer starts with an aligned UNICODE_STRING.
            let mut buf = vec![0u64; 1024];
            for _ in 0..2 {
                let mut needed = 0u32;
                let size = (buf.len() * 8) as u32;
                let status = unsafe {
                    NtQueryInformationProcess(self.0, PROCESS_COMMAND_LINE_INFORMATION, buf.as_mut_ptr().cast(), size, &mut needed)
                };
                if status == STATUS_INFO_LENGTH_MISMATCH && needed > size {
                    buf = vec![0u64; (needed as usize).div_ceil(8)];
                    continue;
                }
                if status < 0 {
                    return None;
                }
                // SAFETY: on success the buffer holds a UNICODE_STRING whose Buffer points
                // inside the same allocation, Length bytes long.
                let s = unsafe { &*buf.as_ptr().cast::<UNICODE_STRING>() };
                if s.Buffer.is_null() || s.Length == 0 {
                    return Some(String::new());
                }
                let chars = unsafe { std::slice::from_raw_parts(s.Buffer, usize::from(s.Length) / 2) };
                return Some(String::from_utf16_lossy(chars));
            }
            None
        }

        /// Creation time (FILETIME, 100 ns since 1601), 0 if unknown.
        pub fn creation_time(&self) -> u64 {
            let mut t = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
            let [c, e, k, u] = &mut t;
            if unsafe { GetProcessTimes(self.0, c, e, k, u) } == 0 {
                return 0;
            }
            (u64::from(t[0].dwHighDateTime) << 32) | u64::from(t[0].dwLowDateTime)
        }

        /// Suspends every thread of the process.
        pub fn suspend(&self) -> bool {
            unsafe { NtSuspendProcess(self.0) >= 0 }
        }

        /// Undoes `suspend`.
        pub fn resume(&self) -> bool {
            unsafe { NtResumeProcess(self.0) >= 0 }
        }

        /// Total bytes written by the process since it started.
        pub fn bytes_written(&self) -> Option<u64> {
            let mut c: IO_COUNTERS = unsafe { std::mem::zeroed() };
            (unsafe { GetProcessIoCounters(self.0, &mut c) } != 0).then_some(c.WriteTransferCount)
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
            assert!(super::list().iter().any(|p| p.0 == me));
            let p = super::Process::open(me).unwrap();
            assert_eq!(p.image_path().unwrap(), std::env::current_exe().unwrap());
            let cmd = p.command_line().unwrap();
            assert!(cmd.to_lowercase().contains("aegide_service") || cmd.to_lowercase().contains("aegide-service"), "{cmd}");
            assert!(p.creation_time() > 0);
        }
    }
}
