//! Anti-ransomware shield: hidden canary files in Desktop, Documents and Pictures of every
//! profile, and a watch on those folders (plus Downloads) for bursts of encrypted-looking
//! writes. Either signal raises a critical behavior alert on the process that is writing
//! the most right now (when one can be identified), which freezes it.

use crate::behavior::{Assessment, Env, ProcNode};
use crate::realtime::{self, Job, process};
use crate::{Core, freeze};
use aegide_engine::ransomware::{self, BurstDetector};
use aegide_engine::scan;
use aegide_ipc::{BehaviorReason, State};
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// Canary placement: (folder under the profile, extension).
const CANARIES: &[(&str, &str)] = &[("Desktop", "xlsx"), ("Documents", "docx"), ("Pictures", "jpg")];
/// Folders watched for encryption bursts.
const WATCHED: &[&str] = &["Desktop", "Documents", "Pictures", "Downloads"];
/// Five encrypted-looking files in ten seconds is a burst.
const BURST_FILES: usize = 5;
const BURST_WINDOW: Duration = Duration::from_secs(10);
/// A file is judged at most once per second (writers emit many events per file).
const RECHECK: Duration = Duration::from_secs(1);
/// One canary alert per this delay (an encryptor touches all canaries at once).
const CANARY_COOLDOWN: Duration = Duration::from_secs(30);
/// Canaries are checked and repaired this often.
const REDEPLOY: Duration = Duration::from_secs(600);
/// Bytes a process must write during the sampling window to be blamed.
const MIN_WRITE: u64 = 1024 * 1024;
/// Only processes started this recently can be blamed (FILETIME units: 10 minutes).
const MAX_AGE: u64 = 10 * 60 * 10_000_000;

/// Shield state shown in the status.
#[derive(Default)]
pub struct Shield {
    pub active: AtomicBool,
    pub canaries: AtomicU32,
}

fn deploy_all() -> u32 {
    let mut n = 0;
    for profile in scan::user_profiles() {
        for (sub, ext) in CANARIES {
            let dir = profile.join(sub);
            if dir.is_dir() && ransomware::deploy_canary(&dir, ext).is_ok() {
                n += 1;
            }
        }
    }
    n
}

/// Places the canaries and starts watching user folders.
pub fn start(core: Arc<Core>, env: Arc<Env>, jobs: Sender<Job>) {
    core.shield.canaries.store(deploy_all(), Ordering::Relaxed);
    let (tx, rx) = mpsc::channel::<(EventKind, PathBuf)>();
    let mut watchers = Vec::new();
    for profile in scan::user_profiles() {
        for sub in WATCHED {
            let dir = profile.join(sub);
            if !dir.is_dir() {
                continue;
            }
            let tx = tx.clone();
            let watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                if let Ok(ev) = res {
                    for p in ev.paths {
                        let _ = tx.send((ev.kind, p));
                    }
                }
            });
            match watcher.and_then(|mut w| w.watch(&dir, RecursiveMode::Recursive).map(|()| w)) {
                Ok(w) => watchers.push(w),
                Err(e) => eprintln!("[aegide] bouclier : surveillance impossible de {} : {e}", dir.display()),
            }
        }
    }
    drop(tx);
    core.shield.active.store(!watchers.is_empty(), Ordering::Relaxed);
    let n = core.shield.canaries.load(Ordering::Relaxed);
    core.engine.log("shield_started", &format!("Bouclier anti-ransomware : {} dossiers surveillés, {n} canaris", watchers.len()), None);
    realtime::spawn("ransomware-shield", move || {
        let _keep_alive = watchers;
        worker(&core, &env, &jobs, rx)
    });
}

fn worker(core: &Core, env: &Env, jobs: &Sender<Job>, rx: mpsc::Receiver<(EventKind, PathBuf)>) {
    let mut burst = BurstDetector::new(BURST_WINDOW, BURST_FILES);
    let mut judged: HashMap<PathBuf, Instant> = HashMap::new();
    let mut last_canary: Option<Instant> = None;
    let mut last_deploy = Instant::now();
    loop {
        let event = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(e) => Some(e),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if last_deploy.elapsed() >= REDEPLOY {
            core.shield.canaries.store(deploy_all(), Ordering::Relaxed);
            judged.retain(|_, t| t.elapsed() < RECHECK);
            last_deploy = Instant::now();
        }
        let Some((kind, path)) = event else { continue };
        if core.ctrl.status().state != State::Active {
            continue;
        }
        if ransomware::is_canary(&path) {
            // Modified, renamed or deleted: any change of a canary betrays an encryptor.
            if !ransomware::canary_intact(&path) && last_canary.is_none_or(|t| t.elapsed() >= CANARY_COOLDOWN) {
                last_canary = Some(Instant::now());
                let evidence = path.to_string_lossy().into_owned();
                raise(core, env, jobs, "canary_tampered", 80, evidence);
            }
            continue;
        }
        if !matches!(kind, EventKind::Create(_) | EventKind::Modify(_)) || !path.is_file() {
            continue;
        }
        if judged.get(&path).is_some_and(|t| t.elapsed() < RECHECK) {
            continue;
        }
        judged.insert(path.clone(), Instant::now());
        if ransomware::read_head(&path).is_ok_and(|h| ransomware::looks_encrypted(&h))
            && let Some(files) = burst.record(Instant::now(), path)
        {
            let names: Vec<String> = files.iter().filter_map(|f| f.file_name()).map(|n| n.to_string_lossy().into_owned()).collect();
            let evidence = format!("{} fichiers chiffrés en moins de {} s : {}", files.len(), BURST_WINDOW.as_secs(), names.join(", "));
            raise(core, env, jobs, "ransomware_burst", 90, evidence);
        }
    }
}

/// Critical alert on the process writing the most right now (or on no process).
fn raise(core: &Core, env: &Env, jobs: &Sender<Job>, rule: &str, points: u8, evidence: String) {
    let node = find_writer(env).unwrap_or_else(|| ProcNode { name: "?".into(), ..Default::default() });
    let a = Assessment { score: points, reasons: vec![BehaviorReason { rule: rule.into(), points, evidence }] };
    let tree = core.tree.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    realtime::react(core, &tree, &node, a, jobs, env);
}

/// Current time as a FILETIME (100 ns since 1601), like process creation times.
fn filetime_now() -> u64 {
    let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() / 100);
    unix as u64 + 116_444_736_000_000_000
}

/// Samples write counters for 0.7 s and blames the likely encryptor, if any (see `blame`).
// shortcut: write counters only; a minifilter driver would name the writer of each file (Phase 5+).
fn find_writer(env: &Env) -> Option<ProcNode> {
    let now = filetime_now();
    let first: Vec<(ProcNode, process::Process, u64)> = process::list()
        .into_iter()
        .filter_map(|(pid, ppid, name)| {
            let proc = process::Process::open(pid)?;
            let path = proc.image_path()?.to_string_lossy().into_owned();
            let node = ProcNode { pid, ppid, name, path, cmdline: proc.command_line().unwrap_or_default(), started: proc.creation_time() };
            let written = proc.bytes_written()?;
            Some((node, proc, written))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(700));
    let sampled = first
        .into_iter()
        .filter_map(|(node, proc, before)| Some((node, proc.bytes_written()?.saturating_sub(before))))
        .collect();
    blame(sampled, now, env)
}

/// The process to blame for a ransomware signal, or none. Freezing an innocent program is
/// worse than an alert without a culprit, so a candidate must be freezable, not installed
/// (Program Files, WindowsApps), started in the last 10 minutes and the top writer with
/// at least 1 MB written during the sample: a freshly dropped encryptor, not a browser.
fn blame(sampled: Vec<(ProcNode, u64)>, now: u64, env: &Env) -> Option<ProcNode> {
    sampled
        .into_iter()
        .filter(|(n, delta)| {
            *delta >= MIN_WRITE
                && n.started != 0
                && now.saturating_sub(n.started) <= MAX_AGE
                && !env.is_installed(&n.path)
                && freeze::may_freeze(n, false, env).is_ok()
        })
        .max_by_key(|(_, delta)| *delta)
        .map(|(n, _)| n)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60 * 10_000_000;

    fn node(pid: u32, path: &str, started: u64) -> ProcNode {
        let name = path.rsplit('\\').next().unwrap().to_string();
        ProcNode { pid, ppid: 1, name, path: path.into(), cmdline: String::new(), started }
    }

    #[test]
    fn only_a_fresh_uninstalled_heavy_writer_is_blamed() {
        let env = Env::new(r"C:\Windows", &[r"C:\Program Files".into(), r"C:\Program Files (x86)".into()], &[]);
        let now = 1_000 * MIN;
        let mb = 1024 * 1024;
        // What the live test blamed by mistake: installed apps writing a lot.
        let innocents = vec![
            (node(1, r"C:\Program Files\WindowsApps\Claude_1.0_x64\app\claude.exe", now - MIN), 50 * mb),
            (node(2, r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe", now - MIN), 40 * mb),
            (node(3, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", now - MIN), 30 * mb),
            (node(4, r"C:\Users\bob\AppData\Local\Discord\app\Discord.exe", now - 600 * MIN), 20 * mb),
            (node(5, r"C:\Users\bob\Downloads\tool.exe", now - MIN), 100 * 1024),
        ];
        assert_eq!(blame(innocents.clone(), now, &env), None);

        let dropper = node(9, r"C:\Users\bob\Downloads\invoice.exe", now - 2 * MIN);
        let mut with = innocents;
        with.push((dropper.clone(), 5 * mb));
        assert_eq!(blame(with, now, &env), Some(dropper));
    }
}
