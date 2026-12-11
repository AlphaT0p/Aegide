//! "Freeze & analyze": a process with critical behavior (score 70+) is suspended
//! (`NtSuspendProcess`) instead of killed outright, its executable is deep-scanned, then:
//! - a known threat (SHA-256 or YARA) is terminated and quarantined automatically;
//! - otherwise it stays frozen until the user resumes it or kills it (admin, UAC).
//!
//! Guard rails: Windows' critical processes, Aegide itself, any Windows binary (unless the
//! alert is explicit system sabotage), games, launchers and anti-cheats are never frozen.
//! The frozen list is persisted, so a service restart still lists them.

use crate::Core;
use crate::behavior::{Env, ProcNode};
use crate::realtime::process::Process;
use aegide_engine::Verdict;
use aegide_ipc::{BehaviorAlert, FrozenProcess};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Never frozen, whatever their score: freezing them hangs or crashes the session.
const NEVER_FREEZE: &[&str] = &[
    "system", "registry", "memory compression", "secure system", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "explorer.exe", "dwm.exe",
    "fontdrvhost.exe", "sihost.exe", "ctfmon.exe", "msmpeng.exe", "aegide-service.exe", "aegide-ui.exe",
];
const SETTING: &str = "frozen_processes";

/// Why a process must not be frozen, or `Ok` if it may. `sabotage`: the alert includes an
/// explicit system sabotage rule (shadow copy deletion...).
pub fn may_freeze(node: &ProcNode, sabotage: bool, env: &Env) -> Result<(), &'static str> {
    let name = node.name.to_lowercase();
    if node.pid <= 4 || node.pid == std::process::id() || NEVER_FREEZE.contains(&name.as_str()) {
        return Err("processus critique de Windows ou d'Aegide");
    }
    if !sabotage && env.is_exempt(node) {
        return Err("jeu, lanceur ou anti-triche en liste blanche");
    }
    if node.path.is_empty() {
        return Err("chemin du processus inconnu");
    }
    if env.is_system(&node.path) && !sabotage {
        return Err("binaire Windows sans sabotage explicite");
    }
    Ok(())
}

struct Held {
    /// Kept open: the PID cannot be reused while we hold it, so resume and kill always
    /// target the process we froze.
    proc: Process,
    info: FrozenProcess,
}

/// Processes currently frozen by Aegide.
#[derive(Default)]
pub struct Frozen {
    held: Mutex<HashMap<u32, Held>>,
}

impl Frozen {
    fn lock(&self) -> MutexGuard<'_, HashMap<u32, Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Most recently frozen first.
    pub fn list(&self) -> Vec<FrozenProcess> {
        let mut v: Vec<FrozenProcess> = self.lock().values().map(|h| h.info.clone()).collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.frozen_at));
        v
    }
}

fn persist(core: &Core) {
    let json = serde_json::to_string(&core.frozen.list()).expect("frozen list serializes");
    let _ = core.engine.set_setting(SETTING, Some(&json));
}

/// Re-lists processes frozen before a service restart (same PID and creation time).
pub fn restore(core: &Core) {
    let saved: Vec<FrozenProcess> =
        core.engine.setting(SETTING).and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
    for info in saved {
        if let Some(proc) = Process::open(info.pid)
            && proc.creation_time() == info.started
        {
            core.frozen.lock().insert(info.pid, Held { proc, info });
        }
    }
    persist(core);
}

/// Suspends the process of a critical alert unless a guard forbids it; true if frozen.
/// The caller then queues the deep scan that decides (`decide`).
pub fn freeze(core: &Core, node: &ProcNode, alert: &BehaviorAlert, env: &Env) -> bool {
    let sabotage = alert.reasons.iter().any(|r| r.rule == "system_sabotage");
    let shown = (!node.path.is_empty()).then_some(node.path.as_str());
    if let Err(why) = may_freeze(node, sabotage, env) {
        core.engine.log("freeze_skipped", &format!("Processus non gelé ({why}) : {} (PID {})", node.name, node.pid), shown);
        return false;
    }
    let Some(proc) = Process::open(node.pid) else { return false };
    // The PID was reused since the alert: not our process.
    if node.started != 0 && proc.creation_time() != node.started {
        return false;
    }
    if !proc.suspend() {
        core.engine.log("freeze_failed", &format!("Gel impossible : {} (PID {})", node.name, node.pid), shown);
        return false;
    }
    let info = FrozenProcess { pid: node.pid, started: node.started, frozen_at: aegide_engine::now(), alert: alert.clone() };
    core.frozen.lock().insert(node.pid, Held { proc, info });
    persist(core);
    let msg = format!("Processus gelé : {} (PID {}, score {}/100), analyse en cours", node.name, node.pid, alert.score);
    core.engine.log("process_frozen", &msg, shown);
    true
}

/// Deep-scans the executable of a frozen process: a confirmed threat is killed and
/// quarantined, anything else waits for the user (notification).
pub fn decide(core: &Core, pid: u32) {
    let Some(info) = core.frozen.lock().get(&pid).map(|h| h.info.clone()) else { return };
    let verdict = info.alert.path.as_deref().map_or(Verdict::Skipped, |p| core.engine.deep_check(Path::new(p)));
    if let Verdict::Malicious { name, .. } = verdict {
        let _ = kill_and_quarantine(core, pid, &name);
        return;
    }
    let msg = format!(
        "Processus gelé en attente de votre décision : {} (PID {}, score {}/100). Ouvrez Aegide > Comportement.",
        info.alert.name, pid, info.alert.score
    );
    core.engine.log("process_frozen_pending", &msg, info.alert.path.as_deref());
}

/// Unfreezes a process (the user judged it legitimate).
pub fn resume(core: &Core, pid: u32) -> Result<FrozenProcess, String> {
    let held = core.frozen.lock().remove(&pid).ok_or_else(|| format!("aucun processus gelé avec le PID {pid}"))?;
    if !held.proc.resume() {
        let err = format!("reprise impossible du PID {pid}");
        core.frozen.lock().insert(pid, held);
        return Err(err);
    }
    persist(core);
    let a = &held.info.alert;
    core.engine.log("process_resumed", &format!("Processus repris par l'utilisateur : {} (PID {pid})", a.name), a.path.as_deref());
    Ok(held.info)
}

/// Terminates a frozen process, then quarantines its executable (Windows files are only
/// terminated, never quarantined).
pub fn kill_and_quarantine(core: &Core, pid: u32, threat: &str) -> Result<FrozenProcess, String> {
    let held = core.frozen.lock().remove(&pid).ok_or_else(|| format!("aucun processus gelé avec le PID {pid}"))?;
    if !held.proc.terminate_and_wait() {
        let err = format!("arrêt impossible du PID {pid}");
        core.frozen.lock().insert(pid, held);
        return Err(err);
    }
    persist(core);
    let a = &held.info.alert;
    core.engine.log("process_blocked", &format!("Processus gelé arrêté : {} (PID {pid})", a.name), a.path.as_deref());
    if let Some(path) = a.path.as_deref().map(Path::new)
        && !aegide_engine::is_windows_file(path)
    {
        // quarantine_file logs its own failure.
        let _ = core.engine.quarantine_file(path, threat);
    }
    Ok(held.info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        Env::new(r"C:\Windows", &[r"C:\Program Files".into(), r"C:\Program Files (x86)".into()], &["eldenring.exe".into()])
    }

    fn node(pid: u32, path: &str) -> ProcNode {
        let name = path.rsplit('\\').next().unwrap().to_string();
        ProcNode { pid, ppid: 1, name, path: path.into(), cmdline: String::new(), started: 1 }
    }

    #[test]
    fn critical_windows_and_aegide_processes_are_never_frozen() {
        let e = env();
        for p in [
            r"C:\Windows\System32\csrss.exe",
            r"C:\Windows\System32\lsass.exe",
            r"C:\Windows\System32\wininit.exe",
            r"C:\Windows\System32\services.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\dwm.exe",
            r"C:\Program Files\Aegide\aegide-service.exe",
            r"C:\Program Files\Aegide\aegide-ui.exe",
        ] {
            // Not even with explicit sabotage.
            assert!(may_freeze(&node(500, p), true, &e).is_err(), "{p}");
        }
        assert!(may_freeze(&node(4, r"C:\x\System"), true, &e).is_err());
        assert!(may_freeze(&node(std::process::id(), r"C:\x\a.exe"), false, &e).is_err());
    }

    #[test]
    fn windows_binaries_only_on_explicit_sabotage() {
        let e = env();
        let ps = node(600, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        assert!(may_freeze(&ps, false, &e).is_err());
        let vss = node(601, r"C:\Windows\System32\vssadmin.exe");
        assert!(may_freeze(&vss, false, &e).is_err());
        assert!(may_freeze(&vss, true, &e).is_ok());
        // Windows\Temp is not Windows itself.
        assert!(may_freeze(&node(602, r"C:\Windows\Temp\drop.exe"), false, &e).is_ok());
    }

    #[test]
    fn games_launchers_and_anti_cheats_are_never_frozen() {
        let e = env();
        for p in [
            r"C:\Program Files (x86)\Steam\steam.exe",
            r"C:\Program Files\EasyAntiCheat\EasyAntiCheat.exe",
            r"C:\Program Files\Riot Vanguard\vgc.exe",
            r"D:\Games\ELDEN RING\eldenring.exe",
        ] {
            assert!(may_freeze(&node(700, p), false, &e).is_err(), "{p}");
            // Explicit sabotage wins over the exemption.
            assert!(may_freeze(&node(700, p), true, &e).is_ok(), "{p}");
        }
        assert!(may_freeze(&node(702, r"C:\Users\bob\Downloads\steam.exe"), false, &e).is_ok());
        assert!(may_freeze(&node(701, r"C:\Users\bob\Downloads\invoice.exe"), false, &e).is_ok());
        assert!(may_freeze(&node(702, ""), false, &e).is_err(), "unknown path");
    }
}
