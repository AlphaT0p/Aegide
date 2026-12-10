//! One-click network blocking with the Windows Filtering Platform.
//!
//! Aegide opens a **dynamic** WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) with its own
//! sublayer: every filter it adds dies with the session, so a stopped, crashed or restarted
//! service never leaves the machine cut off. The user's rules live in SQLite and are
//! re-applied while protection is Active; any other state (paused, disabled, emergency
//! kill switch) removes every filter at once.
//!
//! Rules block outgoing connections (ALE auth-connect, IPv4 and IPv6) of one executable
//! (`FwpmGetAppIdFromFileName0`) or to one remote IP.

use crate::Core;
use crate::behavior::Env;
use aegide_ipc::{NetRule, NetRuleKind, State};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_EMPTY,
    FWP_MATCH_EQUAL, FWP_UINT32, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_FILTER_CONDITION0,
    FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0,
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

/// Aegide's sublayer (lives and dies with the dynamic session).
const SUBLAYER: GUID = GUID::from_u128(0x7c3e6a52_51c4_4f0b_9a7e_ae91de0a4e21);
/// Never blocked: cutting their traffic breaks Windows or Aegide itself.
const NEVER_BLOCK: &[&str] = &[
    "system", "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "wininit.exe", "explorer.exe", "smss.exe",
    "winlogon.exe", "dwm.exe", "aegide-service.exe", "aegide-ui.exe",
];
/// After a failure to open WFP (no admin rights), wait this long before trying again.
const RETRY: Duration = Duration::from_secs(60);

/// Validates what the user asked to block: an absolute `.exe` path (lowercased) or a remote
/// IP (canonical form). Refuses local addresses, Windows binaries and critical processes.
pub fn parse_target(input: &str, env: &Env) -> Result<(NetRuleKind, String), &'static str> {
    let t = input.trim();
    if t.is_empty() || t.contains('"') {
        return Err("cible invalide");
    }
    if let Ok(ip) = t.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        if ip.is_loopback() || ip.is_unspecified() {
            return Err("adresse locale : jamais bloquée");
        }
        return Ok((NetRuleKind::Ip, ip.to_string()));
    }
    let path = Path::new(t);
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if !path.is_absolute() || !name.ends_with(".exe") {
        return Err("indiquez le chemin complet d'un .exe ou une adresse IP");
    }
    if NEVER_BLOCK.contains(&name.as_str()) {
        return Err("processus critique de Windows ou d'Aegide : jamais bloqué");
    }
    if env.is_system(t) {
        return Err("binaire système Windows : jamais bloqué");
    }
    Ok((NetRuleKind::App, t.to_lowercase()))
}

fn describe(rc: u32) -> String {
    match rc {
        5 => "accès refusé (le service doit tourner en SYSTEM ou administrateur)".into(),
        2 | 3 => "exécutable introuvable".into(),
        _ => format!("erreur WFP 0x{rc:08X}"),
    }
}

/// An open dynamic WFP session with Aegide's sublayer. Closing it removes every filter.
struct Session(HANDLE);

// SAFETY: a WFP engine handle is usable from any thread.
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Session {
    fn open() -> Result<Self, u32> {
        let name = crate::wide("Aegide");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_ptr().cast_mut();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut handle: HANDLE = std::ptr::null_mut();
        let rc = unsafe { FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &session, &mut handle) };
        if rc != 0 {
            return Err(rc);
        }
        let me = Session(handle);
        let mut sub: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sub.subLayerKey = SUBLAYER;
        sub.displayData.name = name.as_ptr().cast_mut();
        sub.weight = 0x100;
        match unsafe { FwpmSubLayerAdd0(handle, &sub, std::ptr::null_mut()) } {
            0 => Ok(me),
            rc => Err(rc),
        }
    }

    fn add(&self, layer: GUID, mut cond: FWPM_FILTER_CONDITION0) -> Result<u64, u32> {
        let name = crate::wide("Aegide : blocage réseau");
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.displayData.name = name.as_ptr().cast_mut();
        f.layerKey = layer;
        f.subLayerKey = SUBLAYER;
        f.weight.r#type = FWP_EMPTY; // automatic weight
        f.numFilterConditions = 1;
        f.filterCondition = &mut cond;
        f.action.r#type = FWP_ACTION_BLOCK;
        let mut id = 0u64;
        match unsafe { FwpmFilterAdd0(self.0, &f, std::ptr::null_mut(), &mut id) } {
            0 => Ok(id),
            rc => Err(rc),
        }
    }

    fn delete(&self, id: u64) {
        unsafe { FwpmFilterDeleteById0(self.0, id) };
    }

    /// Adds the filters of one rule; all or nothing.
    fn add_rule(&self, rule: &NetRule) -> Result<Vec<u64>, u32> {
        let mut ids = Vec::new();
        let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        cond.matchType = FWP_MATCH_EQUAL;
        let result = match rule.kind {
            NetRuleKind::App => {
                let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                let rc = unsafe { FwpmGetAppIdFromFileName0(crate::wide(&rule.target).as_ptr(), &mut blob) };
                if rc != 0 {
                    return Err(rc);
                }
                cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                cond.conditionValue.Anonymous.byteBlob = blob;
                let r = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6]
                    .into_iter()
                    .try_for_each(|layer| self.add(layer, cond).map(|id| ids.push(id)));
                unsafe { FwpmFreeMemory0((&mut blob as *mut *mut FWP_BYTE_BLOB).cast()) };
                r
            }
            NetRuleKind::Ip => {
                cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                match rule.target.parse::<IpAddr>() {
                    Ok(IpAddr::V4(v4)) => {
                        cond.conditionValue.r#type = FWP_UINT32;
                        cond.conditionValue.Anonymous.uint32 = u32::from(v4);
                        self.add(FWPM_LAYER_ALE_AUTH_CONNECT_V4, cond).map(|id| ids.push(id))
                    }
                    Ok(IpAddr::V6(v6)) => {
                        let mut bytes = FWP_BYTE_ARRAY16 { byteArray16: v6.octets() };
                        cond.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                        cond.conditionValue.Anonymous.byteArray16 = &mut bytes;
                        self.add(FWPM_LAYER_ALE_AUTH_CONNECT_V6, cond).map(|id| ids.push(id))
                    }
                    Err(_) => Err(87), // ERROR_INVALID_PARAMETER: a stored rule was tampered with
                }
            }
        };
        if let Err(rc) = result {
            ids.into_iter().for_each(|id| self.delete(id));
            return Err(rc);
        }
        Ok(ids)
    }
}

#[derive(Default)]
struct Inner {
    session: Option<Session>,
    /// Rule id -> its WFP filter ids.
    applied: HashMap<i64, Vec<u64>>,
    /// Rules WFP refused (logged once, retried only if the rule is re-added).
    failed: HashMap<i64, String>,
    /// Why WFP could not be opened, and when to try again.
    unavailable: Option<(String, Instant)>,
}

/// Aegide's WFP filters, kept in step with the saved rules and the protection state.
#[derive(Default)]
pub struct Wfp {
    inner: Mutex<Inner>,
}

impl Wfp {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True if the filters of this rule are in place.
    pub fn is_active(&self, rule_id: i64) -> bool {
        self.lock().applied.contains_key(&rule_id)
    }

    /// Why this rule is not enforced, if WFP refused it or cannot be opened.
    pub fn error(&self, rule_id: i64) -> Option<String> {
        let g = self.lock();
        g.failed.get(&rule_id).cloned().or_else(|| g.unavailable.as_ref().map(|(e, _)| e.clone()))
    }

    /// Applies the saved rules while protection is Active, removes every filter otherwise.
    /// Cheap when nothing changed: called every 2 seconds and right after each change.
    pub fn sync(&self, core: &Core) {
        let wanted =
            if core.ctrl.status().state == State::Active { core.engine.net_rules().unwrap_or_default() } else { Vec::new() };
        let keep: HashSet<i64> = wanted.iter().map(|r| r.id).collect();
        let mut g = self.lock();
        let Inner { session, applied, failed, unavailable } = &mut *g;
        let stale: Vec<i64> = applied.keys().filter(|id| !keep.contains(id)).copied().collect();
        for id in stale {
            if let (Some(filters), Some(s)) = (applied.remove(&id), session.as_ref()) {
                filters.into_iter().for_each(|f| s.delete(f));
            }
        }
        failed.retain(|id, _| keep.contains(id));
        let todo: Vec<&NetRule> =
            wanted.iter().filter(|r| !applied.contains_key(&r.id) && !failed.contains_key(&r.id)).collect();
        if todo.is_empty() {
            return;
        }
        if session.is_none() {
            if unavailable.as_ref().is_some_and(|(_, at)| at.elapsed() < RETRY) {
                return;
            }
            match Session::open() {
                Ok(s) => {
                    *session = Some(s);
                    *unavailable = None;
                }
                Err(rc) => {
                    let msg = format!("Blocage réseau WFP indisponible : {}", describe(rc));
                    if unavailable.is_none() {
                        core.engine.log("wfp_error", &msg, None);
                    }
                    *unavailable = Some((msg, Instant::now()));
                    return;
                }
            }
        }
        let s = session.as_ref().expect("session opened above");
        for rule in todo {
            match s.add_rule(rule) {
                Ok(filters) => {
                    applied.insert(rule.id, filters);
                }
                Err(rc) => {
                    let msg = format!("Règle réseau non appliquée ({}) : {}", describe(rc), rule.target);
                    core.engine.log("wfp_error", &msg, None);
                    failed.insert(rule.id, msg);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        Env::new(r"C:\Windows", &[r"C:\Program Files".into()], &[])
    }

    #[test]
    fn windows_binaries_aegide_and_critical_processes_are_never_blocked() {
        let e = env();
        for p in [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\System32\lsass.exe",
            r"C:\Windows\System32\csrss.exe",
            r"C:\Windows\System32\services.exe",
            r"C:\Windows\System32\wininit.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\curl.exe",
            r"C:\Program Files\Aegide\aegide-service.exe",
            r"D:\Tools\Aegide\aegide-ui.exe",
            // A renamed copy of a critical name, outside Windows, is still refused.
            r"C:\Users\bob\svchost.exe",
        ] {
            assert!(parse_target(p, &e).is_err(), "{p}");
        }
    }

    #[test]
    fn local_addresses_are_never_blocked() {
        let e = env();
        for ip in ["127.0.0.1", "127.8.9.10", "::1", "[::1]", "0.0.0.0", "::", "::ffff:127.0.0.1"] {
            assert!(parse_target(ip, &e).is_err(), "{ip}");
        }
    }

    #[test]
    fn valid_targets_are_normalized() {
        let e = env();
        assert_eq!(parse_target(" 203.0.113.5 ", &e).unwrap(), (NetRuleKind::Ip, "203.0.113.5".into()));
        assert_eq!(parse_target("::ffff:203.0.113.5", &e).unwrap(), (NetRuleKind::Ip, "203.0.113.5".into()));
        assert_eq!(parse_target("[2001:DB8::1]", &e).unwrap(), (NetRuleKind::Ip, "2001:db8::1".into()));
        assert_eq!(
            parse_target(r"C:\Users\Bob\Downloads\Tool.EXE", &e).unwrap(),
            (NetRuleKind::App, r"c:\users\bob\downloads\tool.exe".into())
        );
        // Windows\Temp is not Windows itself.
        assert!(parse_target(r"C:\Windows\Temp\drop.exe", &e).is_ok());
        for bad in ["", "tool.exe", r"C:\x\notes.txt", "not an ip", r#"C:\a"b.exe"#] {
            assert!(parse_target(bad, &e).is_err(), "{bad}");
        }
    }
}
