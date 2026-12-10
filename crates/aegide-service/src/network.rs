//! Network sensor: every 2 seconds, lists outgoing TCP connections (`GetExtendedTcpTable`,
//! IPv4 and IPv6), names their process from the process tree and their remote host from the
//! local DNS cache (read only: no query ever leaves the machine), then rates each one:
//! - a known malicious IP or domain (threat feeds, test indicator) is a critical alert;
//! - a suspicious process (behavior score 40+, or launched from Temp or Downloads) opening
//!   its first outgoing connection raises its behavior score (never to critical alone).
//!
//! Also keeps the WFP filters in step with the protection state.

use crate::Core;
use crate::behavior::{self, Assessment, Env, ProcNode};
use crate::realtime::{self, Job, process};
use aegide_ipc::{BehaviorReason, NetConnection, NetVerdict, State};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_secs(2);
const DNS_REFRESH: Duration = Duration::from_secs(30);
/// Points of a connection to a known malicious destination: critical on its own.
const MALICIOUS_POINTS: u8 = 80;
/// Points of an unusual connection by a suspicious process (capped below critical).
const UNUSUAL_POINTS: u8 = 40;

/// Latest snapshot of outgoing connections, for the UI.
#[derive(Default)]
pub struct NetMonitor {
    conns: Mutex<Vec<NetConnection>>,
}

impl NetMonitor {
    pub fn list(&self) -> Vec<NetConnection> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set(&self, v: Vec<NetConnection>) {
        *self.conns.lock().unwrap_or_else(PoisonError::into_inner) = v;
    }
}

/// Launched from a folder downloads and droppers land in.
fn from_drop_folder(path: &str) -> bool {
    let p = path.to_lowercase();
    ["\\appdata\\local\\temp\\", "\\downloads\\", "\\windows\\temp\\"].iter().any(|d| p.contains(d))
}

/// Behavior score of a process once it talks to `dest`, or `None` if the connection is
/// unremarkable. `threat`: the destination is a known malicious indicator.
pub fn assess_connection(
    node: &ProcNode,
    parent: Option<&ProcNode>,
    env: &Env,
    threat: Option<&str>,
    dest: &str,
) -> Option<Assessment> {
    let base = behavior::assess(node, parent, env);
    let mut reasons = base.reasons;
    let score = if let Some(t) = threat {
        reasons.push(BehaviorReason {
            rule: "malicious_destination".into(),
            points: MALICIOUS_POINTS,
            evidence: format!("{dest} ({t})"),
        });
        base.score.saturating_add(MALICIOUS_POINTS).min(100)
    } else if base.score < behavior::CRITICAL && (base.score >= behavior::SUSPECT || from_drop_folder(&node.path)) {
        // An unusual connection alone never makes a process critical (no freeze on it).
        let points = UNUSUAL_POINTS.min(behavior::CRITICAL - 1 - base.score);
        reasons.push(BehaviorReason { rule: "unusual_connection".into(), points, evidence: dest.to_string() });
        base.score + points
    } else {
        return None;
    };
    Some(Assessment { score, reasons })
}

/// Starts the sensor thread (background priority).
pub fn start(core: Arc<Core>, jobs: Sender<Job>) {
    realtime::spawn("network", move || worker(&core, &jobs));
}

fn worker(core: &Core, jobs: &Sender<Job>) {
    let me = std::process::id();
    let mut names_by_ip: HashMap<IpAddr, String> = HashMap::new();
    let mut dns_at: Option<Instant> = None;
    let mut paths: HashMap<u32, Option<String>> = HashMap::new();
    // (pid, ip) pairs already rated, processes already checked for unusual traffic, and why
    // a process was flagged.
    let mut rated: HashSet<(u32, IpAddr)> = HashSet::new();
    let mut checked: HashSet<u32> = HashSet::new();
    let mut flagged: HashMap<u32, String> = HashMap::new();
    loop {
        core.wfp.sync(core);
        if core.ctrl.status().state != State::Active {
            core.net.set(Vec::new());
            (rated.clear(), checked.clear(), flagged.clear());
            std::thread::sleep(POLL);
            continue;
        }
        if dns_at.is_none_or(|t| t.elapsed() >= DNS_REFRESH) {
            names_by_ip = dns::cached_names();
            dns_at = Some(Instant::now());
        }
        let names: HashMap<u32, String> = process::list().into_iter().map(|(pid, _, name)| (pid, name)).collect();
        paths.retain(|pid, _| names.contains_key(pid));
        rated.retain(|(pid, _)| names.contains_key(pid));
        checked.retain(|pid| names.contains_key(pid));
        flagged.retain(|pid, _| names.contains_key(pid));
        let intel = core.engine.net_indicators();
        let mut out = Vec::new();
        for c in tcp::outgoing() {
            let process = names.get(&c.pid).cloned().unwrap_or_else(|| "?".into());
            let path = paths.entry(c.pid).or_insert_with(|| image_path(core, c.pid)).clone();
            let domain = names_by_ip.get(&c.ip).cloned();
            let threat = intel.lookup(c.ip, domain.as_deref()).map(str::to_string);
            let dest = match &domain {
                Some(d) => format!("{d} ({}:{})", c.ip, c.port),
                None => format!("{}:{}", c.ip, c.port),
            };
            let fresh = c.pid > 4 && c.pid != me && rated.insert((c.pid, c.ip));
            if fresh && (threat.is_some() || checked.insert(c.pid)) {
                let node = ProcNode { pid: c.pid, name: process.clone(), path: path.clone().unwrap_or_default(), ..Default::default() };
                if let Some(why) = correlate(core, jobs, node, threat.as_deref(), &dest) {
                    flagged.insert(c.pid, why);
                }
            }
            let (verdict, reason) = match (&threat, flagged.get(&c.pid)) {
                (Some(t), _) => (NetVerdict::Malicious, Some(t.clone())),
                (None, Some(why)) => (NetVerdict::Suspect, Some(why.clone())),
                (None, None) => (NetVerdict::Safe, None),
            };
            out.push(NetConnection {
                pid: c.pid,
                process,
                path,
                remote_ip: c.ip.to_string(),
                remote_port: c.port,
                domain,
                connecting: c.connecting,
                verdict,
                reason,
            });
        }
        core.net.set(merge_duplicates(out));
        std::thread::sleep(POLL);
    }
}

/// Riskiest first, then by process. Sockets of one process to the same endpoint (several
/// local ports) are shown once, established before connecting: the UI keys rows by
/// process and endpoint.
fn merge_duplicates(mut v: Vec<NetConnection>) -> Vec<NetConnection> {
    v.sort_by(|a, b| {
        (b.verdict as u8, &a.process, a.pid, &a.remote_ip, a.remote_port, a.connecting)
            .cmp(&(a.verdict as u8, &b.process, b.pid, &b.remote_ip, b.remote_port, b.connecting))
    });
    v.dedup_by(|b, a| (a.pid, &a.remote_ip, a.remote_port) == (b.pid, &b.remote_ip, b.remote_port));
    v
}

/// Executable of a process: from the process tree, else asked to Windows.
fn image_path(core: &Core, pid: u32) -> Option<String> {
    let known = core.tree.lock().unwrap_or_else(PoisonError::into_inner).get(pid).map(|n| n.path.clone());
    known
        .filter(|p| !p.is_empty())
        .or_else(|| process::Process::open(pid)?.image_path().map(|p| p.to_string_lossy().into_owned()))
}

/// Scores the connection with the process's known behavior; logs and reacts (alert, deep
/// scan, freeze when critical). Returns why the process is flagged, if it is.
fn correlate(core: &Core, jobs: &Sender<Job>, fallback: ProcNode, threat: Option<&str>, dest: &str) -> Option<String> {
    let tree = core.tree.lock().unwrap_or_else(PoisonError::into_inner);
    let node = tree.get(fallback.pid).cloned().unwrap_or(fallback);
    let a = assess_connection(&node, tree.parent(&node), &core.env, threat, dest)?;
    let last = a.reasons.last().expect("assess_connection adds a reason");
    let why = format!("{} +{}", last.rule, last.points);
    let shown = (!node.path.is_empty()).then_some(node.path.as_str());
    let msg = match threat {
        Some(t) => format!("Connexion vers une destination malveillante ({t}) : {} (PID {}) → {dest}", node.name, node.pid),
        None => format!("Connexion inhabituelle d'un processus suspect : {} (PID {}) → {dest}", node.name, node.pid),
    };
    core.engine.log(if threat.is_some() { "net_malicious" } else { "net_suspect" }, &msg, shown);
    realtime::react(core, &tree, &node, a, jobs, &core.env);
    Some(why)
}

mod tcp {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_SENT, MIB_TCP6ROW_OWNER_PID,
        MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    pub struct Conn {
        pub pid: u32,
        pub ip: IpAddr,
        pub port: u16,
        pub connecting: bool,
    }

    struct Row {
        state: u32,
        local_port: u16,
        remote: IpAddr,
        remote_port: u16,
        pid: u32,
    }

    /// Ports are stored in network byte order in the low 16 bits.
    fn port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    /// The whole table of one address family, as 4-byte aligned words.
    fn table(af: u32) -> Vec<u32> {
        let mut size = 0u32;
        for _ in 0..4 {
            let mut buf = vec![0u32; (size as usize).div_ceil(4)];
            let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0) };
            match rc {
                0 => return buf,
                ERROR_INSUFFICIENT_BUFFER => continue, // grew between the two calls
                _ => return Vec::new(),
            }
        }
        Vec::new()
    }

    /// Rows of a table: `dwNumEntries` then the rows.
    fn rows<T: Copy>(buf: &[u32]) -> Vec<T> {
        let Some(&n) = buf.first() else { return Vec::new() };
        let bytes = buf.len() * 4;
        let n = (n as usize).min((bytes - 4) / size_of::<T>());
        // SAFETY: bounds checked above; the buffer is 4-byte aligned like the rows.
        (0..n).map(|i| unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u8>().add(4 + i * size_of::<T>()).cast()) }).collect()
    }

    fn all() -> Vec<Row> {
        let v4 = rows::<MIB_TCPROW_OWNER_PID>(&table(AF_INET)).into_iter().map(|r| Row {
            state: r.dwState,
            local_port: port(r.dwLocalPort),
            remote: IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes())),
            remote_port: port(r.dwRemotePort),
            pid: r.dwOwningPid,
        });
        let v6 = rows::<MIB_TCP6ROW_OWNER_PID>(&table(AF_INET6)).into_iter().map(|r| {
            let ip = Ipv6Addr::from(r.ucRemoteAddr);
            Row {
                state: r.dwState,
                local_port: port(r.dwLocalPort),
                remote: ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
                remote_port: port(r.dwRemotePort),
                pid: r.dwOwningPid,
            }
        });
        v4.chain(v6).collect()
    }

    /// Established or connecting TCP connections we opened (the local port is not a
    /// listening port: those are inbound), loopback excluded.
    pub fn outgoing() -> Vec<Conn> {
        let rows = all();
        let listening: HashSet<u16> = rows.iter().filter(|r| r.state == MIB_TCP_STATE_LISTEN as u32).map(|r| r.local_port).collect();
        rows.into_iter()
            .filter(|r| r.state == MIB_TCP_STATE_ESTAB as u32 || r.state == MIB_TCP_STATE_SYN_SENT as u32)
            .filter(|r| !listening.contains(&r.local_port) && !r.remote.is_loopback() && !r.remote.is_unspecified())
            .map(|r| Conn { pid: r.pid, ip: r.remote, port: r.remote_port, connecting: r.state == MIB_TCP_STATE_SYN_SENT as u32 })
            .collect()
    }
}

mod dns {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::OnceLock;
    use windows_sys::Win32::NetworkManagement::Dns::{
        DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDW, DNS_TYPE_A, DNS_TYPE_AAAA, DnsFree, DnsFreeRecordList, DnsQuery_W,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    /// Cache entries share the head of DNS_RECORD (so DnsFreeRecordList frees the list).
    #[repr(C)]
    struct CacheEntry {
        next: *mut CacheEntry,
        name: *const u16,
        kind: u16,
        data_len: u16,
        flags: u32,
    }

    type GetCacheTable = unsafe extern "system" fn(*mut *mut CacheEntry) -> i32;
    /// Names read from the cache per refresh, at most.
    const MAX_NAMES: usize = 4096;

    /// `DnsGetCacheDataTable` is undocumented (used by `ipconfig /displaydns`): looked up at
    /// run time, so a Windows build without it only loses domain names.
    fn get_cache_table() -> Option<GetCacheTable> {
        static F: OnceLock<Option<GetCacheTable>> = OnceLock::new();
        *F.get_or_init(|| unsafe {
            let lib = LoadLibraryW(crate::wide("dnsapi.dll").as_ptr());
            if lib.is_null() {
                return None;
            }
            let f = GetProcAddress(lib, c"DnsGetCacheDataTable".as_ptr().cast())?;
            Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, GetCacheTable>(f))
        })
    }

    fn read_wide(p: *const u16) -> String {
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
    }

    /// Remote IP -> host name, from the local DNS cache only (`DNS_QUERY_NO_WIRE_QUERY`).
    pub fn cached_names() -> HashMap<IpAddr, String> {
        let mut map = HashMap::new();
        let Some(get_table) = get_cache_table() else { return map };
        let mut names = Vec::new();
        unsafe {
            let mut head: *mut CacheEntry = std::ptr::null_mut();
            if get_table(&mut head) == 0 || head.is_null() {
                return map;
            }
            let mut e = head;
            while !e.is_null() && names.len() < MAX_NAMES {
                let entry = &*e;
                if (entry.kind == DNS_TYPE_A || entry.kind == DNS_TYPE_AAAA) && !entry.name.is_null() {
                    names.push((read_wide(entry.name), entry.kind));
                }
                e = entry.next;
            }
            DnsFree(head.cast(), DnsFreeRecordList);
        }
        for (name, kind) in names {
            let mut rec = std::ptr::null_mut();
            let rc = unsafe {
                DnsQuery_W(crate::wide(&name).as_ptr(), kind, DNS_QUERY_NO_WIRE_QUERY, std::ptr::null_mut(), &mut rec, std::ptr::null_mut())
            };
            if rc != 0 || rec.is_null() {
                continue;
            }
            let mut r = rec.cast::<DNS_RECORDW>();
            while !r.is_null() {
                let record = unsafe { &*r };
                let ip = match record.wType {
                    DNS_TYPE_A => Some(IpAddr::V4(Ipv4Addr::from(unsafe { record.Data.A.IpAddress }.to_ne_bytes()))),
                    DNS_TYPE_AAAA => Some(IpAddr::V6(Ipv6Addr::from(unsafe { record.Data.AAAA.Ip6Address.IP6Byte }))),
                    _ => None,
                };
                if let Some(ip) = ip {
                    map.entry(ip).or_insert_with(|| name.to_ascii_lowercase());
                }
                r = record.pNext;
            }
            unsafe { DnsFree(rec.cast(), DnsFreeRecordList) };
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        Env::new(r"C:\Windows", &[r"C:\Program Files".into()], &[])
    }

    fn node(path: &str, cmdline: &str) -> ProcNode {
        let name = path.rsplit('\\').next().unwrap().to_string();
        ProcNode { pid: 500, ppid: 1, name, path: path.into(), cmdline: cmdline.into(), started: 1 }
    }

    #[test]
    fn known_malicious_destination_is_critical() {
        let browser = node(r"C:\Program Files\Mozilla Firefox\firefox.exe", "firefox.exe");
        let a = assess_connection(&browser, None, &env(), Some("Aegide.NetTest"), "192.0.2.1:443").unwrap();
        assert!(a.score >= behavior::CRITICAL);
        assert_eq!(a.reasons.last().unwrap().rule, "malicious_destination");
    }

    #[test]
    fn ordinary_programs_talking_to_ordinary_hosts_are_ignored() {
        let e = env();
        let browser = node(r"C:\Program Files\Mozilla Firefox\firefox.exe", "firefox.exe");
        assert!(assess_connection(&browser, None, &e, None, "example.com (93.184.215.14:443)").is_none());
        let svchost = node(r"C:\Windows\System32\svchost.exe", "svchost.exe -k netsvcs");
        assert!(assess_connection(&svchost, None, &e, None, "203.0.113.9:443").is_none());
    }

    #[test]
    fn suspect_process_to_network_correlation() {
        let e = env();
        // Launched from Downloads: unremarkable on its own, suspect once it connects out.
        let dl = node(r"C:\Users\bob\Downloads\invoice.exe", "invoice.exe");
        let a = assess_connection(&dl, None, &e, None, "203.0.113.9:8080").unwrap();
        assert_eq!(a.score, 40);
        assert_eq!(a.reasons.last().unwrap().rule, "unusual_connection");
        // Launched from Temp (+35): raised, but never critical without a malicious destination.
        let tmp = node(r"C:\Users\bob\AppData\Local\Temp\x\drop.exe", "drop.exe");
        let a = assess_connection(&tmp, None, &e, None, "203.0.113.9:8080").unwrap();
        assert!(a.score >= behavior::SUSPECT && a.score < behavior::CRITICAL, "{}", a.score);
        // Encoded PowerShell copy (already suspect) to a known C2: critical.
        let ps = node(r"C:\Users\bob\AppData\Local\Temp\powershell.exe", "powershell -EncodedCommand AAAA");
        let a = assess_connection(&ps, None, &e, Some("ThreatFox"), "evil-c2.example (203.0.113.66:443)").unwrap();
        assert_eq!(a.score, 100);
    }

    #[test]
    fn same_endpoint_sockets_are_listed_once() {
        let c = |pid, ip: &str, connecting, verdict| NetConnection {
            pid,
            process: "claude.exe".into(),
            path: None,
            remote_ip: ip.into(),
            remote_port: 443,
            domain: None,
            connecting,
            verdict,
            reason: None,
        };
        let v = merge_duplicates(vec![
            c(1, "2607:6bc0::10", true, NetVerdict::Safe),
            c(1, "2607:6bc0::10", false, NetVerdict::Safe),
            c(1, "2607:6bc0::10", false, NetVerdict::Safe),
            c(2, "2607:6bc0::10", false, NetVerdict::Safe),
            c(1, "1.1.1.1", false, NetVerdict::Malicious),
        ]);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].verdict, NetVerdict::Malicious);
        assert!(!v[1].connecting && v[1].pid == 1);
    }
}
