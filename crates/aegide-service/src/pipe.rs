//! Named pipe server: ACL, one thread per client, per-request authorization.

use crate::{Core, apply_game_mode, feed, full_status, wide};
use aegide_engine::EngineError;
use aegide_ipc::{
    CLIENT_ACCESS, Call, ErrorCode, MAX_REQUEST, NetRule, NetRuleKind, Outcome, Request, Response, RpcError,
    LogEntry, NotificationEvent, Notifications, ScanKind, ScanStatus, State, Target,
};
use serde::Serialize;
use serde_json::Value;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, RevertToSelf, SECURITY_ATTRIBUTES,
    SECURITY_MAX_SID_SIZE, TOKEN_QUERY, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PIPE_NOWAIT, SetNamedPipeHandleState,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

/// Maximum number of pipe instances, including the listener.
const MAX_PIPE_INSTANCES: u32 = 32;
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// SYSTEM, Administrators and the pipe's owner: full control.
/// Interactive users: connect + read + write data only (no new pipe instances).
fn sddl() -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;{CLIENT_ACCESS:#x};;;IU)")
}

/// Creates the pipe and serves it on a background thread.
/// Fails right away if another process already owns the pipe name.
pub fn serve(core: Arc<Core>) -> io::Result<()> {
    let mut sd: *mut c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(&sddl()).as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // The descriptor lives as long as the process: never freed on purpose.
    let sd = sd as usize;
    let first = create_instance(sd, true)? as usize;

    std::thread::Builder::new().name("pipe-server".into()).spawn(move || {
        let mut next = Some(first as HANDLE);
        loop {
            let h = match next.take() {
                Some(h) => h,
                None => match create_instance(sd, false) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("[aegide] création d'instance du pipe impossible : {e}");
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                },
            };
            let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if !connected {
                unsafe { CloseHandle(h) };
                continue;
            }
            let core = core.clone();
            // Own the handle before spawning so a failed spawn closes it too.
            let pipe = unsafe { File::from_raw_handle(h) };
            if let Err(e) = std::thread::Builder::new().name("pipe-client".into()).spawn(move || {
                handle_client(pipe, &core)
            }) {
                eprintln!("[aegide] pipe client thread failed: {e}");
            }
        }
    })?;
    Ok(())
}

fn create_instance(sd: usize, first: bool) -> io::Result<HANDLE> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd as *mut c_void,
        bInheritHandle: 0,
    };
    // FIRST_PIPE_INSTANCE: if malware already created \\.\pipe\aegide, we fail instead of sharing it.
    let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let h = unsafe {
        CreateNamedPipeW(
            wide(&aegide_ipc::pipe_name()).as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_PIPE_INSTANCES,
            4096,
            4096,
            0,
            &sa,
        )
    };
    if h == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(h) }
}

/// Accept only complete newline-delimited frames within the request limit.
fn complete_request(line: &str) -> bool {
    line.ends_with('\n') && line.len() as u64 <= MAX_REQUEST
}

/// Bound both transport phases, including peers that never send or consume data.
fn handle_client(pipe: File, core: &Arc<Core>) {
    // Keep the listener blocking, but switch each connected instance to nonblocking I/O.
    let mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
    if unsafe { SetNamedPipeHandleState(pipe.as_raw_handle(), &mode, std::ptr::null(), std::ptr::null()) } == 0 {
        return;
    }
    let mut stream = &pipe;
    let mut frame = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + FRAME_TIMEOUT;
    while Instant::now() < deadline {
        let remaining = MAX_REQUEST as usize - frame.len();
        if remaining == 0 {
            break;
        }
        let count = remaining.min(buf.len());
        match stream.read(&mut buf[..count]) {
            Ok(0) => return,
            Ok(n) => {
                let chunk = &buf[..n];
                if let Some(end) = chunk.iter().position(|&b| b == b'\n') {
                    frame.extend_from_slice(&chunk[..=end]);
                    break;
                }
                frame.extend_from_slice(chunk);
            }
            Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => {
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(_) => return,
        }
    }
    if Instant::now() >= deadline {
        return;
    }
    let resp = match std::str::from_utf8(&frame) {
        Ok(line) if complete_request(line) => dispatch(line, &pipe, core),
        _ => error_response(0, ErrorCode::BadRequest, "requête incomplète ou trop longue".into()),
    };
    let mut out = serde_json::to_string(&resp).expect("response serializes");
    out.push('\n');
    let mut pending = out.as_bytes();
    let deadline = Instant::now() + FRAME_TIMEOUT;
    while !pending.is_empty() && Instant::now() < deadline {
        match stream.write(pending) {
            Ok(0) => std::thread::sleep(POLL_INTERVAL),
            Ok(n) => pending = &pending[n..],
            Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => {
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(_) => return,
        }
    }
}

fn dispatch(line: &str, pipe: &File, core: &Arc<Core>) -> Response {
    let req = match parse_request(line) {
        Ok(r) => r,
        Err(response) => return response,
    };
    if matches!(req.call, Call::ReportFullscreen { .. }) && !client_is_ui(pipe.as_raw_handle()) {
        return error_response(req.id, ErrorCode::BadRequest, "appelant non autorisé".into());
    }
    let requires_admin = req.call.requires_admin();
    let returns_scan = matches!(req.call, Call::StartScan(_) | Call::CancelScan | Call::GetScanStatus);
    let admin = (requires_admin || returns_scan) && client_is_admin(pipe.as_raw_handle());
    if requires_admin && !admin {
        let msg = "Cette action nécessite les droits administrateur.";
        return error_response(req.id, ErrorCode::AdminRequired, msg.into());
    }
    let outcome = match handle(req.call, core, admin) {
        Ok(v) => Outcome::Result(v),
        Err(e) => Outcome::Error(e),
    };
    Response { id: req.id, outcome }
}

fn parse_request(line: &str) -> Result<Request, Response> {
    // Deserialization diagnostics can include untrusted field values.
    serde_json::from_str(line).map_err(|_| error_response(0, ErrorCode::BadRequest, "Requête invalide.".into()))
}

fn visible_scan_status(mut status: ScanStatus, admin: bool) -> ScanStatus {
    if !admin {
        if matches!(status.kind, Some(ScanKind::Custom { .. })) {
            status.kind = None;
        }
        status.current_file = None;
        status.threats.clear();
        status.error = None;
    }
    status
}

fn notifications(entries: Vec<LogEntry>, after_id: Option<i64>) -> Notifications {
    let cursor = entries.last().map_or(after_id.unwrap_or(0), |entry| entry.id);
    let events = if after_id.is_some() {
        entries.into_iter().filter_map(|entry| {
            matches!(entry.kind.as_str(), "quarantined" | "quarantine_failed" | "behavior_critical" | "process_frozen_pending")
                .then_some(NotificationEvent { id: entry.id, kind: entry.kind })
        }).collect()
    } else {
        Vec::new()
    };
    Notifications { cursor, events }
}

fn handle(call: Call, core: &Arc<Core>, admin: bool) -> Result<Value, RpcError> {
    let Core { ctrl, engine, game, .. } = &**core;
    match call {
        Call::GetStatus => json(full_status(core)),
        Call::SetState(target) => {
            ctrl.set(target.clone())?;
            if target == Target::Disabled {
                engine.cancel_scan();
            }
            let label = match &target {
                Target::Active => "activée".to_string(),
                Target::Paused { minutes } => format!("en pause ({minutes} min)"),
                Target::Disabled => "désactivée".to_string(),
            };
            engine.log("state_changed", &format!("Protection {label}"), None);
            // Network blocks follow the protection state right away (all removed unless Active).
            core.wfp.sync(core);
            json(full_status(core))
        }
        Call::SetGameMode { mode } => {
            game.set_setting(mode);
            apply_game_mode(core);
            json(full_status(core))
        }
        Call::ReportFullscreen { active } => {
            game.report_fullscreen(active);
            apply_game_mode(core);
            Ok(Value::Null)
        }
        Call::UpdateSignatures => feed::trigger(core).map(|()| Value::Null),
        Call::SetFeedKey { key } => {
            let key = key.trim();
            if !key.is_empty() && !feed::valid_key(key) {
                return Err(RpcError { code: ErrorCode::InvalidParams, message: "clé abuse.ch invalide".into() });
            }
            feed::set_key(core, (!key.is_empty()).then_some(key)).map_err(engine_error)?;
            engine.log("feed_key_changed", if key.is_empty() { "Clé abuse.ch retirée" } else { "Clé abuse.ch enregistrée" }, None);
            if !key.is_empty() {
                let _ = feed::trigger(core); // first download right away when possible
            }
            Ok(Value::Null)
        }
        Call::StartScan(kind) => {
            if ctrl.status().state == State::Disabled {
                return Err(RpcError {
                    code: ErrorCode::ProtectionDisabled,
                    message: "La protection est désactivée : réactivez-la pour lancer un scan.".into(),
                });
            }
            engine.start_scan(kind).map_err(engine_error)?;
            json(visible_scan_status(engine.scan_status(), admin))
        }
        Call::CancelScan => {
            engine.cancel_scan();
            json(visible_scan_status(engine.scan_status(), admin))
        }
        Call::GetScanStatus => json(visible_scan_status(engine.scan_status(), admin)),
        Call::ListQuarantine => json(engine.list_quarantine().map_err(engine_error)?),
        Call::RestoreQuarantine { id } => json(engine.restore(&id).map_err(engine_error)?),
        Call::DeleteQuarantine { id } => json(engine.delete_quarantined(&id).map_err(engine_error)?),
        Call::ListFrozen => json(core.frozen.list()),
        Call::ResumeProcess { pid } => json(crate::freeze::resume(core, pid).map_err(failed)?),
        Call::KillQuarantine { pid } => {
            json(crate::freeze::kill_and_quarantine(core, pid, "Comportement.Critique").map_err(failed)?)
        }
        Call::ListConnections => json(core.net.list()),
        Call::ListNetRules => json(net_rules(core).map_err(engine_error)?),
        Call::NetBlock { target } => net_block(core, &target),
        Call::NetUnblock { id } => {
            let rule = engine.remove_net_rule(id).map_err(engine_error)?;
            core.wfp.sync(core);
            engine.log("net_unblocked", &format!("Blocage réseau retiré : {}", rule.target), None);
            json(rule)
        }
        Call::ListBehaviorAlerts { limit } => json(engine.behavior_alerts(limit).map_err(engine_error)?),
        Call::ListAllowlist => json(engine.list_allowlist().map_err(engine_error)?),
        Call::RemoveAllowlist { sha256 } => json(engine.remove_allowlist(&sha256).map_err(engine_error)?),
        Call::GetLogs { limit, after_id } => json(engine.logs(limit, after_id).map_err(engine_error)?),
        Call::GetNotifications { after_id } => {
            let limit = if after_id.is_some() { 100 } else { 1 };
            let entries = engine.logs(limit, after_id).map_err(engine_error)?;
            json(notifications(entries, after_id))
        }
        Call::ExportLogs { format } => json(engine.export_logs(format).map_err(engine_error)?),
    }
}

fn net_rules(core: &Core) -> Result<Vec<NetRule>, EngineError> {
    let mut rules = core.engine.net_rules()?;
    for r in &mut rules {
        r.active = core.wfp.is_active(r.id);
    }
    Ok(rules)
}

/// Saves a block rule and applies it now (when protection is Active). A rule WFP refuses
/// is not kept: the user sees why.
fn net_block(core: &Arc<Core>, target: &str) -> Result<Value, RpcError> {
    let invalid = |message: String| RpcError { code: ErrorCode::InvalidParams, message };
    let (kind, target) = crate::wfp::parse_target(target, &core.env).map_err(|e| invalid(e.into()))?;
    if kind == NetRuleKind::App && !std::path::Path::new(&target).is_file() {
        return Err(invalid(format!("exécutable introuvable : {target}")));
    }
    let mut rule = core.engine.add_net_rule(kind, &target).map_err(engine_error)?;
    core.wfp.sync(core);
    rule.active = core.wfp.is_active(rule.id);
    if core.ctrl.status().state == State::Active && !rule.active {
        let why = core.wfp.error(rule.id).unwrap_or_else(|| "filtre WFP non appliqué".into());
        let _ = core.engine.remove_net_rule(rule.id);
        core.wfp.sync(core);
        return Err(failed(why));
    }
    core.engine.log("net_blocked", &format!("Trafic sortant bloqué : {}", rule.target), (kind == NetRuleKind::App).then_some(rule.target.as_str()));
    json(rule)
}

fn failed(message: String) -> RpcError {
    RpcError { code: ErrorCode::Failed, message }
}

fn json(v: impl Serialize) -> Result<Value, RpcError> {
    serde_json::to_value(v).map_err(|e| RpcError { code: ErrorCode::Failed, message: e.to_string() })
}

fn engine_error(e: EngineError) -> RpcError {
    let code = match e {
        EngineError::Busy => ErrorCode::ScanRunning,
        EngineError::NotFound(_) => ErrorCode::NotFound,
        EngineError::Invalid(_) => ErrorCode::InvalidParams,
        EngineError::Failed(_) => ErrorCode::Failed,
    };
    RpcError { code, message: e.to_string() }
}

fn error_response(id: u64, code: ErrorCode, message: String) -> Response {
    Response { id, outcome: Outcome::Error(RpcError { code, message }) }
}

/// True if the client is Aegide's own UI: `aegide-ui.exe` in the service's folder (the
/// install dir, admin-writable only, or the dev build's `target` dir).
fn client_is_ui(pipe: HANDLE) -> bool {
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
        return false;
    }
    let Some(path) = crate::realtime::process::Process::open(pid).and_then(|p| p.image_path()) else { return false };
    let Ok(me) = std::env::current_exe() else { return false };
    is_ui_path(&path, &me)
}

fn is_ui_path(path: &Path, service_exe: &Path) -> bool {
    let dir = |p: &Path| p.parent().map(|d| d.to_string_lossy().to_lowercase());
    path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("aegide-ui.exe")) && dir(path).is_some() && dir(path) == dir(service_exe)
}

/// True if the client of this pipe runs with an elevated administrator token.
/// A non-elevated (UAC-filtered) admin token has Administrators as deny-only: false.
fn client_is_admin(pipe: HANDLE) -> bool {
    unsafe {
        if ImpersonateNamedPipeClient(pipe) == 0 {
            return false;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0;
        if RevertToSelf() == 0 {
            // Never keep running with the client's identity.
            std::process::abort();
        }
        if !opened {
            return false;
        }
        let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = sid.len() as u32;
        let mut member = 0;
        let ok = CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        ) != 0
            && CheckTokenMembership(token, sid.as_mut_ptr().cast(), &mut member) != 0;
        CloseHandle(token);
        ok && member != 0
    }
}

#[cfg(test)]
mod tests {
    use super::{complete_request, is_ui_path, notifications, parse_request, visible_scan_status, MAX_REQUEST};
    use aegide_ipc::{LogEntry, ScanKind, ScanStatus, Threat};
    use std::path::Path;

    #[test]
    fn request_requires_complete_bounded_frame() {
        assert!(complete_request("{}\n"));
        assert!(!complete_request("{}"));
        assert!(!complete_request(""));
        let mut frame = "x".repeat(MAX_REQUEST as usize - 1);
        frame.push('\n');
        assert!(complete_request(&frame));
        frame.insert(0, 'x');
        assert!(!complete_request(&frame));
    }

    #[test]
    fn invalid_requests_do_not_echo_secret_values() {
        let result = parse_request(r#"{"id":1,"method":"PRIVATE_TEST_VALUE"}"#);
        let reply = serde_json::to_string(&result.unwrap_err()).unwrap();
        assert!(reply.contains("bad_request"));
        assert!(!reply.contains("PRIVATE_TEST_VALUE"));
    }

    #[test]
    fn notifications_only_expose_alert_categories_and_advance_the_cursor() {
        let entry = |id, kind: &str| LogEntry {
            id, kind: kind.into(), ts: 1, message: "private message".into(),
            path: Some("private path".into()),
        };
        let initial = notifications(vec![entry(8, "quarantined")], None);
        assert_eq!(initial.cursor, 8);
        assert!(initial.events.is_empty());
        let next = notifications(vec![entry(9, "quarantined"), entry(10, "scan_started")], Some(8));
        assert_eq!(next.cursor, 10);
        assert_eq!(next.events.len(), 1);
        assert_eq!(next.events[0].kind, "quarantined");
        assert!(!serde_json::to_string(&next).unwrap().contains("private"));
    }

    #[test]
    fn standard_clients_only_receive_scan_progress() {
        let status = ScanStatus {
            running: true,
            kind: Some(ScanKind::Custom { path: "private root".into() }),
            current_file: Some("private file".into()),
            progress: 0.5,
            threats: vec![Threat {
                path: "private threat".into(), name: "test".into(), sha256: "hash".into(),
                quarantine_id: None, error: None,
            }],
            error: Some("private error".into()),
            ..ScanStatus::default()
        };
        assert_eq!(visible_scan_status(status.clone(), true), status);
        let filtered = visible_scan_status(status, false);
        assert!(filtered.running);
        assert_eq!(filtered.progress, 0.5);
        assert!(filtered.kind.is_none() && filtered.current_file.is_none());
        assert!(filtered.threats.is_empty() && filtered.error.is_none());
    }

    #[test]
    fn only_the_ui_next_to_the_service_may_report_fullscreen() {
        let svc = Path::new(r"C:\Program Files\Aegide\aegide-service.exe");
        assert!(is_ui_path(Path::new(r"C:\Program Files\Aegide\Aegide-UI.exe"), svc));
        assert!(!is_ui_path(Path::new(r"C:\Users\x\Downloads\aegide-ui.exe"), svc));
        assert!(!is_ui_path(Path::new(r"C:\Program Files\Aegide\evil.exe"), svc));
    }
}
