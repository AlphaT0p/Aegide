//! Protocol between the Aegide service and its clients (UI, CLI).
//!
//! Transport: the named pipe `\\.\pipe\aegide`, one JSON object per line.
//! Request : `{"id":1,"method":"set_state","params":{"state":"paused","minutes":15}}`
//! Response: `{"id":1,"result":<any JSON>}` or `{"id":1,"error":{"code":"admin_required","message":"..."}}`

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::time::Duration;
use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_GENERIC_READ, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
};

/// Named pipe served by the Aegide service.
pub const PIPE_NAME: &str = r"\\.\pipe\aegide";

/// Development: `AEGIDE_PIPE=\\.\pipe\aegide-dev` runs a console engine and its clients
/// next to an installed service. Only names under the Aegide prefix are accepted.
pub fn pipe_name() -> String {
    std::env::var("AEGIDE_PIPE")
        .ok()
        .filter(|p| p.strip_prefix(PIPE_NAME).is_some_and(|rest| rest.starts_with('-') && rest.len() > 1))
        .unwrap_or_else(|| PIPE_NAME.to_string())
}

/// Rights a client asks for, and the only rights the pipe ACL grants to ordinary users.
/// Deliberately excludes FILE_APPEND_DATA (= FILE_CREATE_PIPE_INSTANCE on pipes), so a
/// user process cannot open a rogue server instance of our pipe.
pub const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

/// Longest request line the service accepts, in bytes.
pub const MAX_REQUEST: u64 = 64 * 1024;
/// Longest response line a client accepts (log exports can be large), in bytes.
pub const MAX_RESPONSE: u64 = 64 * 1024 * 1024;

/// Pause length bounds, in minutes.
pub const PAUSE_MINUTES: std::ops::RangeInclusive<u32> = 1..=1440;

/// Protection state of the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Active,
    Paused,
    Disabled,
}

/// The protection state a client asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Target {
    Active,
    Paused { minutes: u32 },
    Disabled,
}

impl Target {
    /// Lowering protection needs an elevated administrator; raising it does not.
    pub fn lowers_protection(&self) -> bool {
        !matches!(self, Target::Active)
    }
}

/// What a scan covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScanKind {
    Quick,
    Full,
    Custom { path: String },
}

impl ScanKind {
    /// French label, used in the event log.
    pub fn label(&self) -> &'static str {
        match self {
            ScanKind::Quick => "rapide",
            ScanKind::Full => "complet",
            ScanKind::Custom { .. } => "personnalisé",
        }
    }
}

/// Event log export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Csv,
    Json,
}

/// Game mode: automatic detection, or forced by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameModeSetting {
    #[default]
    Auto,
    On,
    Off,
}

/// Game mode as reported in `Status`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GameModeStatus {
    pub active: bool,
    pub setting: GameModeSetting,
    /// Why it is active, shown as is: fullscreen app, a game process name, or forced.
    pub reason: Option<String>,
}

/// Every request a client can send; `method` and `params` on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Call {
    GetStatus,
    SetState(Target),
    StartScan(ScanKind),
    CancelScan,
    GetScanStatus,
    ListQuarantine,
    RestoreQuarantine { id: String },
    DeleteQuarantine { id: String },
    /// Most recent first; with `after_id`, only newer events (notification polling).
    GetLogs {
        limit: u32,
        #[serde(default)]
        after_id: Option<i64>,
    },
    /// Session notifications expose event categories only, without private log details.
    GetNotifications { after_id: Option<i64> },
    ExportLogs { format: ExportFormat },
    SetGameMode { mode: GameModeSetting },
    /// Sent by the UI from the user's session (the service cannot see the desktop).
    ReportFullscreen { active: bool },
    UpdateSignatures,
    /// abuse.ch Auth-Key for the MalwareBazaar feed (empty string removes it).
    SetFeedKey { key: String },
    /// Hashes trusted after a restore: never reported again.
    ListAllowlist,
    RemoveAllowlist { sha256: String },
    /// Behavior alerts (risk score 40 and above), most recent first.
    ListBehaviorAlerts { limit: u32 },
    /// Processes suspended by Aegide, waiting for a decision.
    ListFrozen,
    /// Unfreezes a suspended process (admin).
    ResumeProcess { pid: u32 },
    /// Terminates a suspended process and quarantines its executable (admin).
    KillQuarantine { pid: u32 },
    /// Active outgoing TCP connections with their reputation.
    ListConnections,
    /// Network block rules (WFP), most recent first.
    ListNetRules,
    /// Blocks outgoing traffic of an executable (absolute path) or to a remote IP (admin).
    NetBlock { target: String },
    /// Removes a network block rule (admin).
    NetUnblock { id: i64 },
}

impl Call {
    /// Sensitive machine-wide records and operations require an elevated administrator.
    pub fn requires_admin(&self) -> bool {
        match self {
            Call::SetState(t) => t.lowers_protection(),
            Call::StartScan(ScanKind::Custom { .. })
            | Call::GetLogs { .. }
            | Call::ExportLogs { .. }
            | Call::ListQuarantine
            | Call::ListAllowlist
            | Call::ListBehaviorAlerts { .. }
            | Call::ListFrozen
            | Call::ListConnections
            | Call::ListNetRules
            | Call::RestoreQuarantine { .. }
            | Call::DeleteQuarantine { .. }
            | Call::SetFeedKey { .. }
            | Call::RemoveAllowlist { .. }
            | Call::ResumeProcess { .. }
            | Call::KillQuarantine { .. }
            | Call::NetBlock { .. }
            | Call::NetUnblock { .. }
            | Call::SetGameMode { .. } => true,
            _ => false,
        }
    }
}

/// One request line: an id echoed in the response, and the call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub call: Call,
}

/// A feed failure category safe to expose through IPC and logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedError {
    Auth,
    Dns,
    Timeout,
    Tls,
    Http,
    TooLarge,
    Network,
    Format,
    Storage,
    Worker,
}

/// Last result and current activity for one feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedSourceStatus {
    pub name: String,
    pub enabled: bool,
    pub updating: bool,
    pub updated_at: Option<i64>,
    pub error: Option<FeedError>,
}

/// Service status shown on the dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    /// Seconds left before automatic reactivation, when paused.
    pub pause_remaining_secs: Option<u64>,
    /// Emergency registry kill switch was set at service start.
    pub emergency_off: bool,
    pub version: String,
    /// Number of hashes in the loaded signature database.
    pub signatures: u64,
    /// Last successful feed download (Unix seconds).
    pub signatures_updated_at: Option<i64>,
    pub signatures_updating: bool,
    /// An abuse.ch Auth-Key is configured.
    pub feed_configured: bool,
    /// Last feed failure, cleared on success.
    pub feed_error: Option<String>,
    #[serde(default)]
    pub feed_sources: Vec<FeedSourceStatus>,
    /// Last successful network indicator download (Unix seconds); without a key, only the
    /// public Feodo Tracker feed.
    #[serde(default)]
    pub net_feed_updated_at: Option<i64>,
    pub game_mode: GameModeStatus,
    /// Compiled YARA-X rules (built-in and custom).
    #[serde(default)]
    pub yara_rules: u64,
    /// Anti-ransomware shield watching user folders (canaries and encryption bursts).
    #[serde(default)]
    pub ransomware_shield: bool,
    /// Canary files currently in place.
    #[serde(default)]
    pub canaries: u32,
    /// Network block rules saved by the user.
    #[serde(default)]
    pub net_rules: u32,
    /// Known malicious IPs and domains loaded (threat intelligence feeds).
    #[serde(default)]
    pub net_indicators: u64,
}

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanOutcome {
    Completed,
    Cancelled,
    Failed,
}

/// A detection made by a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Threat {
    pub path: String,
    pub name: String,
    pub sha256: String,
    /// Set when the file was moved to quarantine.
    pub quarantine_id: Option<String>,
    /// Set when quarantine failed (file locked, access denied...).
    pub error: Option<String>,
}

/// Progress of the running scan, or the result of the last one.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ScanStatus {
    pub running: bool,
    pub kind: Option<ScanKind>,
    pub outcome: Option<ScanOutcome>,
    /// 0.0 to 1.0.
    pub progress: f64,
    /// Files checked, cache hits included.
    pub files_scanned: u64,
    pub files_from_cache: u64,
    /// Unreadable (locked, denied) or too large.
    pub files_skipped: u64,
    pub current_file: Option<String>,
    /// Paused by game mode.
    pub suspended: bool,
    pub threats: Vec<Threat>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub error: Option<String>,
}

/// A file held, encrypted, in quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub threat: String,
    pub size: u64,
    pub quarantined_at: i64,
}

/// A trusted file hash. `path` and `threat` are those of the restored file, when known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistItem {
    pub sha256: String,
    pub path: Option<String>,
    pub threat: Option<String>,
    pub added_at: i64,
}

/// One behavior rule that fired, with what triggered it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorReason {
    /// Stable rule id (translated by the UI): `suspicious_parent`, `encoded_command`,
    /// `hidden_window`, `download_cradle`, `temp_execution`, `system_sabotage`, `persistence`.
    pub rule: String,
    pub points: u8,
    /// The exact evidence: process chain or command line fragment.
    pub evidence: String,
}

/// A process whose behavior scored 40 or more (70 and more is critical).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorAlert {
    /// Set by the service when stored.
    #[serde(default)]
    pub id: i64,
    pub ts: i64,
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    /// Truncated to 1024 characters.
    pub command_line: Option<String>,
    /// Executable names from the oldest known ancestor down to this process.
    pub chain: Vec<String>,
    /// 0 to 100.
    pub score: u8,
    pub critical: bool,
    pub reasons: Vec<BehaviorReason>,
}

/// A process suspended by Aegide (critical behavior), waiting for a user decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenProcess {
    pub pid: u32,
    /// Creation time (FILETIME): tells this process from a later one reusing its PID.
    pub started: u64,
    pub frozen_at: i64,
    pub alert: BehaviorAlert,
}

/// Reputation of a network connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetVerdict {
    #[default]
    Safe,
    /// The process behaves suspiciously (behavior score, launched from Temp or Downloads).
    Suspect,
    /// The destination is a known malicious IP or domain.
    Malicious,
}

/// An active outgoing TCP connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetConnection {
    pub pid: u32,
    pub process: String,
    pub path: Option<String>,
    pub remote_ip: String,
    pub remote_port: u16,
    /// From the local DNS cache, when known.
    pub domain: Option<String>,
    /// Still connecting (SYN sent), not yet established.
    pub connecting: bool,
    pub verdict: NetVerdict,
    /// Why it is not safe: indicator name or behavior evidence.
    pub reason: Option<String>,
}

/// What a network block rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetRuleKind {
    /// Every outgoing connection of one executable.
    App,
    /// Every outgoing connection to one remote IP.
    Ip,
}

/// A network block rule saved by the user, enforced by WFP while protection is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetRule {
    pub id: i64,
    pub kind: NetRuleKind,
    /// Lowercase executable path, or canonical IP address.
    pub target: String,
    pub added_at: i64,
    /// Its WFP filters are in place right now.
    #[serde(default)]
    pub active: bool,
}

/// One event of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: i64,
    /// Unix seconds, UTC.
    pub ts: i64,
    pub kind: String,
    pub message: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationEvent {
    pub id: i64,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notifications {
    pub cursor: i64,
    pub events: Vec<NotificationEvent>,
}

/// Machine-readable error, so clients can react (e.g. elevate on `AdminRequired`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    InvalidParams,
    AdminRequired,
    EmergencyOff,
    ProtectionDisabled,
    ScanRunning,
    NotFound,
    Failed,
}

/// Error returned by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
}

/// Either a result or an error, flattened into the response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Result(serde_json::Value),
    Error(RpcError),
}

/// One response line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// Failure seen by a client.
#[derive(Debug)]
pub enum ClientError {
    /// The pipe does not exist: the service is not running.
    ServiceUnavailable,
    Io(io::Error),
    Protocol(String),
    Rpc(RpcError),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::ServiceUnavailable => write!(f, "le service Aegide n'est pas démarré"),
            ClientError::Io(e) => write!(f, "erreur de communication : {e}"),
            ClientError::Protocol(m) => write!(f, "réponse invalide du service : {m}"),
            ClientError::Rpc(e) => write!(f, "{}", e.message),
        }
    }
}

impl std::error::Error for ClientError {}

fn open_pipe() -> Result<File, ClientError> {
    for _ in 0..20 {
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .access_mode(CLIENT_ACCESS)
            // Identification level only: a rogue server squatting the pipe name can
            // read who we are but can never act as us (no privilege escalation).
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pipe_name());
        match opened {
            Ok(f) => return Ok(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(ClientError::ServiceUnavailable),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(ClientError::Io(e)),
        }
    }
    Err(ClientError::Io(io::Error::new(io::ErrorKind::TimedOut, "pipe occupé")))
}

/// Sends one call to the service and decodes its result as `T`.
pub fn call<T: DeserializeOwned>(call: Call) -> Result<T, ClientError> {
    let mut pipe = open_pipe()?;
    let mut line = serde_json::to_string(&Request { id: 1, call }).expect("request serializes");
    line.push('\n');
    pipe.write_all(line.as_bytes()).map_err(ClientError::Io)?;

    let mut reply = String::new();
    BufReader::new(pipe.take(MAX_RESPONSE))
        .read_line(&mut reply)
        .map_err(ClientError::Io)?;
    let resp: Response =
        serde_json::from_str(&reply).map_err(|e| ClientError::Protocol(e.to_string()))?;
    match resp.outcome {
        Outcome::Result(v) => serde_json::from_value(v).map_err(|e| ClientError::Protocol(e.to_string())),
        Outcome::Error(e) => Err(ClientError::Rpc(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn roundtrip(call: Call, wire: serde_json::Value) {
        let r = Request { id: 7, call };
        let mut expected = wire;
        expected["id"] = json!(7);
        assert_eq!(serde_json::to_value(&r).unwrap(), expected);
        assert_eq!(serde_json::from_value::<Request>(expected).unwrap(), r);
    }

    #[test]
    fn request_wire_format() {
        roundtrip(
            Call::SetState(Target::Paused { minutes: 15 }),
            json!({"method":"set_state","params":{"state":"paused","minutes":15}}),
        );
        roundtrip(Call::GetStatus, json!({"method":"get_status"}));
        roundtrip(Call::GetNotifications { after_id: Some(5) },
            json!({"method":"get_notifications","params":{"after_id":5}}));
        roundtrip(Call::StartScan(ScanKind::Quick), json!({"method":"start_scan","params":{"kind":"quick"}}));
        roundtrip(
            Call::StartScan(ScanKind::Custom { path: r"C:\x".into() }),
            json!({"method":"start_scan","params":{"kind":"custom","path":"C:\\x"}}),
        );
        roundtrip(
            Call::RestoreQuarantine { id: "ab12".into() },
            json!({"method":"restore_quarantine","params":{"id":"ab12"}}),
        );
        roundtrip(
            Call::ExportLogs { format: ExportFormat::Csv },
            json!({"method":"export_logs","params":{"format":"csv"}}),
        );
        roundtrip(
            Call::SetGameMode { mode: GameModeSetting::Auto },
            json!({"method":"set_game_mode","params":{"mode":"auto"}}),
        );
        roundtrip(
            Call::NetBlock { target: "203.0.113.5".into() },
            json!({"method":"net_block","params":{"target":"203.0.113.5"}}),
        );
        roundtrip(Call::NetUnblock { id: 3 }, json!({"method":"net_unblock","params":{"id":3}}));
        roundtrip(Call::ListConnections, json!({"method":"list_connections"}));
        roundtrip(Call::ResumeProcess { pid: 42 }, json!({"method":"resume_process","params":{"pid":42}}));
        roundtrip(Call::ListBehaviorAlerts { limit: 50 }, json!({"method":"list_behavior_alerts","params":{"limit":50}}));
        // Phase 1 clients send no after_id.
        let old: Request = serde_json::from_value(json!({"id":1,"method":"get_logs","params":{"limit":5}})).unwrap();
        assert_eq!(old.call, Call::GetLogs { limit: 5, after_id: None });
    }

    #[test]
    fn response_wire_format() {
        let ok = Response { id: 1, outcome: Outcome::Result(json!({"state":"active"})) };
        let v = serde_json::to_value(&ok).unwrap();
        assert_eq!(v, json!({"id":1,"result":{"state":"active"}}));
        assert_eq!(serde_json::from_value::<Response>(v).unwrap(), ok);

        let err = Response {
            id: 2,
            outcome: Outcome::Error(RpcError { code: ErrorCode::AdminRequired, message: "x".into() }),
        };
        let v = serde_json::to_value(&err).unwrap();
        assert_eq!(v["error"]["code"], "admin_required");
        assert_eq!(serde_json::from_value::<Response>(v).unwrap(), err);
    }

    #[test]
    fn admin_only_for_lowering_and_quarantine_changes() {
        assert!(!Call::SetState(Target::Active).requires_admin());
        assert!(Call::SetState(Target::Paused { minutes: 15 }).requires_admin());
        assert!(Call::SetState(Target::Disabled).requires_admin());
        assert!(Call::RestoreQuarantine { id: "a".into() }.requires_admin());
        assert!(Call::DeleteQuarantine { id: "a".into() }.requires_admin());
        assert!(!Call::StartScan(ScanKind::Full).requires_admin());
        assert!(Call::StartScan(ScanKind::Custom { path: "x".into() }).requires_admin());
        assert!(Call::GetLogs { limit: 1, after_id: None }.requires_admin());
        assert!(!Call::GetNotifications { after_id: None }.requires_admin());
        assert!(Call::ListQuarantine.requires_admin());
        assert!(Call::ExportLogs { format: ExportFormat::Json }.requires_admin());
        assert!(Call::SetFeedKey { key: "k".into() }.requires_admin());
        assert!(Call::RemoveAllowlist { sha256: "ab".into() }.requires_admin());
        assert!(Call::ListAllowlist.requires_admin());
        assert!(Call::ListBehaviorAlerts { limit: 10 }.requires_admin());
        assert!(Call::ListFrozen.requires_admin());
        assert!(Call::ResumeProcess { pid: 1 }.requires_admin());
        assert!(Call::KillQuarantine { pid: 1 }.requires_admin());
        assert!(Call::NetBlock { target: "x".into() }.requires_admin());
        assert!(Call::NetUnblock { id: 1 }.requires_admin());
        assert!(Call::ListConnections.requires_admin());
        assert!(Call::ListNetRules.requires_admin());
        // Game Mode skips scans and notifications: a lowering of protection.
        assert!(Call::SetGameMode { mode: GameModeSetting::Off }.requires_admin());
        assert!(!Call::ReportFullscreen { active: true }.requires_admin());
    }
}
