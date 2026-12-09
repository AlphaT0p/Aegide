//! Protocol between the Aegide service and its clients (UI, CLI).
//!
//! Transport: the named pipe `\\.\pipe\aegide`, one JSON object per line.
//! Request : `{"id":1,"method":"set_state","params":{"state":"paused","minutes":15}}`
//! Response: `{"id":1,"result":{...Status}}` or `{"id":1,"error":{"code":"admin_required","message":"..."}}`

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

pub const PIPE_NAME: &str = r"\\.\pipe\aegide";

/// Rights a client asks for, and the only rights the pipe ACL grants to ordinary users.
/// Deliberately excludes FILE_APPEND_DATA (= FILE_CREATE_PIPE_INSTANCE on pipes), so a
/// user process cannot open a rogue server instance of our pipe.
pub const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

/// Longest request or response line accepted, in bytes.
pub const MAX_LINE: u64 = 64 * 1024;

/// Pause length bounds, in minutes.
pub const PAUSE_MINUTES: std::ops::RangeInclusive<u32> = 1..=1440;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Active,
    Paused,
    Disabled,
}

/// The state a client asks for.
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Call {
    GetStatus,
    SetState(Target),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub call: Call,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    /// Seconds left before automatic reactivation, when paused.
    pub pause_remaining_secs: Option<u64>,
    /// Emergency registry kill switch was set at service start.
    pub emergency_off: bool,
    pub version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    InvalidParams,
    AdminRequired,
    EmergencyOff,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Result(Status),
    Error(RpcError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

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
            .open(PIPE_NAME);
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

/// Sends one call to the service and returns the resulting status.
pub fn call(call: Call) -> Result<Status, ClientError> {
    let mut pipe = open_pipe()?;
    let mut line = serde_json::to_string(&Request { id: 1, call }).expect("request serializes");
    line.push('\n');
    pipe.write_all(line.as_bytes()).map_err(ClientError::Io)?;

    let mut reply = String::new();
    BufReader::new(pipe.take(MAX_LINE))
        .read_line(&mut reply)
        .map_err(ClientError::Io)?;
    let resp: Response =
        serde_json::from_str(&reply).map_err(|e| ClientError::Protocol(e.to_string()))?;
    match resp.outcome {
        Outcome::Result(s) => Ok(s),
        Outcome::Error(e) => Err(ClientError::Rpc(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_wire_format() {
        let r = Request { id: 7, call: Call::SetState(Target::Paused { minutes: 15 }) };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v, json!({"id":7,"method":"set_state","params":{"state":"paused","minutes":15}}));
        assert_eq!(serde_json::from_value::<Request>(v).unwrap(), r);

        let g: Request = serde_json::from_str(r#"{"id":1,"method":"get_status"}"#).unwrap();
        assert_eq!(g.call, Call::GetStatus);
    }

    #[test]
    fn response_wire_format() {
        let ok = Response {
            id: 1,
            outcome: Outcome::Result(Status {
                state: State::Active,
                pause_remaining_secs: None,
                emergency_off: false,
                version: "0.1.0".into(),
            }),
        };
        let v = serde_json::to_value(&ok).unwrap();
        assert_eq!(v["result"]["state"], "active");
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
    fn only_active_raises_protection() {
        assert!(!Target::Active.lowers_protection());
        assert!(Target::Paused { minutes: 15 }.lowers_protection());
        assert!(Target::Disabled.lowers_protection());
    }
}
