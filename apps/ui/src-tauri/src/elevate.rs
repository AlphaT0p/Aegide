//! Replays an admin-only call as `aegide-service --<command> ...` through UAC.

use crate::UiError;
use aegide_ipc::{Call, GameModeSetting, Target};
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// CLI arguments for the admin-only calls. Ids are checked to be hex: they end up on a command line.
fn cli_args(call: &Call) -> Result<String, UiError> {
    let hex_id = |id: &str| {
        (!id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| id.to_string())
            .ok_or_else(|| UiError::new("error", "identifiant invalide"))
    };
    Ok(match call {
        Call::SetState(Target::Active) => "--set-state active".into(),
        Call::SetState(Target::Disabled) => "--set-state disabled".into(),
        Call::SetState(Target::Paused { minutes }) => format!("--set-state pause:{minutes}"),
        Call::RestoreQuarantine { id } => format!("--restore {}", hex_id(id)?),
        Call::DeleteQuarantine { id } => format!("--delete {}", hex_id(id)?),
        Call::RemoveAllowlist { sha256 } => format!("--unallow {}", hex_id(sha256)?),
        Call::ResumeProcess { pid } => format!("--resume {pid}"),
        Call::KillQuarantine { pid } => format!("--kill-quarantine {pid}"),
        // Quoted: paths have spaces. Windows paths cannot contain '"'; refuse it anyway.
        Call::NetBlock { target } if !target.contains('"') && !target.ends_with('\\') => {
            format!("--net-block \"{target}\"")
        }
        Call::NetUnblock { id } => format!("--net-unblock {id}"),
        Call::SetGameMode { mode } => format!("--game-mode {}", match mode {
            GameModeSetting::Auto => "auto",
            GameModeSetting::On => "on",
            GameModeSetting::Off => "off",
        }),
        _ => return Err(UiError::new("error", "action sans élévation possible")),
    })
}

/// Replays `call` as an elevated CLI command (UAC prompt) and waits for it.
pub fn run(call: &Call) -> Result<(), UiError> {
    run_args(&cli_args(call)?)
}

/// Runs `aegide-service <args>` elevated (UAC prompt) and waits for it (30 s at most).
/// `args` must be a constant or come from `cli_args` (validated).
pub fn run_args(args: &str) -> Result<(), UiError> {
    // The installer puts aegide-service.exe (sidecar) next to the UI exe, as does cargo in target\.
    let exe = std::env::current_exe()
        .map_err(|e| UiError::new("error", e.to_string()))?
        .with_file_name("aegide-service.exe");
    if !exe.exists() {
        return Err(UiError::new("error", format!("{} introuvable", exe.display())));
    }

    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let params = wide(OsStr::new(args));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;

    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let err = io::Error::last_os_error();
        return Err(if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            UiError::new("elevation_cancelled", "Autorisation administrateur refusée : rien n'a changé.")
        } else {
            UiError::new("error", format!("Élévation impossible : {err}"))
        });
    }

    let mut code: u32 = 1;
    unsafe {
        // A restart waits up to 10 s for the stop, then 10 s for the start.
        if WaitForSingleObject(info.hProcess, 30_000) == WAIT_OBJECT_0 {
            GetExitCodeProcess(info.hProcess, &mut code);
        }
        CloseHandle(info.hProcess);
    }
    if code == 0 {
        Ok(())
    } else {
        Err(UiError::new("error", format!("L'action administrateur a échoué (code {code}).")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_calls_map_to_cli() {
        assert_eq!(cli_args(&Call::SetState(Target::Paused { minutes: 15 })).unwrap(), "--set-state pause:15");
        assert_eq!(cli_args(&Call::RestoreQuarantine { id: "ab12".into() }).unwrap(), "--restore ab12");
        assert_eq!(cli_args(&Call::DeleteQuarantine { id: "ff".into() }).unwrap(), "--delete ff");
        assert!(cli_args(&Call::DeleteQuarantine { id: "ab & calc".into() }).is_err());
        assert!(cli_args(&Call::GetStatus).is_err());
        assert_eq!(cli_args(&Call::RemoveAllowlist { sha256: "ab".into() }).unwrap(), "--unallow ab");
        assert_eq!(cli_args(&Call::ResumeProcess { pid: 42 }).unwrap(), "--resume 42");
        assert_eq!(cli_args(&Call::KillQuarantine { pid: 7 }).unwrap(), "--kill-quarantine 7");
        assert_eq!(
            cli_args(&Call::NetBlock { target: r"C:\Program Files\x\a.exe".into() }).unwrap(),
            r#"--net-block "C:\Program Files\x\a.exe""#
        );
        assert!(cli_args(&Call::NetBlock { target: r#"a" --set-state disabled"#.into() }).is_err());
        assert_eq!(cli_args(&Call::NetUnblock { id: 3 }).unwrap(), "--net-unblock 3");
        assert_eq!(cli_args(&Call::SetGameMode { mode: GameModeSetting::On }).unwrap(), "--game-mode on");
    }
}
