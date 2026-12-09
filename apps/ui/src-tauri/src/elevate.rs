//! Runs `aegide-service --set-state ...` through UAC when protection must be lowered.

use crate::UiError;
use aegide_ipc::Target;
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

pub fn set_state(target: &Target) -> Result<(), UiError> {
    let arg = match target {
        Target::Active => "active".to_string(),
        Target::Disabled => "disabled".to_string(),
        Target::Paused { minutes } => format!("pause:{minutes}"),
    };
    // shortcut: expects aegide-service.exe next to the UI exe (true in target/ and in the
    // future install dir); switch to a Tauri sidecar when we build the installer (phase 5).
    let exe = std::env::current_exe()
        .map_err(|e| UiError::new("error", e.to_string()))?
        .with_file_name("aegide-service.exe");
    if !exe.exists() {
        return Err(UiError::new("error", format!("{} introuvable", exe.display())));
    }

    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let params = wide(OsStr::new(&format!("--set-state {arg}")));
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
        if WaitForSingleObject(info.hProcess, 15_000) == WAIT_OBJECT_0 {
            GetExitCodeProcess(info.hProcess, &mut code);
        }
        CloseHandle(info.hProcess);
    }
    if code == 0 {
        Ok(())
    } else {
        Err(UiError::new("error", format!("Le changement d'état a échoué (code {code}).")))
    }
}
