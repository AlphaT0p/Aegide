//! Aegide protection service.
//!
//! aegide-service                  started by the Service Control Manager
//! aegide-service --console        run in the foreground (development)
//! aegide-service --install        install + start the Windows service (admin)
//! aegide-service --uninstall      stop + remove the Windows service (admin)
//! aegide-service --status         print the current state
//! aegide-service --set-state X    X = active | disabled | pause:<minutes>

mod controller;
mod pipe;

use aegide_ipc::{Call, PIPE_NAME, State, Status, Target};
use std::error::Error;
use std::ffi::OsString;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const SERVICE_NAME: &str = "Aegide";

type Res = Result<(), Box<dyn Error>>;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

const USAGE: &str = "\
Usage : aegide-service <commande>
  --console              lance le moteur au premier plan (Ctrl+C pour quitter)
  --install              installe et démarre le service Windows (administrateur)
  --uninstall            arrête et supprime le service Windows (administrateur)
  --status               affiche l'état de la protection
  --set-state <état>     active | disabled | pause:<minutes>
                         (pause et disabled : terminal administrateur requis)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => run_dispatcher(),
        ["--console"] => run_console(),
        ["--install"] => install(),
        ["--uninstall"] => uninstall(),
        ["--status"] => aegide_ipc::call(Call::GetStatus).map(|s| print_status(&s)).map_err(Into::into),
        ["--set-state", target] => parse_target(target)
            .and_then(|t| aegide_ipc::call(Call::SetState(t)).map_err(Into::into))
            .map(|s| print_status(&s)),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

fn parse_target(s: &str) -> Result<Target, Box<dyn Error>> {
    match s {
        "active" => Ok(Target::Active),
        "disabled" => Ok(Target::Disabled),
        _ => match s.strip_prefix("pause:").map(str::parse) {
            Some(Ok(minutes)) => Ok(Target::Paused { minutes }),
            _ => Err(format!("état inconnu « {s} » (active | disabled | pause:<minutes>)").into()),
        },
    }
}

fn print_status(s: &Status) {
    let state = match (s.state, s.pause_remaining_secs) {
        (State::Active, _) => "ACTIVE".to_string(),
        (State::Paused, Some(left)) => format!("EN PAUSE (reprise dans {} min {:02} s)", left / 60, left % 60),
        (State::Paused, None) => "EN PAUSE".to_string(),
        (State::Disabled, _) => "DÉSACTIVÉE".to_string(),
    };
    println!("Protection : {state}");
    if s.emergency_off {
        println!("Coupure d'urgence : OUI (registre HKLM\\{}\\{})", controller::EMERGENCY_KEY, controller::EMERGENCY_VALUE);
    }
    println!("Version : {}", s.version);
}

/// Starts the engine: state controller + pipe server (both on background threads).
fn start_core() -> std::io::Result<()> {
    let emergency = controller::emergency_off_from_registry();
    if emergency {
        eprintln!("[aegide] coupure d'urgence détectée dans le registre : protection désactivée");
    }
    pipe::serve(controller::Controller::new(emergency))
}

fn run_console() -> Res {
    start_core().map_err(|e| format!("impossible d'ouvrir {PIPE_NAME} ({e}). Le service tourne-t-il déjà ?"))?;
    eprintln!("[aegide] mode console, écoute sur {PIPE_NAME}. Ctrl+C pour quitter.");
    loop {
        std::thread::park();
    }
}

fn run_dispatcher() -> Res {
    // Fails with error 1063 when launched by hand instead of by the SCM.
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| format!("{e}\n\n{USAGE}").into())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        eprintln!("[aegide] erreur du service : {e}");
    }
}

fn run_service() -> windows_service::Result<()> {
    let (stop_tx, stop_rx) = mpsc::channel();
    let handle = service_control_handler::register(SERVICE_NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state, accept, code| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };

    if let Err(e) = start_core() {
        let code = e.raw_os_error().unwrap_or(1) as u32;
        return handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), code));
    }
    handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    ))?;
    let _ = stop_rx.recv();
    handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), 0))
}

fn install() -> Res {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "Aegide Protection".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
    service.set_description("Moteur de protection Aegide. Peut être arrêté à tout moment (sc stop Aegide).")?;
    service.start::<&str>(&[])?;
    println!("Service « {SERVICE_NAME} » installé et démarré.");
    Ok(())
}

fn uninstall() -> Res {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    // Marked for deletion now, removed by the SCM once stopped.
    service.delete()?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
    }
    for _ in 0..100 {
        if service.query_status()?.current_state == ServiceState::Stopped {
            println!("Service « {SERVICE_NAME} » arrêté et supprimé.");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("le service ne s'est pas arrêté dans les 10 s ; il sera supprimé à son arrêt".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_targets() {
        assert_eq!(parse_target("active").unwrap(), Target::Active);
        assert_eq!(parse_target("disabled").unwrap(), Target::Disabled);
        assert_eq!(parse_target("pause:15").unwrap(), Target::Paused { minutes: 15 });
        assert!(parse_target("pause:abc").is_err());
        assert!(parse_target("off").is_err());
    }
}
