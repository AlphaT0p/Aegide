//! Protection state machine: Active / Paused (auto-resume) / Disabled.

use crate::wide;
use aegide_ipc::{ErrorCode, PAUSE_MINUTES, RpcError, State, Status, Target};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};

pub const EMERGENCY_KEY: &str = r"SOFTWARE\Aegide";
pub const EMERGENCY_VALUE: &str = "EmergencyDisable";

/// True when HKLM\SOFTWARE\Aegide\EmergencyDisable is a non-zero DWORD.
pub fn emergency_off_from_registry() -> bool {
    let mut value: u32 = 0;
    let mut size = size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(EMERGENCY_KEY).as_ptr(),
            wide(EMERGENCY_VALUE).as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    rc == ERROR_SUCCESS && value != 0
}

struct Inner {
    state: State,
    pause_until: Option<Instant>,
}

pub struct Controller {
    inner: Mutex<Inner>,
    wake: Condvar,
    emergency_off: bool,
}

impl Controller {
    /// Builds the controller and starts its pause timer thread.
    pub fn new(emergency_off: bool) -> Arc<Self> {
        let ctrl = Arc::new(Self {
            inner: Mutex::new(Inner {
                state: if emergency_off { State::Disabled } else { State::Active },
                pause_until: None,
            }),
            wake: Condvar::new(),
            emergency_off,
        });
        let timer = ctrl.clone();
        std::thread::Builder::new()
            .name("pause-timer".into())
            .spawn(move || timer.run_timer())
            .expect("spawn pause timer");
        ctrl
    }

    pub fn status(&self) -> Status {
        let g = self.inner.lock().unwrap();
        Status {
            state: g.state,
            pause_remaining_secs: g.pause_until.map(|t| {
                let left = t.saturating_duration_since(Instant::now());
                left.as_millis().div_ceil(1000) as u64
            }),
            emergency_off: self.emergency_off,
            version: env!("CARGO_PKG_VERSION").into(),
        }
    }

    /// Applies a client's request. `client_is_admin` = the caller holds an elevated admin token.
    pub fn set(&self, target: Target, client_is_admin: bool) -> Result<Status, RpcError> {
        let fail = |code, message: &str| Err(RpcError { code, message: message.into() });
        if self.emergency_off {
            return fail(
                ErrorCode::EmergencyOff,
                "Coupure d'urgence active (HKLM\\SOFTWARE\\Aegide\\EmergencyDisable). \
                 Supprimez la valeur puis redémarrez le service.",
            );
        }
        if target.lowers_protection() && !client_is_admin {
            return fail(
                ErrorCode::AdminRequired,
                "Mettre en pause ou désactiver la protection nécessite les droits administrateur.",
            );
        }
        match target {
            Target::Active => self.apply(State::Active, None),
            Target::Disabled => self.apply(State::Disabled, None),
            Target::Paused { minutes } if PAUSE_MINUTES.contains(&minutes) => {
                self.apply(State::Paused, Some(Duration::from_secs(u64::from(minutes) * 60)))
            }
            Target::Paused { .. } => {
                return fail(ErrorCode::InvalidParams, "Durée de pause invalide (1 à 1440 minutes).");
            }
        }
        Ok(self.status())
    }

    fn apply(&self, state: State, pause_for: Option<Duration>) {
        let mut g = self.inner.lock().unwrap();
        g.state = state;
        g.pause_until = pause_for.map(|d| Instant::now() + d);
        self.wake.notify_all();
        eprintln!("[aegide] état -> {state:?}{}", pause_for.map(|d| format!(" ({} s)", d.as_secs())).unwrap_or_default());
    }

    /// Sleeps until the pause deadline (or a state change) and reactivates protection.
    fn run_timer(&self) {
        let mut g = self.inner.lock().unwrap();
        loop {
            g = match g.pause_until {
                None => self.wake.wait(g).unwrap(),
                Some(until) => {
                    let now = Instant::now();
                    if now >= until {
                        g.state = State::Active;
                        g.pause_until = None;
                        eprintln!("[aegide] fin de la pause : protection réactivée");
                        g
                    } else {
                        self.wake.wait_timeout(g, until - now).unwrap().0
                    }
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowering_needs_admin_raising_does_not() {
        let c = Controller::new(false);
        let e = c.set(Target::Disabled, false).unwrap_err();
        assert_eq!(e.code, ErrorCode::AdminRequired);
        assert_eq!(c.status().state, State::Active);

        assert_eq!(c.set(Target::Disabled, true).unwrap().state, State::Disabled);
        assert_eq!(c.set(Target::Active, false).unwrap().state, State::Active);
    }

    #[test]
    fn pause_reports_remaining_and_validates() {
        let c = Controller::new(false);
        let s = c.set(Target::Paused { minutes: 15 }, true).unwrap();
        assert_eq!(s.state, State::Paused);
        assert_eq!(s.pause_remaining_secs, Some(900));
        let e = c.set(Target::Paused { minutes: 0 }, true).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidParams);
    }

    #[test]
    fn pause_expires_back_to_active() {
        let c = Controller::new(false);
        c.apply(State::Paused, Some(Duration::from_millis(50)));
        std::thread::sleep(Duration::from_millis(400));
        let s = c.status();
        assert_eq!(s.state, State::Active);
        assert_eq!(s.pause_remaining_secs, None);
    }

    #[test]
    fn emergency_locks_disabled() {
        let c = Controller::new(true);
        assert_eq!(c.status().state, State::Disabled);
        assert!(c.status().emergency_off);
        assert_eq!(c.set(Target::Active, true).unwrap_err().code, ErrorCode::EmergencyOff);
    }
}
