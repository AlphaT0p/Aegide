//! Protection state machine: Active / Paused (auto-resume) / Disabled.

use crate::wide;
use aegide_ipc::{ErrorCode, PAUSE_MINUTES, RpcError, State, Status, Target};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_QWORD, REG_QWORD, RegGetValueW, RegSetKeyValueW};

/// Registry kill switch: a non-zero DWORD here keeps protection disabled at start.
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

// Zero means active, MAX means disabled, otherwise an absolute pause deadline.
const STATE_VALUE: &str = "ProtectionState";

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn restore_state(value: u64, now: u64, emergency: bool) -> (State, Option<Duration>) {
    if emergency || value == u64::MAX {
        (State::Disabled, None)
    } else if value > now && value - now <= 86400 {
        (State::Paused, Some(Duration::from_secs(value - now)))
    } else {
        (State::Active, None)
    }
}

fn read_state() -> u64 {
    let mut value = 0u64;
    let mut size = size_of::<u64>() as u32;
    let rc = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, wide(EMERGENCY_KEY).as_ptr(),
            wide(STATE_VALUE).as_ptr(), RRF_RT_REG_QWORD, std::ptr::null_mut(),
            (&mut value as *mut u64).cast(), &mut size)
    };
    if rc == ERROR_SUCCESS { value } else { 0 }
}

fn save_state(value: u64) -> Result<(), RpcError> {
    let rc = unsafe {
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, wide(EMERGENCY_KEY).as_ptr(),
            wide(STATE_VALUE).as_ptr(), REG_QWORD,
            (&value as *const u64).cast(), size_of::<u64>() as u32)
    };
    if rc == ERROR_SUCCESS { Ok(()) } else {
        Err(RpcError { code: ErrorCode::Failed, message: format!("Protection state persistence failed: {rc}") })
    }
}

struct Inner {
    state: State,
    pause_until: Option<Instant>,
}

/// Protection state machine: Active, Paused (auto-resume timer) or Disabled.
pub struct Controller {
    inner: Mutex<Inner>,
    wake: Condvar,
    emergency_off: bool,
    persistent: bool,
}

impl Controller {
    /// Builds the controller and starts its pause timer thread.
    pub fn new(emergency_off: bool) -> Arc<Self> {
        Self::build(emergency_off, !cfg!(test))
    }

    fn build(emergency_off: bool, persistent: bool) -> Arc<Self> {
        let (state, remaining) = restore_state(if persistent { read_state() } else { 0 }, unix_now(), emergency_off);
        let ctrl = Arc::new(Self {
            inner: Mutex::new(Inner {
                state,
                pause_until: remaining.map(|d| Instant::now() + d),
            }),
            wake: Condvar::new(),
            emergency_off,
            persistent,
        });
        let timer = ctrl.clone();
        std::thread::Builder::new()
            .name("pause-timer".into())
            .spawn(move || timer.run_timer())
            .expect("spawn pause timer");
        ctrl
    }

    /// Current state; signature and game mode fields are filled in by `full_status`.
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
            // Filled in by crate::full_status, which owns the engine and the feed.
            signatures: 0,
            signatures_updated_at: None,
            signatures_updating: false,
            feed_configured: false,
            feed_error: None,
            feed_sources: Vec::new(),
            net_feed_updated_at: None,
            game_mode: Default::default(),
            yara_rules: 0,
            ransomware_shield: false,
            canaries: 0,
            net_rules: 0,
            net_indicators: 0,
        }
    }

    /// Applies a client's request. Admin rights are checked by the dispatcher (Call::requires_admin).
    pub fn set(&self, target: Target) -> Result<Status, RpcError> {
        let fail = |code, message: &str| Err(RpcError { code, message: message.into() });
        if self.emergency_off {
            return fail(
                ErrorCode::EmergencyOff,
                "Coupure d'urgence active (HKLM\\SOFTWARE\\Aegide\\EmergencyDisable). \
                 Supprimez la valeur puis redémarrez le service.",
            );
        }
        match target {
            Target::Active => self.apply(State::Active, None)?,
            Target::Disabled => self.apply(State::Disabled, None)?,
            Target::Paused { minutes } if PAUSE_MINUTES.contains(&minutes) => {
                self.apply(State::Paused, Some(Duration::from_secs(u64::from(minutes) * 60)))?
            }
            Target::Paused { .. } => {
                return fail(ErrorCode::InvalidParams, "Durée de pause invalide (1 à 1440 minutes).");
            }
        }
        Ok(self.status())
    }

    fn apply(&self, state: State, pause_for: Option<Duration>) -> Result<(), RpcError> {
        let mut g = self.inner.lock().unwrap();
        if self.persistent {
            let value = match state {
                State::Disabled => u64::MAX,
                State::Paused => unix_now().saturating_add(pause_for.unwrap_or_default().as_secs()),
                State::Active => 0,
            };
            save_state(value)?;
        }
        g.state = state;
        g.pause_until = pause_for.map(|d| Instant::now() + d);
        self.wake.notify_all();
        eprintln!("[aegide] état -> {state:?}{}", pause_for.map(|d| format!(" ({} s)", d.as_secs())).unwrap_or_default());
        Ok(())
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
    fn disable_and_reactivate() {
        let c = Controller::new(false);
        assert_eq!(c.set(Target::Disabled).unwrap().state, State::Disabled);
        assert_eq!(c.set(Target::Active).unwrap().state, State::Active);
    }

    #[test]
    fn pause_reports_remaining_and_validates() {
        let c = Controller::new(false);
        let s = c.set(Target::Paused { minutes: 15 }).unwrap();
        assert_eq!(s.state, State::Paused);
        assert_eq!(s.pause_remaining_secs, Some(900));
        let e = c.set(Target::Paused { minutes: 0 }).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidParams);
    }

    #[test]
    fn pause_expires_back_to_active() {
        let c = Controller::new(false);
        c.apply(State::Paused, Some(Duration::from_millis(50))).unwrap();
        std::thread::sleep(Duration::from_millis(400));
        let s = c.status();
        assert_eq!(s.state, State::Active);
        assert_eq!(s.pause_remaining_secs, None);
    }

    #[test]
    fn restores_absolute_pause_deadline() {
        assert_eq!(restore_state(1600, 1000, false), (State::Paused, Some(Duration::from_secs(600))));
        assert_eq!(restore_state(1600, 1600, false), (State::Active, None));
        assert_eq!(restore_state(100000, 1000, false), (State::Active, None));
        assert_eq!(restore_state(u64::MAX, 1000, false), (State::Disabled, None));
        assert_eq!(restore_state(1600, 1000, true), (State::Disabled, None));
    }

    #[test]
    fn emergency_locks_disabled() {
        let c = Controller::new(true);
        assert_eq!(c.status().state, State::Disabled);
        assert!(c.status().emergency_off);
        assert_eq!(c.set(Target::Active).unwrap_err().code, ErrorCode::EmergencyOff);
    }
}
