//! Game mode: forced by the user, or detected from a fullscreen app (reported by the
//! UI, which runs in the user's session) or a known game process (seen by the service).

use aegide_ipc::{GameModeSetting, GameModeStatus};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// A fullscreen report stays valid this long: if the UI quits, game mode ends by itself.
const FULLSCREEN_TTL: Duration = Duration::from_secs(10);

/// Written to `<data dir>\games.txt` on first start; one executable name per line.
const DEFAULT_GAMES: &str = "\
# Processus qui activent le Mode Jeu (nom de l'exécutable, un par ligne).
# Overlay Steam : présent seulement quand un jeu Steam tourne.
GameOverlayUI.exe
EasyAntiCheat.exe
EasyAntiCheat_EOS.exe
BEService.exe
cs2.exe
VALORANT-Win64-Shipping.exe
FortniteClient-Win64-Shipping.exe
League of Legends.exe
r5apex.exe
RocketLeague.exe
GTA5.exe
GTA5_Enhanced.exe
Overwatch.exe
eldenring.exe
Cyberpunk2077.exe
RDR2.exe
FC25.exe
Minecraft.Windows.exe
";

/// Lower-case executable names from `games.txt` (created with defaults if missing).
pub fn load_game_list(data_dir: &Path) -> Vec<String> {
    let path = data_dir.join("games.txt");
    if !path.exists() {
        let _ = std::fs::write(&path, DEFAULT_GAMES);
    }
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| DEFAULT_GAMES.into());
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_lowercase)
        .collect()
}

#[derive(Default)]
struct Inner {
    setting: GameModeSetting,
    fullscreen_until: Option<Instant>,
    game_process: Option<String>,
    /// Last state whose effects were applied.
    applied: bool,
}

impl Inner {
    fn compute(&self) -> (bool, Option<String>) {
        match self.setting {
            GameModeSetting::On => (true, Some("forcé".into())),
            GameModeSetting::Off => (false, None),
            GameModeSetting::Auto => {
                if self.fullscreen_until.is_some_and(|t| Instant::now() < t) {
                    (true, Some("application plein écran".into()))
                } else if let Some(p) = &self.game_process {
                    (true, Some(p.clone()))
                } else {
                    (false, None)
                }
            }
        }
    }
}

/// Game mode state shared by the pipe server and the process monitor.
#[derive(Default)]
pub struct GameMode {
    inner: Mutex<Inner>,
}

impl GameMode {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn status(&self) -> GameModeStatus {
        let g = self.lock();
        let (active, reason) = g.compute();
        GameModeStatus { active, setting: g.setting, reason }
    }

    pub fn is_active(&self) -> bool {
        self.lock().compute().0
    }

    pub fn set_setting(&self, s: GameModeSetting) {
        self.lock().setting = s;
    }

    /// Only "active" reports count; they expire on their own, so a quick Alt+Tab
    /// out of a game does not flip game mode off and on.
    pub fn report_fullscreen(&self, active: bool) {
        if active {
            self.lock().fullscreen_until = Some(Instant::now() + FULLSCREEN_TTL);
        }
    }

    pub fn set_game_process(&self, name: Option<String>) {
        self.lock().game_process = name;
    }

    /// `Some(active)` when the state changed since the last call: the caller applies effects.
    pub fn transition(&self) -> Option<bool> {
        let mut g = self.lock();
        let active = g.compute().0;
        (active != g.applied).then(|| {
            g.applied = active;
            active
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_and_overrides() {
        let g = GameMode::default();
        assert_eq!(g.transition(), None);
        g.set_game_process(Some("cs2.exe".into()));
        assert_eq!(g.transition(), Some(true));
        assert_eq!(g.status().reason.as_deref(), Some("cs2.exe"));
        assert_eq!(g.transition(), None);

        g.set_setting(GameModeSetting::Off);
        assert_eq!(g.transition(), Some(false));
        g.set_setting(GameModeSetting::Auto);
        g.set_game_process(None);
        assert_eq!(g.transition(), None);

        g.report_fullscreen(false);
        assert!(!g.is_active());
        g.report_fullscreen(true);
        assert!(g.is_active());
        assert_eq!(g.status().reason.as_deref(), Some("application plein écran"));
        g.set_setting(GameModeSetting::On);
        assert_eq!(g.status().reason.as_deref(), Some("forcé"));
    }

    #[test]
    fn game_list_defaults() {
        let dir = std::env::temp_dir().join(format!("aegide-games-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let list = load_game_list(&dir);
        assert!(list.contains(&"gameoverlayui.exe".to_string()));
        assert!(!list.iter().any(|l| l.starts_with('#')));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
