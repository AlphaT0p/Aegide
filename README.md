# Aegide

[![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)](https://www.rust-lang.org/)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri)](https://v2.tauri.app/)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?logo=windows)](https://www.microsoft.com/windows)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**A lightweight, open-source antivirus for Windows, built for gamers and small businesses.**
Aegide protects your PC in real time while staying out of the way: it drops to background
priority, never interrupts a game, and can always be fully turned off by an administrator.

### [⬇ Download Latest Release](https://github.com/AlphaT0p/Aegide/releases/latest)

> Aegide is young software. It complements, and does not replace, Microsoft Defender.

## Download integrity and Windows trust

Download installers only from [official GitHub releases](https://github.com/AlphaT0p/Aegide/releases).
Tauri updater signatures authenticate updates; they are not Windows Authenticode signatures.
Until Authenticode signing is available, SmartScreen may report an unrecognized publisher.
Do not disable Microsoft Defender or SmartScreen to install Aegide. If a download is blocked,
check Windows Security > Virus & threat protection > Protection history and report the exact
detection name, version and SHA-256 to the project.

When a release provides `SHA256SUMS.txt`, compare the installer hash using PowerShell:

```powershell
Get-FileHash .\Aegide_0.6.0_x64-setup.exe -Algorithm SHA256
Get-AuthenticodeSignature .\Aegide_0.6.0_x64-setup.exe
```

A matching hash verifies integrity against the published checksum, not that a file is safe.
Suspected false positives can be submitted to [Microsoft Security Intelligence](https://www.microsoft.com/en-us/wdsi/filesubmission).

## Features

- **Real-time protection**: new and modified files in Downloads, Desktop, Temp and startup
  folders are checked within seconds; malicious processes are terminated, then quarantined.
- **YARA-X static analysis**: built-in rules (encoded or obfuscated PowerShell, shadow copy
  deletion, Defender tampering) on top of SHA-256 signatures. Drop your own `.yar` files in
  `C:\ProgramData\Aegide\rules\`: they are compiled and hot-reloaded within 30 seconds.
- **Behavior engine**: a live process tree (parent, command line, start time) and a risk
  score from 0 to 100 per new process, with the exact evidence: Office or a browser
  spawning a shell, encoded or hidden PowerShell, download cradles, execution from Temp,
  shadow copy deletion, persistence. 40+ is logged and deep-scanned, 70+ raises an alert.
- **Freeze & analyze**: a process scoring 70+ is suspended (`NtSuspendProcess`) while its
  executable is deep-scanned. A known threat is killed and quarantined; anything else stays
  frozen until you choose Resume or Kill & Quarantine (administrator approval). Windows'
  critical processes, Windows binaries (unless they sabotage the system), Aegide itself,
  games, launchers and anti-cheats are never frozen.
- **Anti-ransomware shield**: hidden decoy files (canaries) in Desktop, Documents and
  Pictures, and a watch for bursts of encrypted-looking writes (Shannon entropy > 7.5).
  Either signal is a critical alert; a freshly started, uninstalled process writing heavily
  at that moment is frozen.
- **Network monitoring**: outgoing TCP connections (IPv4/IPv6) with their process and, from
  the local DNS cache, their domain. Known C2 IPs and domains (Feodo Tracker, plus ThreatFox
  and URLhaus with an abuse.ch key) raise a critical alert; a suspicious process (behavior
  score, launched from Temp or Downloads) opening outgoing connections gets a higher score.
- **One-click blocking (WFP)**: block an executable or a remote IP from the Network tab
  (administrator approval). Filters live in a dynamic Windows Filtering Platform session:
  they vanish if the service stops and are lifted as soon as protection is not active.
  Windows system programs, Aegide and local addresses are never blocked.
- **Game Mode**: detects fullscreen apps and known games automatically (forcing it on or off
  needs administrator approval; only Aegide's own UI may report a fullscreen app). Scans pause,
  signature downloads wait, and notifications are held until you stop playing.
- **Tray at logon, auto-updates**: Aegide starts with Windows in the notification area only
  (no dashboard WebView, so no RAM for it until you open it); toggle it with "Start with
  Windows". Updates are checked on GitHub Releases 15 s after logon, then every 6 hours,
  never during Game Mode. Signed updates download in the background and install in place;
  with the window closed, a notification asks you to install (administrator approval).
  "Auto-updates" turns the background checks off.
- **EcoQoS and background priority**: the engine runs with Windows' efficiency mode
  (`PROCESS_MODE_BACKGROUND` + EcoQoS), so it uses spare cycles and efficient cores only.
- **AES-256-GCM quarantine**: threats are encrypted at rest with a key sealed by machine
  DPAPI. Restore or delete them from the dashboard (administrator approval required).
- **Trusted list**: a restored file is never reported again; remove it at any time.
- **Live signatures**: SHA-256 hashes from the abuse.ch MalwareBazaar feed, refreshed every
  4 hours, memory-mapped and hot-swapped without restarting.
- **Fast rescans**: a SQLite hash cache skips unchanged files (same path, size, last write
  time and NTFS change time, so a timestomped edit is rescanned).
- **Fully disableable**: pause or disable protection (state persists across service restarts), or set the registry kill switch
  `HKLM\SOFTWARE\Aegide\EmergencyDisable` (DWORD 1). Lowering protection needs admin rights.
- **Bilingual interface**: English and French, following the Windows language by default.
- **Tiny footprint**: a **~9 MB** installer, signed auto-updates.

## Screenshots

Screenshots live in [`docs/screenshots/`](docs/screenshots/).

| Dashboard | Scan | Quarantine |
|---|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Scan](docs/screenshots/scan.png) | ![Quarantine](docs/screenshots/quarantine.png) |

## Architecture

Four Rust crates in one Cargo workspace:

```
                ┌──────────────────────────────────────────┐
                │  aegide-ui  (apps/ui/src-tauri)          │
                │  Tauri v2 + Svelte 5 dashboard, tray,    │
                │  toast notifications, UAC elevation      │
                └───────────────────┬──────────────────────┘
                                    │ JSON lines over \\.\pipe\aegide
                                    │ (ACL-protected, admin calls checked)
                ┌───────────────────▼──────────────────────┐
                │  aegide-ipc  (crates/aegide-ipc)         │
                │  Shared protocol: Call, Status, errors,  │
                │  pipe client                             │
                └───────────────────┬──────────────────────┘
                                    │
                ┌───────────────────▼──────────────────────┐
                │  aegide-service  (crates/aegide-service) │
                │  Windows service (LocalSystem): pipe     │
                │  server, protection state, real-time     │
                │  watchers, process tree and behavior     │
                │  score, Game Mode,                       │
                │  MalwareBazaar feed, CLI                 │
                └───────────────────┬──────────────────────┘
                                    │
                ┌───────────────────▼──────────────────────┐
                │  aegide-engine  (crates/aegide-engine)   │
                │  Signature DB (mmap), YARA-X rules,      │
                │  scanner, SQLite                         │
                │  hash cache and logs, AES-256-GCM vault, │
                │  allowlist                               │
                └──────────────────────────────────────────┘
```

Data lives in `C:\ProgramData\Aegide` (readable by administrators and SYSTEM only).

## Building

Requirements: Windows 10/11 x64, [Rust](https://rustup.rs/) (stable, MSVC), Node.js 20+,
and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) (WebView2, VS Build Tools).

```powershell
git clone https://github.com/AlphaT0p/Aegide.git
cd Aegide
cargo build --workspace
cd apps/ui
npm install
npm run check
```

Run the engine in a console (no install), then the dashboard in another terminal:

```powershell
# terminal 1 (elevated)
cargo run -p aegide-service -- --console
# terminal 2
cd apps/ui; npm run tauri dev
```

Set `AEGIDE_PIPE=\\.\pipe\aegide-dev` in both terminals to test next to an installed copy.

### Tests

```powershell
cargo test --workspace
cd apps/ui; npm run check
```

### Installer

```powershell
cd apps/ui
$env:TAURI_SIGNING_PRIVATE_KEY = Get-Content -Raw "$HOME\.tauri\aegide-updater.key"
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = ""
npm run bundle
```

The NSIS installer and its `.sig` land in `target/release/bundle/nsis/`. Without your own
signing key, generate one with `npx tauri signer generate` and replace `pubkey` in
`apps/ui/src-tauri/tauri.conf.json`.

## Live signatures (abuse.ch key)

MalwareBazaar exports require a free abuse.ch Auth-Key:

1. Sign in at [auth.abuse.ch](https://auth.abuse.ch/) and copy your **Auth-Key**.
2. In an elevated terminal:
   ```powershell
   & "C:\Program Files\Aegide\aegide-service.exe" --set-feed-key <YOUR_KEY>
   & "C:\Program Files\Aegide\aegide-service.exe" --update-signatures
   ```

The key is stored in the service database, never sent anywhere but abuse.ch. Without a key,
"Update" still downloads the public Feodo Tracker C2 list; MalwareBazaar, ThreatFox and
URLhaus need the key. A failed download shows its exact cause (DNS, timeout, TLS, HTTP code)
and is retried every minute outside Game Mode. Downloads trust the Windows certificate store.

## Known limits

- **Administrator attackers**: Aegide has no kernel driver or self-protection. Malware
  running with administrator rights can stop the service, use the kill switch or delete
  files; Aegide protects against threats running with the user's rights.
- **Large files**: files over 128 MB are skipped by scans (counted as "skipped").
- **Without an abuse.ch key** SHA-256 detection is limited to the built-in hashes; YARA rules,
  the behavior engine, the ransomware shield and Feodo Tracker IPs still work.
- **Exemptions**: game launchers, anti-cheats and games of `games.txt` are exempt from
  behavior scoring and freezing only when they run from Program Files or a game library
  (`D:\SteamLibrary`, `C:\Riot Games`...); explicit system sabotage is always scored.
  Unattended detections never quarantine a program installed under Program Files: the
  alert is raised and you decide.
- **Quarantine key**: sealed with machine DPAPI, so any administrator of this PC can
  decrypt quarantined files (they are not exported anywhere).
- **Restoring a file trusts it**: a restored file goes to the trusted list and is never
  reported again until you remove it.

## Command line

`aegide-service --help` lists every command: `--status`, `--scan quick|full|<path>`,
`--behavior`, `--frozen`, `--resume <pid>`, `--kill-quarantine <pid>`, `--net-connections`, `--net-rules`,
`--net-block <exe|ip>`, `--net-unblock <id>`, `--quarantine`, `--restore <id>`, `--delete <id>`, `--allowlist`, `--unallow <sha256>`,
`--logs`, `--game-mode auto|on|off`, `--set-state active|disabled|pause:<minutes>`,
`--install`, `--restart`, `--uninstall`.

## License

[MIT](LICENSE) © 2026 AlphaT0p
