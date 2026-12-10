//! File enumeration and hashing.

use sha2::{Digest, Sha256};
use std::fs::{self, File, ReadDir};
use std::io::{self, Read};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT,
};

/// Junctions/symlinks (loops, double counting) and cloud placeholders (reading one
/// downloads it): never followed or read.
pub const SKIP_ATTRS: u32 = FILE_ATTRIBUTE_REPARSE_POINT
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

/// A regular file found by a walk, with what the hash cache needs.
pub struct Entry {
    pub path: PathBuf,
    pub size: u64,
    /// Last write time, nanoseconds since the Unix epoch.
    pub mtime: i64,
}

fn mtime_of(md: &fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos() as i64)
}

/// The file at `path` if it is a regular, local (not cloud placeholder) file.
pub fn entry_for(path: PathBuf) -> Option<Entry> {
    let md = fs::symlink_metadata(&path).ok()?;
    (md.is_file() && md.file_attributes() & SKIP_ATTRS == 0).then(|| Entry { size: md.len(), mtime: mtime_of(&md), path })
}

/// Depth-first walk yielding regular files. Unreadable directories are skipped silently.
pub struct Walker<'a> {
    stack: Vec<PathBuf>,
    files: Vec<PathBuf>,
    current: Option<ReadDir>,
    exclude: &'a Path,
    cancel: &'a AtomicBool,
}

impl<'a> Walker<'a> {
    /// Walks `roots` (files and folders), skipping `exclude` (the engine data directory).
    pub fn new(roots: &[PathBuf], exclude: &'a Path, cancel: &'a AtomicBool) -> Self {
        let (stack, files) = roots.iter().cloned().partition(|p| p.is_dir());
        Self { stack, files, current: None, exclude, cancel }
    }
}

impl Iterator for Walker<'_> {
    type Item = Entry;

    fn next(&mut self) -> Option<Entry> {
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(path) = self.files.pop() {
                match entry_for(path) {
                    Some(e) => return Some(e),
                    None => continue,
                }
            }
            match self.current.as_mut().map(Iterator::next) {
                Some(Some(Ok(de))) => {
                    // On Windows this comes from the directory listing: no extra I/O, no link following.
                    let Ok(md) = de.metadata() else { continue };
                    if md.file_attributes() & SKIP_ATTRS != 0 {
                        continue;
                    }
                    let path = de.path();
                    if md.is_dir() {
                        if !path.starts_with(self.exclude) {
                            self.stack.push(path);
                        }
                    } else if md.is_file() {
                        return Some(Entry { size: md.len(), mtime: mtime_of(&md), path });
                    }
                }
                Some(Some(Err(_))) => {}
                Some(None) => self.current = None,
                // Stack empty: walk finished. Unreadable directory (denied, locked): skipped.
                None => self.current = fs::read_dir(self.stack.pop()?).ok(),
            }
        }
    }
}

/// Streams the file through SHA-256 (64 KiB at a time, never fully in memory).
pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(hasher.finalize().into());
        }
        hasher.update(&buf[..n]);
    }
}

fn system_drive() -> PathBuf {
    PathBuf::from(format!("{}\\", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())))
}

/// Places malware usually lands or starts from, for every local user profile.
/// User profile folders (`<SystemDrive>\Users\*`, junctions skipped).
// shortcut: profiles found by listing <SystemDrive>\Users; redirected folders
// (OneDrive Desktop, profiles on another drive) are missed until we read ProfileList.
pub fn user_profiles() -> Vec<PathBuf> {
    let Ok(users) = fs::read_dir(system_drive().join("Users")) else { return Vec::new() };
    users
        .flatten()
        .filter(|p| p.metadata().is_ok_and(|md| md.is_dir() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0))
        .map(|p| p.path())
        .collect()
}

pub fn quick_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for profile in user_profiles() {
        for sub in [
            "Downloads",
            "Desktop",
            r"AppData\Local\Temp",
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        ] {
            roots.push(profile.join(sub));
        }
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        roots.push(Path::new(&pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    if let Ok(windir) = std::env::var("SystemRoot") {
        roots.push(Path::new(&windir).join("Temp"));
    }
    roots.retain(|p| p.is_dir());
    roots
}

/// Full scan: the whole system drive.
pub fn full_roots() -> Vec<PathBuf> {
    vec![system_drive()]
}
