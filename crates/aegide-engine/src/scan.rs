//! File enumeration and hashing.

use sha2::{Digest, Sha256};
use std::fs::{self, File, ReadDir};
use std::io::{self, Read};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileBasicInfo, GetFileInformationByHandleEx,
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

/// NTFS ChangeTime: bumped by any write, even when the last write time is reset afterwards
/// (timestomping). Opening for attributes only reads no data and never blocks a writer.
// shortcut: a process with write-attribute rights can still set ChangeTime itself through
// NtSetInformationFile; only a minifilter's own change tracking closes that.
pub fn change_time(path: &Path) -> Option<i64> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    let f = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)
        .ok()?;
    // SAFETY: plain data struct, filled by the call; the handle lives as long as `f`.
    let mut info: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle(),
            FileBasicInfo,
            (&raw mut info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    (ok != 0).then_some(info.ChangeTime)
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

/// User profile folders: `<SystemDrive>\Users\*` plus every user profile registered in
/// ProfileList (profiles on another drive). Junctions skipped, no duplicates.
// shortcut: known folders redirected elsewhere (OneDrive Desktop) are still missed.
pub fn user_profiles() -> Vec<PathBuf> {
    let listed = fs::read_dir(system_drive().join("Users")).into_iter().flatten().flatten().map(|p| p.path());
    let mut out: Vec<PathBuf> = Vec::new();
    for p in listed.chain(registered_profiles()) {
        let real_dir = fs::symlink_metadata(&p).is_ok_and(|md| md.is_dir() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0);
        let lower = p.to_string_lossy().to_lowercase();
        if real_dir && !out.iter().any(|o| o.to_string_lossy().to_lowercase() == lower) {
            out.push(p);
        }
    }
    out
}

/// `ProfileImagePath` of real user accounts (`S-1-5-21-*`) under ProfileList.
fn registered_profiles() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
        RegGetValueW, RegOpenKeyExW,
    };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let mut out = Vec::new();
    let mut key: HKEY = std::ptr::null_mut();
    let list = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
    // SAFETY: buffers outlive each call and their lengths are passed in; the key is closed below.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, list.as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return out;
        }
        let value = wide("ProfileImagePath");
        for i in 0.. {
            let mut name = [0u16; 256];
            let mut name_len = name.len() as u32;
            let r = RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut name_len, std::ptr::null(),
                std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
            if r != 0 {
                break;
            }
            let sid = String::from_utf16_lossy(&name[..name_len as usize]);
            if !sid.starts_with("S-1-5-21-") {
                continue;
            }
            let mut buf = [0u16; 1024];
            let mut size = (buf.len() * 2) as u32;
            let sub = wide(&sid);
            // REG_EXPAND_SZ is expanded by RegGetValueW (%SystemDrive%\Users\x).
            if RegGetValueW(key, sub.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) == 0
            {
                let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                out.push(PathBuf::from(String::from_utf16_lossy(&buf[..len])));
            }
        }
        RegCloseKey(key);
    }
    out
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

#[cfg(test)]
mod tests {
    #[test]
    fn current_profile_is_found_once() {
        let me = std::env::var("USERPROFILE").unwrap().to_lowercase();
        let all: Vec<String> = super::user_profiles().iter().map(|p| p.to_string_lossy().to_lowercase()).collect();
        assert_eq!(all.iter().filter(|p| **p == me).count(), 1, "{all:?}");
        assert!(!super::registered_profiles().is_empty());
    }
}
