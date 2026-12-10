//! Anti-ransomware building blocks, free of threads and watchers so they are unit tested:
//! - canary files: hidden decoys with known content, any change betrays an encryptor;
//! - Shannon entropy and an "encrypted-looking" test on file headers;
//! - a burst detector: many encrypted-looking writes in a few seconds.

use crate::win::wide;
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_SYSTEM, SetFileAttributesW,
};

/// Every canary file name starts with this ("!" sorts first: encryptors walking a folder
/// in order hit it before the user's files).
pub const CANARY_PREFIX: &str = "!aegide-canary";
/// Entropy (bits per byte, 0 to 8) above which a header looks encrypted or compressed.
pub const ENTROPY_THRESHOLD: f64 = 7.5;
/// Bytes read from the start of a file to judge it.
pub const HEAD_SIZE: usize = 64 * 1024;
/// Headers shorter than this are too small for a meaningful entropy.
const MIN_HEAD: usize = 1024;

/// Content of every canary: Aegide's marker then plain, low-entropy text.
pub fn canary_content() -> Vec<u8> {
    let mut v = b"AEGIDE-CANARY-v1: decoy file of the Aegide anti-ransomware shield. Do not edit.\r\n".to_vec();
    while v.len() < 16 * 1024 {
        v.extend_from_slice(b"Budget, invoices and family photos index - keep this document safe.\r\n");
    }
    v
}

/// True if `path` names a canary file.
pub fn is_canary(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n.to_string_lossy().to_lowercase().starts_with(CANARY_PREFIX))
}

/// True if the canary still exists with its exact content.
pub fn canary_intact(path: &Path) -> bool {
    fs::read(path).is_ok_and(|d| d == canary_content())
}

/// Places (or repairs) the canary `<dir>\!aegide-canary.<ext>`, hidden and system.
pub fn deploy_canary(dir: &Path, ext: &str) -> io::Result<PathBuf> {
    let path = dir.join(format!("{CANARY_PREFIX}.{ext}"));
    let w = wide(&path.to_string_lossy());
    if !canary_intact(&path) {
        // A hidden + system file cannot be overwritten until its attributes are cleared.
        unsafe { SetFileAttributesW(w.as_ptr(), FILE_ATTRIBUTE_NORMAL) };
        fs::write(&path, canary_content())?;
    }
    if unsafe { SetFileAttributesW(w.as_ptr(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(path)
}

/// Shannon entropy in bits per byte: 0 for constant data, 8 for uniform random bytes.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = f64::from(c) / n;
        -p * p.log2()
    }).sum()
}

/// Signatures of formats that are compressed by nature (high entropy, but legitimate).
fn known_format(head: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"\xFF\xD8\xFF",         // JPEG
        b"\x89PNG",              // PNG
        b"GIF8",                 // GIF
        b"PK\x03\x04",           // ZIP, docx/xlsx/pptx, odt, jar, apk, epub
        b"%PDF",                 // PDF
        b"7z\xBC\xAF",           // 7-Zip
        b"Rar!",                 // RAR
        b"\x1F\x8B",             // gzip
        b"BZh",                  // bzip2
        b"\xFD7zXZ",             // xz
        b"\x28\xB5\x2F\xFD",     // zstd
        b"ID3",                  // MP3
        b"\x1A\x45\xDF\xA3",     // MKV, WebM
        b"RIFF",                 // WAV, AVI, WebP
        b"fLaC",                 // FLAC
        b"OggS",                 // Ogg
        b"MZ",                   // EXE, DLL
        b"\xD0\xCF\x11\xE0",     // MSI, legacy Office
        b"MSCF",                 // CAB
        b"8BPS",                 // Photoshop
        b"II*\x00",              // TIFF, raw photos
        b"MM\x00*",              // TIFF
    ];
    // MP4, MOV, M4A, HEIC, AVIF: "ftyp" at offset 4.
    MAGICS.iter().any(|m| head.starts_with(m)) || head.get(4..8) == Some(b"ftyp")
}

/// A file header that looks encrypted: high entropy and no known format signature.
/// (Real encryption leaves a random header; photos, archives and videos keep their magic.)
pub fn looks_encrypted(head: &[u8]) -> bool {
    head.len() >= MIN_HEAD && !known_format(head) && shannon_entropy(head) > ENTROPY_THRESHOLD
}

/// Reads at most `HEAD_SIZE` bytes from the start of a file.
pub fn read_head(path: &Path) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(HEAD_SIZE);
    fs::File::open(path)?.take(HEAD_SIZE as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Counts encrypted-looking writes to distinct files within a sliding time window.
pub struct BurstDetector {
    window: Duration,
    threshold: usize,
    hits: VecDeque<(Instant, PathBuf)>,
}

impl BurstDetector {
    /// Fires when `threshold` distinct files are hit within `window`.
    pub fn new(window: Duration, threshold: usize) -> Self {
        Self { window, threshold, hits: VecDeque::new() }
    }

    /// Records an encrypted-looking write. Returns the files of the burst once the threshold
    /// is reached, then starts counting afresh.
    pub fn record(&mut self, at: Instant, path: PathBuf) -> Option<Vec<PathBuf>> {
        while self.hits.front().is_some_and(|(t, _)| at.duration_since(*t) > self.window) {
            self.hits.pop_front();
        }
        if !self.hits.iter().any(|(_, p)| *p == path) {
            self.hits.push_back((at, path));
        }
        (self.hits.len() >= self.threshold).then(|| self.hits.drain(..).map(|(_, p)| p).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic pseudo-random bytes (xorshift), like the output of a cipher.
    fn random(n: usize, mut seed: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect()
    }

    #[test]
    fn entropy_values() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(&[7u8; 4096]), 0.0);
        let two: Vec<u8> = (0..4096).map(|i| (i % 2) as u8).collect();
        assert!((shannon_entropy(&two) - 1.0).abs() < 1e-9);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
        assert!(shannon_entropy(&random(HEAD_SIZE, 42)) > 7.9);
        assert!(shannon_entropy(&canary_content()) < 5.0);
    }

    #[test]
    fn encrypted_versus_legitimate_files() {
        let cipher = random(8192, 7);
        assert!(looks_encrypted(&cipher));
        // Same random bytes behind a JPEG / ZIP / MP4 signature: a normal photo or archive.
        for magic in [&b"\xFF\xD8\xFF\xE0"[..], b"PK\x03\x04", b"\0\0\0\x18ftypmp42"] {
            let file = [magic, &cipher[..]].concat();
            assert!(!looks_encrypted(&file), "{magic:?}");
        }
        assert!(!looks_encrypted(b"plain text document, nothing to see"));
        assert!(!looks_encrypted(&random(512, 3)), "too short to judge");
        assert!(!looks_encrypted(&"Lorem ipsum dolor sit amet. ".repeat(400).into_bytes()));
    }

    #[test]
    fn burst_detection() {
        let mut d = BurstDetector::new(Duration::from_secs(10), 5);
        let t0 = Instant::now();
        let p = |i: u32| PathBuf::from(format!(r"C:\Users\bob\Documents\f{i}.docx"));
        // The same file written again and again is not a burst.
        for s in 0..10 {
            assert!(d.record(t0 + Duration::from_millis(s * 100), p(0)).is_none());
        }
        // Slow activity: files spread over minutes never accumulate.
        let mut d = BurstDetector::new(Duration::from_secs(10), 5);
        for i in 0..10 {
            assert!(d.record(t0 + Duration::from_secs(u64::from(i) * 20), p(i)).is_none());
        }
        // Five distinct files in two seconds: burst, then the counter starts again.
        let mut d = BurstDetector::new(Duration::from_secs(10), 5);
        for i in 0..4 {
            assert!(d.record(t0 + Duration::from_millis(u64::from(i) * 400), p(i)).is_none());
        }
        let files = d.record(t0 + Duration::from_secs(2), p(4)).expect("burst");
        assert_eq!(files.len(), 5);
        assert!(d.record(t0 + Duration::from_secs(3), p(5)).is_none());
    }

    #[test]
    fn canary_deploy_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("aegide-canary-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let c = deploy_canary(&dir, "docx").unwrap();
        assert!(is_canary(&c));
        assert!(!is_canary(&dir.join("report.docx")));
        assert!(canary_intact(&c));
        let attrs = std::os::windows::fs::MetadataExt::file_attributes(&fs::metadata(&c).unwrap());
        assert_eq!(attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        // Idempotent while intact.
        assert_eq!(deploy_canary(&dir, "docx").unwrap(), c);

        // Encrypted in place: detected, then repaired by the next deployment.
        unsafe { SetFileAttributesW(wide(&c.to_string_lossy()).as_ptr(), FILE_ATTRIBUTE_NORMAL) };
        fs::write(&c, random(16 * 1024, 9)).unwrap();
        assert!(!canary_intact(&c));
        deploy_canary(&dir, "docx").unwrap();
        assert!(canary_intact(&c));

        // Renamed or deleted: the original name is gone.
        unsafe { SetFileAttributesW(wide(&c.to_string_lossy()).as_ptr(), FILE_ATTRIBUTE_NORMAL) };
        fs::rename(&c, dir.join("!aegide-canary.docx.locked")).unwrap();
        assert!(!canary_intact(&c));
        let _ = fs::remove_dir_all(&dir);
    }
}
