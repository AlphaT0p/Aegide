//! YARA-X rules: the built-in set (`rules/default.yar`) plus every `.yar` / `.yara` file in
//! `<data dir>\rules\`, compiled together. Each custom file gets its own namespace, and a
//! file that fails to compile is reported and skipped: the other rules keep working.

use crate::sigdb;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Built-in rules, compiled into Aegide.
pub const DEFAULT_RULES: &str = include_str!("../rules/default.yar");
/// Files above this size are only hashed, not pattern-matched (scans stay light).
pub const MAX_SIZE: u64 = 16 * 1024 * 1024;
/// A pathological rule or file cannot stall a scan thread longer than this.
const TIMEOUT: Duration = Duration::from_secs(5);

/// A compiled rule set and the fingerprint of the sources it was built from.
pub struct RuleSet {
    rules: yara_x::Rules,
    count: usize,
    /// Changes whenever a rule source changes; stored in the hash cache so that unchanged
    /// files are not pattern-matched again until the rules change.
    pub generation: i64,
}

impl RuleSet {
    /// Compiles the built-in rules and the custom rule files of `dir`.
    /// Returns the rule set and one message per file that failed to compile.
    pub fn compile(dir: &Path) -> (Self, Vec<String>) {
        let mut errors = Vec::new();
        let mut compiler = yara_x::Compiler::new();
        if let Err(e) = compiler.add_source(DEFAULT_RULES) {
            errors.push(format!("default.yar: {e}"));
        }
        for path in custom_files(dir) {
            let name = path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let ns: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
            compiler.new_namespace(&format!("custom_{ns}"));
            match fs::read(&path) {
                Ok(src) => {
                    if let Err(e) = compiler.add_source(src.as_slice()) {
                        errors.push(format!("{name}: {e}"));
                    }
                }
                Err(e) => errors.push(format!("{name}: {e}")),
            }
        }
        let rules = compiler.build();
        let count = rules.iter().len();
        (Self { rules, count, generation: fingerprint(dir) }, errors)
    }

    /// Number of compiled rules (private helper rules included).
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Name of the first matching rule, as `YARA.<rule>`. Errors and timeouts count as no match.
    pub fn scan(&self, data: &[u8]) -> Option<String> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(TIMEOUT);
        let results = scanner.scan(data).ok()?;
        results.matching_rules().next().map(|r| format!("YARA.{}", r.identifier()))
    }
}

/// Custom rule files, sorted so the compile order (and namespaces) are stable.
fn custom_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara"))
        })
        .collect();
    files.sort();
    files
}

/// Cheap change detector: built-in rules plus name, size and write time of each custom
/// file. Polled by the service to recompile without a restart.
pub fn fingerprint(dir: &Path) -> i64 {
    let mut text = String::from(DEFAULT_RULES);
    for path in custom_files(dir) {
        let md = fs::metadata(&path).ok();
        let mtime = md.as_ref().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
        text.push_str(&format!(
            "\n{}|{}|{}",
            path.display(),
            md.map_or(0, |m| m.len()),
            mtime.map_or(0, |d| d.as_nanos())
        ));
    }
    let h = sigdb::sha256(text.as_bytes());
    i64::from_le_bytes(h[..8].try_into().expect("8 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aegide-yara-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn builtin_rules_compile_and_detect() {
        let dir = empty_dir("builtin");
        let (set, errors) = RuleSet::compile(&dir);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(set.len() >= 6);

        // Test rule: marker at offset 0 only.
        let marker = ["AEGIDE", "YARA", "TEST", "FILE"].join("-");
        assert_eq!(set.scan(format!("{marker} harmless").as_bytes()).as_deref(), Some("YARA.Aegide_Yara_Test"));
        assert_eq!(set.scan(format!("x{marker}").as_bytes()), None);

        // Generic rules, on samples assembled at run time (this source never matches).
        let b64 = "SQBFAFgA".repeat(10);
        let enc = format!("@echo off\r\npowershell.exe -NoProfile -WindowStyle Hidden -enc {b64}\r\n");
        assert_eq!(set.scan(enc.as_bytes()).as_deref(), Some("YARA.Aegide_PowerShell_EncodedCommand"));
        let vss = format!("{} {} /all /quiet", "vssadmin.exe", ["Delete", "Shadows"].join(" "));
        assert_eq!(set.scan(vss.as_bytes()).as_deref(), Some("YARA.Aegide_Recovery_Sabotage"));
        let mp = format!("{} -DisableRealtimeMonitoring $true", ["Set", "MpPreference"].join("-"));
        assert_eq!(set.scan(mp.as_bytes()).as_deref(), Some("YARA.Aegide_Defender_Tampering"));
        let packed = format!("$d=[Convert]::{}('H4sI');$s=New-Object IO.Compression.{}Stream($d);{} $s", "FromBase64String", "Gzip", "IEX");
        assert_eq!(set.scan(packed.as_bytes()).as_deref(), Some("YARA.Aegide_PowerShell_Obfuscated"));

        // Benign scripts and the same text inside a PE image are left alone.
        assert_eq!(set.scan(b"powershell.exe -File .\\build.ps1 -Configuration Release"), None);
        assert_eq!(set.scan(b"vssadmin list shadows"), None);
        assert_eq!(set.scan([b"MZ".as_slice(), vss.as_bytes()].concat().as_slice()), None);
    }

    #[test]
    fn own_sources_never_match() {
        let (set, _) = RuleSet::compile(&empty_dir("self"));
        for (name, src) in [
            ("default.yar", DEFAULT_RULES),
            ("yara.rs", include_str!("yara.rs")),
            ("behavior.rs", include_str!("../../aegide-service/src/behavior.rs")),
        ] {
            assert_eq!(set.scan(src.as_bytes()), None, "{name} matches its own rules");
        }
    }

    #[test]
    fn custom_rules_load_and_bad_files_are_skipped() {
        let dir = empty_dir("custom");
        let base = fingerprint(&dir);
        fs::write(dir.join("mine.yar"), "rule My_Rule { strings: $a = \"zz-custom-zz\" condition: $a }").unwrap();
        fs::write(dir.join("broken.yar"), "rule Broken { condition: nope }").unwrap();
        fs::write(dir.join("notes.txt"), "rule Ignored { condition: true }").unwrap();
        assert_ne!(fingerprint(&dir), base);
        let (set, errors) = RuleSet::compile(&dir);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("broken.yar"));
        assert_eq!(set.scan(b"..zz-custom-zz..").as_deref(), Some("YARA.My_Rule"));
        assert_eq!(set.scan(b"nothing here"), None);
    }
}
