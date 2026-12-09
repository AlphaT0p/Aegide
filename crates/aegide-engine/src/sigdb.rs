//! Signature database: sorted SHA-256 hashes in a memory-mapped file, binary search.
//!
//! Layout (little endian):
//!   "AEGSIG01" | count: u64 | names_offset: u64
//!   count x (sha256: [u8; 32] | name_index: u32), sorted by hash
//!   name_count: u32 | name_count x (len: u16 | utf8 bytes)
//!
//! No Bloom filter: a binary search over the mapped file is ~20 comparisons even for
//! a million hashes, far below the cost of reading the scanned file itself.

use memmap2::Mmap;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::Path;

/// A SHA-256 digest.
pub type Hash = [u8; 32];

const MAGIC: &[u8; 8] = b"AEGSIG01";
const HEADER: usize = 24;
const ENTRY: usize = 36;

/// Signature set compiled into the binary and written on first start.
pub const DEFAULT_SOURCE: &str = include_str!("../signatures/default.txt");

/// SHA-256 of an in-memory buffer.
pub fn sha256(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

/// Lower-case hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses a 64-character hexadecimal SHA-256; `None` if malformed.
pub fn parse_hex(s: &str) -> Option<Hash> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut h = [0u8; 32];
    for (i, byte) in h.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(h)
}

/// Parses `<sha256> <name>` lines (`#` comments allowed).
pub fn parse_source(source: &str) -> Result<Vec<(Hash, String)>, String> {
    let mut out = Vec::new();
    for (n, line) in source.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hex, name) = line
            .split_once(char::is_whitespace)
            .ok_or(format!("ligne {} : nom de menace manquant", n + 1))?;
        let hash = parse_hex(hex).ok_or(format!("ligne {} : hash SHA-256 invalide", n + 1))?;
        out.push((hash, name.trim().to_string()));
    }
    Ok(out)
}

/// Compiles `<sha256> <name>` lines into a database image.
pub fn compile(source: &str) -> Result<Vec<u8>, String> {
    build(parse_source(source)?)
}

/// Builds a database image; on duplicate hashes the first entry wins.
pub fn build(source: Vec<(Hash, String)>) -> Result<Vec<u8>, String> {
    let mut names: Vec<String> = Vec::new();
    let mut index: HashMap<String, u32> = HashMap::new();
    let mut entries: Vec<(Hash, u32)> = Vec::with_capacity(source.len());
    for (hash, name) in source {
        let idx = *index.entry(name).or_insert_with_key(|n| {
            names.push(n.clone());
            names.len() as u32 - 1
        });
        entries.push((hash, idx));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0)); // stable: keeps the first of equal hashes
    entries.dedup_by(|a, b| a.0 == b.0);

    let names_offset = HEADER + entries.len() * ENTRY;
    let mut out = Vec::with_capacity(names_offset + 4 + names.iter().map(|n| n.len() + 2).sum::<usize>());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    out.extend_from_slice(&(names_offset as u64).to_le_bytes());
    for (hash, idx) in &entries {
        out.extend_from_slice(hash);
        out.extend_from_slice(&idx.to_le_bytes());
    }
    out.extend_from_slice(&(names.len() as u32).to_le_bytes());
    for name in &names {
        let len = u16::try_from(name.len()).map_err(|_| format!("nom trop long : {name}"))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    Ok(out)
}

/// A read-only, memory-mapped signature database.
pub struct SigDb {
    map: Mmap,
    count: usize,
    names: Vec<String>,
}

impl SigDb {
    /// Maps and validates a database file.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        // The file is only replaced by the service itself, never modified in place.
        let map = unsafe { Mmap::map(&file)? };
        Self::parse(map)
    }

    fn parse(map: Mmap) -> io::Result<Self> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, format!("base de signatures invalide : {m}"));
        let u64_at = |p: usize| u64::from_le_bytes(map[p..p + 8].try_into().unwrap()) as usize;
        if map.len() < HEADER || &map[..8] != MAGIC {
            return Err(bad("en-tête"));
        }
        let count = u64_at(8);
        let names_offset = u64_at(16);
        if count.checked_mul(ENTRY).and_then(|x| x.checked_add(HEADER)) != Some(names_offset)
            || names_offset + 4 > map.len()
        {
            return Err(bad("taille"));
        }
        let mut p = names_offset;
        let name_count = u32::from_le_bytes(map[p..p + 4].try_into().unwrap());
        p += 4;
        let mut names = Vec::with_capacity(name_count as usize);
        for _ in 0..name_count {
            if p + 2 > map.len() {
                return Err(bad("noms"));
            }
            let len = u16::from_le_bytes(map[p..p + 2].try_into().unwrap()) as usize;
            p += 2;
            let bytes = map.get(p..p + len).ok_or_else(|| bad("noms"))?;
            names.push(String::from_utf8(bytes.to_vec()).map_err(|_| bad("noms"))?);
            p += len;
        }
        Ok(Self { map, count, names })
    }

    fn entries(&self) -> &[u8] {
        &self.map[HEADER..HEADER + self.count * ENTRY]
    }

    fn name(&self, e: &[u8]) -> &str {
        let idx = u32::from_le_bytes(e[32..36].try_into().unwrap()) as usize;
        self.names.get(idx).map_or("Signature inconnue", String::as_str)
    }

    /// Every (hash, name) pair, sorted by hash.
    pub fn iter(&self) -> impl Iterator<Item = (Hash, &str)> {
        self.entries().chunks_exact(ENTRY).map(|e| (e[..32].try_into().unwrap(), self.name(e)))
    }

    /// Threat name for this hash, if it is a known signature.
    pub fn lookup(&self, hash: &Hash) -> Option<&str> {
        let entries = self.entries();
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let e = &entries[mid * ENTRY..(mid + 1) * ENTRY];
            match e[..32].cmp(hash) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Some(self.name(e)),
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_bytes(name: &str, bytes: &[u8]) -> io::Result<SigDb> {
        let p = std::env::temp_dir().join(format!("aegide-sig-{name}-{}.bin", std::process::id()));
        std::fs::write(&p, bytes).unwrap();
        SigDb::open(&p)
    }

    #[test]
    fn compile_and_lookup() {
        let a = to_hex(&sha256(b"a"));
        let b = to_hex(&sha256(b"b"));
        let src = format!("# comment\n{b} Trojan.B\n\n{a}   Worm.A\n{a} Duplicate\n");
        let db = open_bytes("cl", &compile(&src).unwrap()).unwrap();
        assert_eq!(db.len(), 2);
        assert_eq!(db.lookup(&sha256(b"a")), Some("Worm.A"));
        assert_eq!(db.lookup(&sha256(b"b")), Some("Trojan.B"));
        assert_eq!(db.lookup(&sha256(b"c")), None);
        let all: Vec<_> = db.iter().map(|(h, n)| (h, n.to_string())).collect();
        assert_eq!(all.len(), 2);
        assert!(all[0].0 < all[1].0);
        let rebuilt = open_bytes("rb", &build(all).unwrap()).unwrap();
        assert_eq!(rebuilt.lookup(&sha256(b"a")), Some("Worm.A"));
    }

    #[test]
    fn default_set_detects_eicar_and_aegide_test_file() {
        let db = open_bytes("def", &compile(DEFAULT_SOURCE).unwrap()).unwrap();
        // Built at runtime so this source never contains the EICAR string itself.
        let eicar = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat();
        let test = "AEGIDE-TEST-FILE-7c1d: harmless test file for the Aegide antivirus";
        for end in ["", "\n", "\r\n"] {
            assert_eq!(db.lookup(&sha256(format!("{eicar}{end}").as_bytes())), Some("EICAR-Test-File"));
            assert_eq!(db.lookup(&sha256(format!("{test}{end}").as_bytes())), Some("Aegide-Test-File"));
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert!(compile("zz Name").is_err());
        assert!(compile(&to_hex(&sha256(b"x"))).is_err());
        assert!(open_bytes("bad", b"NOTASIGDB_______________").is_err());
        let mut img = compile(DEFAULT_SOURCE).unwrap();
        img.truncate(40);
        assert!(open_bytes("trunc", &img).is_err());
    }
}
