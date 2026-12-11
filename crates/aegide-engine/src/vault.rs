//! Encrypted quarantine storage: AES-256-GCM, key sealed with machine DPAPI.
//!
//! Each item is `<dir>\<id>.bin` = nonce (12 bytes) | ciphertext + tag.

use crate::{quarantine_fs::{self, Directory}, win};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

const NONCE: usize = 12;

/// Encrypted quarantine storage: one AES-256-GCM file per item, key sealed with machine DPAPI.
pub struct Vault {
    dir: Directory,
    _lock: File,
    cipher: Aes256Gcm,
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(b)
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

pub(crate) fn random_id() -> io::Result<String> {
    Ok(crate::sigdb::to_hex(&random::<16>()?))
}

fn item_name(id: &str) -> io::Result<String> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("identifiant de quarantaine invalide"));
    }
    Ok(format!("{id}.bin"))
}

impl Vault {
    /// Opens the vault, creating its key on first use (never regenerated if unreadable).
    pub fn open(data: &Path) -> io::Result<Self> {
        let parent = Directory::open(data, false).map_err(|e| io::Error::other(format!("répertoire du coffre : {e}")))?;
        let dir = Directory::open(&data.join("quarantine"), true).map_err(|e| io::Error::other(format!("coffre : {e}")))?;
        let lock = dir.lock(OsStr::new(".lock")).map_err(|e| io::Error::other(format!("verrou du coffre : {e}")))?;
        let key_name = OsStr::new("quarantine.key");
        let key = match parent.read(key_name, false) {
            Ok(file) => {
                let mut sealed = Vec::new();
                file.take(4097).read_to_end(&mut sealed)?;
                if sealed.len() > 4096 {
                    return Err(invalid("clé de quarantaine trop volumineuse"));
                }
                let key = win::dpapi_unprotect(&sealed)?;
                if key.len() != 32 {
                    return Err(invalid("clé de quarantaine corrompue"));
                }
                key
            }
            // Never regenerate over an unreadable key: that would orphan every quarantined file.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = random::<32>()?.to_vec();
                let temp = format!(".quarantine-key-{}.tmp", random_id()?);
                let mut file = parent.create(OsStr::new(&temp), true)?;
                file.write_all(&win::dpapi_protect(&key)?)?;
                file.sync_all()?;
                quarantine_fs::publish(&file, key_name).map_err(|e| io::Error::other(format!("publication de la clé : {e}")))?;
                key
            }
            Err(e) => return Err(e),
        };
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| invalid("clé AES invalide"))?;
        Ok(Self { dir, _lock: lock, cipher })
    }

    /// Encrypts data under an id already recorded in the cleanup journal.
    pub fn store(&self, id: &str, data: &[u8]) -> io::Result<()> {
        let name = item_name(id)?;
        let nonce = random::<NONCE>()?;
        let sealed = self
            .cipher
            .encrypt(&Nonce::from(nonce), data)
            .map_err(|_| io::Error::other("chiffrement impossible"))?;
        let mut f = self.dir.create(OsStr::new(&name), false)?;
        f.write_all(&nonce)?;
        f.write_all(&sealed)?;
        f.sync_all()
    }

    /// Decrypts an item.
    pub fn load(&self, id: &str) -> io::Result<Vec<u8>> {
        let name = item_name(id)?;
        let file = self.dir.read(OsStr::new(&name), false)?;
        let mut raw = Vec::new();
        // Bound memory even if the stored object was replaced or corrupted.
        let limit = crate::MAX_FILE_SIZE + NONCE as u64 + 16;
        file.take(limit + 1).read_to_end(&mut raw)?;
        if raw.len() as u64 > limit {
            return Err(invalid("élément de quarantaine trop volumineux"));
        }
        if raw.len() < NONCE {
            return Err(invalid("élément de quarantaine tronqué"));
        }
        let nonce: [u8; NONCE] = raw[..NONCE].try_into().unwrap();
        self.cipher
            .decrypt(&Nonce::from(nonce), &raw[NONCE..])
            .map_err(|_| invalid("élément de quarantaine altéré ou clé différente"))
    }

    /// Deletes an item file.
    pub fn remove(&self, id: &str) -> io::Result<()> {
        let name = item_name(id)?;
        match self.dir.read(OsStr::new(&name), true) {
            Ok(file) => quarantine_fs::remove(&file),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_hex_vault_ids() {
        for id in ["", "..", "../file", "a/b", "a:b", "xyz"] {
            assert!(item_name(id).is_err());
        }
    }
}
