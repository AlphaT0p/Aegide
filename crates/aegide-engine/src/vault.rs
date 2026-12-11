//! Encrypted quarantine storage: AES-256-GCM, key sealed with machine DPAPI.
//!
//! Each item is `<dir>\<id>.bin` = nonce (12 bytes) | ciphertext + tag.

use crate::win;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use std::fs;
use std::io::{self, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

const NONCE: usize = 12;

/// Encrypted quarantine storage: one AES-256-GCM file per item, key sealed with machine DPAPI.
pub struct Vault {
    dir: PathBuf,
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

/// Reject reparse points in existing path components. The vault directory must
/// also remain protected by its ACL; this check alone is not race-proof.
pub(crate) fn reject_reparse_points(path: &Path) -> io::Result<()> {
    for component in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match fs::symlink_metadata(component) {
            Ok(meta) if meta.file_attributes() & 0x400 != 0 => {
                return Err(invalid("point de réanalyse interdit dans le coffre"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl Vault {
    /// Opens the vault, creating its key on first use (never regenerated if unreadable).
    pub fn open(dir: PathBuf, key_file: &Path) -> io::Result<Self> {
        reject_reparse_points(&dir)?;
        reject_reparse_points(key_file)?;
        let key = match fs::read(key_file) {
            Ok(sealed) => {
                let key = win::dpapi_unprotect(&sealed)?;
                if key.len() != 32 {
                    return Err(invalid("clé de quarantaine corrompue"));
                }
                key
            }
            // Never regenerate over an unreadable key: that would orphan every quarantined file.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = random::<32>()?.to_vec();
                fs::File::create_new(key_file)?.write_all(&win::dpapi_protect(&key)?)?;
                key
            }
            Err(e) => return Err(e),
        };
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| invalid("clé AES invalide"))?;
        Ok(Self { dir, cipher })
    }

    fn item_path(&self, id: &str) -> io::Result<PathBuf> {
        // ids are generated hex; anything else could escape the quarantine directory.
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("identifiant de quarantaine invalide"));
        }
        let path = self.dir.join(format!("{id}.bin"));
        reject_reparse_points(&path)?;
        Ok(path)
    }

    /// Encrypts `data` into the vault and returns the new item id.
    pub fn store(&self, data: &[u8]) -> io::Result<String> {
        let id = crate::sigdb::to_hex(&random::<16>()?);
        let nonce = random::<NONCE>()?;
        let sealed = self
            .cipher
            .encrypt(&Nonce::from(nonce), data)
            .map_err(|_| io::Error::other("chiffrement impossible"))?;
        let mut f = fs::File::create_new(self.item_path(&id)?)?;
        let result = f.write_all(&nonce)
            .and_then(|()| f.write_all(&sealed))
            .and_then(|()| f.sync_all());
        drop(f);
        if let Err(error) = result {
            // Never leave a partial ciphertext after a reported write failure.
            let _ = fs::remove_file(self.item_path(&id)?);
            return Err(error);
        }
        Ok(id)
    }

    /// Decrypts an item.
    pub fn load(&self, id: &str) -> io::Result<Vec<u8>> {
        let path = self.item_path(id)?;
        let file = fs::File::open(path)?;
        let mut raw = Vec::new();
        // Bound memory even if the stored object was replaced or corrupted.
        let limit = crate::MAX_FILE_SIZE + NONCE as u64 + 16;
        io::Read::read_to_end(&mut io::Read::take(file, limit + 1), &mut raw)?;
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
        match fs::remove_file(self.item_path(id)?) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_hex_vault_ids() {
        let vault = Vault {
            dir: std::env::temp_dir(),
            cipher: Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap(),
        };
        for id in ["", "..", "../file", "a/b", "a:b", "xyz"] {
            assert!(vault.item_path(id).is_err());
        }
    }
}
