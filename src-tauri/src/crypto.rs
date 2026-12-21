use std::fs;
use std::io::{self, Write};
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use tempfile::NamedTempFile;
use thiserror::Error;
use zeroize::Zeroizing;

pub const VAULT_MAGIC: &[u8; 4] = b"MBX1";
pub const VAULT_VERSION: u8 = 1;

const KDF_ARGON2ID: u8 = 1;
const KDF_RAW_KEY: u8 = 2;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

/// Default Argon2id parameters: 64 MiB memory, 3 iterations, 4 lanes.
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 4;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Legacy ManualBox v0.x (Fernet/pickle) vault detected. Export your files first with scripts/export_legacy_vault.py.")]
    LegacyVault,

    #[error("Invalid or corrupted vault header: {0}")]
    InvalidFormat(String),

    #[error("Unsupported vault version: {0}")]
    UnsupportedVersion(u8),

    #[error("Invalid key format: {0}")]
    InvalidKey(String),

    #[error("Key derivation failed: {0}")]
    KdfFailed(String),

    #[error("Wrong passphrase/key or corrupted vault data")]
    DecryptionFailed,

    #[error("Encryption failed")]
    EncryptionFailed,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfMode {
    Argon2id {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        salt: [u8; SALT_LEN],
    },
    RawKey,
}

#[derive(Clone)]
pub struct VaultKey {
    pub kdf_mode: KdfMode,
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKey")
            .field("kdf_mode", &self.kdf_mode)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Generate a new random 256-bit key formatted as URL-safe base64 (43 chars).
pub fn generate_raw_key() -> String {
    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(raw.as_mut());
    URL_SAFE_NO_PAD.encode(raw.as_ref())
}

/// Detect whether raw file bytes look like a legacy Python Fernet token.
pub fn looks_like_legacy_fernet(data: &[u8]) -> bool {
    if data.starts_with(VAULT_MAGIC) {
        return false;
    }
    let trimmed = match std::str::from_utf8(data) {
        Ok(s) => s.trim(),
        Err(_) => return false,
    };
    // Fernet tokens are URL-safe base64 encoding version byte 0x80 => starts with "gAAAAA".
    trimmed.len() >= 72 && trimmed.starts_with("gAAAAA")
}

/// Inspect the vault file on disk to determine whether it is missing, MBX1, legacy, or invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultFileStatus {
    Missing,
    Mbx1 { auth_mode: &'static str },
    LegacyFernet,
    Unknown,
}

pub fn inspect_vault_file(path: &Path) -> io::Result<VaultFileStatus> {
    if !path.exists() {
        return Ok(VaultFileStatus::Missing);
    }
    let bytes = fs::read(path)?;
    if bytes.len() >= 6 && &bytes[..4] == VAULT_MAGIC && bytes[4] == VAULT_VERSION {
        let auth_mode = match bytes[5] {
            KDF_ARGON2ID => "passphrase",
            KDF_RAW_KEY => "key",
            _ => return Ok(VaultFileStatus::Unknown),
        };
        return Ok(VaultFileStatus::Mbx1 { auth_mode });
    }
    if looks_like_legacy_fernet(&bytes) {
        return Ok(VaultFileStatus::LegacyFernet);
    }
    Ok(VaultFileStatus::Unknown)
}

fn derive_argon2id(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(out)
}

fn decode_raw_key(key_str: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let trimmed = key_str.trim();
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|_| CryptoError::InvalidKey("Key must be valid URL-safe base64.".into()))?;
    if decoded.len() != KEY_LEN {
        return Err(CryptoError::InvalidKey(format!(
            "Expected {KEY_LEN}-byte key, got {} bytes.",
            decoded.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

impl VaultKey {
    pub fn from_new_passphrase(passphrase: &str) -> Result<Self, CryptoError> {
        Self::from_new_passphrase_with_params(
            passphrase,
            DEFAULT_ARGON2_M_COST_KIB,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        )
    }

    pub fn from_new_passphrase_with_params(
        passphrase: &str,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<Self, CryptoError> {
        if passphrase.is_empty() {
            return Err(CryptoError::InvalidKey("Passphrase cannot be empty.".into()));
        }
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let key = derive_argon2id(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
        Ok(Self {
            kdf_mode: KdfMode::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
                salt,
            },
            key,
        })
    }

    pub fn from_raw_key_str(key_str: &str) -> Result<Self, CryptoError> {
        let key = decode_raw_key(key_str)?;
        Ok(Self {
            kdf_mode: KdfMode::RawKey,
            key,
        })
    }

    fn encode_header(&self) -> Vec<u8> {
        let mut header = Vec::with_capacity(34);
        header.extend_from_slice(VAULT_MAGIC);
        header.push(VAULT_VERSION);
        match &self.kdf_mode {
            KdfMode::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
                salt,
            } => {
                header.push(KDF_ARGON2ID);
                header.extend_from_slice(&m_cost_kib.to_le_bytes());
                header.extend_from_slice(&t_cost.to_le_bytes());
                header.extend_from_slice(&p_cost.to_le_bytes());
                header.extend_from_slice(salt);
            }
            KdfMode::RawKey => {
                header.push(KDF_RAW_KEY);
            }
        }
        header
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let header = self.encode_header();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut out = Vec::with_capacity(header.len() + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt_and_unlock(
        vault_bytes: &[u8],
        secret: &str,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        if looks_like_legacy_fernet(vault_bytes) {
            return Err(CryptoError::LegacyVault);
        }
        if vault_bytes.len() < 6 || &vault_bytes[..4] != VAULT_MAGIC {
            return Err(CryptoError::InvalidFormat(
                "Missing MBX1 magic header.".into(),
            ));
        }
        let version = vault_bytes[4];
        if version != VAULT_VERSION {
            return Err(CryptoError::UnsupportedVersion(version));
        }
        let kdf_id = vault_bytes[5];

        let (kdf_mode, header_len, key) = match kdf_id {
            KDF_ARGON2ID => {
                let header_len = 6 + 12 + SALT_LEN;
                if vault_bytes.len() < header_len + NONCE_LEN + 16 {
                    return Err(CryptoError::InvalidFormat("Truncated Argon2id vault.".into()));
                }
                let m_cost_kib = u32::from_le_bytes(vault_bytes[6..10].try_into().unwrap());
                let t_cost = u32::from_le_bytes(vault_bytes[10..14].try_into().unwrap());
                let p_cost = u32::from_le_bytes(vault_bytes[14..18].try_into().unwrap());
                let mut salt = [0u8; SALT_LEN];
                salt.copy_from_slice(&vault_bytes[18..34]);
                let key = derive_argon2id(secret, &salt, m_cost_kib, t_cost, p_cost)?;
                (
                    KdfMode::Argon2id {
                        m_cost_kib,
                        t_cost,
                        p_cost,
                        salt,
                    },
                    header_len,
                    key,
                )
            }
            KDF_RAW_KEY => {
                let header_len = 6;
                if vault_bytes.len() < header_len + NONCE_LEN + 16 {
                    return Err(CryptoError::InvalidFormat("Truncated RawKey vault.".into()));
                }
                let key = decode_raw_key(secret).map_err(|_| CryptoError::DecryptionFailed)?;
                (KdfMode::RawKey, header_len, key)
            }
            other => {
                return Err(CryptoError::InvalidFormat(format!(
                    "Unknown KDF identifier: {other}"
                )));
            }
        };

        let header = &vault_bytes[..header_len];
        let nonce = XNonce::from_slice(&vault_bytes[header_len..header_len + NONCE_LEN]);
        let ciphertext = &vault_bytes[header_len + NONCE_LEN..];

        let cipher = XChaCha20Poly1305::new(key.as_ref().into());
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok((Self { kdf_mode, key }, plaintext))
    }
}

/// Atomically write `data` to `target_path` with restrictive permissions (`0o600` on Unix).
pub fn atomic_write_file(target_path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target_path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_raw_key_vault() {
        let key_str = generate_raw_key();
        let vault_key = VaultKey::from_raw_key_str(&key_str).unwrap();
        let plaintext = b"hello manualbox vault";
        let encrypted = vault_key.encrypt(plaintext).unwrap();
        assert!(encrypted.starts_with(VAULT_MAGIC));

        let (unlocked_key, decrypted) = VaultKey::decrypt_and_unlock(&encrypted, &key_str).unwrap();
        assert_eq!(decrypted, plaintext);
        assert_eq!(unlocked_key.kdf_mode, KdfMode::RawKey);

        // Wrong key fails
        let wrong_key = generate_raw_key();
        assert!(matches!(
            VaultKey::decrypt_and_unlock(&encrypted, &wrong_key),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn roundtrip_passphrase_vault() {
        let vault_key =
            VaultKey::from_new_passphrase_with_params("correct horse battery staple", 4096, 1, 1)
                .unwrap();
        let plaintext = b"passphrase protected bytes";
        let encrypted = vault_key.encrypt(plaintext).unwrap();

        let (unlocked, decrypted) =
            VaultKey::decrypt_and_unlock(&encrypted, "correct horse battery staple").unwrap();
        assert_eq!(decrypted, plaintext);
        assert_eq!(unlocked.kdf_mode, vault_key.kdf_mode);

        // Re-encryption with unlocked key uses a fresh nonce
        let encrypted2 = unlocked.encrypt(plaintext).unwrap();
        assert_ne!(encrypted, encrypted2);
        let (_, decrypted2) =
            VaultKey::decrypt_and_unlock(&encrypted2, "correct horse battery staple").unwrap();
        assert_eq!(decrypted2, plaintext);

        // Wrong passphrase fails
        assert!(matches!(
            VaultKey::decrypt_and_unlock(&encrypted, "wrong passphrase"),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn detects_header_tampering() {
        let key_str = generate_raw_key();
        let vault_key = VaultKey::from_raw_key_str(&key_str).unwrap();
        let mut encrypted = vault_key.encrypt(b"sensitive").unwrap();
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0xff;
        assert!(matches!(
            VaultKey::decrypt_and_unlock(&encrypted, &key_str),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn detects_legacy_fernet_token() {
        let fake_fernet = format!("gAAAAA{}", "A".repeat(80));
        let res = VaultKey::decrypt_and_unlock(fake_fernet.as_bytes(), "anything");
        assert!(matches!(res, Err(CryptoError::LegacyVault)));
    }

    #[test]
    fn atomic_write_replaces_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(".manualbox");
        atomic_write_file(&target, b"first").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first");
        atomic_write_file(&target, b"second").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second");
    }
}
