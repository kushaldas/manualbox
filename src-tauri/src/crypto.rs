//! Credential handling and authenticated vault formats (ADR 0006).
//!
//! MBX1 decrypts a complete legacy snapshot. MBX2 keeps one shared,
//! zeroizing master key, an authenticated wrapper and encrypted file blobs.
//! Passphrases and key-encryption keys are unnecessary after unlock.
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::AeadInPlace;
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

/// Transient credential key for MBX1 and for wrapping the MBX2 master.
/// The mounted filesystem only needs an `Mbx2Key`.
#[derive(Clone)]
pub struct VaultKey {
    pub kdf_mode: KdfMode,
    key: SecretKey,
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
pub fn generate_raw_key() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(raw.as_mut());
    Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_ref()))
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
    if !path.try_exists()? {
        return Ok(VaultFileStatus::Missing);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(128).read_to_end(&mut bytes)?;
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
) -> Result<SecretKey, CryptoError> {
    if m_cost_kib > 524288 || t_cost > 16 || p_cost > 16 {
        return Err(CryptoError::InvalidFormat(
            "KDF cost exceeds resource limits".into(),
        ));
    }
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    // The allocating convenience method doesn't give us ownership of
    // Argon2's large password-dependent working memory. Wipe it ourselves.
    let mut blocks = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = SecretKey::new();
    argon2
        .hash_password_into_with_memory(
            passphrase.as_bytes(),
            salt,
            out.output(),
            blocks.as_mut_slice(),
        )
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(out)
}

fn decode_raw_key(key_str: &str) -> Result<SecretKey, CryptoError> {
    let trimmed = key_str.trim();
    // Decode directly into the protected buffer. A malformed key can
    // partially fill it before decode_slice returns an error.
    let mut out = SecretKey::new();
    let engine = if trimmed.ends_with('=') {
        URL_SAFE
    } else {
        URL_SAFE_NO_PAD
    };
    if engine.decode_slice(trimmed, out.output()) != Ok(KEY_LEN) {
        return Err(CryptoError::InvalidKey(
            "Expected a 32-byte URL-safe base64 key.".into(),
        ));
    }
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
            return Err(CryptoError::InvalidKey(
                "Passphrase cannot be empty.".into(),
            ));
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

    /// Legacy envelope, also used to protect a migration marker so that
    /// either side of the installation can be recovered with the old secret.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut header = self.encode_header();
        let record = seal(&self.key, &header, plaintext)?;
        header.extend_from_slice(&record);
        Ok(header)
    }

    pub fn decrypt_and_unlock(
        vault_bytes: &[u8],
        secret: &str,
    ) -> Result<(Self, Plaintext), CryptoError> {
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
                    return Err(CryptoError::InvalidFormat(
                        "Truncated Argon2id vault.".into(),
                    ));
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

        let (header, record) = vault_bytes.split_at(header_len);
        let plaintext = open(&key, header, record)?;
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
    sync_dir(parent)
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
        assert_eq!(decrypted.as_slice(), plaintext);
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
        assert_eq!(decrypted.as_slice(), plaintext);
        assert_eq!(unlocked.kdf_mode, vault_key.kdf_mode);

        // Re-encryption with unlocked key uses a fresh nonce
        let encrypted2 = unlocked.encrypt(plaintext).unwrap();
        assert_ne!(encrypted, encrypted2);
        let (_, decrypted2) =
            VaultKey::decrypt_and_unlock(&encrypted2, "correct horse battery staple").unwrap();
        assert_eq!(decrypted2.as_slice(), plaintext);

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

#[cfg(test)]
thread_local! {
    // Fail on the command thread only, after the actual atomic replacement.
    pub(crate) static FAIL_DIR_SYNCS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    if let Some(remaining) = FAIL_DIR_SYNCS.get().checked_sub(1) {
        FAIL_DIR_SYNCS.set(remaining);
        return Err(io::Error::other("Injected directory sync failure"));
    }
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub type Id = [u8; 16];
/// Allocate the key in its final location *before* producing any secret
/// bytes. Cloning a vault handle only increments the reference count.
/// Zeroizing wipes the allocation when the last reference is dropped.
/// Keep the bytes inaccessible to Debug and serialization.
#[derive(Clone)]
pub struct SecretKey(Arc<Zeroizing<[u8; KEY_LEN]>>);

impl SecretKey {
    fn new() -> Self {
        Self(Arc::new(Zeroizing::new([0; KEY_LEN])))
    }

    fn output(&mut self) -> &mut [u8; KEY_LEN] {
        Arc::get_mut(&mut self.0).expect("only newly allocated keys may be initialized")
    }
    pub(crate) fn as_ref(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// A plaintext buffer is wiped on both success and early error returns.
pub type Plaintext = Zeroizing<Vec<u8>>;
pub const CHUNK: u64 = 65536;
pub const MAX_INDEX: u64 = 256 * 1024 * 1024;

pub fn random_id() -> Id {
    let mut id = [0; 16];
    OsRng.fill_bytes(&mut id);
    id
}

pub fn hex_id(id: &Id) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn bounded_read(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let md = fs::symlink_metadata(path)?;
    if !md.is_file() || md.len() > max {
        return Err(io::Error::other("Invalid vault file or excessive length"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::other("Vault file exceeds size limit"));
    }
    Ok(bytes)
}

fn seal(key: &SecretKey, aad: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    // The input can be the master key. Protect the in-place buffer even
    // on errors and reserve all space before copying sensitive bytes.
    let mut out = Zeroizing::new(Vec::with_capacity(24 + data.len() + 16));
    out.extend_from_slice(&nonce);
    out.extend_from_slice(data);
    let tag = AeadInPlace::encrypt_in_place_detached(
        &XChaCha20Poly1305::new(key.as_ref().into()),
        XNonce::from_slice(&nonce),
        aad,
        &mut out[24..],
    )
    .map_err(|_| CryptoError::EncryptionFailed)?;
    out.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *out))
}

fn open(key: &SecretKey, aad: &[u8], bytes: &[u8]) -> Result<Plaintext, CryptoError> {
    if bytes.len() < 40 {
        return Err(CryptoError::DecryptionFailed);
    }
    // Place ciphertext in the final protected allocation before opening
    // it. Both success and authentication failure take the same drop path.
    let (nonce, body) = bytes.split_at(NONCE_LEN);
    let (ciphertext, tag) = body.split_at(body.len() - 16);
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    XChaCha20Poly1305::new(key.as_ref().into())
        .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, &mut plain, tag.into())
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(plain)
}

/// Unlocked MBX2 vault. The encrypted slot is public and can change on
/// rewrap. The vault ID and shared master stay stable for the life of a vault.
#[derive(Clone)]
pub struct Mbx2Key {
    pub id: Id,
    master: SecretKey,
    // Public, authenticated header and wrapped master key. Never retain the KEK.
    slot: Vec<u8>,
}

impl Mbx2Key {
    pub fn new(kek: VaultKey) -> Result<Self, CryptoError> {
        let mut master = SecretKey::new();
        OsRng.fill_bytes(master.output());
        Self {
            id: random_id(),
            master,
            slot: vec![],
        }
        .rewrap(kek)
    }

    /// Prepare a candidate wrapper. Only the saver may publish it.
    pub fn rewrap(&self, kek: VaultKey) -> Result<Self, CryptoError> {
        let mut slot = kek.encode_header();
        slot[..5].copy_from_slice(b"MBX2\x02");
        slot.splice(
            6..6,
            self.id.into_iter().chain((CHUNK as u32).to_le_bytes()),
        );
        let wrapped = seal(
            &kek.key,
            &[b"MBX2-WRAP".as_slice(), &slot].concat(),
            self.master.as_ref(),
        )?;
        slot.extend(wrapped);
        Ok(Self {
            id: self.id,
            master: self.master.clone(),
            slot,
        })
    }

    /// Domain labels include a trailing NUL. The vault ID and optional
    /// blob ID are fixed-width binary values, as specified by ADR 0010.
    fn derive(&self, domain: &[u8], suffix: &[u8]) -> SecretKey {
        use blake2::{digest::Mac, Blake2sMac256};
        let mut mac =
            <Blake2sMac256 as blake2::digest::KeyInit>::new_from_slice(self.master.as_ref())
                .expect("32-byte master key");
        mac.update(domain);
        mac.update(&self.id);
        mac.update(suffix);
        let mut key = SecretKey::new();
        blake2::digest::FixedOutput::finalize_into(mac, key.output().into());
        key
    }

    pub fn file_key(&self, blob: &Id) -> SecretKey {
        self.derive(b"MBX2-BLOB\0", blob)
    }

    pub fn seal_journal(&self, plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        seal(&self.derive(b"MBX2-JOURNAL\0", &[]), &self.slot, plain)
    }

    pub fn open_journal(&self, data: &[u8]) -> Result<Plaintext, CryptoError> {
        open(&self.derive(b"MBX2-JOURNAL\0", &[]), &self.slot, data)
    }

    pub fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plain.len() as u64 + 166 > MAX_INDEX {
            return Err(CryptoError::InvalidFormat(
                "Metadata index too large".into(),
            ));
        }
        let mut bytes = self.slot.clone();
        let aad = [b"MBX2-INDEX".as_slice(), &self.slot].concat();
        bytes.extend(seal(&self.derive(b"MBX2-INDEX\0", &[]), &aad, plain)?);
        Ok(bytes)
    }

    /// Parse only public fields for format detection. The header remains
    /// untrusted until both the wrapped key and the index authenticate.
    pub fn header(bytes: &[u8]) -> Result<(usize, &'static str), CryptoError> {
        let err = || CryptoError::InvalidFormat("Invalid MBX2 header".into());
        if bytes.len() < 26
            || &bytes[..5] != b"MBX2\x02"
            || bytes[22..26] != (CHUNK as u32).to_le_bytes()
        {
            return Err(err());
        }
        match bytes[5] {
            KDF_RAW_KEY => Ok((26, "key")),
            KDF_ARGON2ID if bytes.len() >= 54 => Ok((54, "passphrase")),
            _ => Err(err()),
        }
    }

    /// Authenticate the slot first, release the credential key, then open
    /// the index with a separate key derived from the unwrapped master.
    pub fn unlock(bytes: &[u8], secret: &str) -> Result<(Self, Plaintext), CryptoError> {
        let (n, _) = Self::header(bytes)?;
        if bytes.len() < n + 72 + 40 || bytes.len() as u64 > MAX_INDEX {
            return Err(CryptoError::DecryptionFailed);
        }
        let id = bytes[6..22].try_into().unwrap();
        let param = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        let kek = if bytes[5] == KDF_ARGON2ID {
            derive_argon2id(
                secret,
                bytes[38..54].try_into().unwrap(),
                param(26),
                param(30),
                param(34),
            )?
        } else {
            decode_raw_key(secret).map_err(|_| CryptoError::DecryptionFailed)?
        };
        // Unwrap in place so plaintext master-key bytes are never held
        // in an intermediate allocation, including on authentication failure.
        let mut master = SecretKey::new();
        master.output().copy_from_slice(&bytes[n + 24..n + 56]);
        let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
        AeadInPlace::decrypt_in_place_detached(
            &cipher,
            XNonce::from_slice(&bytes[n..n + 24]),
            &[b"MBX2-WRAP".as_slice(), &bytes[..n]].concat(),
            master.output(),
            (&bytes[n + 56..n + 72]).into(),
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
        drop(cipher);
        drop(kek);
        let key = Self {
            id,
            master,
            slot: bytes[..n + 72].to_vec(),
        };
        let plain = key.decrypt_index(bytes)?;
        Ok((key, plain))
    }

    pub fn decrypt_index(&self, bytes: &[u8]) -> Result<Plaintext, CryptoError> {
        let rest = bytes
            .strip_prefix(self.slot.as_slice())
            .ok_or(CryptoError::DecryptionFailed)?;
        open(
            &self.derive(b"MBX2-INDEX\0", &[]),
            &[b"MBX2-INDEX".as_slice(), &self.slot].concat(),
            rest,
        )
    }
}

#[cfg(test)]
mod mbx2_tests {
    use super::*;
    #[test]
    fn inspection_distinguishes_new_paths_from_recovery_and_damaged_vaults() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("vault");
        let status = || inspect(&path).unwrap().status;
        assert_eq!(status(), "missing");
        let marker = home.path().join("vault.mbx1.migrating");
        fs::write(&marker, b"interrupted").unwrap();
        assert_eq!(status(), "recoveryRequired");
        fs::remove_file(marker).unwrap();
        fs::write(&path, format!("gAAAAA{}", "A".repeat(90))).unwrap();
        assert_eq!(status(), "legacy");
        fs::write(&path, include_bytes!("../tests/fixtures/pass.mbx1")).unwrap();
        assert_eq!(status(), "mbx1");
        assert_eq!(inspect(&path).unwrap().auth_mode, Some("passphrase"));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(status(), "emptyDirectory");
        let index = path.join("vault.mbx");
        fs::write(&index, b"MBX2").unwrap();
        assert_eq!(status(), "unknown");

        let key =
            Mbx2Key::new(VaultKey::from_new_passphrase_with_params("fixture", 8192, 1, 1).unwrap())
                .unwrap();
        let mut bytes = key.encrypt(b"index").unwrap();
        fs::write(&index, &bytes).unwrap();
        assert_eq!(status(), "mbx2");
        // Header inspection never runs the KDF. Unlock enforces its bounds.
        bytes[26..30].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            Mbx2Key::unlock(&bytes, "test"),
            Err(CryptoError::InvalidFormat(_))
        ));
        fs::File::create(&index)
            .unwrap()
            .set_len(MAX_INDEX + 1)
            .unwrap();
        assert_eq!(status(), "unknown");
    }

    #[test]
    fn secret_lifetimes_and_input_validation() {
        fn wipes<T: zeroize::ZeroizeOnDrop>() {}
        wipes::<Zeroizing<[u8; KEY_LEN]>>();
        wipes::<Zeroizing<Vec<Block>>>();
        wipes::<blake2::Blake2sMac256>();
        wipes::<XChaCha20Poly1305>();
        for n in [0, 1, 31, 33, 64] {
            assert!(decode_raw_key(&URL_SAFE.encode(vec![42; n])).is_err());
        }
        let kek = VaultKey::from_raw_key_str(&URL_SAFE.encode([42; 32])).unwrap();
        assert_eq!(
            format!("{kek:?}"),
            "VaultKey { kdf_mode: RawKey, key: \"<redacted>\" }"
        );
        let wrapping = Arc::downgrade(&kek.key.0);
        let key = Mbx2Key::new(kek).unwrap();
        assert!(wrapping.upgrade().is_none());
        let master = Arc::downgrade(&key.master.0);
        let dir = tempfile::tempdir().unwrap();
        let tree = crate::vfs::Vfs::new(0, 0, false);
        let saver = crate::saver::VaultSaver::start_for_test(
            Arc::new(std::sync::RwLock::new(tree)),
            key,
            dir.path().into(),
            None,
        )
        .unwrap();
        assert!(master.upgrade().is_some());
        saver.shutdown().unwrap();
        drop(saver);
        assert!(master.upgrade().is_none());
    }

    #[test]
    fn rewrap_and_authenticate() {
        let raw = generate_raw_key();
        let k = Mbx2Key::new(VaultKey::from_raw_key_str(&raw).unwrap()).unwrap();
        let data = k.encrypt(b"index").unwrap();
        let (loaded, index) = Mbx2Key::unlock(&data, &raw).unwrap();
        assert_eq!(index.as_slice(), b"index");
        for i in [0, 4, 5, 6, 22, 26, 50, 97, 98, data.len() - 1] {
            let mut corrupted = data.clone();
            corrupted[i] ^= 1;
            assert!(Mbx2Key::unlock(&corrupted, &raw).is_err());
        }
        let pass = "new credential";
        let rotated = loaded
            .rewrap(VaultKey::from_new_passphrase_with_params(pass, 8192, 1, 1).unwrap())
            .unwrap();
        assert!(Arc::ptr_eq(&loaded.master.0, &rotated.master.0));
        let data = rotated.encrypt(&index).unwrap();
        assert!(Mbx2Key::unlock(&data, &raw).is_err());
        let (updated, _) = Mbx2Key::unlock(&data, pass).unwrap();
        assert!(k.file_key(&[0; 16]).as_ref() == updated.file_key(&[0; 16]).as_ref());
        assert!(k.file_key(&[0; 16]).as_ref() != k.file_key(&[1; 16]).as_ref());
        assert!(updated.open_journal(&data).is_err());
    }
}

/// Inspect a bounded prefix for the UI. Only unlock authenticates the header.
#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inspection {
    pub status: &'static str,
    pub auth_mode: Option<&'static str>,
}

impl Inspection {
    pub fn new(status: &'static str) -> Self {
        Self {
            status,
            auth_mode: None,
        }
    }
}

pub fn inspect(path: &Path) -> io::Result<Inspection> {
    if crate::migration::recovery_required(path)? {
        return Ok(Inspection::new("recoveryRequired"));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Inspection::new("missing")),
        Err(e) => return Err(e),
    };
    if meta.is_dir() {
        crate::blob_store::check_dir(path)?;
        if fs::read_dir(path)?.next().transpose()?.is_none() {
            return Ok(Inspection::new("emptyDirectory"));
        }
        let index = path.join("vault.mbx");
        if index.try_exists()? {
            let m = fs::symlink_metadata(&index)?;
            if m.is_file() && m.len() <= MAX_INDEX {
                let mut header = Vec::new();
                fs::File::open(index)?.take(54).read_to_end(&mut header)?;
                if let Ok((n, mode)) = Mbx2Key::header(&header) {
                    if m.len() >= n as u64 + 112 {
                        return Ok(Inspection {
                            status: "mbx2",
                            auth_mode: Some(mode),
                        });
                    }
                }
            }
        }
    } else if meta.is_file() {
        match inspect_vault_file(path)? {
            VaultFileStatus::Mbx1 { auth_mode } => {
                return Ok(Inspection {
                    status: "mbx1",
                    auth_mode: Some(auth_mode),
                })
            }
            VaultFileStatus::LegacyFernet => return Ok(Inspection::new("legacy")),
            _ => {}
        }
    }
    Ok(Inspection::new("unknown"))
}
