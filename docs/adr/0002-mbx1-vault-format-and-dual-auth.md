# ADR 0002: Versioned MBX1 Vault Format and Dual Authentication

## Status

Historical MBX1 format. [ADR 0006](0006-mbx2-chunked-disk-vault-and-multi-mount.md) defines new vaults and [ADR 0009](0009-mbx1-migration.md) documents migration.

## Date

2026-12-21

## Context

ManualBox v0.x stored its encrypted filesystem at `~/.manualbox` as:

```python
Fernet(key).encrypt(pickle.dumps((self.files, self.data)))
```

That format has several drawbacks for a cross-platform Rust rewrite:

- Python `pickle` is Python-specific and unsafe to deserialize in Rust (or any
  security-sensitive tool).
- `Fernet` only supported randomly generated 32-byte keys; users could not
  choose a memorable passphrase.
- There was no explicit version header or authenticated metadata binding
  encryption parameters (such as KDF algorithm and cost parameters) to the
  ciphertext.

Users also need a safe path to recover files from existing v0.x `~/.manualbox`
vaults without embedding Python or a `pickle` parser inside the Rust binary.

## Decision

Introduce a versioned binary vault format (**`MBX1`**) implemented in
`src-tauri/src/crypto.rs` and `src-tauri/src/vfs.rs`:

1. **Binary envelope**:
   ```text
   [4B magic: "MBX1"]
   [1B version: 0x01]
   [1B kdf_id: 0x01 = Argon2id | 0x02 = RawKey256]
   [if kdf_id == 0x01: 4B m_cost_kib | 4B t_cost | 4B p_cost | 16B random salt]
   [24B random XChaCha20-Poly1305 nonce]
   [AEAD ciphertext + 16B Poly1305 tag]
   ```
   The entire header prefix (magic, version, KDF identifier, and Argon2id
   parameters/salt when present) is passed as **Associated Authenticated Data
   (AAD)** to XChaCha20-Poly1305, so any tampering with header fields causes
   decryption to fail.

2. **Dual authentication modes**:
   - **Passphrase (`kdf_id = 0x01`)**: Derives a 256-bit key using Argon2id
     (defaults: `65536 KiB` memory, `3` iterations, `4` lanes, 16-byte OS
     CSPRNG salt). Parameters are recorded in the header so future versions
     can raise defaults without breaking existing vaults.
   - **Generated Key (`kdf_id = 0x02`)**: Generates 32 random bytes from
     `OsRng`, displayed as URL-safe base64 (43 characters, no padding).
   - **Automatic unlock detection**: On unlock, `crypto.rs` inspects `kdf_id`
     from the vault header and applies the matching key derivation/decoding
     automatically.

3. **Memory hygiene**:
   - Derived/decoded 32-byte key material is wrapped in
     `zeroize::Zeroizing<[u8; 32]>` and wiped when the mount session ends.
   - Every save generates a fresh 24-byte random XChaCha20 nonce while reusing
     the unlocked 32-byte key in memory (avoiding repeated Argon2id latency
     on background auto-saves).

4. **Serialization**:
   - The `Vfs` inode tree is serialized with `serde` + `postcard`, using
     UTF-8 paths and UTC timestamps so vaults are portable across Linux,
     macOS, and Windows.

5. **Legacy v0.x migration**:
   - `crypto::inspect_vault_file` detects legacy Fernet tokens (URL-safe
     base64 beginning with `gAAAAA...` without the `MBX1` header) and surfaces
     a dedicated migration banner in the UI.
   - A standalone Python helper (`scripts/export_legacy_vault.py`, tested by
     `tests/test_export_legacy_vault.py`) decrypts old Fernet+pickle vaults
     into a plain directory with strict path-traversal validation and
     symlinks disabled by default.

## Consequences

### Positive

- Safe, fast, portable, and authenticated binary format with zero `pickle`
  parsing in Rust.
- Supports both user-chosen passphrases and high-entropy generated keys in a
  single unified format.
- Header AAD prevents downgrade or parameter-tampering attacks on stored KDF
  metadata.
- Legacy users have a clean, auditable export path without burdening the
  desktop binary with Python dependencies.

### Negative

- Legacy v0.x `~/.manualbox` files are not auto-converted in place; users
  must run `scripts/export_legacy_vault.py` once and copy files into a new
  `MBX1` vault.
- `postcard` is compact and fast, but future schema changes to `Node`/`Vfs`
  must bump `VAULT_VERSION` (`0x02`) rather than mutating existing field
  layouts incompatibly.

## Alternatives Considered

### Implement a Rust Fernet + Python `pickle` reader inside `manualbox`

Rejected because supporting arbitrary Python `pickle` opcodes in a
security-critical Rust binary expands the attack surface and still would not
provide passphrase KDF support or portable cross-platform metadata.

### Support only passphrases (drop generated keys)

Rejected because existing ManualBox users are accustomed to password-manager
friendly generated keys, while new users often prefer passphrases. Supporting
both via `kdf_id` adds minimal complexity.

## References

- `src-tauri/src/crypto.rs` — `MBX1` encoding, Argon2id, XChaCha20-Poly1305,
  legacy Fernet detection
- `src-tauri/src/vfs.rs` — `VfsSnapshot` serialization
- `scripts/export_legacy_vault.py` & `tests/test_export_legacy_vault.py`
