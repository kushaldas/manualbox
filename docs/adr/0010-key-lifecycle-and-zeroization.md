# ADR 0010 – Key lifetime and zeroization

## Status

Accepted, 2026-12-21. Complements [ADR 0006](0006-mbx2-chunked-disk-vault-and-multi-mount.md).

## Context

A vault may stay mounted after the main window is hidden. The file
backend needs access to a master key throughout that time. A passphrase,
decoded raw key and Argon2 workspace have much shorter useful lives.
Storing copies in each worker makes cleanup difficult to reason about.

## Decision

### Credential and key hierarchy

Create a random 32-byte master key per vault. Wrap it using either a
32-byte URL-safe base64 key or Argon2id v1.3 with a random 16-byte salt.
New passphrases use 65536 KiB, three iterations and four lanes. On open,
validate parameters before allocating. Upper limits are 524288 KiB,
16 iterations and 16 lanes. Upgrades preserve the existing MBX1 KDF.

Derive independent 32-byte keys using BLAKE2s-256 in keyed mode with the
master key. Each domain ends with one zero byte. The suffix contains
binary IDs. Here `header` ends
immediately before the wrapped key and `slot` includes that header plus
the 72-byte wrapped key record.

| Purpose | KDF input | Additional authenticated data |
| --- | --- | --- |
| Master key wrap | Credential key used directly | `"MBX2-WRAP"` followed by header |
| Index | `"MBX2-INDEX\0"` followed by vault ID | `"MBX2-INDEX"` followed by slot |
| File chunks | `"MBX2-BLOB\0"` followed by vault ID and blob ID | Vault ID, blob ID and 8-byte little-endian chunk index |
| Redo journal | `"MBX2-JOURNAL\0"` followed by vault ID | Slot |

Changing credentials verifies the old credential, flushes pending data
under the original wrapper and replaces only the index with a fresh
wrapper and nonce, even for a clean vault. An uncertain replacement must
be reconciled against the exact old and attempted bytes before saving
again. Rewrapping preserves the master key. Anyone with an old index
and its credential can recover that same master key. If key disclosure
is suspected, move the files to a newly created vault and review backups.

### Recovering an unmounted credential change

The index rename can succeed before the directory sync fails. Keep the
vault lock and compare the file with the exact encrypted indexes while
holding the saver writer guard. If the replacement is visible, retry the
directory sync. A successful sync confirms the new credential. If the old
index is still present, report that the previous credential remains active.

If sync keeps failing, report that the new credential is installed and
durability is uncertain. If the file cannot be read, matches neither
index or has an unexpected redo journal, leave it untouched. In either
case, keep the synchronous saver, lock and path reservation in memory.
The vault remains unmounted. Block competing commands and normal app exit.
The recovery action takes only the vault ID and repeats the check without
rewrapping or replaying a journal. Keep both credentials until the result
is confirmed. A forced process exit loses this in-memory recovery state.

### Ownership and cleanup

| Owner | Lifetime and cleanup |
| --- | --- |
| Vue forms | Keep inputs local. Clear references and inputs on teardown. Switching vaults and hiding to the tray recreate the workspace. A pending takeover requires an explicit retry. Discard late key generation responses. |
| Tauri commands | Deserialize credentials as `Zeroizing<String>` and return generated keys through the same wrapper. Keep credentials out of the registry, logs and approval protocol. |
| `crypto::SecretKey` | Allocate a zero-filled `Arc<Zeroizing<[u8; 32]>>`. Fill it in place while uniquely held. Clones share the allocation. The last drop wipes its contents. No byte serialization or secret debug formatter is provided. |
| `crypto::VaultKey` | Holds the wrapping key only for credential handling and MBX1 migration. Decode raw keys directly into the protected buffer. Argon2 writes into it using caller-owned `Zeroizing<Vec<Block>>` memory. |
| `crypto::Mbx2Key` | Holds one shared master key and public wrapped bytes. Unwrap directly into protected storage. Derive short-lived subkeys into their final buffers. Wipe temporary plaintext on errors as well as success. |
| `VaultSaver` and backend | Drain callbacks, finish saves and join the worker before releasing session ownership. Failed shutdown retains the key and lock for a retry. The worker waits with a weak reference. |
| Data buffers | Protect chunk scratch, native read results, serialized indexes, decrypted journal and MBX1 snapshot with `Zeroizing`. Borrow legacy file contents during conversion. |

Enable zeroization features for Argon2, BLAKE2 and the Poly1305 dependency
used by the AEAD. Tests check the drop traits of the selected wrappers,
MAC and cipher. Weak references verify that wrapping material is released
after creation and the master key is released after saver shutdown and
drop. These tests avoid reading freed memory.

### Limits

[Zeroize](https://docs.rs/zeroize/latest/zeroize/) protects the owned
allocation when its destructor runs. This does not cover every temporary
inside dependencies, registers, stack spills, OS buffers, swap, crash
dumps, live VFS metadata, process termination without destructors or
copies made by applications reading the mount. Memory is not pinned.

[JavaScript strings are immutable](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Data_structures#string_type).
Clearing a form releases references. The WebView, Tauri IPC and serializers
can still hold copies beyond Rust's control. Copying a generated key is an
explicit user action. Clipboard managers may retain it. ManualBox does
not overwrite a user's clipboard in the background.

## Verification

Run the crypto, saver and state tests described in [development.md](../../development.md).
The state tests inject directory sync failures after index replacement
and check both recovery outcomes and exclusion during a conflicting edit.
The browser tests check form destruction on tray events and session changes
and verify that retry sends only the vault ID.
When adding a command, review its arguments, error paths, logging and
worker captures for secret copies.
