# ADR 0009 – Recovering an interrupted MBX1 upgrade

## Status

Accepted, 2026-12-21

## Context

An MBX1 vault is a single encrypted file. The replacement MBX2 vault is a
directory at the same path. Moving the original aside and installing the
directory requires two renames. A crash between them leaves the registered
path absent. Starting an empty vault there would conceal the user's data.

## Decision

Upgrade on unlock, under the sibling lock described in
[ADR 0008](0008-vault-registry-and-locking.md). Inspect for an interrupted
installation **before** interpreting a missing path as a possible new vault.
Fernet and pickle files still use the separate Python export tool.

1. Authenticate MBX1 with its original credential. Decode its original
   postcard schema, borrowing file contents from the decrypted snapshot.
   Validate the tree, assign a random blob ID to each file and preserve
   inode numbers, timestamps, permissions, extended attributes and symlinks.
2. Stage the new directory in the same parent as the original. Generate
   a new vault ID and random master key. Wrap it using the original MBX1
   key and KDF parameters. The ordinary MBX2 save protocol writes the
   encrypted chunks and metadata. Reopen using the supplied credential,
   compare the metadata, and check each chunk against its original bytes.
3. Publish a synced `<path>.mbx1.migrating` marker without replacing any
   existing file. Encrypt it with the original MBX1 credential. The marker
   binds the original ciphertext and the new encrypted index by their
   BLAKE2s digests. It carries a format tag, a random staging ID and an
   optional numeric backup suffix. Derive sibling names locally so a
   marker cannot supply arbitrary source or destination paths.
4. Rename the original to `<path>.mbx1.bak`. If that backup exists, use a
   timestamp suffix, incrementing it until unused. Rename the verified
   directory to the original path. Both operations require exclusive
   destination creation. Use Linux `RENAME_NOREPLACE`, macOS `RENAME_EXCL`
   or Windows `MoveFileExW` with write-through and no replacement flag.
   Sync the parent directory after each rename on Unix. On installation
   failure, attempt to restore the backup without overwriting anything.
5. Check the installed index digest and remove the marker. The opener takes
   the final directory lock and opens the installed vault before releasing
   the sibling lock. Report the backup location to the user.

### Restart

Authenticate the marker and check both digests. Verify the MBX2 tree and
all of its chunks before resuming. Accept only the following states.

| Registered path | Backup | Staging directory | Action |
|---|---|---|---|
| MBX1 file | Absent | Present | Complete both renames |
| Absent | MBX1 file | Present | Install the staged directory |
| MBX2 directory | MBX1 file | Absent | Finish verification and clear the marker |

On mismatched contents, missing pieces, conflicting files or a wrong
credential, preserve the available copies and report the error. A crash
before marker publication can leave a private encrypted staging directory.
The original file remains authoritative. Never infer ownership of unmarked
directories from their names or remove them automatically.

## Consequences

The original credential still unlocks the byte-for-byte MBX1 backup after
a later MBX2 credential change. Protect that backup separately. During this
one-time conversion memory use scales with the old snapshot. Disk use can
temporarily include the old vault, staged encrypted records and the final
blobs. Check estimated space before writing blobs and handle I/O errors at
every step. The estimate cannot reserve space or predict filesystem quotas.

## Verification

The migration tests use passphrase and raw-key fixtures produced by the
original writer. They verify contents, symlinks, extended attributes,
credential mode, backup collisions and interrupted installations. A child
process exits without running destructors after zero, one or two renames.
The next opener detects the marker before offering creation and recovers
the same files. Negative cases preserve the original and competing files.
