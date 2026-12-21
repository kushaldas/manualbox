# ADR 0006 – Disk-backed MBX2 vaults and concurrent mounts

## Status

Accepted, 2026-12-21. Supersedes the active storage format in
[ADR 0002](0002-mbx1-vault-format-and-dual-auth.md) and the whole-vault
save in [ADR 0005](0005-debounced-atomic-save-after-writes.md).

## Context

MBX1 held every file in memory and rewrote the vault after small edits.
A second mount doubled that cost for equally sized vaults. Splitting data
from metadata creates another problem. Replacing an index atomically does
little good if a crash has already destroyed the old file contents.

## Decision

Each mount owns its tree, saver, access controller, backend handle and
exclusive lock. The process shares a registry, tray and prompt queue.
The registry ID selects a session. The on-disk ID binds encrypted data
to the vault, independently of its name or mount path. See
[ADR 0007](0007-session-grants-and-mutation-approval.md) and
[ADR 0008](0008-vault-registry-and-locking.md).

### Layout

All integers in fixed headers and chunk positions are little endian.
Encryption uses XChaCha20-Poly1305. Each seal generates a fresh 24-byte
random nonce and appends a 16-byte tag to the ciphertext.

| File | Contents |
| --- | --- |
| `vault.mbx` | Public header, wrapped master key, encrypted postcard metadata |
| `blobs/ab/ab….mbxf` | One file per random 16-byte blob ID, encoded as 32 lowercase hex digits and grouped by its first two digits |
| `.stage-<random hex>` | Appended encrypted chunk records awaiting publication |
| `pending.mbx` | Encrypted redo journal for a batch in progress |
| `vault.lock` | Stable local lock and visible owner record |

The index header contains `MBX2`, version 2 (one byte), KDF identifier
(one byte), random 16-byte vault ID and 4-byte chunk size 65536. For
Argon2id (1), append three 4-byte costs in memory, time, lanes order and
a 16-byte salt. Raw-key mode (2) has no extra fields. The 72-byte master
key slot follows the header. See [ADR 0010](0010-key-lifecycle-and-zeroization.md)
for authenticated data, key derivation and rewrapping.

The encrypted snapshot contains the next inode number, IDs of unlinked
open blobs and a sorted map of reachable inodes. File nodes contain an ID
and logical size. Names, timestamps, permissions, extended attributes and
symlink targets stay in the snapshot. Reject invalid trees, duplicate blob
IDs, trailing bytes and indexes larger than 256 MiB.

An MBXF header contains `MBXF`, version 1, three zero bytes, the 16-byte
blob ID, the 4-byte chunk size and four zero bytes. For logical size `s`
and zero-based chunk `i` the layout is

```text
offset(i) = 32 + i * (65536 + 40)
length(s) = 32 + s + 40 * ceil(s / 65536)
AAD(i)    = vault_id || blob_id || u64_le(i)
```

An empty file still has a header. The last chunk is unpadded. Validate
headers and exact lengths on mount and authenticate requested chunks
before returning data. A partial overwrite authenticates the old record
before editing it. Truncate rewrites a retained partial chunk. Extension
encrypts zeros across any gap, including after shrink and regrowth.

### Save and recovery

Ordinary file operations take a shared batch guard, then a per-inode
mutex. They release the VFS lock for disk I/O. Each write appends encrypted
records to a scratch file and publishes its new offset map in memory only
after the entire request succeeds. A failed append tries to truncate the
scratch tail. Earlier offsets still work if reclaiming the space fails.

The saver waits for 500 ms of quiet or two seconds from the first dirty
notification. Flush, Save Now, unmount and credential changes serialize
with background work through the same writer. These are scheduling targets,
not deadlines for completing disk I/O.

1. Take the exclusive batch guard and snapshot the revision, metadata and
   retired IDs. Namespace edits made after the snapshot stay dirty.
   Stop if the current encrypted index differs from the one opened or
   last published, or if an unexpected journal exists.
2. For a metadata-only save, atomically replace the index. Otherwise sync
   scratch files and their directory. Publish `pending.mbx` through a
   synced temporary file and atomic replacement. Its authenticated payload
   binds the previous encrypted index's BLAKE2s-256 digest, the complete
   candidate encrypted index, changed files, original and final lengths,
   scratch IDs, offsets, 16-byte record digests and retired IDs.
3. Replay the selected records at fixed offsets, checking their digests.
   Set final lengths, validate headers, sync blobs and new directory entries,
   then atomically replace and sync the index.
4. Remove only explicitly retired blobs. Unlink and replacement retain an
   inode while a handle is open. Removing the final name sets its link
   count to zero and updates its change time immediately. An authenticated
   list permits reclamation after a restart, when those handles no longer
   exist.
5. Remove the journal, sync the directory, then discard scratch files.
   Acknowledge the saved revision only after the commit succeeds.

Before the journal is published, a crash leaves the previous generation
intact. After publication the journal and scratch files are required for
recovery. Under the lock, accept a journal only alongside its exact old
or new index. Replay is idempotent even after a partial overwrite or
truncate. Stop on missing data, authentication failure or a conflicting
index. A live saver retains an attempted publication after an error and
reconciles it on retry before permitting further file I/O. Preserve
unknown files because a sync client could have delivered only part of a
vault. This can leave encrypted scratch files after a crash.

### Alternatives and consequences

An undo journal would require copying old tails before truncation and
coordinating rollback of each failed request. Staging new ciphertext
keeps committed data untouched until a durable replay plan exists.
The price is temporary disk space for all staged records, including
superseded writes, and a second write on commit. The journal is limited
to 512 MiB. The handle cache holds up to 64 files per vault, with extra
handles during active I/O. Memory includes metadata, per-dirty-chunk
offsets and digests, journal and index buffers, and a chunk plus request
and response buffers per I/O. Migration still needs the old snapshot.

File count, exact lengths and update timing are observable. Authentication
does not establish freshness against replay of an older valid vault or
record. A local lock cannot serialize independent replicas. Directory
sync is performed on Unix. Windows uses file sync and replacement without
a directory sync guarantee. Process termination tests exercise restart
logic. Power loss and filesystem-specific durability require separate
native validation.

## Verification

See `blob_store::tests` for interrupted publication and injected write and
sync failures, `saver::tests` for retry and rewrap, and `backend::tests`
for simultaneous mounts. [ADR 0009](0009-mbx1-migration.md) covers upgrade
and recovery of an MBX1 file.
