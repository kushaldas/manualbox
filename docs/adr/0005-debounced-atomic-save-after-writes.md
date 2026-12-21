# ADR 0005: Debounced Atomic Save-After-Writes Persistence

## Status

The debounce policy remains in use. [ADR 0006](0006-mbx2-chunked-disk-vault-and-multi-mount.md) replaces whole-vault persistence with journaled commits.

## Date

2026-12-21

## Context

ManualBox v0.x kept all file contents in memory and only persisted
`~/.manualbox` when the user explicitly clicked **Unmount**, writing directly
over the target file with `open(self.storagepath, "wb")`.

That approach had two major reliability hazards:

1. **Data loss on crash or power loss**: Any files written during a long
   mounted session were lost completely if the application crashed, the
   machine lost power, or the user logged out without unmounting first.
2. **Vault corruption on interrupted write**: Truncating and overwriting
   `~/.manualbox` in place meant an I/O error or crash mid-write could destroy
   the previous valid encrypted vault.

At the same time, rewriting and re-encrypting the entire vault synchronously
on every single 4 KiB filesystem `write()` call would stall interactive
editors and large file copies.

## Decision

Implement a dedicated background `VaultSaver` (`src-tauri/src/saver.rs`) with
revision tracking and cross-platform atomic replacement:

1. **Monotonic revision counter**:
   - Every mutating `Vfs` operation (`create_file`, `mkdir`, `symlink`,
     `write`, `truncate`, `setattr`, `unlink`, `rmdir`, `rename`, `setxattr`,
     `removexattr`) increments `Vfs::revision` and calls
     `VaultSaver::notify_dirty()`.

2. **Debounced background saves**:
   - `VaultSaver` runs on a dedicated OS thread synchronized by a
     `(Mutex, Condvar)` pair (independent of Tokio runtime context so FUSE
     and WinFsp worker threads can notify it safely).
   - Writes are coalesced using a **500 ms quiet window** after the latest
     mutation, bounded by a **2000 ms maximum delay** from the first unsaved
     mutation so sustained writes still reach disk promptly.

3. **Out-of-lock encryption and atomic disk replacement**:
   - The saver acquires a brief `Vfs` read lock solely to clone/serialize the
     snapshot and record its `revision`, then **releases the `Vfs` lock**
     before encrypting and writing to disk.
   - `crypto::atomic_write_file` creates a `tempfile::NamedTempFile` in the
     vault's parent directory, sets `0o600` permissions on Unix, writes the
     encrypted bytes, calls `sync_all()`, and atomically replaces the target
     file via `persist()` (which handles atomic replace on both Unix and
     Windows).
   - Each save logs an entry in the activity log; write failures (e.g., disk
     full) are surfaced immediately as error events without discarding
     in-memory state.

4. **Synchronous flush guarantees**:
   - `unmount_active()` calls `saver.flush_now()` before tearing down the OS
     mount and calls `saver.shutdown()` after unmount.
   - `fsync()` (FUSE) and `flush()` (WinFsp), plus the UI/tray **Save Now**
     action, invoke `saver.flush_now()` synchronously.

## Consequences

### Positive

- User writes are automatically encrypted and durably persisted within
  0.5–2 seconds without blocking filesystem calls during bursty writes.
- Atomic temp-file + `sync_all()` + `persist()` ensures the on-disk
  `~/.manualbox` is always either the previous valid snapshot or the new valid
  snapshot—never a truncated half-written file.
- Unmounting and `fsync` still provide strict synchronous durability.

### Negative

- Because the vault is stored as a single encrypted snapshot file, memory and
  I/O cost per save scales linearly with total vault size (matching the
  single-file design of ManualBox; intended for sensitive documents and keys
  rather than multi-gigabyte media archives).

## Alternatives Considered

### Save only on unmount

Rejected because unexpected reboots, OOM kills, or crashes would silently
discard all changes made during a session.

### Synchronous save on every `write()` syscall

Rejected because editors and file managers issue many small sequential
`write()` + `setattr()` calls when saving a single file, which would trigger
dozens of redundant full-vault serializations and `fsync()` operations.

### Block-level / chunked encrypted directory store

Deferred to keep the vault as a single portable encrypted `~/.manualbox` file
that does not leak file counts, directory structure, or individual file sizes
to the host filesystem.

## References

- `src-tauri/src/saver.rs` — `VaultSaver` debouncing, `flush_now()`,
  `shutdown()`
- `src-tauri/src/crypto.rs` — `atomic_write_file()`
- `src-tauri/src/vfs.rs` — `Vfs::revision()` and `Vfs::snapshot_bytes()`
