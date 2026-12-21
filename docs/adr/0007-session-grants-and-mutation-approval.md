# ADR 0007 – Session grants and mutation approval

## Status

Accepted, 2026-12-21. Extends [ADR 0003](0003-cross-platform-mount-backends-and-direct-io.md)
and [ADR 0004](0004-isolated-prompt-binary-and-capability-restriction.md).

## Context

A long copy can outlive an approval. A second vault may have an inode with
the same number. A file can also be renamed or replaced while its prompt is
open. Approvals must stay bound to the operation, process and vault the user
saw, even when the file handle remains open.

## Decision

### What an approval covers

Each mount has a separate `AccessController`. The user chooses one target
by default or all files in this vault for one process. The wider choice
applies only to the group in the last column.

| Operation | Single target | Vault-wide group |
| --- | --- | --- |
| Read | File inode | Read |
| Create | Parent directory and new name | Create, Write and Rename |
| Write or truncate | File inode | Create, Write and Rename |
| Rename | Source and destination entries, including their observed inodes | Create, Write and Rename |
| Delete | Directory entry and its inode | Delete |

A successful regular-file creation grants Write on the new inode until the
original Create deadline. A rename that replaces a different inode needs a
separate Delete approval on that destination. For example, an editor saving
through a temporary file can trigger Create, Rename and Delete prompts.

The default lifetime is 30 seconds. Each vault can set a default from 1 to
86400 seconds. The prompt also offers 10 minutes and one hour. Cache hits
keep the original monotonic deadline. A denial applies to one target and
operation for the shorter of the default and 30 seconds. It takes precedence
over a broader grant. A policy change clears all caches.

On Linux a positive single-file Read also permits a new process to reuse
the remaining time for that inode if its executable path, device and inode
match and its verified parent process is the same. The parent identity
includes its PID, start time, executable path, device and inode. The helper
shows the parent PID for eligible reads. The controller checks the parent
again after approval and before admitting a repeat read. PID 1 and unknown
parents do not qualify. This rule identifies an interpreter by its binary,
so scripts run by the same interpreter and parent can share a read grant.
Denials, mutations and vault-wide grants remain process-specific.

Mutation prompts are on by default. Turning them off leaves Read approval
in place. Directory listing, attribute queries, symlink target inspection and
metadata-only changes such as permissions, timestamps and extended attributes
do not prompt. Changes to file size still require Write when trapping is on.

### Request lifecycle

1. The backend captures the process identity and affected entries. Each
   identity includes a PID, OS start time and executable path. Unix also
   checks the executable device and inode. Linux resolves FUSE thread IDs
   to their process group leader via `Tgid`. Unverifiable identities fail
   closed.
2. On a cache miss the controller releases its locks before asking the
   shared FIFO dispatcher. The dispatcher starts the native helper and
   sends the operation, vault, process, paths, nonce and default duration
   over stdin.
   The 120-second deadline includes time in the queue. A successful child
   exit, matching ID and nonce, explicit Allow, valid scope and one
   of the offered durations are all required. Closing the window or pressing
   Escape in the dialog denies access.
3. Before admitting the operation, the controller rechecks identity, expiry
   and policy. Directory changes run under a per-mount namespace mutex.
   The backend compares both names and observed inodes again under that
   mutex. A change during the prompt aborts the operation. File data I/O
   uses inode identity and the saver's per-inode synchronization.
4. Admitted operations hold a shared policy guard through I/O. Unmount
   takes the exclusive guard to drain them and marks pending work cancelled.
   A token accompanies queued, starting and active prompts. Cancellation
   filters by registry ID and mount generation. The dispatcher terminates
   the affected child and discards late replies. A failed pre-unmount save
   can resume with a fresh token and empty caches.

### Native callbacks and limits

FUSE uses direct I/O on open and create, with an additional Read check on
macOS open. The VFS retains unlinked files until the last open reference is
released. Each new read or write callback must still pass authorization.

On Windows the [WinFsp callback contract](https://winfsp.dev/doc/WinFsp-API-winfsp.h/)
limits when the originating PID is available. Open and create capture the
verified opener. Rename uses the request PID when available. Other handle
operations use the opener, so a duplicated handle remains attributed to
that opener. A missing or changed opener identity prevents authorization.

WinFsp skips `SetDelete` for `FILE_DELETE_ON_CLOSE`. Open and create therefore
request Delete before accepting that option. Ordinary deletion requires
approval at `SetDelete(true)`, which can be cancelled by `SetDelete(false)`.
Cleanup completes the previously approved deletion only when the final
delete flag is present and the entry still points to the authorized inode.

Expiry applies when ManualBox admits each callback. It cannot revoke bytes
already returned to an application or intercept a read satisfied entirely
by a platform cache. Validate direct I/O and cache behavior on native systems.

## Verification

Run the access, process, prompt and backend tests from the repository root.

```sh
cargo test --manifest-path src-tauri/Cargo.toml --lib -- access:: process:: prompt:: backend:: --nocapture
```

Set `MANUALBOX_REQUIRE_LIVE_MOUNTS=1` on native test runners. Otherwise
an unavailable first mount emits a skip message. The tests cover concurrent
mounts, expiry on an open handle, denied and allowed replacement, changed
targets, credential rotation and remount. Unix also tests open-unlink.
Windows covers folder mounts, a drive letter, delete-on-close and cancelled
deletion. On each OS, check that the native prompt opens automatically
with the main window hidden. Test long paths, Escape, closing the dialog,
keyboard navigation and both scopes.
