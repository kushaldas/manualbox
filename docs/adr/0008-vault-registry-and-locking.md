# ADR 0008 – Vault registration, path reservations and local locking

## Status

Accepted, 2026-12-21

## Context

Multiple vaults can be mounted in one process, and two application instances
can try to open the same vault. Migration changes a single file into a directory
at the same path. A lock stored only in the directory cannot cover that change.
A synchronized replica may also arrive with an owner record from another host.

## Decision

### Local registry

Store version 1 of `vaults.json` in the user's configuration directory under
`manualbox`, falling back to `~/.config/manualbox`. Create the default entry
for `~/.manualbox` only when the registry file is absent. An empty list stays
empty. Report invalid or unsupported files and preserve them for recovery.

Each entry has a random local ID, label, storage path, mount path and mode,
default approval lifetime, mutation policy and a flag recording whether the
vault already exists. The local ID can be assigned before creating the vault.
The authenticated ID in the encrypted storage format identifies the vault
itself. There are no passwords, generated keys or approval grants in the
registry. Labels and paths are visible to anyone who can read the file.

Registry writers lock a sibling file, reload the latest entries, apply the
edit and atomically replace the registry with a synced temporary file. The
registry file uses mode `0600` on Unix. Removing a registration only edits
this list. A missing volume for a previously opened vault is an availability
error and must never trigger automatic creation.

Listing vaults and resolving an unmounted entry each read the persisted
registry. This picks up a policy or mount target changed by another instance
even between a refresh and an unlock. A read error stops the operation.
Active mounts keep their pinned configuration until unmount so an external
edit or removal cannot redirect a live handle or hide it from the tray.

### First creation

Under the sibling lock, stage the encrypted initial index in the parent
directory. Recheck the target after deriving the key. Preserve a preexisting
empty directory and publish `vault.mbx` without replacing any existing file.
Create `blobs/` only after publishing the index.

A crash before publication leaves the vault path missing or empty, so
creation can be retried. A private encrypted temporary file may remain
beside the vault. After publication the path is recognizable as MBX2.
Unlock can finish creating `blobs/` only after authenticating the initial
root-only tree, checking that no other inode has ever been allocated and
excluding a pending save or unlinked blobs. Missing storage in a populated
vault still requires recovery of the original files.

### Reserving paths

Resolve existing ancestors and append any as-yet missing components. Compare
paths by component so `/mnt/work` conflicts with `/mnt/work/data` while
`/mnt/workshop` remains independent. Normalize drive letters and Windows
extended path prefixes. On macOS and Windows compare case-insensitively,
including when a directory does not yet exist. Reject storage inside mount
targets and the reverse, including overlaps with other vaults. Compute these
paths before taking the session mutex. Reserve both paths in one critical
section before starting a mount and retain the reservation during teardown.

### Exclusive ownership

1. Open a persistent sibling file named `<name>.manualbox.lock` before
   creating, migrating or recovering a vault. That file stays at the same
   location through both installation renames. The parent must be writable.
2. Acquire `vault.lock` inside the installed directory before releasing the
   sibling lock. Use nonblocking exclusive `flock` on Unix and `LockFileEx`
   on Windows. Reject links and non-regular lock files. A live OS lock always
   prevents mounting and changing credentials through another instance.
3. With the OS lock held, inspect the previous owner. A same-host record
   with a free OS lock is stale. A foreign record requires a takeover warning
   with the hostname, PID and starting time. A retry applies to the same
   record at the same path for five minutes. A different record requires a
   fresh decision. Reject malformed or oversized records.
4. Publish the local record after successful authentication and a second
   owner check. This leaves foreign metadata intact on a wrong password.
   Keep the OS lock until the backend and persistence worker finish. Clear
   the local record while holding the lock, then close the handle. Leave
   the empty lock file in place. Unlinking it can split contenders between
   two different files.

## Consequences

The OS releases locks after process death. Local exclusion depends on all
writers honoring these locks and on the underlying filesystem supporting
them. A hostname can change or be shared by multiple machines. Owner records
are plain JSON and carry no guarantee that a remote process has stopped.
Replicas have different lock files and can acquire their local locks at the
same time. Unmount on the first machine, let synchronization finish on both
machines and only then open on the second. Preserve divergent copies and
resolve conflicts before attempting a takeover.

## Verification

Run the `registry::tests`, `state::tests`, `migration::tests` and
`vault_lock::tests` modules. They cover interruptions on both sides of
initial index publication, first use, persistence across competing
editors, invalid registries, aliases,
nested paths, lock handoff across migration, process termination without
destructors, takeover after a changed record and rejection of linked lock
files. Drive-letter comparison also runs on Windows.
