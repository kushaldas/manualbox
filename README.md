# ManualBox

ManualBox mounts encrypted vaults as folders or Windows drives. When a
program needs permission to access a file, a native dialog opens automatically
and shows the vault, operation, path and requesting process. Each vault has
its own mount point, credentials and approval settings.

## Getting started

Install FUSE 3 on Linux, [macFUSE](https://macfuse.github.io/) on macOS,
or [WinFsp](https://winfsp.dev/rel/) on Windows. The desktop app and
`manualbox-prompt` helper must be installed together.

1. Select **Default Vault** to use `~/.manualbox`, or choose **Add Vault**
   to open an existing vault or register a new one. Choose separate
   locations for encrypted storage and the mount. Use an empty folder
   for the mount or an available Windows drive letter.
2. For a new vault, choose a passphrase or generate a 256-bit key. Save
   the credential securely before selecting **Create & Mount**. Lost
   credentials cannot be recovered. Clipboard history may retain copied keys.
3. For an existing vault, enter its credential and select **Unlock & Mount**.
   Access your files through the mount. Keep the encrypted directory intact.
   You can mount another vault without closing the first.
4. Use **Settings** to rename a vault or change approval settings. Unmount
   before changing the mount location or removing the entry from the list.
   Removing a registration leaves the encrypted files on disk.
5. Changes save automatically. **Save Now** flushes pending changes.
   Unmount before quitting or disconnecting storage. Closing the window
   while mounted hides it in the tray. The tray can save all vaults,
   unmount one or unmount all. If saving fails, keep the app open, check
   disk space and storage availability, and retry.

## Accessibility and desktop agents

Screen readers and AI agents with desktop control can use the operating
system's accessibility tree. Give a trusted tool the accessibility and
keyboard permissions it needs. ManualBox has no separate agent API.

- Select a vault in **Vaults**. Focus moves to its heading. Use Tab and
  Shift+Tab to move between controls and Space to toggle options.
- In **Add Vault**, enter paths directly and wait for the directory check.
  If the desktop tool cannot set text directly, focus the field and type.
- The native permission dialog runs in a separate process. Check the
  operation, vault, process, paths, duration and scope before choosing
  **Allow**. Escape denies the request when the dialog has focus.

An agent with desktop control can reveal credentials, read generated keys
and respond to approval prompts. Keep those actions under your control
unless you intend to delegate them. Revealed passphrases and keys in
password fields are masked again when focus leaves the field and its
visibility button.

## Approvals

Choose **Allow** or **Deny** directly in the permission dialog. A request
expires after two minutes, including time spent waiting in the queue.
ManualBox never asks for a passphrase or a key in a file access dialog.

The default grant covers one item for 30 seconds. Set a different default
in **Settings**, or choose 10 minutes or one hour in the prompt. Expiry is
checked on each filesystem request, including requests through an open
handle. Choose a longer duration for large transfers. A denial can cause
the requesting application to leave a partial copy.

On Linux, a single-file read approval also covers repeat runs of the
same executable from the same parent process. For example, run
`cat ~/secured/hello.txt` twice in one shell and approve the first read.
The second read uses the remaining time. A different shell or file needs
its own approval. This also applies to interpreters, so different scripts
started by the same parent with the same interpreter can share a read
approval. The prompt shows the parent PID when this applies.

A vault-wide grant covers the requesting process in the selected vault
for one group of operations.

| Group | Covered operations |
| --- | --- |
| Read | Read file contents |
| Modify | Create, write, truncate and rename |
| Delete | Delete an entry, including the destination of a replacement rename |

Creating a file also allows writing it until that approval expires.
An editor that saves via a temporary file can trigger multiple prompts.
Disabling mutation prompts for a vault leaves read approval enabled.
Listing names, querying metadata and metadata-only edits do not prompt.
On Windows some requests are attributed to the process that opened the
handle. Programs can keep copies of data they already read. See
[approval behavior and limits](docs/adr/0007-session-grants-and-mutation-approval.md).

## Storage, backups and sync

MBX2 keeps the encrypted metadata index in `vault.mbx` and encrypts file
contents in 64 KiB chunks under `blobs/`. Large files can be read in parts.
The host can see file counts, exact lengths and changes over time.
The local `manualbox/vaults.json` in your configuration directory contains
labels, paths and settings. The lock records a hostname, PID and start time.
Activity in the app can show process names and paths.

**Back up the entire unmounted vault directory.** Leave journal, staging
and lock files alone. On restart ManualBox checks for an interrupted save
before serving files. If recovery reports a conflict, preserve all copies
and check that the storage volume is complete.

**Use one host at a time.** Unmount and finish syncing on the first host,
then wait for the other host to finish receiving changes before unlocking.
A local lock cannot prevent concurrent work on separate replicas. Use
**Take Over Lock** only after confirming the other host has stopped.
Avoid syncing live vaults.

**Change Passphrase / Key** updates the master key wrapper and encrypted
index. It works while mounted or unmounted. Old backups and saved copies
of the index still work with their original credentials. For a suspected
key disclosure, move files into a newly created vault. See
[key handling and cleanup limits](docs/adr/0010-key-lifecycle-and-zeroization.md).

## Opening older vaults

**MBX1 files** upgrade automatically on unlock. Make an independent backup
first. Allow memory for the old snapshot and disk space for the original,
staging and encrypted blobs. The same credential opens the new MBX2
directory at the old path. Activity shows the retained original, normally
`~/.manualbox.mbx1.bak`. If interrupted, unlock with the original credential
to resume. Older releases require the MBX1 backup.

**Python v0.x vaults** use Fernet and pickle. For a trusted vault, export
to a private location with the standalone helper.

```sh
python3 scripts/export_legacy_vault.py --input ~/.manualbox --output ./exported
```

The export contains plaintext. Move the old vault aside, create a new vault,
copy the exported files into the mount and verify them before cleanup.

## Development and packaging

See [development.md](development.md) for a code walkthrough, setup, tests
and design records. See [Windows releases](docs/windows-release.md) for
signing and NSIS packaging.

## License

GPLv3+
