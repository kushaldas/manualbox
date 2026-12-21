# ADR 0004: Isolated Prompt Binary (`manualbox-prompt`) and Capability Restriction

## Status

Accepted. [ADR 0007](0007-session-grants-and-mutation-approval.md) updates the helper protocol and cancellation rules.

## Date

2026-12-21

## Context

In the initial Tauri prototype, the access-approval dialog was implemented as
a secondary `"prompt"` `WebviewWindow` inside the main `manualbox` process,
sharing the same Tauri process, capability manifest, and IPC command surface
as the main vault controller.

Keeping the click dialog in the same process as the encrypted vault and FUSE /
WinFsp backend weakens isolation:

- The prompt WebView shared an address space with decrypted VFS contents and
  the unlocked 256-bit `VaultKey`.
- Shared capabilities meant the prompt window was only separated by frontend
  routing rather than an OS process boundary and distinct Tauri ACL manifest.
- Any crash, freeze, or WebView bug in the prompt dialog could destabilize
  the mounted filesystem process.

## Decision

Split the access-approval click dialog into a **separate, maximally restricted
executable binary (`manualbox-prompt` / `manualbox-prompt.exe`)** executed on
demand by the main `manualbox` backend:

1. **Capability separation**:
   - `src-tauri/capabilities/default.json` is restricted exclusively to
     `"windows": ["main"]`, and all prompt IPC commands are removed from the
     main `manualbox` binary.
   - `src-tauri/prompt-bin/` is a separate Cargo workspace member
     (`manualbox-prompt`) whose `Cargo.toml` links **only** `tauri`, `serde`,
     and `serde_json`—zero cryptographic crates, zero FUSE/WinFsp backends,
     and zero `dialog`, `opener`, `notification`, or `fs` plugins.
   - `src-tauri/prompt-bin/capabilities/prompt.json` grants only
     `"core:default"` to `"windows": ["prompt"]`, and its `invoke_handler`
     exposes only `get_pending_prompt` and `respond_access_prompt`.

2. **Fail-closed `stdin`/`stdout` JSON protocol with per-request nonce**:
   - `PromptManager` (`src-tauri/src/prompt.rs`) runs a single FIFO dispatcher
     thread so only one `manualbox-prompt` child process is active at a time
     (while passing `queueLen` so the user sees pending request count).
   - Request metadata (`id`, random 128-bit hex `nonce`, `displayPath`,
     `processName`, `exePath`, `pid`, `queueLen`) is written as a single JSON
     line to the child's **`stdin`**—never via command-line arguments, so
     sensitive file paths never appear in `/proc/<pid>/cmdline` or process
     listings.
   - `manualbox-prompt` reads at most 64 KiB from `stdin`, renders
     `AccessPromptView.vue`, writes a single JSON line
     `{"id": ..., "nonce": ..., "allow": true|false}` to `stdout` (using an
     `AtomicBool` guard so at most one decision is emitted), flushes, and
     exits. Closing the window emits `allow: false`.
   - The parent verifies `exit_status.success()` AND exact `id` + `nonce`
     equality before returning `true`. Any missing binary, crash, non-zero
     exit, invalid JSON, stray output, or nonce mismatch **fails closed to
     Deny (`false`)**.
   - `PromptManager::cancel_all()` (called on unmount/shutdown) immediately
     kills any active child process and denies all queued requests so OS
     filesystem threads never deadlock.

3. **Binary discovery and cross-platform packaging**:
   - `manualbox` locates `manualbox-prompt` via `MANUALBOX_PROMPT_BIN` →
     sibling binary next to `std::env::current_exe()` → sidecar triple name →
     `PATH`.
   - Linux (RPM/DEB/AppImage) and macOS (DMG) bundle `manualbox-prompt` as a
     Tauri `externalBin` via `src-tauri/tauri.bundle.conf.json` and
     `scripts/prepare_prompt_bin.py`.
   - Windows CI (`.github/workflows/windows-packages.yml`) and Fedora release
     tooling (`packaging/windows/release.py`, `installer.nsi`,
     `check-files.ps1`) build, Authenticode-sign, verify, zip, and install
     **both** `manualbox.exe` and `manualbox-prompt.exe`.

## Consequences

### Positive

- Strong OS process isolation between the click prompt WebView and the
  decrypted vault / filesystem daemon (analogous to `pinentry` or
  `ssh-askpass`).
- `manualbox-prompt` cannot access vault keys, file contents, mount/unmount
  commands, native file dialogs, or URL openers even if the WebView were
  compromised.
- File paths never leak into OS process argument lists.
- Prompt crashes or hangs cannot crash the mounted filesystem; unmounting
  cleanly terminates any open prompt.

### Negative

- Spawning a fresh Tauri WebView process incurs a small startup delay
  (~150–300 ms) on each uncached file access (mitigated by the 30-second
  per-`(inode, pid)` cache).
- Packaging pipelines must ship and sign two binaries (`manualbox` and
  `manualbox-prompt`) on every target platform.

## Alternatives Considered

### Keep a secondary window in-process with split Tauri capabilities

Simpler to bundle and marginally faster to show, but leaves the prompt
WebView inside the same OS process as the unlocked vault key and decrypted
in-memory filesystem.

### Pass prompt details via CLI arguments

Rejected because command-line arguments are readable by other processes/users
via `/proc` or OS process inspection tools, leaking private file paths inside
the encrypted vault.

### Use OS-native modal dialogs (`zenity` / `osascript` / `MessageBoxW`)

Rejected because native shell utilities differ in availability and behavior
across Linux desktops, lack consistent rich formatting (process name, PID,
executable path, queue indicator), and introduce external runtime
dependencies.

## References

- `src-tauri/capabilities/default.json`
- `src-tauri/prompt-bin/Cargo.toml`
- `src-tauri/prompt-bin/capabilities/prompt.json`
- `src-tauri/prompt-bin/src/main.rs`
- `src-tauri/src/prompt.rs`
- `scripts/prepare_prompt_bin.py` & `src-tauri/tauri.bundle.conf.json`
