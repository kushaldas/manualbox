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
     `"windows": ["main"]`, and only the helper can return a positive access
     decision to the dispatcher.
   - The separate `manualbox-prompt` workspace member uses Serde and native
     controls from GTK on Linux, Win32 on Windows and AppKit on macOS. It
     has no Tauri commands, browser runtime, vault logic or mount backend.
   - The dispatcher opens the dialog automatically when the request reaches
     the front of the queue. The main window has no approval commands.
     Notifications omit the request details.

2. **Fail-closed `stdin`/`stdout` JSON protocol with per-request nonce**:
   - `PromptManager` (`src-tauri/src/prompt.rs`) runs a single FIFO dispatcher
     thread so only one `manualbox-prompt` child process is active at a time
     (while passing `queueLen` so the user sees pending request count).
   - Request metadata (`id`, random 128-bit hex `nonce`, `displayPath`,
     `processName`, `exePath`, `pid`, `queueLen`) is written as a single JSON
     line to the child's **`stdin`**—never via command-line arguments, so
     sensitive file paths never appear in `/proc/<pid>/cmdline` or process
     listings.
   - `manualbox-prompt` reads at most 64 KiB from `stdin`, renders the native
     dialog and writes a single JSON line with the ID, nonce, decision,
     duration and scope to `stdout`. It then flushes and exits. Closing the window emits `allow: false`.
   - The parent requires a successful exit, matching ID and nonce,
     and a valid decision. Any missing binary, crash, non-zero
     exit, invalid JSON, stray output, or nonce mismatch **fails closed to
     Deny (`false`)**.
   - `PromptManager::cancel_all()` (called on unmount/shutdown) immediately
     kills any active child process and denies all queued requests so OS
     filesystem threads never deadlock.

3. **Binary discovery and cross-platform packaging**:
   - `manualbox` requires the exact sibling filename `manualbox-prompt`
     (with `.exe` on Windows). Environment overrides, PATH lookup, symlinks
     and prefix matches are excluded. This assumes the installed directory
     and both executables are protected against replacement.
   - Linux (RPM/DEB/AppImage) and macOS (DMG) bundle `manualbox-prompt` as a
     Tauri `externalBin` via `src-tauri/tauri.bundle.conf.json` and
     `scripts/prepare_prompt_bin.py`.
   - Windows CI (`.github/workflows/windows-packages.yml`) and Fedora release
     tooling (`packaging/windows/release.py`, `installer.nsi`,
     `check-files.ps1`) build, Authenticode-sign, verify, zip, and install
     **both** `manualbox.exe` and `manualbox-prompt.exe`.

## Consequences

### Positive

- Strong OS process isolation between the approval dialog and the
  decrypted vault / filesystem daemon (analogous to `pinentry` or
  `ssh-askpass`).
- The parent sends the helper only the request and response identifiers.
  It exposes no vault keys, file contents or mount commands through this
  protocol.
- File paths never leak into OS process argument lists.
- Prompt crashes or hangs cannot crash the mounted filesystem; unmounting
  cleanly terminates any open prompt.

### Negative

- Each uncached request starts a fresh helper process. Native dialogs
  need separate checks for keyboard behavior and scope choices.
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
- `src-tauri/prompt-bin/src/main.rs`
- `src-tauri/src/prompt.rs`
- `scripts/prepare_prompt_bin.py` & `src-tauri/tauri.bundle.conf.json`
