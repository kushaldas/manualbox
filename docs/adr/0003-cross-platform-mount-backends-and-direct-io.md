# ADR 0003: Cross-Platform Mount Backends (`fuser` and `winfsp`) and Direct I/O

## Status

Accepted. [ADR 0007](0007-session-grants-and-mutation-approval.md) updates request authorization and handle lifetimes.

## Date

2026-12-21

## Context

ManualBox's defining security property is that **every file read is
intercepted and attributed to the requesting process (PID and executable)**,
requiring explicit user approval (cached per `(file, pid)` for 30 seconds).

Supporting Linux, macOS, and Windows (`x64` and `arm64`) introduces three
platform-specific challenges:

1. **Kernel page caching**: On Linux and macOS, standard FUSE mounts allow the
   kernel page cache to satisfy repeated reads without calling back into
   userspace, which can bypass the 30-second approval TTL. On Windows, the
   Cache Manager can similarly serve cached data or issue lazy reads from the
   `System` process (PID 4) rather than the originating application.
2. **Process ID attribution**:
   - On Linux/macOS FUSE, `Request::pid()` provides the caller PID on every
     operation.
   - On Windows WinFsp, `FspFileSystemOperationProcessIdF()` is valid during
     `Create`/`Open`/`Rename`, whereas `Read` may execute outside the
     originating process context. Meanwhile, Windows Explorer opens files
     frequently with `FILE_READ_ATTRIBUTES` without reading file contents, so
     prompting unconditionally on every `open()` would spam the user while
     browsing folders.
3. **Build and runtime dependencies**: Requiring C `libfuse` headers complicates
   Linux/macOS builds, and hard-linking `winfsp-*.dll` on Windows would crash
   `manualbox.exe` on startup if a user has not installed WinFsp yet.

## Decision

Implement a thin `backend` abstraction (`src-tauri/src/backend/mod.rs`) with
two native Rust backends sharing `Arc<RwLock<Vfs>>`, `Arc<VaultSaver>`, and
`Arc<AccessController>`:

1. **Linux and macOS — Pure-Rust `fuser` (`src-tauri/src/backend/unix_fuse.rs`)**:
   - Use `fuser` (`0.23`), which communicates directly with `/dev/fuse` /
     `fusermount3` (Linux) and `macFUSE` (macOS) without linking C `libfuse`
     headers at compile time.
   - Return `FopenFlags::FOPEN_DIRECT_IO` on `open()` and `create()` so the
     kernel page cache does not bypass userspace `read()` after the 30-second
     TTL expires.
   - Authorize `(ino, req.pid())` in `read()` (and also on `open()` on macOS
     to guard against aggressive Finder/UBC behavior), releasing the `Vfs`
     lock before invoking `AccessController::authorize()`.
   - Run with multiple FUSE worker threads (`n_threads = Some(4)`) so
     unrelated metadata lookups do not stall while one read waits for user
     approval.

2. **Windows `x64` and `arm64` — Delay-loaded `winfsp` (`src-tauri/src/backend/windows_winfsp.rs`)**:
   - Link WinFsp with `winfsp::build::winfsp_link_delayload()` in
     `src-tauri/build.rs` and enable the `system` feature so
     `winfsp::winfsp_init()` checks both `SOFTWARE\WOW6432Node\WinFsp`
     (x64) and `SOFTWARE\WinFsp` (ARM64) at runtime.
   - If WinFsp is missing, `manualbox.exe` still starts normally and displays
     an actionable prerequisite banner with a download link.
   - Support **both** mount modes:
     - **Drive Letter** (default, enumerating free letters via
       `GetLogicalDrives()` and preferring `M:`).
     - **NTFS Folder Path** (validating parent existence; if the user selects
       an existing *empty* directory, temporarily removing the placeholder
       before `FileSystemHost::mount()` and recreating it on unmount to match
       WinFsp's directory-mount semantics).
   - Configure `VolumeParams` with `file_info_timeout(0)` and
     `flush_and_purge_on_cleanup(true)`.
   - Capture `opener_pid = FspFileSystemOperationProcessIdF()` synchronously
     in `open()` and store it in the handle's `WinFspFileContext`. Enforce
     `AccessController::authorize(ino, display_path, opener_pid)` in `read()`.

3. **Process inspection (`src-tauri/src/process.rs`)**:
   - Linux: `/proc/<pid>/comm` and `/proc/<pid>/exe`.
   - macOS: `libproc` (`proc_pid::name` and `proc_pid::pidpath`).
   - Windows: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
     `QueryFullProcessImageNameW`.
   - Missing or exited processes (`pid == 0` or lookup failure) are denied
     immediately.

## Consequences

### Positive

- True per-process read interception works across Linux, macOS, and Windows
  without false prompts during Windows Explorer folder listings.
- Disabling page caching (`FOPEN_DIRECT_IO` / `flush_and_purge_on_cleanup`)
  ensures the 30-second allow TTL is respected reliably.
- No C `libfuse-dev` dependency on Linux/macOS builds; graceful startup and
  missing-driver UX on Windows when WinFsp is not yet installed.
- Clean programmatic unmount via `BackgroundSession::umount_and_join()` and
  `FileSystemHost::unmount()` instead of shelling out to `fusermount` or
  `diskutil`.

### Negative

- `FOPEN_DIRECT_IO` trades away kernel page-cache read throughput for
  security enforcement; this is acceptable for an in-memory encrypted vault
  holding sensitive user files.
- Windows CI runners must install the WinFsp Developer SDK so delay-load
  import libraries exist at link time.
- On macOS, `macFUSE` (rather than `FUSE-T` over local NFS) is required for
  reliable client PID attribution.

## Alternatives Considered

### Local WebDAV server on Windows

Rejected because Windows routes WebDAV I/O through the `WebClient`
(`svchost.exe`) service, losing the originating application PID entirely.

### Dokany on Windows

Rejected in favor of WinFsp because WinFsp has cleaner delay-load and native
ARM64 support, active maintenance, and proven desktop adoption (e.g.,
Cryptomator, rclone).

### Prompt on every Windows `open()` call

Rejected because Explorer, thumbnailers, and shell extensions frequently open
files for attributes only without reading bytes, which would cause constant
false prompts. Capturing the PID in `open()` and prompting in `read()` gives
accurate attribution with minimal noise.

## References

- `src-tauri/src/backend/mod.rs`
- `src-tauri/src/backend/unix_fuse.rs`
- `src-tauri/src/backend/windows_winfsp.rs`
- `src-tauri/src/process.rs`
- `src-tauri/build.rs`
