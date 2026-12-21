# ManualBox

ManualBox is a cross-platform desktop application (Linux, macOS, and Windows) built with **Tauri 2**, **Vue 3**, and **Rust** that mounts an encrypted in-memory userspace filesystem where reading any file requires interactive user approval showing the requesting process and file path.

## Features

- **Isolated per-access approval prompt (`manualbox-prompt`)**: Executed as a separate, maximally restricted binary (`capabilities/prompt.json` with `core:default` only, no crypto/FUSE/WinFsp code linked). Payloads are sent over `stdin` with a per-request 128-bit nonce echoed back on `stdout` (failing closed on crash, close, or unmount), displaying the requesting process name, PID, executable path, and target file path (with a 30-second per-process cache and direct I/O to prevent OS page-cache bypass).
- **Strong encrypted vault (`~/.manualbox`)**: Versioned `MBX1` format using XChaCha20-Poly1305 AEAD, supporting both **user-chosen passphrases (Argon2id)** and **auto-generated 256-bit keys**.
- **Automatic save-after-writes**: Writes are debounced and atomically persisted to disk automatically, plus flushed synchronously on unmount.
- **Cross-platform mount backends**:
  - **Linux**: Pure-Rust FUSE (`fuser`) with `fuse3`
  - **macOS**: Pure-Rust FUSE (`fuser`) with [macFUSE](https://macfuse.github.io/)
  - **Windows (x64 & ARM64)**: Delay-loaded [WinFsp](https://winfsp.dev/rel/) supporting both drive letters (e.g. `M:`) and folder mounts
- **System tray integration**: Closing the main window while mounted minimizes to the system tray and prevents accidental exit before unmounting.

## Migrating from Legacy ManualBox v0.x (Python)

Existing `~/.manualbox` vaults created by the Python v0.x version used Fernet + pickle. Export your files first with the standalone helper:

```sh
python3 scripts/export_legacy_vault.py --input ~/.manualbox --output ./exported
```

Move the old `~/.manualbox` aside, create a new vault in ManualBox, mount it, and copy your exported files into the new mount.

## Development & Packaging

See [development.md](development.md) for local setup and [docs/windows-release.md](docs/windows-release.md) for Windows signing and NSIS packaging.

## License

GPLv3+
