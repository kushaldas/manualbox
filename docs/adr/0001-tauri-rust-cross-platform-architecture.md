# ADR 0001: Tauri 2 and Rust Cross-Platform Architecture

## Status

Accepted. [ADR 0006](0006-mbx2-chunked-disk-vault-and-multi-mount.md) updates the storage and session model.

## Date

2026-12-21

## Context

ManualBox v0.x was written in Python 3 using PyQt5, `fusepy`, `psutil`, and
`cryptography.Fernet`. That stack had several structural limitations for
end-user desktop releases:

- Distribution required bundling a Python interpreter, PyQt5/Qt5 shared
  libraries, and `libfuse` bindings (via PyInstaller on macOS and distro
  packages on Linux), making builds fragile across OS upgrades.
- `fusepy` supported only Linux and macOS; Windows (`x64` and `arm64`) was not
  supported.
- The flat path-dictionary filesystem implementation had correctness issues
  with nested directory renames, `rmdir` non-empty checks, and `st_nlink`
  accounting.
- The maintainer's sibling desktop project (`tugpgp`) already established a
  proven Tauri 2 + Vue 3 + Rust structure, Docker RPM/DEB builders, macOS DMG
  notarization targets, and an attested GitHub Actions + Fedora signing/NSIS
  release pipeline for Windows `x64` and `arm64`.

## Decision

Rewrite ManualBox on a fresh `rust` branch using **Tauri 2 (Rust)** for the
filesystem, cryptography, process inspection, and system tray backend, paired
with **Vue 3 + Vite + Pinia (`pnpm`)** for the desktop UI, targeting **Linux,
macOS, and Windows (`x64` and `arm64`)**:

1. **Platform-independent Rust core (`src-tauri/src/`)**:
   - `crypto.rs`: Vault encryption, key derivation, and atomic persistence.
   - `vfs.rs`: Proper POSIX-like inode-based in-memory virtual filesystem with
     portable UTF-8 names and optional case-insensitive lookup for Windows.
   - `saver.rs`: Debounced background vault persistence worker.
   - `access.rs`: 30-second `(inode, pid)` allow/deny cache decoupled from the
     UI through the `AccessPrompter` trait.
   - `process.rs`: OS-specific PID-to-process-name/executable resolution.
2. **Thin OS mount backend layer (`src-tauri/src/backend/`)**:
   - `unix_fuse.rs` (`#[cfg(unix)]`) for Linux and macOS.
   - `windows_winfsp.rs` (`#[cfg(windows)]`) for Windows `x64` and `arm64`.
3. **Isolated prompt binary (`src-tauri/prompt-bin/`)**:
   - Separate Cargo workspace crate compiled into `manualbox-prompt` (see
     ADR 0004).
4. **Release and packaging parity with `tugpgp`**:
   - Linux RPM and DEB Dockerfiles + AppImage.
   - macOS DMG signing and notarization via `justfile`.
   - Windows `x64`/`arm64` GitHub Actions builds with Sigstore build
     provenance attestations, plus Fedora-based Authenticode signing and NSIS
     packaging (`packaging/windows/`).

## Consequences

### Positive

- Native, self-contained executables across Linux, macOS, and Windows (`x64`
  and `arm64`) without shipping a Python runtime or Qt5.
- Clean separation of concerns: the entire crypto, VFS, saver, and access
  control core is unit-tested in Rust without requiring a GUI.
- Inode-based `Vfs` eliminates the directory-rename, `rmdir`, and `st_nlink`
  bugs of the v0.x flat dictionary design.
- Shared tooling, CSS design tokens, and release scripts reduce maintenance
  overhead alongside `tugpgp`.

### Negative

- End users still require a platform filesystem driver/runtime: `fuse3` on
  Linux, `macFUSE` on macOS, and `WinFsp` on Windows (detected at startup and
  surfaced with an install banner in the UI and NSIS installer).
- The `rust` branch replaces the Python source tree rather than maintaining
  two parallel implementations; legacy Python code remains preserved on
  `master`.

## Alternatives Considered

### Keep Python and migrate to PySide6 + WinFsp ctypes

Rejected because cross-platform packaging (especially signed macOS DMGs and
Windows `x64`/`arm64` installers) remains significantly heavier and more
error-prone with bundled Python runtimes, and `pickle` + GIL threading made
safe concurrent filesystem handling harder.

### Build a pure-Rust native GUI (egui / iced / GTK4)

Rejected because Tauri 2 + Vue 3 directly matches `tugpgp`'s established
toolchain, accessibility support, styling system, and packaging pipeline
across all three desktop operating systems.

## References

- `src-tauri/Cargo.toml` — Cargo workspace (`manualbox` + `manualbox-prompt`)
- `src-tauri/src/backend/mod.rs` — Platform backend abstraction
- `justfile`, `Dockerfile.rpm`, `Dockerfile.deb`, `docs/windows-release.md`
