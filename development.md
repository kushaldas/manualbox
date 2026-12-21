# Development Guide

ManualBox uses **Tauri 2 (Rust)** for the backend/filesystem engine and **Vue 3 + Vite + Pinia (`pnpm`)** for the frontend.

## Prerequisites

- **Rust** (stable 1.85+)
- **Node.js** (22+) and **pnpm**
- **just** (optional, for convenience targets in `justfile`)

### Linux

**Fedora:**

```sh
sudo dnf install webkit2gtk4.1-devel gtk3-devel libappindicator-gtk3-devel librsvg2-devel openssl-devel fuse3
```

**Debian / Ubuntu:**

```sh
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev fuse3
```

### macOS

- Xcode Command Line Tools (`xcode-select --install`)
- [macFUSE](https://macfuse.github.io/) installed and enabled in *System Settings → General → Login Items & Extensions*

### Windows (x64 & ARM64)

- Visual Studio Build Tools (MSVC C++ toolchain)
- [WinFsp](https://winfsp.dev/rel/) installed with the **Core** and **Developer** features (needed for delay-load linking at build time)

## Running Locally

```sh
pnpm install
pnpm tauri dev
```

## Running Tests

```sh
# Rust unit + FUSE integration tests
cd src-tauri && cargo test

# Python helper & Windows release script offline tests
python3 -B tests/test_export_legacy_vault.py -v
python3 -B tests/test_windows_release.py -v

# Frontend production build
pnpm build
```

## Architecture Decision Records

Key architectural and security decisions are documented in `docs/adr/`:

- [ADR 0001](docs/adr/0001-tauri-rust-cross-platform-architecture.md) — Tauri 2 and Rust cross-platform architecture
- [ADR 0002](docs/adr/0002-mbx1-vault-format-and-dual-auth.md) — Versioned `MBX1` vault format and dual authentication
- [ADR 0003](docs/adr/0003-cross-platform-mount-backends-and-direct-io.md) — Cross-platform mount backends (`fuser` and `winfsp`) and Direct I/O
- [ADR 0004](docs/adr/0004-isolated-prompt-binary-and-capability-restriction.md) — Isolated `manualbox-prompt` binary and capability restriction
- [ADR 0005](docs/adr/0005-debounced-atomic-save-after-writes.md) — Debounced atomic save-after-writes persistence

## Packaging

- **Linux RPM / DEB (Docker)**: `just build-rpm` / `just build-deb`
- **macOS DMG**: `just build-dmg` / `just build-dmg-signed`
- **Windows (x64 & ARM64)**: See [docs/windows-release.md](docs/windows-release.md)
