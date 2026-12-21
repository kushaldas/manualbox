# Development Guide

ManualBox uses **Tauri 2 (Rust)** for the backend/filesystem engine and **Vue 3 + Vite + Pinia (`pnpm`)** for the frontend.

## Prerequisites

- **Rust** (current stable)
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

## Running locally

Install dependencies and build both programs from the repository root.
Use a disposable profile for upgrade tests. Unlocking an MBX1 file
automatically upgrades it in place.

```sh
pnpm install --frozen-lockfile
just dev
```

Without `just`, build the matching prompt before starting the desktop app.

```sh
cargo build --manifest-path src-tauri/Cargo.toml -p manualbox-prompt
pnpm tauri dev
```

The separate prompt binary builds its UI from stdin using
[GTK](src-tauri/prompt-bin/src/linux.rs), [Win32](src-tauri/prompt-bin/src/windows.rs)
or [AppKit](src-tauri/prompt-bin/src/macos.rs). Keep the exact helper
executable beside the main executable. Rebuild both after changing the
protocol. The **Build macOS test apps** workflow in GitHub Actions creates
Intel and Apple Silicon app bundles for testing. Run it manually from the
Actions tab. When using Corepack without a pnpm shim, prefix pnpm commands
with `corepack`.

## Following a request through the code

1. **Select and unlock.** [MainView](src/views/MainView.vue) keys the
   workspace by registry ID and form generation. [VaultWorkspace](src/components/VaultWorkspace.vue)
   holds the form. [appStore](src/stores/appStore.js) invokes the chosen
   command, tracks per-vault busy state and refreshes from Rust. Credentials
   never belong in the persisted registry or activity events.
   The store subscribes before fetching the first activity snapshot. Rust
   assigns each entry an ID under the history lock. The store merges buffered
   events and history by ID, keeping the latest 500 in insertion order.
2. **Reserve and authenticate.** [commands/mount.rs](src-tauri/src/commands/mount.rs)
   resolves the ID through [AppState](src-tauri/src/state.rs). `run` checks
   out one session and leaves its slot reserved. `reserve` rejects overlapping
   paths. [vault_lock.rs](src-tauri/src/vault_lock.rs) covers path changes
   and then holds the installed vault lock. [migration.rs](src-tauri/src/migration.rs)
   upgrades legacy data or opens an authenticated index, replays a pending
   save and checks the tree and file lengths.
3. **Mount and authorize.** [backend/mod.rs](src-tauri/src/backend/mod.rs)
   selects FUSE or WinFsp. Follow a rename through
   [operations.rs](src-tauri/src/backend/operations.rs) to see target
   capture, authorization and revalidation. [access.rs](src-tauri/src/access.rs)
   checks process identity, policy, scope and deadline.
   [prompt.rs](src-tauri/src/prompt.rs) serializes misses across mounts
   and launches the [native helper](src-tauri/prompt-bin/src/main.rs)
   automatically for each pending request. A human
   decision must never hold a namespace, tree or saver lock.
4. **Read and write.** [saver.rs](src-tauri/src/saver.rs) takes the shared
   batch guard and a per-inode lock before looking up an ID and length
   in [vfs.rs](src-tauri/src/vfs.rs). Release the tree lock before entering
   [blob_store.rs](src-tauri/src/blob_store.rs). `load_chunk` selects
   staged or committed bytes. `change` appends encrypted records. Publish
   the logical size and revision only after the operation succeeds.
5. **Commit.** `VaultSaver::publish` takes a snapshot under the exclusive
   batch guard. `BlobStore::commit` publishes the encrypted redo journal
   before any destructive change. `apply` also runs during recovery.
   `reconcile` handles failures where a replacement may have reached disk.
   Credential changes use the same writer. [crypto.rs](src-tauri/src/crypto.rs)
   defines the header, authenticated domains and key lifetime.
6. **Unmount.** `ActiveSession::close` cancels prompts, drains authorized
   work, flushes, detaches the driver and shuts down the worker. On error
   the session stays registered for retry. Release the vault lock last.
   The [tray](src-tauri/src/lib.rs) uses the same commands as the UI.

## Running tests

Run from the repository root.

```sh
pnpm build
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
cargo test --manifest-path src-tauri/Cargo.toml --workspace
cargo clippy --manifest-path src-tauri/Cargo.toml --workspace --all-targets -- -D warnings
python3 -B tests/test_export_legacy_vault.py -v
python3 -B tests/test_windows_release.py -v
```

The [native tests](src-tauri/src/backend/tests.rs) use temporary directories
and a deterministic approval helper. They can skip when the first mount
is unavailable. Require the driver on a live runner and show any skips.

```sh
MANUALBOX_REQUIRE_LIVE_MOUNTS=1 cargo test --manifest-path src-tauri/Cargo.toml --workspace -- --nocapture
```

On Windows set `$env:MANUALBOX_REQUIRE_LIVE_MOUNTS = '1'` in PowerShell
before running Cargo. Run on both Windows and macOS before shipping
backend changes. A cross-target type check cannot exercise driver callbacks.

[Browser tests](tests/test_vault_ui.cjs) use Playwright with mock Tauri IPC.
The file header includes installation commands for isolated browser tooling.
Build the production frontend first. For an existing Playwright installation
run `node --test tests/test_vault_ui.cjs`. Use `PLAYWRIGHT_CHANNEL=chrome`
to select a local Chrome installation.

The [fixture notes](src-tauri/tests/fixtures/README.md) describe the two
MBX1 inputs. Save and migration tests terminate child processes between
durability steps. See the [verification plan](implementation_plan.md#verification-plan)
for manual copy, recovery, prompt and tray checks with the real helper.

## Architecture decision records

- [ADR 0001](docs/adr/0001-tauri-rust-cross-platform-architecture.md) — Tauri 2 and Rust cross-platform architecture
- [ADR 0002](docs/adr/0002-mbx1-vault-format-and-dual-auth.md) — Versioned `MBX1` vault format and dual authentication
- [ADR 0003](docs/adr/0003-cross-platform-mount-backends-and-direct-io.md) — Cross-platform mount backends (`fuser` and `winfsp`) and Direct I/O
- [ADR 0004](docs/adr/0004-isolated-prompt-binary-and-capability-restriction.md) — Isolated `manualbox-prompt` binary and capability restriction
- [ADR 0005](docs/adr/0005-debounced-atomic-save-after-writes.md) — Debounced atomic save-after-writes persistence
- [ADR 0006](docs/adr/0006-mbx2-chunked-disk-vault-and-multi-mount.md) — MBX2 layout, multi-mount storage, commits and recovery
- [ADR 0007](docs/adr/0007-session-grants-and-mutation-approval.md) — Process grants, expiration and native callback limits
- [ADR 0008](docs/adr/0008-vault-registry-and-locking.md) — Registration, reservations and locking
- [ADR 0009](docs/adr/0009-mbx1-migration.md) — Upgrade, backup and restart states
- [ADR 0010](docs/adr/0010-key-lifecycle-and-zeroization.md) — Key hierarchy, rewrapping and zeroization

## Packaging

- **Linux RPM / DEB (Docker)**: `just build-rpm` / `just build-deb`
- **macOS DMG**: `just build-dmg` / `just build-dmg-signed`
- **Windows (x64 & ARM64)**: See [docs/windows-release.md](docs/windows-release.md)
