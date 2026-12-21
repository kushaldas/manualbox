# ManualBox - Encrypted userspace filesystem with per-access user approval
# Run `just --list` to see available targets

# Default target
default:
    @just --list

# Run development server (builds separate manualbox-prompt binary first)
dev:
    cd src-tauri && cargo build -p manualbox-prompt
    pnpm tauri dev

# Build and stage the isolated manualbox-prompt binary for bundling
prepare-prompt-bin:
    python3 scripts/prepare_prompt_bin.py --release

# Build production app (all formats, bundling manualbox-prompt)
build: build-frontend prepare-prompt-bin
    pnpm tauri build --config src-tauri/tauri.bundle.conf.json

# Build only the frontend
build-frontend:
    pnpm build

# Install frontend dependencies
install:
    pnpm install

# Clean build artifacts
clean:
    rm -rf dist
    rm -rf src-tauri/target
    rm -rf node_modules

# Clean only dist directory
clean-dist:
    rm -rf dist

# Clean only Rust build artifacts
clean-rust:
    rm -rf src-tauri/target

# Generate app icons from PNG source
icons:
    #!/usr/bin/env bash
    set -e
    SRC="src/assets/icons/manualbox.png"
    ICONS="src-tauri/icons"
    convert -background transparent "$SRC" -resize 32x32 "PNG32:$ICONS/32x32.png"
    convert -background transparent "$SRC" -resize 128x128 "PNG32:$ICONS/128x128.png"
    convert -background transparent "$SRC" -resize 256x256 "PNG32:$ICONS/128x128@2x.png"
    convert -background transparent "$SRC" -resize 512x512 "PNG32:$ICONS/icon.png"
    convert -background transparent "$SRC" -define icon:auto-resize=256,128,64,48,32,16 "$ICONS/icon.ico"
    python3 scripts/generate_icons.py --icns-from-png "$SRC"
    echo "Icons generated in $ICONS/"

# Build RPM package using Docker
build-rpm base_image="fedora:43":
    #!/usr/bin/env bash
    set -e
    BASE_IMAGE="{{base_image}}"
    DISTRO_NAME=$(echo "$BASE_IMAGE" | tr ':' '-')
    OUTPUT_DIR="dist/$DISTRO_NAME"

    SEMVER=$(grep '"version"' src-tauri/tauri.conf.json | head -1 | sed 's/.*: *"\([^"]*\)".*/\1/')
    RPM_VERSION="${SEMVER//-/\~}"

    echo "Building RPM for $BASE_IMAGE ($RPM_VERSION)..."
    mkdir -p "$OUTPUT_DIR"

    docker build \
        --build-arg BASE_IMAGE="$BASE_IMAGE" \
        --build-arg PKG_VERSION="$RPM_VERSION" \
        -f Dockerfile.rpm \
        -t "manualbox-rpm-$DISTRO_NAME" \
        .

    CONTAINER_ID=$(docker create "manualbox-rpm-$DISTRO_NAME")
    docker cp "$CONTAINER_ID:/app/src-tauri/target/release/bundle/rpm/." "$OUTPUT_DIR/"
    docker rm "$CONTAINER_ID"

    distro=$(echo "$BASE_IMAGE" | cut -d: -f1)
    ver=$(echo "$BASE_IMAGE" | cut -d: -f2)
    case "$distro" in
        fedora) distro_tag="fc${ver}" ;;
        centos|rocky|alma) distro_tag="el${ver}" ;;
        *) distro_tag="${distro}${ver}" ;;
    esac
    for f in "$OUTPUT_DIR"/*.rpm; do
        [ -f "$f" ] || continue
        basename=$(basename "$f")
        newname=$(echo "$basename" | sed "s/\.\(x86_64\|aarch64\)\.rpm/.${distro_tag}.\1.rpm/")
        if [ "$basename" != "$newname" ]; then
            mv "$f" "$OUTPUT_DIR/$newname"
        fi
    done

    ls -la "$OUTPUT_DIR/"*.rpm 2>/dev/null || echo "No RPM files found"

# Build DEB package using Docker
build-deb base_image="debian:13":
    #!/usr/bin/env bash
    set -e
    BASE_IMAGE="{{base_image}}"
    DISTRO_NAME=$(echo "$BASE_IMAGE" | tr ':' '-')
    OUTPUT_DIR="dist/$DISTRO_NAME"

    SEMVER=$(grep '"version"' src-tauri/tauri.conf.json | head -1 | sed 's/.*: *"\([^"]*\)".*/\1/')
    DEB_VERSION="${SEMVER//-/\~}"

    echo "Building DEB for $BASE_IMAGE ($DEB_VERSION)..."
    mkdir -p "$OUTPUT_DIR"

    docker build \
        --build-arg BASE_IMAGE="$BASE_IMAGE" \
        --build-arg PKG_VERSION="$DEB_VERSION" \
        -f Dockerfile.deb \
        -t "manualbox-deb-$DISTRO_NAME" \
        .

    CONTAINER_ID=$(docker create "manualbox-deb-$DISTRO_NAME")
    docker cp "$CONTAINER_ID:/app/src-tauri/target/release/bundle/deb/." "$OUTPUT_DIR/"
    docker rm "$CONTAINER_ID"

    distro_tag=$(echo "$DISTRO_NAME" | tr -d '-')
    for f in "$OUTPUT_DIR"/*.deb; do
        [ -f "$f" ] || continue
        basename=$(basename "$f")
        newname=$(echo "$basename" | sed "s/_\(amd64\|arm64\|armhf\)\.deb/_${distro_tag}_\1.deb/")
        if [ "$basename" != "$newname" ]; then
            mv "$f" "$OUTPUT_DIR/$newname"
        fi
    done

    ls -la "$OUTPUT_DIR/"*.deb 2>/dev/null || echo "No DEB files found"

# Build AppImage
build-appimage: build-frontend prepare-prompt-bin
    pnpm tauri build --config src-tauri/tauri.bundle.conf.json --bundles appimage

build-all-rpm:
    just build-rpm fedora:45
    just build-rpm fedora:44

build-all-deb:
    just build-deb debian:13
    just build-deb debian:sid
    just build-deb ubuntu:25.10
    just build-deb ubuntu:26.04

# Collect all built Linux packages into dist/release/
collect-release:
    #!/usr/bin/env bash
    set -e
    mkdir -p dist/release
    find dist -maxdepth 2 \( -name '*.rpm' -o -name '*.deb' \) | while read f; do
        cp "$f" dist/release/
    done
    ls -la dist/release/

# Sign Linux release packages with GPG detached signatures
sign:
    #!/usr/bin/env bash
    set -e
    for f in dist/release/*.rpm dist/release/*.deb; do
        [ -f "$f" ] || continue
        gpg --armor --detach-sign "$f"
    done
    ls -la dist/release/*.asc 2>/dev/null || echo "No signatures found"

# Build macOS DMG (unsigned)
build-dmg: build-frontend prepare-prompt-bin
    pnpm tauri build --config src-tauri/tauri.bundle.conf.json --bundles dmg

# Build macOS DMG with signing and notarization
build-dmg-signed: build-frontend prepare-prompt-bin
    #!/usr/bin/env bash
    set -e
    if [ -z "$APPLE_SIGNING_IDENTITY" ] || [ -z "$APPLE_TEAM_ID" ]; then
        echo "Error: Set APPLE_SIGNING_IDENTITY and APPLE_TEAM_ID"
        exit 1
    fi
    if [ -z "$APPLE_API_KEY" ]; then
        if [ -z "$APPLE_ID" ] || [ -z "$APPLE_PASSWORD" ]; then
            echo "Error: Set either APPLE_ID + APPLE_PASSWORD or APPLE_API_KEY + APPLE_API_ISSUER + APPLE_API_KEY_ID"
            exit 1
        fi
    fi
    pnpm tauri build --config src-tauri/tauri.bundle.conf.json --bundles dmg
    ls -la src-tauri/target/release/bundle/dmg/*.dmg 2>/dev/null || echo "No DMG files found"

# Windows release signing & NSIS packaging (run on Fedora x86_64)
windows-sign file:
    python3 packaging/windows/sign.py "{{file}}"

windows-installer input_dir arch="all":
    python3 packaging/windows/release.py build-local "{{input_dir}}" --arch "{{arch}}"

windows-installer-unsigned input_dir arch="all":
    python3 packaging/windows/release.py build-local "{{input_dir}}" --arch "{{arch}}" --skip-sign

windows-release tag run_id arch="all":
    python3 packaging/windows/release.py build "{{tag}}" --run-id "{{run_id}}" --arch "{{arch}}"

windows-verify tag arch="all":
    python3 packaging/windows/release.py verify "{{tag}}" --arch "{{arch}}"

windows-upload tag arch="all":
    python3 packaging/windows/release.py upload "{{tag}}" --arch "{{arch}}"

# Check, test, format, and lint Rust workspace (manualbox + manualbox-prompt)
check-rust:
    cd src-tauri && cargo check --workspace

test-rust:
    cd src-tauri && cargo test --workspace

format-rust:
    cd src-tauri && cargo fmt --all

lint-rust:
    cd src-tauri && cargo clippy --workspace --all-targets -- -D warnings

# Run Python script tests (legacy exporter + Windows release tooling)
test-python:
    python3 -B tests/test_export_legacy_vault.py -v
    python3 -B tests/test_windows_release.py -v

# Run all local checks and tests
test: test-rust test-python build-frontend
