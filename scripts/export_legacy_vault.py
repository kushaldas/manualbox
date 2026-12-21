#!/usr/bin/env python3
"""Export files from a legacy ManualBox (Python Fernet + pickle) ~/.manualbox vault.

This standalone helper lets users of ManualBox v0.x recover files from an old
Fernet + pickle vault into a plain directory so they can copy them into a new
Tauri/Rust ManualBox (MBX1) vault.

Usage:
    python3 scripts/export_legacy_vault.py --output ./exported
    python3 scripts/export_legacy_vault.py --input ~/.manualbox --output ./exported
    python3 scripts/export_legacy_vault.py --input ~/.manualbox --output ./exported --key-file key.txt
"""

from __future__ import annotations

import argparse
import binascii
import getpass
import os
from pathlib import Path
import pickle
import stat
import sys
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


def read_key(key_file: Path | None) -> bytes:
    """Read the Fernet key either from a file or securely from the terminal."""
    if key_file is not None:
        raw = key_file.read_text(encoding="utf-8").strip()
    else:
        raw = getpass.getpass("Legacy ManualBox Fernet key: ").strip()
    if not raw:
        raise ValueError("Empty key provided.")
    return raw.encode("utf-8")


def decrypt_legacy_vault(vault_path: Path, key: bytes) -> tuple[dict[str, dict[str, Any]], dict[str, bytes]]:
    """Decrypt and unpickle a legacy ManualBox vault file."""
    encrypted = vault_path.read_bytes()
    if encrypted.startswith(b"MBX1"):
        raise ValueError(
            f"{vault_path} is already a new MBX1 ManualBox vault, not a legacy Fernet vault."
        )
    try:
        fernet = Fernet(key)
        decrypted = fernet.decrypt(encrypted)
    except (ValueError, InvalidToken, binascii.Error) as exc:
        raise ValueError("Failed to decrypt legacy vault: invalid key or corrupted vault.") from exc

    payload = pickle.loads(decrypted)
    if not isinstance(payload, tuple) or len(payload) != 2:
        raise ValueError("Unexpected legacy vault payload structure.")
    files, data = payload
    if not isinstance(files, dict) or not isinstance(data, dict):
        raise ValueError("Unexpected legacy vault dictionary structure.")
    return files, data


def safe_relative_parts(virtual_path: str) -> list[str]:
    """Validate and split a legacy virtual path like '/dir/file.txt' safely."""
    if not isinstance(virtual_path, str) or not virtual_path.startswith("/"):
        raise ValueError(f"Invalid virtual path in vault: {virtual_path!r}")
    stripped = virtual_path.lstrip("/")
    if not stripped:
        return []
    parts = stripped.split("/")
    for part in parts:
        if part in ("", ".", "..") or "\\" in part or "\x00" in part:
            raise ValueError(f"Unsafe path component in vault: {virtual_path!r}")
    return parts


def resolve_safe_dest(output_root: Path, virtual_path: str) -> Path:
    """Resolve virtual_path inside output_root and ensure no escape outside output_root."""
    parts = safe_relative_parts(virtual_path)
    root_resolved = output_root.resolve()
    dest = root_resolved.joinpath(*parts)
    try:
        dest.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"Path escapes output directory: {virtual_path!r}") from exc
    return dest


def export_vault(
    vault_path: Path,
    output_dir: Path,
    key: bytes,
    *,
    allow_symlinks: bool = False,
) -> dict[str, int]:
    """Decrypt vault_path and write its contents to output_dir."""
    files, data = decrypt_legacy_vault(vault_path, key)
    output_dir.mkdir(parents=True, exist_ok=True)

    counts = {"dirs": 0, "files": 0, "symlinks": 0, "skipped": 0}

    # Sort by path depth so parent directories are created first.
    entries = sorted(files.items(), key=lambda item: (item[0].count("/"), item[0]))

    for vpath, meta in entries:
        if vpath == "/":
            continue
        dest = resolve_safe_dest(output_dir, vpath)
        mode = int(meta.get("st_mode", stat.S_IFREG | 0o600))

        if stat.S_ISDIR(mode):
            dest.mkdir(parents=True, exist_ok=True)
            counts["dirs"] += 1
        elif stat.S_ISLNK(mode):
            if not allow_symlinks:
                counts["skipped"] += 1
                continue
            target_raw = data.get(vpath, b"")
            target = (
                target_raw.decode("utf-8", errors="surrogateescape")
                if isinstance(target_raw, bytes)
                else str(target_raw)
            )
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists() or dest.is_symlink():
                dest.unlink()
            os.symlink(target, dest)
            counts["symlinks"] += 1
        elif stat.S_ISREG(mode):
            content = data.get(vpath, b"")
            if isinstance(content, str):
                content = content.encode("utf-8")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
            perm = stat.S_IMODE(mode)
            if perm:
                try:
                    os.chmod(dest, perm)
                except OSError:
                    pass
            counts["files"] += 1
        else:
            counts["skipped"] += 1

    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export files from a legacy ManualBox (Fernet + pickle) vault."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path.home() / ".manualbox",
        help="Path to the legacy .manualbox file (default: ~/.manualbox)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Directory where decrypted files will be exported",
    )
    parser.add_argument(
        "--key-file",
        type=Path,
        default=None,
        help="Optional file containing the legacy Fernet key (otherwise prompts securely)",
    )
    parser.add_argument(
        "--allow-symlinks",
        action="store_true",
        help="Also recreate symlinks from the legacy vault (skipped by default for safety)",
    )
    args = parser.parse_args(argv)

    if not args.input.is_file():
        print(f"Error: legacy vault not found at {args.input}", file=sys.stderr)
        return 1

    try:
        key = read_key(args.key_file)
        counts = export_vault(
            args.input,
            args.output,
            key,
            allow_symlinks=args.allow_symlinks,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Exported {counts['files']} file(s), {counts['dirs']} dir(s), "
        f"{counts['symlinks']} symlink(s) (skipped {counts['skipped']}) to {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
