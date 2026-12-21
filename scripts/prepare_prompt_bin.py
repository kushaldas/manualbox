#!/usr/bin/env python3
"""Build the isolated manualbox-prompt binary and stage it for Tauri externalBin bundling."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SRC_TAURI = ROOT / "src-tauri"


def detect_host_triple() -> str:
    out = subprocess.check_output(["rustc", "-vV"], text=True)
    for line in out.splitlines():
        if line.startswith("host: "):
            return line.split("host: ", 1)[1].strip()
    raise RuntimeError("Could not determine rustc host target triple")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", action="store_true", help="Build in release profile")
    parser.add_argument("--target", default=None, help="Optional Rust target triple")
    args = parser.parse_args()

    triple = args.target or detect_host_triple()
    profile = "release" if args.release else "debug"
    ext = ".exe" if "windows" in triple else ""

    cmd = ["cargo", "build", "-p", "manualbox-prompt"]
    if args.release:
        cmd.append("--release")
    if args.target:
        cmd.extend(["--target", args.target])

    subprocess.run(cmd, cwd=SRC_TAURI, check=True)

    target_dir = SRC_TAURI / "target"
    if args.target:
        src_bin = target_dir / args.target / profile / f"manualbox-prompt{ext}"
    else:
        src_bin = target_dir / profile / f"manualbox-prompt{ext}"

    if not src_bin.is_file():
        raise FileNotFoundError(f"Expected built prompt binary at {src_bin}")

    out_dir = SRC_TAURI / "binaries"
    out_dir.mkdir(parents=True, exist_ok=True)
    dst_bin = out_dir / f"manualbox-prompt-{triple}{ext}"
    shutil.copy2(src_bin, dst_bin)
    print(f"Staged {dst_bin}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
