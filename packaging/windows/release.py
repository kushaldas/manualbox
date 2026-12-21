"""Build Windows installers locally on Fedora, then verify or upload to a release."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

from sign import sign, verify

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REPO = "kushaldas/manualbox"
WORKFLOW_PATH = ".github/workflows/windows-packages.yml"
APP_ICON = ROOT / "src-tauri" / "icons" / "icon.ico"
PROGRAMS = ("manualbox.exe", "manualbox-prompt.exe")
FILES = (*PROGRAMS, "LICENSE")

ARCHES = {
    "x64": "x86_64-pc-windows-msvc",
    "arm64": "aarch64-pc-windows-msvc",
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def resolve_arches(arch_arg):
    if arch_arg == "all":
        return list(ARCHES.keys())
    if arch_arg in ARCHES:
        return [arch_arg]
    raise SystemExit(f"Unknown architecture: {arch_arg} (expected x64, arm64, or all)")


def artifact_name(arch):
    return f"manualbox-{ARCHES[arch]}"


def names(version, arch):
    arch_label = "x86_64" if arch == "x64" else "aarch64"
    return (
        f"ManualBox-{version}-{arch}-Setup.exe",
        f"manualbox-{version}-windows-{arch_label}.zip",
    )


def all_names(version, arches):
    result = []
    for arch in arches:
        result.extend(names(version, arch))
    return result


def manifest(directory, version, arches):
    return "".join(
        f"{digest(directory / name)}  {name}\n"
        for name in all_names(version, arches)
    )


def project_version():
    cargo_ver = tomllib.loads((ROOT / "src-tauri" / "Cargo.toml").read_text())["package"]["version"]
    tauri_ver = json.loads((ROOT / "src-tauri" / "tauri.conf.json").read_text())["version"]
    if cargo_ver != tauri_ver:
        raise SystemExit(
            f"Version mismatch: src-tauri/Cargo.toml ({cargo_ver}) != "
            f"src-tauri/tauri.conf.json ({tauri_ver})"
        )
    return cargo_ver


def api(token, endpoint, *, download=None, upload=None):
    host = "uploads" if upload else "api"
    url = f"https://{host}.github.com/repos/{REPO}/{endpoint}"
    args = [
        "curl", "-q", "--fail-with-body", "--silent", "--show-error",
        "--proto", "=https", "--header", "@-",
    ]
    if upload:
        args += [
            "--header", "Content-Type: application/octet-stream",
            "--data-binary", "@" + str(upload),
        ]
    if download:
        args += ["--location", "--output", download]
    headers = f"Authorization: Bearer {token}\nAccept: application/vnd.github+json\n"
    response = subprocess.run(
        args + [url], input=headers, text=True, stdout=subprocess.PIPE, check=True
    )
    if not download:
        return json.loads(response.stdout)


def extract(archive, directory, expected):
    with ZipFile(archive) as z:
        if sorted(z.namelist()) != sorted(expected):
            raise SystemExit(f"Unexpected ZIP contents in {archive}: {z.namelist()}")
        for item in z.infolist():
            if stat.S_ISLNK(item.external_attr >> 16) or item.file_size > 256 * 1024**2:
                raise SystemExit(f"Unsafe ZIP member: {item.filename}")
            with z.open(item) as src, (directory / item.filename).open("xb") as dst:
                shutil.copyfileobj(src, dst)


def fetch(token, tag, commit, run_id, arch, work):
    art = artifact_name(arch)
    run = api(token, f"actions/runs/{run_id}")
    if (
        run["conclusion"] != "success"
        or run["head_sha"] != commit
        or run["path"] != WORKFLOW_PATH
        or run["head_branch"] != tag
    ):
        raise SystemExit(
            f"Expected a successful {WORKFLOW_PATH} run for the checked-out release tag"
        )
    items = api(token, f"actions/runs/{run_id}/artifacts?name={art}")["artifacts"]
    items = [a for a in items if a["name"] == art and not a["expired"]]
    if len(items) != 1:
        raise SystemExit(f"Expected exactly one unexpired Windows artifact named {art}")
    outer = work / "artifact.zip"
    api(token, f"actions/artifacts/{items[0]['id']}/zip", download=outer)
    archive = work / (art + ".zip")
    extract(outer, work, [archive.name])
    records = api(token, "attestations/sha256:" + digest(archive))["attestations"]
    if not records:
        raise SystemExit(f"Missing build provenance for {archive.name}")
    bundle = work / "provenance.jsonl"
    bundle.write_text("".join(json.dumps(a["bundle"]) + "\n" for a in records))
    subprocess.run(
        [
            "gh", "attestation", "verify", archive, "--bundle", bundle, "--repo", REPO,
            "--signer-workflow", REPO + "/" + WORKFLOW_PATH,
            "--source-ref", "refs/tags/" + tag, "--source-digest", commit,
            "--deny-self-hosted-runners",
        ],
        check=True,
    )
    extract(archive, work, FILES)


def extract_local_input(input_dir, arch, work):
    art = artifact_name(arch)
    zip_path = input_dir / f"{art}.zip"
    if not zip_path.is_file():
        raise SystemExit(f"Expected {zip_path} in {input_dir}")
    with ZipFile(zip_path) as z:
        members = sorted(z.namelist())
    if members == [f"{art}.zip"]:
        extract(zip_path, work, [f"{art}.zip"])
        extract(work / f"{art}.zip", work, FILES)
    else:
        extract(zip_path, work, FILES)


def package_arch(work, version, arch, *, skip_sign=False):
    setup, portable = names(version, arch)
    if not skip_sign:
        sign([work / file for file in PROGRAMS])
    with ZipFile(work / portable, "x", ZIP_DEFLATED) as z:
        for name in FILES:
            z.write(work / name, name)
    nsis_args = [
        "makensis", "-NOCONFIG", "-NOCD", "-WX", "-V3",
        f"-DVERSION={version}",
        f"-DARCH={arch}",
        f"-DAPP_ICON={APP_ICON}",
        f"-DSIGN_SCRIPT={HERE / 'sign.py'}",
        f"-DCHECK_SCRIPT={HERE / 'check-files.ps1'}",
    ]
    if skip_sign:
        nsis_args.append("-DTEST_BUILD")
    subprocess.run(nsis_args + [HERE / "installer.nsi"], cwd=work, check=True)
    if not skip_sign:
        sign([work / setup])
    return setup, portable


def check(output, version, arches):
    if (output / "SHA256SUMS").read_text() != manifest(output, version, arches):
        raise SystemExit("Release checksums have changed")
    for arch in arches:
        setup, portable = names(version, arch)
        verify(output / setup)
        with TemporaryDirectory() as tmp:
            extract(output / portable, Path(tmp), FILES)
            for file in PROGRAMS:
                verify(Path(tmp) / file)


def upload(token, tag, output, arches):
    releases = [r for r in api(token, "releases?per_page=100") if r["tag_name"] == tag]
    drafts = [r for r in releases if r["draft"]]
    if len(drafts) == 1:
        release = drafts[0]
    elif len(releases) == 1:
        release = releases[0]
    else:
        raise SystemExit(f"Expected one release (or draft) for {tag}")
    existing = {a["name"]: a["digest"] for a in release["assets"]}
    assets = [*all_names(tag.lstrip("v"), arches), "SHA256SUMS"]
    if (output / "SHA256SUMS.asc").exists():
        assets.append("SHA256SUMS.asc")
    if any(n.lower().endswith((".zip", ".exe")) and n not in assets for n in existing):
        raise SystemExit("Unexpected ZIP or executable in release")
    for name in assets:
        path = output / name
        expected = "sha256:" + digest(path)
        if name in existing:
            actual = existing[name]
        else:
            actual = api(
                token, f"releases/{release['id']}/assets?name={name}", upload=path
            )["digest"]
        if actual != expected:
            raise SystemExit(f"Release asset digest mismatch for {name}")
    state = "draft " if release["draft"] else ""
    print(f"Verified {state}release assets for {tag}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "build-local", "verify", "upload"])
    parser.add_argument("target", help="Release tag (e.g. v0.3.0) or local input directory for build-local")
    parser.add_argument("--run-id", type=int, help="GitHub Actions run ID for build")
    parser.add_argument("--arch", default="all", choices=["all", "x64", "arm64"])
    parser.add_argument("--output", type=Path, help="Output directory override for build-local")
    parser.add_argument("--skip-sign", action="store_true", help="Build unsigned test installer (build-local only)")
    args = parser.parse_args()

    arches = resolve_arches(args.arch)
    version = project_version()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        parser.error(f"Expected MAJOR.MINOR.PATCH version in Cargo.toml, got {version}")

    parent = ROOT / "src-tauri" / "target" / "windows-release"

    if args.action == "build-local":
        input_dir = Path(args.target).resolve(strict=True)
        if not input_dir.is_dir():
            parser.error(f"Expected directory of downloaded Windows artifact ZIPs: {input_dir}")
        if args.arch == "all":
            present = [a for a in ARCHES if (input_dir / f"{artifact_name(a)}.zip").is_file()]
            if not present:
                expected_zips = ", ".join(f"{artifact_name(a)}.zip" for a in ARCHES)
                raise SystemExit(f"No Windows artifact ZIPs found in {input_dir} (expected {expected_zips})")
            arches = present
        output = args.output or (parent / f"local-{version}")
        if output.exists():
            parser.error(f"Move the previous build out of {output} before rebuilding")
        parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=parent) as tmp_root:
            tmp_root = Path(tmp_root)
            staged = tmp_root / "out"
            staged.mkdir()
            for arch in arches:
                arch_work = tmp_root / arch
                arch_work.mkdir()
                extract_local_input(input_dir, arch, arch_work)
                setup, portable = package_arch(arch_work, version, arch, skip_sign=args.skip_sign)
                (arch_work / setup).rename(staged / setup)
                (arch_work / portable).rename(staged / portable)
            (staged / "SHA256SUMS").write_text(manifest(staged, version, arches))
            output.mkdir(parents=True)
            for name in (*all_names(version, arches), "SHA256SUMS"):
                (staged / name).rename(output / name)
        print(f"Windows files ready in {output}")
        return

    tag = args.target
    if tag != "v" + version:
        parser.error(f"Expected tag v{version} matching src-tauri/Cargo.toml")
    output = parent / tag
    token = os.environ.pop("GH_TOKEN", None)
    if args.action in ("build", "upload") and not token:
        parser.error("Set GH_TOKEN for GitHub REST API requests")

    if args.action == "build":
        if not args.run_id:
            parser.error("build requires --run-id")
        if output.exists():
            parser.error(f"Move the previous build out of {output} before rebuilding")
        commit = subprocess.check_output(
            ["git", "rev-parse", f"refs/tags/{tag}^{{commit}}"], cwd=ROOT, text=True
        ).strip()
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        if head != commit:
            parser.error("Check out the release tag before building")
        subprocess.run(
            [
                "git", "diff", "--exit-code", commit, "--", "packaging/windows",
                "src-tauri/Cargo.toml", "src-tauri/tauri.conf.json",
            ],
            cwd=ROOT,
            check=True,
        )
        parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=parent) as tmp_root:
            tmp_root = Path(tmp_root)
            staged = tmp_root / "out"
            staged.mkdir()
            for arch in arches:
                arch_work = tmp_root / arch
                arch_work.mkdir()
                fetch(token, tag, commit, args.run_id, arch, arch_work)
                setup, portable = package_arch(arch_work, version, arch)
                (arch_work / setup).rename(staged / setup)
                (arch_work / portable).rename(staged / portable)
            (staged / "SHA256SUMS").write_text(manifest(staged, version, arches))
            output.mkdir(parents=True)
            for name in (*all_names(version, arches), "SHA256SUMS"):
                (staged / name).rename(output / name)
        print(f"Release files ready for Windows testing in {output}")
    else:
        check(output, version, arches)
        if args.action == "upload":
            upload(token, tag, output, arches)


if __name__ == "__main__":
    main()
