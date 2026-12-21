"""Offline tests for the Windows release boundaries. No token or network needed."""

import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging/windows"))
import release
import sign


class WindowsRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def test_exact_inputs(self):
        archive = self.work / "input.zip"
        with ZipFile(archive, "w") as z:
            for name in release.FILES:
                z.writestr(name, name)
            z.writestr("../outside", "extra")
        with self.assertRaises(SystemExit):
            release.extract(archive, self.work, release.FILES)
        self.assertEqual(list(self.work.iterdir()), [archive])

    def test_names_for_both_arches(self):
        self.assertEqual(
            release.names("0.3.0", "x64"),
            ("ManualBox-0.3.0-x64-Setup.exe", "manualbox-0.3.0-windows-x86_64.zip"),
        )
        self.assertEqual(
            release.names("0.3.0", "arm64"),
            ("ManualBox-0.3.0-arm64-Setup.exe", "manualbox-0.3.0-windows-aarch64.zip"),
        )

    def test_extract_local_nested_github_artifact_zip(self):
        in_dir = self.work / "downloads"
        out_dir = self.work / "extracted"
        in_dir.mkdir()
        out_dir.mkdir()
        art = release.artifact_name("arm64")
        inner = io.BytesIO()
        with ZipFile(inner, "w") as z:
            for name in release.FILES:
                z.writestr(name, f"payload-{name}")
        with ZipFile(in_dir / f"{art}.zip", "w") as z:
            z.writestr(f"{art}.zip", inner.getvalue())
        release.extract_local_input(in_dir, "arm64", out_dir)
        for name in release.FILES:
            self.assertEqual((out_dir / name).read_text(), f"payload-{name}")

    def test_extract_local_direct_zip(self):
        in_dir = self.work / "downloads"
        out_dir = self.work / "extracted"
        in_dir.mkdir()
        out_dir.mkdir()
        art = release.artifact_name("x64")
        with ZipFile(in_dir / f"{art}.zip", "w") as z:
            for name in release.FILES:
                z.writestr(name, f"direct-{name}")
        release.extract_local_input(in_dir, "x64", out_dir)
        for name in release.FILES:
            self.assertEqual((out_dir / name).read_text(), f"direct-{name}")

    @patch("release.api")
    def test_wrong_commit_cannot_reach_download(self, api):
        api.return_value = {"conclusion": "success", "head_sha": "other"}
        with self.assertRaises(SystemExit):
            release.fetch("token", "v1.0.0", "commit", 123, "x64", self.work)
        api.assert_called_once()

    @patch("release.subprocess.run")
    def test_provenance_before_extraction(self, run):
        for arch in ("x64", "arm64"):
            sub = self.work / arch
            sub.mkdir()
            art = release.artifact_name(arch)

            def api(token, endpoint, download=None, _art=art):
                if endpoint == "actions/runs/123":
                    return dict(
                        head_sha="commit",
                        head_branch="v1.0.0",
                        conclusion="success",
                        path=release.WORKFLOW_PATH,
                    )
                if endpoint.startswith("actions/runs/123/artifacts"):
                    return {"artifacts": [dict(name=_art, id=1, expired=False)]}
                if endpoint == "actions/artifacts/1/zip":
                    data = io.BytesIO()
                    with ZipFile(data, "w") as z:
                        for name in release.FILES:
                            z.writestr(name, "bytes")
                    with ZipFile(download, "w") as z:
                        z.writestr(_art + ".zip", data.getvalue())
                    return
                self.assertTrue(endpoint.startswith("attestations/sha256:"))
                return {"attestations": [{"bundle": {}}]}

            run.side_effect = subprocess.CalledProcessError(1, "gh")
            with patch("release.api", api), self.assertRaises(subprocess.CalledProcessError):
                release.fetch("token", "v1.0.0", "commit", 123, arch, sub)
            self.assertFalse((sub / "manualbox.exe").exists())
            self.assertFalse((sub / "manualbox-prompt.exe").exists())
            command = run.call_args.args[0]
            self.assertIn("refs/tags/v1.0.0", command)
            self.assertIn("commit", command)
            self.assertIn(release.REPO + "/" + release.WORKFLOW_PATH, command)
            self.assertTrue(run.call_args.kwargs["check"])

    @patch.dict(os.environ, HARICA_SHA256="0" * 64)
    @patch("sign.subprocess.run")
    def test_valid_signature_without_timestamp_is_rejected(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "Number of verified signatures: 1\n")
        with self.assertRaisesRegex(SystemExit, "timestamp check failed"):
            sign.verify("manualbox.exe")

    @patch("release.api")
    def test_unexpected_asset_blocks_upload(self, api):
        item = {"tag_name": "v1.0.0", "draft": True, "assets": [{"name": "unsigned.zip", "digest": "xyz"}]}
        api.return_value = [item]
        with self.assertRaisesRegex(SystemExit, "Unexpected ZIP"):
            release.upload("token", "v1.0.0", self.work, ["x64", "arm64"])
        self.assertEqual(api.call_count, 1)

    @patch("release.api")
    def test_mismatch_stops_upload(self, api):
        setup, _ = release.names("1.0.0", "x64")
        (self.work / setup).write_bytes(b"installer")
        api.side_effect = [
            [dict(id=12, tag_name="v1.0.0", draft=True, assets=[])],
            {"digest": "sha256:bad"},
        ]
        with self.assertRaisesRegex(SystemExit, "digest mismatch"):
            release.upload("token", "v1.0.0", self.work, ["x64"])


if __name__ == "__main__":
    unittest.main()
