"""Unit tests for scripts/export_legacy_vault.py."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import pickle
import stat
import sys
import tempfile
import unittest

from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import export_legacy_vault as exporter


class ExportLegacyVaultTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _write_legacy_vault(self, files: dict, data: dict) -> tuple[Path, bytes]:
        key = Fernet.generate_key()
        vault_path = self.root / ".manualbox"
        payload = pickle.dumps((files, data))
        vault_path.write_bytes(Fernet(key).encrypt(payload))
        return vault_path, key

    def test_export_files_and_nested_directories(self):
        files = {
            "/": {"st_mode": stat.S_IFDIR | 0o755},
            "/notes": {"st_mode": stat.S_IFDIR | 0o755},
            "/notes/secret.txt": {"st_mode": stat.S_IFREG | 0o600},
            "/empty.bin": {"st_mode": stat.S_IFREG | 0o644},
            "/link": {"st_mode": stat.S_IFLNK | 0o777},
        }
        data = defaultdict(bytes)
        data["/notes/secret.txt"] = b"top secret data"
        data["/link"] = "notes/secret.txt"

        vault_path, key = self._write_legacy_vault(files, data)
        out_dir = self.root / "exported"

        counts = exporter.export_vault(vault_path, out_dir, key)
        self.assertEqual(counts, {"dirs": 1, "files": 2, "symlinks": 0, "skipped": 1})
        self.assertEqual((out_dir / "notes" / "secret.txt").read_bytes(), b"top secret data")
        self.assertEqual((out_dir / "empty.bin").read_bytes(), b"")
        self.assertFalse((out_dir / "link").exists())

    def test_export_with_symlinks_enabled(self):
        files = {
            "/": {"st_mode": stat.S_IFDIR | 0o755},
            "/a.txt": {"st_mode": stat.S_IFREG | 0o644},
            "/b.txt": {"st_mode": stat.S_IFLNK | 0o777},
        }
        data = {"/a.txt": b"hello", "/b.txt": "a.txt"}
        vault_path, key = self._write_legacy_vault(files, data)
        out_dir = self.root / "exported-sym"

        counts = exporter.export_vault(vault_path, out_dir, key, allow_symlinks=True)
        self.assertEqual(counts["symlinks"], 1)
        self.assertTrue((out_dir / "b.txt").is_symlink())

    def test_rejects_path_traversal(self):
        files = {
            "/": {"st_mode": stat.S_IFDIR | 0o755},
            "/../escape.txt": {"st_mode": stat.S_IFREG | 0o600},
        }
        data = {"/../escape.txt": b"evil"}
        vault_path, key = self._write_legacy_vault(files, data)
        out_dir = self.root / "exported"

        with self.assertRaises(ValueError):
            exporter.export_vault(vault_path, out_dir, key)
        self.assertFalse((self.root / "escape.txt").exists())

    def test_rejects_wrong_key(self):
        files = {"/": {"st_mode": stat.S_IFDIR | 0o755}}
        vault_path, _ = self._write_legacy_vault(files, {})
        wrong_key = Fernet.generate_key()

        with self.assertRaises(ValueError):
            exporter.export_vault(vault_path, self.root / "out", wrong_key)

    def test_detects_new_mbx1_vault(self):
        vault_path = self.root / "new.manualbox"
        vault_path.write_bytes(b"MBX1\x01\x01dummy")
        with self.assertRaisesRegex(ValueError, "already a new MBX1"):
            exporter.decrypt_legacy_vault(vault_path, Fernet.generate_key())


if __name__ == "__main__":
    unittest.main()
