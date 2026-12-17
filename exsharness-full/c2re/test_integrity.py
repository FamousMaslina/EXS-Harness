"""Check that a benchmark folder cannot silently change under its manifest."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from uuid import uuid4
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.firmware import ROOT
from c2re.integrity import verify_folder


class IntegrityTests(unittest.TestCase):
    def fixture(self):
        out = ROOT / "tmp/re-tools" / ("integrity-test-" + uuid4().hex)
        out.mkdir(parents=True)
        (out / "source.py").write_bytes(b"original\n")
        manifest = {"name": "EXS-Harness", "version": "test", "files_sha256":
                    {"source.py": sha256(b"original\n").hexdigest()}}
        (out / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
        return out, manifest

    def test_exact_folder_and_version(self):
        out, _ = self.fixture()
        self.assertEqual(verify_folder(out, version="test")["files_verified"], 1)
        with self.assertRaises(ValueError):
            verify_folder(out, version="other")

    def test_standard_and_full_manifest_names_cannot_be_interchanged(self):
        out, manifest = self.fixture()
        with self.assertRaises(ValueError):
            verify_folder(out, name="EXS-Harness Full")
        manifest["name"] = "EXS-Harness Full"
        (out / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
        checked = verify_folder(out, name="EXS-Harness Full")
        self.assertEqual(checked["status"], "passed")
        self.assertEqual(checked["name"], "EXS-Harness Full")
        with self.assertRaises(ValueError):
            verify_folder(out)

    def test_changed_missing_extra(self):
        for mode in ("changed", "missing", "extra"):
            out, _ = self.fixture()
            if mode == "changed":
                (out / "source.py").write_bytes(b"changed\n")
            elif mode == "missing":
                (out / "source.py").unlink()
            else:
                (out / "unexpected.py").write_bytes(b"extra\n")
            with self.assertRaises(ValueError):
                verify_folder(out)

    def test_invalid_path_and_untracked_bytecode(self):
        out, manifest = self.fixture()
        cache = out / "__pycache__"
        cache.mkdir()
        (cache / "source.pyc").write_bytes(b"runtime cache")
        self.assertEqual(verify_folder(out)["status"], "passed")
        manifest["files_sha256"] = {"../outside": "0" * 64}
        (out / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(ValueError):
            verify_folder(out)
