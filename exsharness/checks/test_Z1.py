"""Opt-in SX745 checks against the independently recorded ARM block results."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest
from uuid import uuid4
from zipfile import ZipFile


EDITION = Path(__file__).resolve().parents[1]
ROOT = EDITION.parent
LOGS = ROOT / "tmp/z2-checks"
LOGS.mkdir(parents=True,exist_ok=True)
STOCK = "a9af26e5e70f9c1ccf86136de4423b3d159a8fa609e6e0780c8e69042125c9c2"
TESTER13 = "c76bef27691b07843e78c6a29fcffdd2609be41930032b5fa6a422db5be78648"
V01 = "46eb05093cda3acc85998852ae9cc5b943bcb49eef1ef35e93cb7e862f634774"


def evidence(path, digest):
    data = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
    if sha256(data).hexdigest() != digest:
        raise ValueError(f"Changed reference evidence: {path}")
    return json.loads(data)


def cli(case, *args, reject=False):
    out = LOGS / f"{EDITION.name}-Z2-{args[0]}-{uuid4().hex}"
    proc = subprocess.run([sys.executable, "-B", EDITION / "exs_cli.py", "--out", out, *args],
                          cwd=ROOT, timeout=180, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    case.assertEqual(proc.returncode, int(reject), proc.stdout)
    report = json.loads((out / "report.json").read_bytes())
    case.assertEqual(report["command"], args[0])
    case.assertEqual(report["status"], "failed" if reject else "passed", proc.stdout)
    if reject:
        case.assertTrue(report["error"])
    return report


class Application(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = evidence("analysis/z2-v102/results.json",
                                "d14bfec08d10defd15be16e2e63573058d99afe33929260c05d3d5b9ebaf181c")

    def test_profile(self):
        self.assertIn("z2", cli(self, "profiles")["profiles"])

    def identity(self, command, digest, *args):
        row = cli(self, command, "--camera", "z2", *args)["z2"]
        self.assertEqual(row["sha256"], digest)
        self.assertEqual(row["base"], 0x10000)
        self.assertEqual(row["payload_bytes"], (1983076 if digest == V01 else 1979048) - 96)
        self.assertIs(row["hardware"], False)
        return row

    def test_default_info(self):
        self.identity("info", STOCK)

    def test_default_routines(self):
        row = self.identity("routines", STOCK)
        self.assertEqual(row["still"], self.expected["stock"])
        for key in ("movie", "selector_fps_interval"):
            self.assertEqual(row[key], self.expected[key], key)

    def scratch(self, image):
        tmp = LOGS / f"{EDITION.name}-Z1-input-{uuid4().hex}"
        tmp.mkdir()
        self.addCleanup(tmp.rmdir)
        path = tmp / "FIRMWARE.BIN"
        path.write_bytes(image)
        self.addCleanup(path.unlink)
        return path

    def modified_input(self, path, digest):
        self.assertEqual(sha256(path.read_bytes()).hexdigest(), digest)
        for command in ("info", "routines"):
            with self.subTest(command=command):
                row = self.identity(command, digest, "--firmware", path)
                if command == "routines":
                    self.assertEqual(row["still"], self.expected["tester13"])
                self.assertEqual(sha256(path.read_bytes()).hexdigest(), digest)

    def test_v01_input(self):
        self.modified_input(ROOT / "DIMAGE-Z2/v01/build/EXS-Z2-V0.1.BIN", V01)

    def test_tester13_input(self):
        with ZipFile(ROOT / "DIMAGE-Z2/research/tester13-z2.zip") as archive:
            image = archive.read("FIRMWARE.BIN")
        self.modified_input(self.scratch(image), TESTER13)

    def test_unknown_image_with_unchanged_header_size_and_sum(self):
        with ZipFile(ROOT / "DIMAGE-Z2/Z2V102.EXE") as archive:
            image = bytearray(archive.read("z2v102/firmware/firmware.bin"))
        self.assertEqual(sha256(image).hexdigest(), STOCK)
        image[96:100] = image[96:100][::-1]
        self.assertNotEqual(sha256(image).hexdigest(), STOCK)
        self.assertEqual(sum(image[96:]), int(image[:96].split(b"SUM=")[1]))
        path = self.scratch(image)
        for command in ("info", "routines"):
            with self.subTest(command=command):
                cli(self, command, "--camera", "z2", "--firmware", path, reject=True)
                self.assertEqual(path.read_bytes(), image)


if __name__ == "__main__":
    unittest.main()
