"""Opt-in EXS-Z2 application identities and isolated service-flag routing."""
from hashlib import sha256
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import test_Z1 as reference


IMAGES = (
    ("v10", "V1.0", 1991404, "0bcd3c4967e23a1d7503af769cc7987218544b05f7f13abf75993b0fa6f7b8ac"),
    ("v10-b2", "V1.0 B2", 1991860, "55a5b082276a42b0b8d897cd599cda6d582ec1d1a2262a3af5e1326b8459d70c"),
    ("v10-b3", "V1.0 B3", 1993492, "67125cb2ba12127249797d956434484a75b25be0b3977bc6827c05d81ff88251"),
    ("v11", "V1.1", 1994808, "a893e69f501c283d35010ee1cf311353af51fed984e9e150ffdaec2b8a9ad177"),
)


class Profiles(unittest.TestCase):
    def test_external_applications(self):
        home = reference.ROOT / "DIMAGE-Z2"
        with ZipFile(home / "Z2V102.EXE") as archive:
            stock = archive.read("z2v102/firmware/firmware.bin")
        self.assertEqual(sha256(stock).hexdigest(), reference.STOCK)
        expected = reference.evidence(
            "analysis/z2-v102/results.json",
            "d14bfec08d10defd15be16e2e63573058d99afe33929260c05d3d5b9ebaf181c",
        )["stock"]
        start = 0x127280 - 0x10000 + 96
        with patch.object(reference, "LOGS", reference.ROOT / "tmp/z2-checks"):
            for folder, version, length, digest in IMAGES:
                path = home / folder / "build" / ("EXS-Z2-" + version.replace(" ", "-") + ".BIN")
                data = path.read_bytes()
                self.assertEqual(len(data), length)
                self.assertEqual(sha256(data).hexdigest(), digest)
                self.assertEqual(data[start:start + 0x6C], stock[start:start + 0x6C])
                for cmd in ("info", "routines"):
                    with self.subTest(version=version, cmd=cmd):
                        row = reference.cli(self, cmd, "--camera", "z2", "--firmware", path)["z2"]
                        self.assertEqual(row["variant"], "EXS-Z2 " + version)
                        self.assertEqual(row["sha256"], digest)
                        self.assertEqual(row["base"], 0x10000)
                        self.assertEqual(row["header_bytes"], 96)
                        self.assertEqual(row["payload_bytes"], length - 96)
                        self.assertIs(row["hardware"], False)
                        if cmd == "routines":
                            self.assertEqual(row["still"], expected)
                self.assertEqual(path.read_bytes(), data)


if __name__ == "__main__":
    unittest.main()
