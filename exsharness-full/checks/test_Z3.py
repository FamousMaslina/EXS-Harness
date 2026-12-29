"""Opt-in boot fragment checks using the first SX745 post-install readback."""
from hashlib import sha256
import unittest

from test_Z1 import ROOT, cli, evidence


class BootFragments(unittest.TestCase):
    def test_reset_controller_usb_staging_and_high_records(self):
        expected = evidence("analysis/z2-boot/results.json",
                            "21814e5f4aab9489dc54de70664265ef1ee6f365eb7e064a9e4b7df7907a09bc")
        image = ROOT / "fw/z2/readback.bin"
        data = image.read_bytes()
        self.assertEqual(len(data), 0x200000)
        self.assertEqual(sha256(data).hexdigest(), expected["image"])
        self.assertEqual(sha256(data[:0x10000]).hexdigest(), expected["boot"])
        self.addCleanup(lambda: self.assertEqual(image.read_bytes(), data))
        actual = cli(self, "z2-boot")["z2"]
        self.assertIs(actual["hardware"], False)
        # full38 describes the original probe's manifest only.
        for key in expected.keys() - {"full38"}:
            with self.subTest(field=key):
                self.assertEqual(actual[key], expected[key])
        # Independently check the two-word selector. The completion marker
        # plays no role, even for an invalid pair of non-erased words.
        for row in actual["reset"]:
            with self.subTest(reset=row):
                high = bool(int(row["port"], 16) & 4)
                erased = any(int(word, 16) == 0xffffffff for word in row["opening"])
                self.assertEqual(row["pc"], "0x10000" if high and not erased else "0x1068")
        for record in actual["high"]["records"]:
            start = int(record["address"], 16)
            digest = sha256(data[start:start + record["bytes"]]).hexdigest()
            self.assertEqual(record["sha256"], digest)


if __name__ == "__main__":
    unittest.main()
