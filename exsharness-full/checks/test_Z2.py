"""Opt-in V0.1 playback and synthetic media replay against two pinned records."""
from hashlib import sha256
import unittest

from test_Z1 import ROOT, cli, evidence


class Playback(unittest.TestCase):
    def test_synthetic_media(self):
        expected = evidence("analysis/z2-v01/results.json",
                            "56990994a674a1ab60c1d29c43f80d96744ac381a36686550456877e3bc6d52b")
        expected["fat_flags"] = evidence(
            "fw/z2/fat-flags.json",
            "91493a2fe91eb9472c141fbcce8a1cb5ab87527b6219d0ff4264f1904fe3de8c")
        sources = {
            "v01/build/EXS-Z2-V0.1.BIN": expected["firmware"],
            "v01/build/EXSZ2.JPG": expected["trigger"],
            "research/RAW_MINOLTA_DIMAGE_Z2.MRW": expected["native_raw"][0]["sha256"],
        }

        def check_sources():
            for name, digest in sources.items():
                data = (ROOT / "DIMAGE-Z2" / name).read_bytes()
                self.assertEqual(sha256(data).hexdigest(), digest, name)

        check_sources()
        self.addCleanup(check_sources)
        actual = cli(self, "z2-media")["z2"]
        for key in ("firmware", "trigger", "simulated_only"):
            with self.subTest(field=key):
                self.assertEqual(actual[key], expected[key])
        # Include the 0x7fff dirty-entry refusal, failed writes, and the early
        # storage error stop. No substituted sector operation is a physical save.
        for key, count in (("startup", 38), ("fat_flags", 2), ("raw", 24),
                           ("native_raw", 3), ("parser", 2)):
            with self.subTest(field=key):
                self.assertEqual(len(actual[key]), count)
                for i, row in enumerate(expected[key]):
                    with self.subTest(index=i, case=row.get("case")):
                        self.assertEqual(actual[key][i], row)


if __name__ == "__main__":
    unittest.main()
