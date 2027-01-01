"""Opt-in simulated controller, packed OSD, AF and battery scenarios."""
import unittest

from test_Z1 import evidence
from test_Z7 import replay


class Panel(unittest.TestCase):
    def test_controller_and_display(self):
        hashes = {
            "validation": "a62c3ec538bef688bf57bfe30f14f832e6bd8ef0413a293de0a20f4bc37ad941",
            "menu": "520efb1aa7b210005d86ee1a78d7c2b56fa4f0c2a40695d3f16b369dcaf13955",
            "overlay": "80320b9714a103359c8dfdab5932fedb22019b696ae0ee09395d742ab4793177",
            "battery": "2d613ff07e7db732bffb3fb0b6d0360dc7e59b8460661ddb277682e189512686",
        }
        expected = {key: evidence(f"analysis/z2-v11/{key}.json", value)
                    for key, value in hashes.items()}
        validation = expected.pop("validation")
        expected["gui"] = validation["gui"]
        actual = replay(self, "z2_panel", {
            "DIMAGE-Z2/v10/build/EXS-Z2-V1.0.BIN": expected["menu"]["parent"],
            "DIMAGE-Z2/v10-b3/build/EXS-Z2-V1.0-B3.BIN":
                "67125cb2ba12127249797d956434484a75b25be0b3977bc6827c05d81ff88251",
            "DIMAGE-Z2/v11/build/EXS-Z2-V1.1.BIN": validation["firmware"],
            "fw/z2/CORE.BIN": validation["core"],
            "fw/z2/readback.bin":
                "8f4248e60c82ed7cecf87087080e512eae02dbd4612c69c5c853a761fffc78cd",
        })
        for field, value in expected.items():
            with self.subTest(field=field):
                self.assertEqual(actual[field], value)


if __name__ == "__main__":
    unittest.main()
