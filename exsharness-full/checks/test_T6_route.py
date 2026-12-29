"""Native C-720UZ gate and queue wrapper. Synthetic replies and clock increments."""
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest


HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("EXS_WORKSPACE", HERE.parents[2]))
sys.path.insert(0, str(HERE.parents[1]))
TRACE = ROOT / "analysis" / "c720uz-v21-b3" / "native-paths.json"


class RouteTests(unittest.TestCase):
    def test_preview_requests_and_last_pair_per_stage(self):
        raw = TRACE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "59e41e89151c11651af7d12e43e9a58f11aedfc8d42b7c7376b54b8bf42d1dea")
        trace = json.loads(raw)
        b2, b3 = trace["inputs"].values()
        self.assertEqual(b2["cases"], b3["cases"])
        self.assertEqual(len(b3["cases"]), 8)
        self.assertFalse(trace["hardware"])

        from c2re.c720_timing import route
        for row, ticks in zip(b3["cases"], trace["ticks"], strict=True):
            with self.subTest(args=row["args"]):
                result = route(*row["args"])
                for key in ("events", "rc", "state"):
                    self.assertEqual(result[key], row[key], key)
                self.assertEqual(list(result["ticks"]), ticks)

    def test_reject_unsupported_stage_and_out_of_range_fields(self):
        from c2re.c720_timing import route
        for args in ((3, 0, 36, 0), (2, -1, 36, 0), (2, 0, 65536, 0), (4, 16, 35, -1)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                route(*args)


if __name__ == "__main__":
    unittest.main()
