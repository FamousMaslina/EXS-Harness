"""Opt-in Full USER 1.030 JPEG job tests. Counts are injected, never encoded."""
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("EXS_WORKSPACE", HERE.parents[2]))
FULL = HERE.parents[1] if HERE.parent.name == "checks" else ROOT / "exsharness-full"
sys.path.insert(0, str(FULL))
BASE = 0x20044000
TABLE = range(BASE, BASE + 512, 4)

# SHA-256 of raw DQT 0 + 1 in the main image, excluding table selectors.
# Six HQ files in results.json, each verified by its file hash and DQT 1 == 2.
DQT = {
    52: "48f532fd1ffa636fabf51a52abca4f58cd851676e25052d12eb18e49a45fa336",
    29: "fc203f4fef66ed2dee837ec4062962b25cda3823d4b20c1d51f7d3857fda64c0",
    55: "ade28e0ff623d8be921fbc2762432a46b6a9b2afdfa4fb3bc504ffcd905391a1",
    76: "e50b8db0f3a4fec5799706c0826d316c9bf5d3198387e2ce5666a1ade5a1c0a4",
    83: "b2bace236ecd4b71333570e848bf6008c058f63f391647d69943c652b1852f37",
    79: "cb8e5f1c692efb1cec194ca1a7b9f8fc63ccd0b0971204ca7623316524958b61",
}


def evidence(name, digest):
    raw = (ROOT / "analysis" / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Unexpected JPEG reference data in {name}")
    return json.loads(raw)


class JpegTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = evidence(
            "c720uz-jpeg/results.json",
            "db70113e637062bb065fb73771143df1db6d8c90fcf3e05d8656f3e89d0f614e",
        )
        cls.manual = evidence(
            "c720uz-v20-final/jpeg.json",
            "1b5296fb09d86c138474697becc0af02a37db6ca9f15999e09e40e948ae131ba",
        )["cases"]

    def setUp(self):
        from c2re.c720_jpeg import JpegJob
        self.job = JpegJob()

    def test_auto_manual_seed_previous_and_budget(self):
        rows = self.stock["default"] + self.stock["explicit"] + self.stock["controls"]
        self.assertEqual(len(rows), 27)
        for i, row in enumerate(rows):
            with self.subTest(case=i):
                counts = [p["injected_count"] for p in row["passes"]]
                result = self.job.capture(
                    row["mode"], counts, scale=row["requested"], seed=row["seed"],
                    previous=row["previous"], budget=1048576 if i >= 25 else None,
                )
                for key, expected in row.items():
                    self.assertEqual(result[key], expected, key)

    def test_manual_hq_shq_limits(self):
        # Compare stock explicit jobs with the 24 V2.0 manual request decisions.
        self.assertEqual(len(self.manual), 24)
        for row in self.manual:
            with self.subTest(**row):
                counts = [row["count"], 520192] if row["retry"] else [row["count"]]
                result = self.job.capture(row["mode"], counts, scale=row["scale"])
                self.assertEqual(result["limit"], row["limit"])
                passes = result["passes"]
                self.assertEqual(len(passes), len(counts))
                self.assertEqual(passes[0]["scale"], row["scale"])
                self.assertIs(passes[0]["retry"], row["retry"])
                self.assertEqual(passes[-1]["scale"], row["final"])
                self.assertIs(passes[-1]["retry"], False)

    def test_reservation_one_cluster_short_and_exact(self):
        rows = self.stock["reservations"]
        self.assertEqual(len(rows), 6)
        for i, row in enumerate(rows):
            with self.subTest(case=i):
                budget = 1048576 if i >= 4 else None
                self.assertEqual(self.job.reserve(row["mode"], row["free"], budget), row)

    def test_table_writes_match_six_archived_main_images(self):
        from c2re.c720_jpeg import TableSink
        transfer = TableSink.transfer
        writes = []

        def observed(sink, pc, addr, width, value):
            result = transfer(sink, pc, addr, width, value)
            if addr in TABLE:
                writes.append((addr, width, value))
            return result

        self.assertEqual([r["scale"] for r in self.stock["files"]], list(DQT))
        with patch.object(TableSink, "transfer", observed):
            for scale, digest in DQT.items():
                with self.subTest(scale=scale):
                    writes.clear()
                    self.job.capture(1, [520192], scale=scale)
                    self.assertEqual(sorted((a, w) for a, w, _ in writes), [(a, 4) for a in TABLE])
                    table = bytes(v for _, _, v in sorted(writes))
                    self.assertEqual(hashlib.sha256(table).hexdigest(), digest)

    def test_scale_endpoints_and_refusals(self):
        for scale in (1, 255):
            result = self.job.capture(1, [520192], scale=scale)
            self.assertEqual(result["passes"][0]["scale"], scale)
        for scale in (-1, 0, 256):
            with self.subTest(scale=scale), self.assertRaises(ValueError):
                self.job.capture(1, [520192], scale=scale)

    def test_required_count_for_each_pass_only(self):
        for counts, scale in (([], 43), ([520192], None), ([739329], 43),
                              ([739328, 520192], 43), ([739329, 520192, 520192], 43)):
            with self.subTest(counts=counts, scale=scale), self.assertRaises(ValueError):
                self.job.capture(1, counts, scale=scale)


class SinkTests(unittest.TestCase):
    def setUp(self):
        from c2re.c720_jpeg import TableSink
        self.sink = TableSink()

    def test_complete_table_required_in_address_order(self):
        for addr in reversed(TABLE[1:]):
            self.sink.transfer(0x400552DC, addr, 4, 1 + (addr - BASE) // 4)
        with self.assertRaises(ValueError):
            self.sink.quantizers()
        self.sink.transfer(0x400552DC, BASE, 4, 1)
        self.assertEqual(self.sink.words[BASE + 508], 128)
        self.assertIsInstance(self.sink.quantizers(), bytes)
        self.assertEqual(self.sink.quantizers(), bytes(range(1, 129)))

    def test_read_width_alignment_and_address_refusals(self):
        for address, width, value in ((BASE, 4, None), (BASE, 2, 1), (BASE, 1, 1),
                                      (BASE + 1, 4, 1), (BASE - 4, 4, 1), (BASE + 512, 4, 1)):
            with self.subTest(address=address, width=width, value=value), self.assertRaises(ValueError):
                self.sink.transfer(0x400552DC, address, width, value)
            self.assertEqual(self.sink.words, {})


if __name__ == "__main__":
    unittest.main()
