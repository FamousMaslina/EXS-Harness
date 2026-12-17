"""Custom image, native addressing/ECC and adversarial filesystem contracts."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into
import subprocess
import sys
from uuid import uuid4
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.card_checks import demo_disk
from c2re.fat import FatVolume
from c2re.firmware import load_firmware, ROOT
from c2re.nand import DeviceError
from c2re.smartmedia import CardImage, NativeCard, PROFILES, physical_page
from c2re.jpeg import native_metadata


class CustomCardTests(unittest.TestCase):
    def test_native_reads_arbitrary_data_in_both_regions(self):
        for seed in (17, 91):
            data = bytes((i * seed + i // 521) & 255 for i in range(512 * 100))
            mutable = bytearray(data)
            image = CardImage(mutable)
            mutable[0] ^= 255
            self.assertEqual(image.source, data)
            for region in ("global", "japan"):
                card = NativeCard(load_firmware(region), image)
                try:
                    for lba in (0, 15, 16, 37, 99):
                        self.assertEqual(card.read_sector(lba), data[lba * 512:(lba + 1) * 512])
                    self.assertEqual(len(card.reads), 5)
                    self.assertEqual(card.board.card.rejected_writes, 0)
                finally:
                    card.close()

    def test_last_zone_all_supported_geometries_and_three_row_cycles(self):
        # Full raw arrays, nonidentity physical mapping, last zone and two page
        # addresses. These expose missing third row cycles and zone mistakes.
        sector = bytes((i * 43 + i // 31) & 255 for i in range(512))
        for code, (mib, ppb, zones, blocks) in PROFILES.items():
            raw = bytearray(b"\xff" * (mib * 2048 * 528))
            block, logical = 7, 17
            row = ((zones - 1) * 1024 + block) * ppb
            for page in (0, 1):
                raw[(row + page) * 528:(row + page + 1) * 528] = physical_page(sector, logical)
            image = CardImage(raw, format="raw", identifier=bytes((0xEC, code)))
            del raw
            for region in ("global", "japan"):
                card = NativeCard(load_firmware(region), image)
                try:
                    lba = ((zones - 1) * blocks + logical) * ppb + 1
                    self.assertEqual(card.read_sector(lba), sector, (code, region))
                    self.assertEqual(card.reads[-1]["row"], row + 1)
                    self.assertEqual(card.board.card.row_cycles, 3 if mib >= 64 else 2)
                finally:
                    card.close()

    def test_raw_mapping_ambiguity_parity_and_bad_blocks(self):
        original = CardImage(bytes(512 * 32))
        for kind in ("duplicate", "copy", "parity", "bad"):
            raw = bytearray(original.raw)
            source = 16 * 528
            if kind == "duplicate":
                raw[48 * 528:64 * 528] = raw[source:32 * 528]
            elif kind == "copy":
                raw[source + 512 + 11] ^= 1
            elif kind == "parity":
                for off in (6, 11):
                    raw[source + 512 + off + 1] ^= 1
            else:
                raw[source + 512 + 5] = 0
            if kind == "bad":
                image = CardImage(raw, format="raw")
                self.assertEqual(image.bad_blocks, [1])
                with self.assertRaises(DeviceError):
                    image.row(0)
            else:
                with self.assertRaises(ValueError):
                    CardImage(raw, format="raw")

    def test_persistent_ecc_error_stops_before_recovery_and_discards_session(self):
        image = CardImage(bytes(512 * 32))
        raw = bytearray(image.raw)
        raw[image.row(0) * 528] ^= 3
        card = NativeCard(load_firmware("global"), CardImage(raw, format="raw"))
        try:
            with self.assertRaisesRegex(DeviceError, "recovery/write boundary"):
                card.read_sector(0)
            self.assertEqual(card.board.card.rejected_writes, 0)
            with self.assertRaises(DeviceError):
                card.read_sector(1)
        finally:
            card.close()

    def test_raw_later_page_label_conflicts_and_unlabeled_reads(self):
        image = CardImage(bytes(512 * 32))
        row = image.row(3)
        raw = bytearray(image.raw)
        raw[row * 528:(row + 1) * 528] = physical_page(b"x" * 512, 1)
        with self.assertRaisesRegex(ValueError, "Inconsistent OOB logical label"):
            CardImage(raw, format="raw")
        raw[row * 528:(row + 1) * 528] = b"\xff" * 528
        image = CardImage(raw, format="raw")
        with self.assertRaisesRegex(DeviceError, "Unlabeled raw page"):
            image.row(3)

    def test_native_corrected_raw_data_and_ecc_bits_use_a_fresh_fixture(self):
        original = bytes((i * 43 + i // 521) & 255 for i in range(512 * 32))
        image = CardImage(original)
        raw = bytearray(image.raw)
        for lba, byte, mask in ((0, 0, 0x80), (1, 255, 0x80), (1, 511, 0x80),
                                (2, 520, 0x80), (3, 527, 0x80), (4, 522, 3), (4, 527, 3)):
            raw[image.row(lba) * 528 + byte] ^= mask
        damaged = CardImage(raw, format="raw")
        for region in ("global", "japan"):
            card = NativeCard(load_firmware(region), damaged)
            try:
                for lba in range(5):
                    data = original[lba * 512:(lba + 1) * 512]
                    self.assertEqual(card.read_sector(lba), data, (region, lba))
                    self.assertEqual(card.read_sector(lba), data)
                    self.assertEqual(damaged.expected(lba), data)
                    if lba < 4:
                        self.assertEqual(card.reads[-1]["native_stop"], "0x17a20")
                        self.assertEqual(card.reads[-1]["page_reads"], 2)
                        self.assertEqual(card.board.storage_gate, 1)
                    self.assertEqual(card.board.card.rejected_writes, 0)
                self.assertEqual(len(card.retired_fixtures), 4)
                self.assertEqual(card.trace_events, card.summary()["mmio_transactions_all_fixtures"])
                self.assertEqual(damaged.raw, raw)
            finally:
                card.close()

    def test_reset_and_reinitialization_never_return_stale_cached_sectors(self):
        for reinitialize in (False, True):
            card = NativeCard(load_firmware("global"), CardImage(bytes(512 * 32)))
            try:
                card.read_sector(0)
                card.board.asic_reset(True)
                card.board.asic_reset(False)
                if reinitialize:
                    card.board.initialize_storage_fixture()
                with self.assertRaises(DeviceError):
                    card.read_sector(0)
            finally:
                card.close()

    def test_streamed_trace_identity_and_closed_session(self):
        folder = ROOT / "tmp" / "card-contract" / uuid4().hex
        folder.mkdir(parents=True)
        path = folder / "mmio.jsonl"
        card = NativeCard(load_firmware("global"), CardImage(bytes(512 * 32)), trace_path=path)
        card.read_sector(0)
        card.close()
        trace = path.read_bytes()
        self.assertEqual(sha256(trace).hexdigest(), card.trace_digest.hexdigest())
        self.assertEqual(len(trace.splitlines()), card.board.accesses)
        with self.assertRaisesRegex(DeviceError, "closed"):
            card.read_sector(0)

    def test_invalid_images_and_mismatched_profiles_fail(self):
        for data, fmt, id in ((b"", "logical", None), (b"x", "logical", None),
                              (bytes(512), "raw", None), (bytes(512), "logical", b"\xec\x64"),
                              (bytes(512), "logical", b"\xec"), (bytes(528 * 10), "raw", b"\xec\x73")):
            with self.assertRaises(ValueError):
                CardImage(data, format=fmt, identifier=id)

    def test_native_jpeg_exif_dimensions_and_thumbnail_in_both_regions(self):
        data = (ROOT / "samples/P7090003.JPG").read_bytes()
        original = sha256(data).hexdigest()
        for region in ("global", "japan"):
            result = native_metadata(load_firmware(region), data)
            self.assertEqual(result["main_dimensions"], [1600, 1200])
            offset = data.find(b"\xff\xd8", 2)
            length = data.find(b"\xff\xd9", offset) + 2 - offset
            self.assertEqual(result["thumbnail_offset"], offset)
            self.assertEqual(result["thumbnail_length"], length)
            self.assertEqual(result["stock_type"], 1)
            self.assertEqual(result["stock_format_byte"], 2)
            self.assertEqual(result["source_sha256"], original)
            self.assertTrue(result["file_services"])

    def test_native_jpeg_missing_file_bytes_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "outside input file|missing file bytes"):
            native_metadata(load_firmware("global"), b"\xff\xd8\xff\xe1")

    def test_relative_card_cli_from_other_cwd_and_input_preservation(self):
        harness = Path(__file__).resolve().parents[1]
        folder = ROOT / "tmp" / "card-contract" / ("card paths " + uuid4().hex)
        folder.mkdir(parents=True)
        path = folder / "custom card.img"
        data = demo_disk(b"arbitrary fixture; list command does not decode")
        path.write_bytes(data)
        out = folder / "card report"
        result = subprocess.run([sys.executable, "-B", str(harness / "exs_cli.py"),
                                 "--out", str(out), "card", "--card", path.name, "--region", "japan"],
                                cwd=folder, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads((out / "report.json").read_text())
        self.assertEqual(report["card"]["cases"][0]["card"]["source_sha256"], sha256(data).hexdigest())
        self.assertEqual(report["card"]["cases"][0]["photo_paths"],
                         ["/DCIM/100OLYMP/P7090003.JPG", "/DCIM/101OLYMP/P7100009.JPG"])
        self.assertEqual(path.read_bytes(), data)


class FatTests(unittest.TestCase):
    def volume(self, data):
        return FatVolume(lambda lba: data[lba * 512:(lba + 1) * 512], len(data) // 512)

    def test_fragmented_files_nested_directories_fat12_fat16_and_mbr(self):
        photo = bytes((i * 31 + i // 521) & 255 for i in range(4101))
        for bits in (12, 16):
            for mbr in (False, True):
                volume = self.volume(demo_disk(photo, bits=bits, mbr=mbr))
                files = volume.list_files()
                self.assertEqual(len(files), 2)
                self.assertEqual(volume.bits, bits)
                self.assertEqual(volume.start, 17 if mbr else 0)
                for entry in files:
                    self.assertEqual(volume.read_file(entry), photo)

    def test_fat_copy_mismatch_chain_loop_truncation_and_bad_cluster_rejected(self):
        original = demo_disk(bytes(1600), bits=16)
        for kind in ("copies", "cycle", "short", "bad"):
            disk = bytearray(original)
            for copy in range(1 if kind == "copies" else 2):
                off = (1 + copy * 24) * 512 + 5 * 2
                pack_into("<H", disk, off, {"copies": 9, "cycle": 5, "short": 0xFFFF, "bad": 0xFFF7}[kind])
            volume = self.volume(disk)
            with self.assertRaises(ValueError):
                volume.list_files()

    def test_fat16_status_bits_and_invalid_reserved_entry(self):
        for fat0, flags, expected in ((0xFFF8, 0x7FFF, (False, False)),
                                      (0xFFF8, 0xBFFF, (True, True)),
                                      (0xFFF8, 0x3FFF, (False, True)),
                                      (0x00F8, 0xFFFF, None)):
            disk = bytearray(demo_disk(bytes(20), bits=16))
            for copy in range(2):
                pack_into("<HH", disk, (1 + copy * 24) * 512, fat0, flags)
            if expected is None:
                with self.assertRaisesRegex(ValueError, "Invalid FAT media/reserved entries"):
                    self.volume(disk)
            else:
                volume = self.volume(disk)
                self.assertEqual(len(volume.list_files()), 2)
                self.assertEqual(volume.identity()["volume_flags"],
                                 dict(zip(("clean_shutdown", "io_error_recorded"), expected)))

    def test_cross_linked_files_and_directory_clusters_fail(self):
        for cluster in (4, 5):
            disk = bytearray(demo_disk(bytes(20)))
            pack_into("<H", disk, 21 * 512 + 26, cluster)
            with self.assertRaisesRegex(ValueError, "Cross-linked FAT cluster"):
                self.volume(disk).list_files()

    def test_outside_partition_invalid_bpb_and_fat32_fail(self):
        for kind in ("partition", "bpb", "fat32", "signature", "fat_size"):
            disk = bytearray(demo_disk(bytes(20), mbr=kind == "partition"))
            if kind == "partition":
                pack_into("<I", disk, 446 + 8, 999999)
            elif kind == "bpb":
                disk[13] = 3
            elif kind == "fat32":
                pack_into("<H", disk, 17, 0)
            elif kind == "signature":
                disk[510] = 0
            else:
                pack_into("<H", disk, 22, 1)
            with self.assertRaises(ValueError):
                self.volume(disk)

    def test_directory_cycles_fail(self):
        disk = bytearray(demo_disk(bytes(20)))
        # /DCIM/100OLYMP becomes a directory link back to /DCIM.
        pack_into("<H", disk, 19 * 512 + 26, 2)
        with self.assertRaisesRegex(ValueError, "directory"):
            self.volume(disk).list_files()


if __name__ == "__main__":
    unittest.main()
