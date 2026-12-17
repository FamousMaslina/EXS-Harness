"""Independent state, data-preservation and native scenario failure checks."""
from hashlib import sha256
from pathlib import Path
from struct import pack
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.actions import action_board, queue_capture, select_playback
from c2re.camera_checks import DEFAULT_PHOTO
from c2re.firmware import load_firmware, ROOT
from c2re.imaging import ImagingFixture, SensorFrame, SystemInputs, decode_photo
from c2re.nand import DeviceError
from c2re.nor import ApplicationNor
from c2re.sparc import ExecutionError
from c2re.update_checks import native_update, synthetic_nor


class NorTests(unittest.TestCase):
    def command(self, nor, kind):
        for address, value in ((0x4AAAA, 0xAA), (0x45554, 0x55), (0x4AAAA, kind)):
            nor.write(address, 2, value)

    def test_program_data_and_command_bytes_are_distinct(self):
        original = b"\xff" * ApplicationNor.SIZE
        nor = ApplicationNor(original)
        for address, value in ((0x10000, 0x00F0), (0x10002, 0xAA55), (0x10004, 0)):
            self.command(nor, 0xA0)
            nor.write(address, 2, value)
            self.assertEqual(nor.read(address, 2), value)
        self.assertEqual(original, b"\xff" * ApplicationNor.SIZE)
        self.assertEqual(nor.programmed, 3)
        self.command(nor, 0xA0)
        with self.assertRaises(DeviceError):
            nor.write(0x10004, 2, 1)  # Deliberate 0 -> 1 attempt.

    def test_top_application_sector_does_not_erase_persistent_bytes(self):
        original = synthetic_nor()
        nor = ApplicationNor(original)
        self.command(nor, 0x80)
        nor.write(0x4AAAA, 2, 0xAA)
        nor.write(0x45554, 2, 0x55)
        nor.write(0xF0000, 2, 0x30)
        self.assertEqual(nor.data, original)
        self.assertEqual([nor.read(0xF0000, 2) for _ in range(3)], [0, 0, 65535])
        self.assertEqual(nor.data[0xF0000:0xF8000], b"\xff" * 0x8000)
        self.assertEqual(nor.data[0xF8000:], original[0xF8000:])
        self.assertEqual(nor.read(0xF8000, 4), int.from_bytes(original[0xF8000:0xF8004], "big"))
        with self.assertRaises(DeviceError):
            nor.write(0x10000, 2, 0x30)
        nor.write(0xA0000, 2, 0xF0)
        self.assertEqual(nor.state, "read")

    def test_incomplete_erase_never_returns_completion_or_changes_array(self):
        # An already erased input used to conceal the missing final 0x30.
        for fill in (0x00, 0xFF):
            for latency in (0, 2):
                original = bytes([fill]) * ApplicationNor.SIZE
                nor = ApplicationNor(original, busy_polls=latency)
                self.command(nor, 0x80)
                nor.write(0x4AAAA, 2, 0xAA)
                nor.write(0x45554, 2, 0x55)
                with self.assertRaisesRegex(DeviceError, "incomplete command"):
                    nor.read(0xF0000, 2)
                self.assertEqual(nor.data, original)
                self.assertEqual(nor.erased, [])
                nor.write(0x4AAAA, 2, 0xF0)
                self.assertEqual(nor.read(0xF0000, 2), fill * 0x101)

    def test_erase_selection_supports_multiple_sectors_after_first_command(self):
        nor = ApplicationNor(bytes(ApplicationNor.SIZE))
        self.command(nor, 0x80)
        nor.write(0x4AAAA, 2, 0xAA)
        nor.write(0x45554, 2, 0x55)
        for address in (0x10000, 0xF0000):
            nor.write(address, 2, 0x30)
        self.assertEqual(nor.erased, [])
        self.assertEqual(nor.read(0xF0000, 2), 0)
        with self.assertRaises(DeviceError):
            nor.write(0x20000, 2, 0x30)
        self.assertEqual(nor.data, nor.original)
        self.assertEqual([nor.read(0xF0000, 2) for _ in range(2)], [0, 0xFFFF])
        self.assertEqual(nor.erased, [0x10000, 0xF0000])
        self.assertEqual(nor.data[0x10000:0x20000], b"\xff" * 0x10000)
        self.assertEqual(nor.data[0x20000:0xF0000], bytes(0xD0000))

    def test_unknown_sequences_widths_and_protected_writes_fail(self):
        for address, size, value in ((0x10000, 4, 0xAA), (0x10001, 2, 0), (0x10000, 2, 0x30)):
            with self.assertRaises(DeviceError):
                ApplicationNor(bytes(ApplicationNor.SIZE)).write(address, size, value)
        for address in (0, 0xF8000, 0xFA000, 0xFC002, 0xFFFFE):
            nor = ApplicationNor(b"\xff" * ApplicationNor.SIZE)
            self.command(nor, 0xA0)
            with self.assertRaises(DeviceError):
                nor.write(address, 2, 0)
            self.assertEqual(nor.data, nor.original)

    def test_native_busy_device_expires_without_silent_completion(self):
        with self.assertRaises(ExecutionError):
            native_update(load_firmware("global"), b"\xff" * ApplicationNor.SIZE,
                          stuck_busy=True, timeout_us=10000)


class CameraTests(unittest.TestCase):
    def camera(self, region="global"):
        board = action_board(load_firmware(region))
        camera = ImagingFixture(board)
        camera.inputs.cover_closed = True
        board.signals.latch.pulse(0xC2)
        return camera

    def test_ten_bit_limits_layout_and_pgm_round_trip(self):
        samples = pack(">4H", 0, 1023, 512, 1)
        frame = SensorFrame(2, 2, samples)
        self.assertEqual(frame.pgm(), b"P5\n2 2\n1023\n" + samples)
        for width, height, data in ((2, 2, samples[:-1]), (0, 1, b""),
                                    (1, 1, pack(">H", 1024)), (1705, 1, bytes(3410))):
            with self.assertRaises(ValueError):
                SensorFrame(width, height, data)

    def test_two_stage_buttons_key_rows_and_cover_gate(self):
        inputs = SystemInputs()
        inputs.keys.update(("left", "lcd"))
        self.assertEqual(inputs.scan(0), (1, 0, 1))
        self.assertEqual(inputs.scan(1), (1, 1, 0))
        with self.assertRaises(DeviceError):
            inputs.shutter(half=False, full=True)
        camera = self.camera()
        camera.inputs.cover_closed = False
        camera.inputs.shutter(half=True, full=False)
        with self.assertRaises(DeviceError):
            camera.arm()

    def test_capture_preserves_all_samples_latch_bits_and_guards(self):
        camera = self.camera()
        frame = SensorFrame(3, 2, pack(">6H", 1023, 0, 511, 512, 1, 1000))
        address = camera.RAW_BASE
        camera.board.cpu.mem_write(address - 8, b"BEFORE!!")
        camera.board.cpu.mem_write(address + len(frame.samples), b"AFTER!!!")
        with self.assertRaises(DeviceError):
            camera.capture(frame)
        camera.inputs.shutter(half=True, full=False)
        camera.arm()
        camera.inputs.shutter(half=True, full=True)
        camera.capture(frame)
        self.assertEqual(camera.read_frame(), frame)
        self.assertEqual(camera.board.signals.latch.value, 0xC2)
        self.assertEqual(bytes(camera.board.cpu.mem_read(address - 8, 8)), b"BEFORE!!")
        self.assertEqual(bytes(camera.board.cpu.mem_read(address + len(frame.samples), 8)), b"AFTER!!!")
        camera.release()
        with self.assertRaises(DeviceError):
            camera.read_frame()

    def test_contention_and_unknown_latch_abort_capture(self):
        camera = self.camera()
        camera.inputs.shutter(half=True, full=False)
        camera.arm()
        camera.inputs.shutter(half=True, full=True)
        camera.board.signals.bus.owner = "asic"
        with self.assertRaises(DeviceError):
            camera.capture(SensorFrame(1, 1, b"\x00\x01"))
        camera.board.signals.bus.owner = "cpu"
        camera.board.signals.latch.value = None
        with self.assertRaises(DeviceError):
            camera.capture(SensorFrame(1, 1, b"\x00\x01"))

    def test_reset_and_external_sdram_reinit_invalidate_frames(self):
        for asic in (False, True):
            camera = self.camera()
            camera.inputs.shutter(half=True, full=False)
            camera.arm()
            camera.inputs.shutter(half=True, full=True)
            camera.capture(SensorFrame(1, 1, b"\x03\xff"))
            camera.reset(asic=asic)
            with self.assertRaises(DeviceError):
                camera.read_frame()
            (camera.board.asic_reset if asic else camera.board.main_reset)(False)
            camera.board.initialize_storage_fixture()
            with self.assertRaises(DeviceError):
                camera.arm()  # A new fixture is required after RAM reinitialization.
            self.assertEqual(camera.board.signals.latch.value, 0xC2)

    def test_native_display_enable_and_exact_rgb_readback_both_regions(self):
        rgb = bytes.fromhex("ff0000 00ff00 0000ff ffffff")
        for region in ("global", "japan"):
            camera = self.camera(region)
            camera.open_rgb(2, 2, rgb)
            self.assertEqual(camera.ppm(), b"P6\n2 2\n255\n" + rgb)
            self.assertEqual(camera.board.trace, [{"op": "write", "address": "0xa0042c",
                "size": 4, "value": "0x1", "pc": "0x133fc"}])
            self.assertEqual(camera.board.call(0x133D4, 2), 0xFFFFFFFF)
            self.assertEqual(len(camera.board.trace), 1)

    def test_stock_capture_queue_and_playback_index_edges(self):
        for region in ("global", "japan"):
            fw = load_firmware(region)
            self.assertTrue(queue_capture(fw)["queued"])
            self.assertFalse(queue_capture(fw, busy=True)["queued"])
            self.assertFalse(queue_capture(fw, pending=0)["queued"])
            for index in (1, 99):
                self.assertEqual(select_playback(fw, index=index)["worker"]["o0"], index - 1)
            self.assertEqual(select_playback(fw, selector=7)["worker"]["o0"], 0)
            self.assertEqual(select_playback(fw, selector=8, alternate=True)["worker"]["o0"], 1)

    def test_jpeg_rejects_bad_headers_and_excessive_rasters(self):
        for data in (b"", b"not jpeg", b"\xff\xd8\xff\xe0\x00\xff",
                     b"\xff\xd8\xff\xc0\x00\x08\x08\xff\xff\xff\xff\x03"):
            with self.assertRaises(ValueError):
                decode_photo(data)

    def test_jpeg_requires_outer_eoi_despite_exif_thumbnail(self):
        damaged = (ROOT / "samples/P7090003.JPG").read_bytes()
        for truncated in (damaged[:10000], damaged[:len(damaged) // 2]):
            self.assertIn(b"\xff\xd9", truncated)  # Embedded thumbnail is intact.
            with self.assertRaisesRegex(ValueError, "missing end marker"):
                decode_photo(truncated)
        with self.assertRaisesRegex(ValueError, "Malformed JPEG marker stream"):
            decode_photo(damaged)
        data = DEFAULT_PHOTO.read_bytes()
        with self.assertRaisesRegex(ValueError, "missing end marker"):
            decode_photo(data[:-2])
        pixels, _ = decode_photo(data, width=8, height=8)
        padded_pixels, _ = decode_photo(data + b"\0" * 512, width=8, height=8)
        self.assertEqual(pixels, padded_pixels)


if __name__ == "__main__":
    unittest.main()
