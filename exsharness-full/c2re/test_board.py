"""Adversarial device, wiring and actual SPARC/MMIO integration checks."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.board import BoardAccessError, C2Board
from c2re.board_checks import check_region, issue, read_bytes, fixture
from c2re.firmware import load_firmware
from c2re.nand import DeviceError, ReadOnlyNand, ReadOnlyViolation
from c2re.sparc import ExecutionError, run_native_to_nop
from c2re.wiring import BoardSignals, OutputLatch, SharedBus
from unicorn import UcError, sparc_const as r


class NandTests(unittest.TestCase):
    def test_command_address_busy_and_page_bounds(self):
        raw = fixture()
        card = ReadOnlyNand(raw, busy_polls=2)
        card.command(0x50)
        with self.assertRaises(DeviceError):
            card.read()
        for value in (3, 5, 0):
            card.address(value)
        with self.assertRaises(DeviceError):
            card.read()
        self.assertEqual([card.poll_ready() for _ in range(3)], [False, False, True])
        self.assertEqual(bytes(card.read() for _ in range(13)), raw[5*528+515:6*528])
        with self.assertRaises(DeviceError):
            card.read()

    def test_program_erase_and_unknown_commands_never_mutate_image(self):
        card = ReadOnlyNand(fixture())
        before = card.identity()["raw_sha256"]
        for value in (0x80, 0x10, 0x60, 0xD0, 0x85, 0x30, 0x42):
            with self.assertRaises(ReadOnlyViolation):
                card.command(value)
        with self.assertRaises(ReadOnlyViolation):
            card.data_write(123)
        self.assertEqual(card.identity()["raw_sha256"], before)
        self.assertEqual(card.rejected_writes, 8)

    def test_bad_geometry_id_and_outside_address_fail(self):
        for raw in (b"", b"x", b"x" * 529):
            with self.assertRaises(ValueError):
                ReadOnlyNand(raw)
        card = ReadOnlyNand(fixture(), busy_polls=0)
        card.command(0)
        card.address(0)
        card.address(card.pages)
        with self.assertRaises(DeviceError):
            card.address(0)
        card.command(0x90)
        with self.assertRaises(DeviceError):
            card.address(1)


class WiringTests(unittest.TestCase):
    def test_latch_requires_rising_edge_and_replaces_whole_byte(self):
        latch = OutputLatch()
        self.assertTrue(all(value is None for value in latch.outputs().values()))
        latch.clock(True, 0xFF)  # Previous level unknown: no demonstrated edge.
        self.assertIsNone(latch.value)
        latch.pulse(0xC2)
        latch.clock(True, 0)
        self.assertEqual(latch.value, 0xC2)
        latch.pulse(4)
        self.assertEqual(latch.value, 4)
        self.assertEqual(latch.outputs()["TRIG"], 0)
        self.assertEqual(latch.outputs()["RDY_driver"], 0)
        self.assertEqual(latch.edges, 2)

    def test_main_and_asic_resets_preserve_latch_and_have_distinct_targets(self):
        signals = BoardSignals()
        signals.latch.pulse(0xA6)
        signals.main_reset(True)
        self.assertTrue(signals.srst and signals.nor_reset)
        self.assertFalse(signals.arst)
        self.assertEqual(signals.latch.value, 0xA6)
        signals.bus.cben = False
        signals.asic_reset(True)
        self.assertTrue(signals.bus.cben)
        self.assertEqual(signals.latch.value, 0xA6)

    def test_transceiver_isolation_direction_and_ownership(self):
        bus = SharedBus()
        with self.assertRaises(DeviceError):
            bus.transfer(host=0x5A)
        bus.cben = False
        self.assertEqual(bus.transfer(host=0x5A), 0x5A)
        with self.assertRaises(DeviceError):
            bus.transfer(host=0x5A, card=0x5A)  # Equal driven values still forbidden.
        bus.cdir = False
        self.assertEqual(bus.transfer(card=0xA5), 0xA5)
        with self.assertRaises(DeviceError):
            bus.transfer(host=0xA5)
        bus.owner = "asic"
        with self.assertRaises(DeviceError):
            bus.transfer(card=0)
        with self.assertRaises(DeviceError):
            bus.external_cpu_strobe()


class BoardTests(unittest.TestCase):
    def board(self, *, region="global", latency=2):
        board = C2Board(load_firmware(region), ReadOnlyNand(fixture(), busy_polls=latency))
        board.initialize_storage_fixture()
        return board

    def guest_access(self, board, address, *, write=False, byte=False):
        # A tiny host fixture executes a real SPARC MMIO load/store and retl.
        # It is separate from unchanged Olympus bytes and the NOP sentinel.
        code = 0x017C0000
        word = (0xD22A0000 if byte else 0xD2220000) if write else (0xD20A0000 if byte else 0xD2020000)
        board.cpu.mem_write(code, b"".join(w.to_bytes(4, "big") for w in (word, 0x81C3E008, 0x01000000)))
        board.cpu.reg_write(r.UC_SPARC_REG_O0, address)
        board.cpu.reg_write(r.UC_SPARC_REG_O1, 0x80)
        board.cpu.reg_write(r.UC_SPARC_REG_O7, board.SENTINEL - 8)
        board.run_native(code)

    def test_unknown_mmio_wrong_width_and_read_only_register_rejected(self):
        for address, write, byte in ((0xA0197C, False, False), (0xA019B0, False, True),
                                     (0xA019B0, True, False), (0xA00930, False, False)):
            board = self.board()
            with self.assertRaises(BoardAccessError):
                self.guest_access(board, address, write=write, byte=byte)
            self.assertEqual(board.fault["address"], hex(address))
            with self.assertRaises(BoardAccessError):
                board.call(0x15BA8)

    def test_native_program_request_is_rejected_at_nand_command(self):
        board = self.board()
        before = board.card.identity()["raw_sha256"]
        with self.assertRaises(ReadOnlyViolation):
            issue(board, 0x80)
        self.assertEqual(board.fault["address"], "0x8000000")
        self.assertEqual(board.card.identity()["raw_sha256"], before)

    def test_missing_low_boot_and_calibration_are_unmapped(self):
        for address in (0, 0xFA000, 0xFC000):
            with self.assertRaises(ExecutionError):
                self.guest_access(self.board(), address)

    def test_sentinel_page_rejects_guest_data_reads(self):
        for offset in (0, 0x100, 0xffc):
            board = self.board()
            with self.assertRaises(ExecutionError):
                self.guest_access(board, board.SENTINEL + offset)
            self.assertIsNotNone(board.fault)

    def test_wrong_row_rejected_on_identical_pages(self):
        def redirect(board, command, address):
            issue(board, command, address[:1] + bytes(2))

        with patch("c2re.board_checks.issue", redirect):
            with self.assertRaisesRegex(AssertionError, "expected.*address"):
                check_region("global", b"\xff" * (16 * 528), 9)

    def test_missing_tail_bytes_and_nor_write_rejected(self):
        board = self.board()
        tail = 0x10000 + len(board.firmware.payload)
        with self.assertRaises(BoardAccessError):
            self.guest_access(board, tail)
        with self.assertRaises(ExecutionError):
            self.guest_access(self.board(), 0x10000, write=True)

    def test_reset_requires_explicit_fixture_reinitialization(self):
        board = self.board()
        board.signals.latch.pulse(0x81)
        for reset in (board.main_reset, board.asic_reset):
            board.cpu.mem_write(board.BUFFER, b"\xaa")
            reset(True)
            with self.assertRaises(BoardAccessError):
                board.call(0x15BA8)
            reset(False)
            with self.assertRaises(BoardAccessError):
                board.call(0x15BA8)
            board.initialize_storage_fixture()
            self.assertEqual(bytes(board.cpu.mem_read(board.BUFFER, 1)), b"\x00")
            self.assertEqual(board.signals.latch.value, 0x81)
            self.assertEqual(board.call(0x15BA8), 15)

    def test_disabled_bus_does_not_consume_nand_data(self):
        board = self.board(latency=0)
        issue(board, 0, b"\x00\x00\x00")
        board.signals.bus.cben = True
        with self.assertRaises(BoardAccessError):
            read_bytes(board, 1)
        self.assertEqual(board.card.read_count, 0)

    def test_busy_forever_hits_watchdog_instead_of_faking_success(self):
        board = self.board(latency=0)
        board.card.busy_left = 1000000000
        with self.assertRaises(ExecutionError):
            board.call(0x15C00, timeout_us=10000)


if __name__ == "__main__":
    unittest.main()
