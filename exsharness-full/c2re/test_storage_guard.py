"""A known failure is specific to one exception and one observed state."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.board import C2Board
from c2re.sparc import ExecutionError
from c2re.storage_context import check_storage_context
from unicorn import UC_ERR_EXCEPTION, UC_ERR_FETCH_UNMAPPED, UcError, sparc_const as reg


class StorageGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Setup faults must fail the suite even when support is an expected failure.
        cls.context = check_storage_context()

    def test_isolated_control_and_known_state(self):
        self.assertEqual(self.context["isolated_dispatcher"]["status"], "passed")
        wrapper = self.context["single_cpu_raw_wrapper"]
        if not self.context["single_cpu_supported"]:
            self.assertEqual(wrapper["status"], "unsupported")
            self.assertIn("SPARC single-CPU storage", wrapper["diagnosis"])
            self.assertIn("UC_ERR_EXCEPTION", wrapper["error"])
            regs = wrapper["registers"]
            self.assertEqual((regs["pc"], regs["sp"], regs["i7"], wrapper["board"]["nand_bytes_read"]),
                             ("0x20170", "0x17fec90", "0x1", 530))

    @unittest.expectedFailure
    def test_genuine_single_cpu_read(self):
        """SPARC single-CPU storage faults on the wrapper return at 0x20170."""
        self.assertEqual(self.context["single_cpu_raw_wrapper"]["status"], "passed")
        self.assertTrue(self.context["single_cpu_supported"])

    def test_different_fault_propagates(self):
        original = C2Board.run_blocks
        for change in ("pc", "sp", "i7", "reads", "watchdog", "error_code"):
            def altered(board, *args, **kwargs):
                try:
                    return original(board, *args, **kwargs)
                except ExecutionError as exc:
                    self.assertIsInstance(exc.__cause__, UcError)
                    self.assertEqual(exc.__cause__.errno, UC_ERR_EXCEPTION)
                    if change == "watchdog":
                        raise ExecutionError("unexpected watchdog expiry") from None
                    if change == "error_code":
                        # Same text, different underlying error.
                        raise ExecutionError(str(exc)) from UcError(UC_ERR_FETCH_UNMAPPED)
                    if change == "reads":
                        board.card.read_count -= 1
                    else:
                        board.cpu.reg_write(getattr(reg, "UC_SPARC_REG_" + change.upper()), 0)
                    raise

            with self.subTest(change=change), patch.object(C2Board, "run_blocks", altered):
                with self.assertRaises(ExecutionError):
                    check_storage_context()
