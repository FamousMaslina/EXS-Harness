"""Keep the failing stock-wrapper control separate from passing NAND checks."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.storage_context import check_storage_context


class StorageContextTests(unittest.TestCase):
    def test_isolated_worker_does_not_certify_single_cpu_wrapper(self):
        result = check_storage_context()
        self.assertEqual(result["isolated_dispatcher"]["status"], "passed")
        wrapper = result["single_cpu_raw_wrapper"]
        self.assertEqual(result["single_cpu_supported"], wrapper["status"] == "passed")
        if not result["single_cpu_supported"]:
            self.assertEqual(wrapper["status"], "unsupported")
            self.assertIn("0x20170", wrapper["error"])


if __name__ == "__main__":
    unittest.main()
