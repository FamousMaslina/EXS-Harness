"""Execute the independent contracts against unchanged Global instructions."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.integration_checks import check


class StockIntegrationTests(unittest.TestCase):
    def test_native_receiver_completion_negative_control_and_palette(self):
        self.assertEqual(check()["status"], "passed")


if __name__ == "__main__":
    unittest.main()
