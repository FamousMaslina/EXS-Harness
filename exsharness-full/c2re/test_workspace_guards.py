"""Both installed and workspace editions must stay read-only with EXS_WORKSPACE."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path, PureWindowsPath
import sys
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve()
EDITIONS = ("exsharness", "exsharness-full")
if HERE.parents[1].name in EDITIONS:
    sys.path.insert(0, str(HERE.parents[1]))
import exs_cli as cli


class DirectoryRequested(Exception):
    """Intercept the very first write. This virtual filesystem cannot do I/O."""


class WindowsPath(PureWindowsPath):
    def resolve(self, strict=False):
        if self.drive.upper() == "Z:":
            return self.__class__(r"\\server\tools", *self.parts[1:])
        return self

    def mkdir(self, *args, **kwargs):
        raise DirectoryRequested(self)


class SplitWorkspace(unittest.TestCase):
    def setUp(self):
        self.install = WindowsPath(r"\\server\tools\software")
        self.workspace = WindowsPath(r"D:\research")
        self.edition = cli.HARNESS.name
        self.assertIn(self.edition, EDITIONS)
        self.enterContext(patch.multiple(cli, Path=WindowsPath, ROOT=self.workspace,
                                         HARNESS=self.install / self.edition))

    def rejected(self, target):
        message = StringIO()
        with redirect_stderr(message), self.assertRaises(SystemExit) as caught:
            cli.main(["--out", str(target), "verify"])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("frozen harness", message.getvalue())

    def test_installed_editions(self):
        for root in (self.install, WindowsPath(r"Z:\software"),
                     WindowsPath(r"\\?\UNC\SERVER\tools\software")):
            for name in EDITIONS:
                target = root / name.upper() / "reports" / "new"
                with self.subTest(target=target):
                    self.rejected(target)

    def test_workspace_editions(self):
        for root in (self.workspace, WindowsPath(r"\\?\D:\research")):
            for name in EDITIONS:
                target = root / name / "reports" / "new"
                with self.subTest(target=target):
                    self.rejected(target)

    def test_similar_names_outside_both_editions(self):
        for root in (self.workspace, self.install):
            target = root / "exsharness-full-results" / "new"
            with self.subTest(target=target), self.assertRaises(DirectoryRequested) as caught:
                cli.main(["--out", str(target), "verify"])
            self.assertEqual(caught.exception.args, (target,))

if __name__ == "__main__":
    unittest.main()
