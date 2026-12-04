import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class VersionTests(unittest.TestCase):
    def test_version_matches_changelog(self):
        v = (ROOT / "VERSION").read_text().strip()
        self.assertRegex(v, r"^\d+\.\d+\.\d+$")
        m = re.search(r"^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text(), re.M)
        self.assertEqual(m.group(1), v)

    def test_cli_prints_version(self):
        v = (ROOT / "VERSION").read_text().strip()
        for flag in ("--version", "-v", "version"):
            out = subprocess.run([sys.executable, str(ROOT / "scanhub.py"), flag], capture_output=True, text=True).stdout
            self.assertIn(v, out)


if __name__ == "__main__":
    unittest.main()
