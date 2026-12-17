import json, os, subprocess, sys, tempfile, unittest, zipfile, hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["SCANHUB_HOME"] = tempfile.mkdtemp()
import scanhub as sh


class ReleaseBuildTests(unittest.TestCase):
    def test_release_zip_matches_manifest_and_allowlist(self):
        out = Path(tempfile.mkdtemp())
        subprocess.run(["bash", str(ROOT / "scripts" / "make-release.sh"), str(out)], cwd=ROOT, check=True, capture_output=True,
                       env=dict(os.environ, GITHUB_SHA="0123456789abcdef"))
        m = json.loads((out / "version.json").read_text())
        self.assertEqual(m["version"], sh.VERSION)
        self.assertEqual(m["commit"], "0123456789ab")
        zb = (out / m["zip"]).read_bytes()
        self.assertEqual(hashlib.sha256(zb).hexdigest(), m["zip_sha256"])
        with zipfile.ZipFile(out / m["zip"]) as z:
            for f in m["files"]:
                self.assertRegex(f["path"], sh.ALLOWED_UPDATE)  # the updater must accept every file it ships
                self.assertEqual(hashlib.sha256(z.read(f["path"])).hexdigest(), f["sha256"])
        paths = [f["path"] for f in m["files"]]
        self.assertIn("scanhub.py", paths)
        self.assertIn("BUILD", paths)


class NewerTests(unittest.TestCase):
    def test_versions(self):
        self.assertTrue(sh.upd_is_newer({"version": "999.0.0"}))
        self.assertFalse(sh.upd_is_newer({"version": "0.0.1"}))

    def test_same_version_other_commit_not_offered_to_git_checkout(self):
        if (sh.HERE / ".git").exists():
            self.assertFalse(sh.upd_is_newer({"version": sh.VERSION, "commit": "ffffffffffff"}))

    def test_allowlist_blocks_outside_paths(self):
        for bad in ("../x.py", "/etc/passwd", "Tools/tools.json", ".git/config", "scanhub.pyc"):
            self.assertIsNone(sh.ALLOWED_UPDATE.match(bad), bad)


if __name__ == "__main__":
    unittest.main()
