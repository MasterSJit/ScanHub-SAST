import os, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["SCANHUB_HOME"] = tempfile.mkdtemp()
import scanhub as sh


class SetupTextTests(unittest.TestCase):
    def test_every_step_says_how_it_installs(self):
        for mode in ("direct", "docker", "external"):
            for sid, *_ in sh.SETUP_TOOLS:
                how = sh.setup_how(sid, mode)
                self.assertTrue(how, sid)
                self.assertNotIn("download from  into", how, sid)  # no empty source host
                self.assertNotIn("SonarQube start script", how, sid)

    def test_codeql_packs_listed(self):
        ids = [p[0] for p in sh.CODEQL_PACK_INFO]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("java", ids)
        for p in sh.CODEQL_PACK_INFO:
            self.assertEqual(len(p), 4)
            self.assertTrue(all(p), p)


if __name__ == "__main__":
    unittest.main()
