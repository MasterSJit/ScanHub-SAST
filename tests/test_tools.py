import json, os, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["SCANHUB_HOME"] = tempfile.mkdtemp()
import scanhub as sh

DK = {"docker": "semgrep/semgrep", "argv": ["semgrep"]}


class ToolChoiceTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.exe = self.d / "semgrep"
        self.exe.write_text("#!/bin/sh\n")
        self.p1 = mock.patch.object(sh, "TOOLS_DIR", self.d)
        self.p2 = mock.patch.object(sh, "TOOLS_MANIFEST", self.d / "tools.json")
        self.p1.start(); self.p2.start()
        self.mode = sh.CFG.get("sonar_mode")

    def tearDown(self):
        self.p1.stop(); self.p2.stop()
        sh.CFG["sonar_mode"] = self.mode

    def both(self):
        sh.set_manifest("semgrep", str(self.exe))
        sh.set_manifest("semgrep", DK)  # installed second: legacy key now says Docker, but the Tools copy is kept
        m = sh.manifest()
        self.assertEqual(m["semgrep@tools"], str(self.exe))
        self.assertEqual(m["semgrep@docker"], DK)

    def test_docker_used_when_running_in_docker_mode(self):
        self.both()
        sh.CFG["sonar_mode"] = "docker"
        with mock.patch.object(sh, "docker_running", return_value=True):
            self.assertTrue(sh.from_manifest("semgrep").startswith("tool:"))

    def test_tools_copy_when_docker_down(self):
        self.both()
        sh.CFG["sonar_mode"] = "docker"
        with mock.patch.object(sh, "docker_running", return_value=False):
            self.assertEqual(sh.from_manifest("semgrep"), str(self.exe))

    def test_docker_first_in_any_mode(self):
        self.both()
        for mode in ("direct", "docker", "external"):
            sh.CFG["sonar_mode"] = mode
            with mock.patch.object(sh, "docker_running", return_value=True):
                self.assertTrue(sh.from_manifest("semgrep").startswith("tool:"), mode)
            with mock.patch.object(sh, "docker_running", return_value=False):
                self.assertEqual(sh.from_manifest("semgrep"), str(self.exe), mode)

    def test_legacy_single_entry(self):
        (self.d / "tools.json").write_text(json.dumps({"semgrep": str(self.exe)}))
        self.assertEqual(sh.from_manifest("semgrep"), str(self.exe))
        (self.d / "tools.json").write_text(json.dumps({"semgrep": DK}))
        with mock.patch.object(sh, "docker_running", return_value=False):
            self.assertIsNone(sh.from_manifest("semgrep"))

    def test_docker_running_false_without_binary(self):
        sh._DOCKER_UP.update(t=0.0)
        with mock.patch.object(sh.shutil, "which", return_value=None):
            self.assertFalse(sh.docker_running())
        sh._DOCKER_UP.update(t=0.0)


if __name__ == "__main__":
    unittest.main()
