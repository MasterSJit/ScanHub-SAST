import os, sys, tempfile, unittest, zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["SCANHUB_HOME"] = tempfile.mkdtemp()
import scanhub as sh


class DetectTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())

    def war(self):
        p = self.d / "a.war"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("WEB-INF/classes/A.class", "x")
            z.writestr("index.jsp", "x")
            for i in range(3):
                z.writestr(f"js/{i}.js", "x")
        return str(p)

    def php(self):
        p = self.d / "site"
        p.mkdir(exist_ok=True)
        for i in range(4):
            (p / f"{i}.php").write_text("<?php echo 1;")
        (p / "composer.json").write_text("{}")
        return str(p)

    def test_war(self):
        pr = sh.detect_profile([self.war()])
        self.assertTrue(pr["java"])
        self.assertEqual(pr["primary"], "java-kotlin")
        self.assertIn("javascript-typescript", pr["langs"])

    def test_war_commands(self):
        c = sh.default_cmds({"sources": [self.war()], "name": "x"})
        self.assertIn("p/java", c["semgrep"])
        self.assertIn("--language=java-kotlin", c["codeql"])
        self.assertIn("--build-mode=none", c["codeql"])
        self.assertIn("sonar.java.binaries", c["sonarqube"])

    def test_php_commands(self):
        c = sh.default_cmds({"sources": [self.php()], "name": "x"})
        self.assertIn("p/php", c["semgrep"])
        self.assertNotIn("sonar.java.binaries", c["sonarqube"])
        self.assertIn("{lang}", c["codeql"])  # CodeQL has no PHP: left generic, step is skipped at run time

    def test_all_languages_listed(self):
        self.assertIn("php", sh.detect_profile([self.php()])["langs"])

    def test_multiple_sources(self):
        pr = sh.detect_profile([self.war(), self.php()])
        self.assertIn("php", pr["langs"])
        self.assertTrue(pr["java"])
        prj = {}
        w = self.war()
        sh.set_sources(prj, [w, w, self.php()])
        self.assertEqual(len(prj["sources"]), 2)  # duplicates dropped


if __name__ == "__main__":
    unittest.main()


class SetupTests(unittest.TestCase):
    def test_setup_plan(self):
        s = sh.setup_info("direct")
        ids = [x["id"] for x in s["steps"]]
        for need in ("semgrep", "codeql", "codeql-packs", "sonar-scanner", "jadx", "sonar-install", "sonar-start"):
            self.assertIn(need, ids)
        self.assertNotIn("docker", ids)
        self.assertIn("docker", [x["id"] for x in sh.setup_info("docker")["steps"]])
        self.assertNotIn("sonar-start", [x["id"] for x in sh.setup_info("external")["steps"]])
        self.assertIn(s["os"], ("mac", "windows", "linux"))

    def test_sonar_script_path(self):
        self.assertTrue(str(sh.sonar_script(Path("/x"))).endswith(("sonar.sh", "StartSonar.bat")))

    def test_start_needs_mode(self):
        sh.CFG["sonar_mode"] = ""
        sh.CFG["sonar_url"] = "http://127.0.0.1:1"
        with self.assertRaises(sh.Fail):
            sh.sonar_start(sh.Job())
