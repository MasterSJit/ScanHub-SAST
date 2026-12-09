import json, os, re, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["SCANHUB_HOME"] = tempfile.mkdtemp()
import scanhub as sh


class J:
    def __init__(self):
        self.msgs = []

    def log(self, m, *a):
        self.msgs.append(m)


def sarif(tool, line, rule="r", cwe="external/cwe/cwe-089"):
    return json.dumps({"runs": [{"tool": {"driver": {"name": tool, "rules": [{"id": rule, "helpUri": "http://x/" + rule, "properties": {"tags": [cwe]}}]}},
                                 "results": [{"ruleId": rule, "level": "error", "message": {"text": "bad"},
                                              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/A.java"}, "region": {"startLine": line}}}]}]}]})


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        src = self.d / "w" / "src"
        src.mkdir(parents=True)
        (src / "A.java").write_text("\n".join(f"line{i}" for i in range(1, 30)), "utf-8")
        self.base = src

    def build(self, opts):
        (self.d / "p_codeql.sarif").write_text(sarif("CodeQL", 10), "utf-8")
        (self.d / "p_bearer.sarif").write_text(sarif("Bearer", 11), "utf-8")
        files = {"CodeQL": "p_codeql.sarif", "Bearer": "p_bearer.sarif", "Aikido": "p_aikido.sarif"}
        sh.build_report({"name": "p", "sources": [], "source": ""}, self.d, "p", files, self.base, J(), opts)
        page = (self.d / "p_combined_report.html").read_text("utf-8")
        return json.loads(re.search(r'id=data>(.*?)</script>', page, re.S).group(1))

    def test_snippet_has_context_and_fix(self):
        d = self.build({"context": 3})
        sn = d["sn"]["src/a.java|10"]
        self.assertEqual((sn["s"], len(sn["l"])), (7, 7))
        self.assertEqual(sn["l"][3], "line10")
        self.assertIn("89", d["kb"])  # SQL injection advice found from the CWE tag

    def test_tool_selection_and_missing_tool(self):
        d = self.build({"tools": ["CodeQL"]})
        self.assertEqual([(t["name"], t["on"]) for t in d["tools"]], [("CodeQL", True), ("Bearer", False)])
        rows = (self.d / "p_comparison.csv").read_text("utf-8")
        self.assertNotIn("COMMON", rows)

    def test_both_tools_common(self):
        self.build({})
        self.assertIn("COMMON", (self.d / "p_comparison.csv").read_text("utf-8"))

    def test_keyword_fallback(self):
        f = sh.mk("SonarQube", "java:S3649", "A.java", 1, "High", "SQL injection risk", set(), "")
        self.assertEqual(sh.infer_cwe(f), 89)


class GoFolderTests(unittest.TestCase):
    def test_go_folder_detected_and_empty_file_explained(self):
        d = Path(tempfile.mkdtemp())
        (d / "go.mod").write_text("module x\n", "utf-8")
        (d / "main.go").write_text("package main\n", "utf-8")
        self.assertIn("Go", sh.detect_profile([str(d)])["label"])
        e = d / "Empty"
        e.write_text("")
        with self.assertRaises(sh.Fail) as c:
            sh.prepare_one(J(), e, d / "ext", d / "scan", d, "e", {"libs": []}, [])
        self.assertIn("folder", str(c.exception))


class ExtraToolTests(unittest.TestCase):
    def test_phpstan_phpcs_parsers_and_defaults(self):
        d = Path(tempfile.mkdtemp())
        (d / "s.json").write_text(json.dumps({"files": {"/x/a.php": {"messages": [{"message": "m", "line": 3}]}}}), "utf-8")
        (d / "c.json").write_text(json.dumps({"files": {"/x/a.php": {"messages": [{"message": "m", "line": 4, "type": "ERROR", "source": "S.x"}]}}}), "utf-8")
        self.assertEqual(sh.parse_phpstan(d / "s.json", "/x")[0]["line"], 3)
        self.assertEqual(sh.parse_phpcs(d / "c.json", "/x")[0]["sev"], "Low")
        for k in sh.EXTRA:
            self.assertIn(k, sh.default_cmds())

    def test_extra_skips_when_not_relevant(self):
        d = Path(tempfile.mkdtemp())
        (d / "a.go").write_text("package main", "utf-8")
        with self.assertRaises(sh.Skip):
            sh.do_extra(J(), {"name": "p"}, {"scan": d, "bin": None, "java_input": False}, "bandit", d / "o.sarif", d)


class RequirementsTests(unittest.TestCase):
    def test_first_run_installs_missing_once(self):
        import unittest.mock as um
        calls = []
        with tempfile.TemporaryDirectory() as d:
            old = sh.HOME
            sh.HOME = Path(d)
            try:
                with um.patch.object(sh, "_req_present", lambda n: n == "semgrep"), \
                     um.patch.object(sh.subprocess, "run", lambda c, **k: calls.append(c) or um.Mock(returncode=0)), \
                     um.patch.object(sys, "argv", ["scanhub.py"]):
                    sh.ensure_requirements()
                    sh.ensure_requirements()  # second start: nothing to do
            finally:
                sh.HOME = old
        self.assertEqual(len(calls), 1)
        self.assertIn("bandit", calls[0])
        self.assertNotIn("semgrep", calls[0])

    def test_no_install_flag(self):
        import unittest.mock as um
        with um.patch.object(sys, "argv", ["scanhub.py", "--no-install"]), \
             um.patch.object(sh.subprocess, "run", side_effect=AssertionError("must not run")):
            sh.ensure_requirements()


class RegenerateTests(unittest.TestCase):
    def test_regenerate_rebuilds_missing_sources_and_keeps_snippets(self):
        import zipfile
        d = Path(tempfile.mkdtemp())
        z = d / "app.zip"
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("src/A.java", "\n".join(f"line{i}" for i in range(1, 30)))
        dest = d / "out"
        dest.mkdir()
        (dest / "p_codeql.sarif").write_text(sarif("CodeQL", 10), "utf-8")
        pid = "regen1"
        sh.PROJECTS[pid] = {"name": "p", "dest": str(dest), "sources": [str(z)], "source": str(z), "cmds": {}}
        sh.pipeline(pid, [], True, None)  # no work/src yet: it must be extracted again
        page = (dest / "p_combined_report.html").read_text("utf-8")
        data = json.loads(re.search(r'id=data>(.*?)</script>', page, re.S).group(1))
        self.assertTrue(data["sn"], "snippet missing after regenerate")
        self.assertFalse((dest / "p_work").exists(), "work files should be cleaned after the run")


class FolderTests(unittest.TestCase):
    def setUp(self):
        self.old = (list(sh.FOLDERS), dict(sh.PROJECTS))
        sh.FOLDERS[:] = []
        sh.PROJECTS.clear()
        sh.PROJECTS.update({"a": {"name": "A", "dest": tempfile.mkdtemp(), "sources": ["/x/s.war"], "source": "/x/s.war", "folder": ""},
                            "b": {"name": "B", "dest": tempfile.mkdtemp(), "sources": [], "source": "", "folder": "Clients/Acme"}})
        sh.add_folder("Clients/Acme")

    def tearDown(self):
        sh.FOLDERS[:] = self.old[0]
        sh.PROJECTS.clear()
        sh.PROJECTS.update(self.old[1])

    def test_tree_create_move_rename(self):
        self.assertEqual(sorted(sh.FOLDERS), ["Clients", "Clients/Acme"])
        sh.move_folder("Clients", "Work/Clients")  # rename/move with everything inside
        self.assertIn("Work/Clients/Acme", sh.FOLDERS)
        self.assertEqual(sh.PROJECTS["b"]["folder"], "Work/Clients/Acme")
        with self.assertRaises(ValueError):
            sh.move_folder("Work", "Work/Clients/Inner")

    def test_missing_folders_file_puts_projects_at_top(self):
        sh.FOLDERS[:] = []  # folders.json deleted
        sh.heal_folders()
        self.assertEqual(sh.PROJECTS["b"]["folder"], "")

    def test_delete_folder_moves_content_up(self):
        sh.delete_folder("Clients")
        self.assertEqual(sh.PROJECTS["b"]["folder"], "Acme")
        self.assertEqual(sh.FOLDERS, ["Acme"])

    def test_copy_project_is_independent(self):
        n = sh.copy_project("a", "Clients")
        c = sh.PROJECTS[n]
        self.assertEqual((c["name"], c["folder"], c["sources"]), ("A copy", "Clients", ["/x/s.war"]))
        self.assertNotEqual(c["dest"], sh.PROJECTS["a"]["dest"])
        self.assertEqual(sh.PROJECTS[sh.copy_project("a")]["name"], "A copy 2")
        self.assertEqual(sh.norm_folder(" a / ../b//c "), "a/b/c")


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        (self.d / "p_input").mkdir()
        (self.d / "p_input" / "app.war").write_bytes(b"x" * 10)
        (self.d / "p_work" / "src").mkdir(parents=True)
        (self.d / "p_work" / "src" / "A.java").write_text("class A{}")
        for n in ("p_semgrep.json", "p_combined_report.html", "p_scan.log", "p_x.tmp", "other.txt"):
            (self.d / n).write_text("data")
        self.prj = {"name": "p", "dest": str(self.d), "sources": [str(self.d / "p_input" / "app.war")], "source": str(self.d / "p_input" / "app.war")}

    def test_clean_keeps_results_and_sources(self):
        self.assertGreater(sh.clean_project(self.prj), 0)
        self.assertFalse((self.d / "p_work").exists())
        self.assertFalse((self.d / "p_x.tmp").exists())
        for n in ("p_semgrep.json", "p_combined_report.html", "p_scan.log", "other.txt", "p_input/app.war"):
            self.assertTrue((self.d / n).exists(), n)

    def test_delete_keeps_only_sources_and_foreign_files(self):
        n, _ = sh.delete_project_files(self.prj)
        self.assertGreaterEqual(n, 4)
        self.assertEqual(sorted(x.name for x in self.d.iterdir()), ["other.txt", "p_input"])
        self.assertTrue((self.d / "p_input" / "app.war").exists())

    def test_delete_removes_empty_folder_and_spares_a_source_inside(self):
        shutil_dest = Path(tempfile.mkdtemp())
        (shutil_dest / "p_result.json").write_text("x")
        sh.delete_project_files({"name": "p", "dest": str(shutil_dest), "sources": [], "source": ""})
        self.assertFalse(shutil_dest.exists())
        (self.d / "p_mysrc").mkdir()
        prj = dict(self.prj, sources=[str(self.d / "p_mysrc")])
        sh.delete_project_files(prj)
        self.assertTrue((self.d / "p_mysrc").exists())


class DotNetTests(unittest.TestCase):
    def test_dotnet_scanners_registered(self):
        self.assertIn("DevSkim", sh.TOOLS)
        self.assertIn("SecurityCodeScan", sh.TOOLS)
        self.assertIn(".aspx", sh.EXTRA["devskim"][4])
        self.assertIn(".aspx", sh.LANGS["csharp"])
        ids = [x["id"] for x in sh.setup_info()["steps"]]
        self.assertTrue({"devskim", "securityscan"} <= set(ids))
        d = Path(tempfile.mkdtemp())
        (d / "a.sarif").write_text(sarif("x", 5), "utf-8")
        self.assertEqual(sh.PARSERS["DevSkim"](str(d / "a.sarif"), d)[0]["tool"], "DevSkim")


class AikidoTests(unittest.TestCase):
    def test_parse_local_scanner_json_and_sarif(self):
        d = Path(tempfile.mkdtemp())
        (d / "a.json").write_text(json.dumps({"issues": [{"file": "src/A.java", "line": 7, "severity": "high", "rule": "sql-injection",
                                                          "title": "SQL injection", "cwe": "CWE-89"}]}), "utf-8")
        f = sh.parse_aikido(str(d / "a.json"), d)
        self.assertEqual((f[0]["tool"], f[0]["line"], f[0]["sev"], f[0]["cwe"]), ("Aikido", 7, "High", {89}))
        (d / "b.sarif").write_text(sarif("x", 5), "utf-8")
        self.assertEqual(sh.parse_aikido(str(d / "b.sarif"), d)[0]["tool"], "Aikido")

    def test_numeric_severity_secret_cwe_and_fix(self):
        d = Path(tempfile.mkdtemp())
        (d / "a.json").write_text(json.dumps({"issues": [
            {"type": "leaked_secret", "file": "src/k.py", "line": 3, "aikido_severity": 85, "title": "AWS key", "remediation": "Rotate it"},
            {"type": "sast", "file": "src/b.py", "line": 9, "aikido_severity": 40, "title": "Weak hash"}]}), "utf-8")
        f = sorted(sh.parse_aikido(str(d / "a.json"), d), key=lambda x: x["line"])
        self.assertEqual((f[0]["sev"], f[0]["cwe"]), ("High", {798}))
        self.assertEqual(f[1]["sev"], "Medium")
        self.assertIn("Rotate", f[0].get("fix", ""))

    def test_listed_once_and_needs_key(self):
        self.assertEqual(sh.TOOLS.count("Aikido"), 1)
        self.assertIn("aikido", [x["id"] for x in sh.setup_info()["steps"]])
        old = dict(sh.CFG)
        sh.CFG["aikido_key"] = ""
        os.environ.pop("AIKIDO_API_KEY", None)
        try:
            with self.assertRaises(sh.Skip):
                sh.do_extra(J(), {"name": "p"}, {"scan": Path(tempfile.mkdtemp()), "bin": None}, "aikido", Path("o"), Path("w"))
        finally:
            sh.CFG.update(old)


class AikidoFileTests(unittest.TestCase):
    def test_scanner_writes_json_and_sarif_import_still_read(self):
        self.assertTrue(sh.EXTRA["aikido"][1].endswith(".json"))  # the CLI refuses any other extension
        d = Path(tempfile.mkdtemp())
        prj = {"name": "p", "dest": str(d)}
        (d / "p_aikido.sarif").write_text(sarif("x", 5), "utf-8")
        t = next(x for x in sh.tool_files(prj) if x["tool"] == "Aikido")
        self.assertEqual((t["file"], t["exists"], t["count"]), ("p_aikido.sarif", True, 1))
