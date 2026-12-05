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
