#!/usr/bin/env python3
"""ScanHub - tiny local web app (Python standard library only).

Drag & drop a WAR / JAR / EAR / APK / ZIP (or give a folder), then run
Semgrep -> CodeQL -> SonarQube one by one. Live logs, reports saved to the
destination folder, then a comparison report (common vs unique findings).

Run:  python scanhub.py        (opens http://127.0.0.1:8765)
      python scanhub.py --version
"""
import base64, csv, html, json, os, re, shlex, shutil, signal, subprocess, sys, threading, time, uuid
import urllib.parse, urllib.request, webbrowser, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _read_version():
    try:
        return (HERE / "VERSION").read_text("utf-8").strip()
    except Exception:
        return "0.0.0"


VERSION = _read_version()


def _commit():
    try:
        r = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=3)
        if r.returncode:
            return "nogit"
        d = subprocess.run(["git", "-C", str(HERE), "status", "--porcelain"], capture_output=True, text=True, timeout=3).stdout.strip()
        return r.stdout.strip() + ("-dirty" if d else "")
    except Exception:
        return "nogit"


def version_line():
    built = time.strftime("%Y-%m-%d %H:%M", time.localtime((HERE / "scanhub.py").stat().st_mtime))
    return f"ScanHub {VERSION} (commit {_commit()}, built {built})"


HOME = Path(os.environ.get("SCANHUB_HOME") or (Path.home() / ".scanhub"))
CFG_FILE, PRJ_FILE = HOME / "config.json", HOME / "projects.json"
PORT = int(os.environ.get("SCANHUB_PORT", "8765"))
IS_WIN = os.name == "nt"
LINE_TOL = 3  # findings in the same file within this many lines count as the same issue
STEPS = ["prepare", "semgrep", "codeql", "sonarqube", "report"]
DEFAULT_CFG = {
    "semgrep": "", "codeql": "", "sonar_scanner": "", "jadx": "",
    "semgrep_configs": "p/security-audit,p/owasp-top-ten",
    "sonar_url": "http://localhost:9000", "sonar_token": "",
}
LOCK = threading.RLock()


# ───────────────────────── config / projects ─────────────────────────
def jload(p, default):
    try:
        return json.loads(Path(p).read_text("utf-8"))
    except Exception:
        return default


def jsave(p, data):
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(p) + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), "utf-8")
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)  # config holds the Sonar token
    except Exception:
        pass


CFG = {**DEFAULT_CFG, **jload(CFG_FILE, {})}
PROJECTS = jload(PRJ_FILE, {})


def save_projects():
    with LOCK:
        jsave(PRJ_FILE, PROJECTS)


def safe(s):
    return re.sub(r"[^\w.\- ]", "_", s or "").strip(" .") or "x"


def find_tool(kind):
    key = {"semgrep": "semgrep", "codeql": "codeql", "sonar": "sonar_scanner", "jadx": "jadx"}[kind]
    p = (CFG.get(key) or "").strip()
    if p and Path(p).is_file():
        return p
    names = {"semgrep": ["semgrep"], "codeql": ["codeql"],
             "sonar": ["sonar-scanner", "sonar-scanner.bat"], "jadx": ["jadx", "jadx.bat"]}[kind]
    for n in names:
        w = shutil.which(n)
        if w:
            return w
    return None


# ───────────────────────── sources + project detection ─────────────────────────
def get_sources(prj):
    """A project can hold several inputs (WAR, APK, folder ...). 'source' is kept for older project files."""
    if not prj:
        return []
    s = prj.get("sources")
    if s is None:
        s = [prj["source"]] if prj.get("source") else []
    return [x for x in s if x]


def set_sources(prj, lst):
    out = []
    for x in lst:
        x = os.path.expanduser(str(x).strip())
        if x and x not in out:
            out.append(x)
    prj["sources"], prj["source"] = out, (out[0] if out else "")
    prj.pop("cmds", None)  # new input => commands are re-generated from what is detected


def src_label(prj):
    return ", ".join(Path(s).name for s in get_sources(prj)) or "-"


def split_paths(text):
    return [x.strip().strip('"') for x in re.split(r"[\r\n]+", text or "") if x.strip()]


EXTRA_LANGS = {"php": (".php", ".phtml")}  # languages Semgrep knows but CodeQL does not
SEMGREP_PACKS = {"java-kotlin": ["p/java", "p/kotlin"], "javascript-typescript": ["p/javascript"], "python": ["p/python"],
                 "csharp": ["p/csharp"], "go": ["p/golang"], "cpp": ["p/c"], "ruby": ["p/ruby"], "swift": ["p/swift"],
                 "php": ["p/php"]}
VENDOR_EXCLUDES = ["*.min.js", "node_modules", "jquery*", "fusioncharts*", "highcharts*", "bootstrap*", "tinymce*", "ext-all*"]
MARKERS = {"androidmanifest.xml": "Android", "pom.xml": "Maven", "build.gradle": "Gradle", "package.json": "Node",
           "composer.json": "PHP/Composer", "requirements.txt": "Python", "go.mod": "Go", "gemfile": "Ruby"}


def names_of(src, cap=30000):
    """File names inside a folder or archive without extracting it."""
    p = Path(src)
    try:
        if p.is_dir():
            out = []
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in ("node_modules", ".git")]
                out += [os.path.join(root, f) for f in files]
                if len(out) > cap:
                    break
            return out
        if p.is_file() and zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                return z.namelist()
    except Exception:
        pass
    return []


def detect_profile(sources):
    cnt, kinds = {}, set()
    for s in sources:
        suf = Path(s).suffix.lower()
        if suf in (".war", ".ear"):
            kinds.add("Java web app (" + suf[1:].upper() + ")")
        elif suf == ".apk":
            kinds.add("Android app")
        elif suf in (".jar", ".aar"):
            kinds.add("Java library")
        for n in names_of(s):
            low = n.lower().replace("\\", "/")
            base, e = low.rsplit("/", 1)[-1], os.path.splitext(low)[1]
            if e in (".class", ".dex"):
                cnt["java-kotlin"] = cnt.get("java-kotlin", 0) + 1
            if e == ".jsp":
                kinds.add("JSP")
            if base in MARKERS:
                kinds.add(MARKERS[base])
            if base.endswith(".csproj"):
                kinds.add(".NET")
            for k, exts in {**LANGS, **EXTRA_LANGS}.items():
                if e in exts:
                    cnt[k] = cnt.get(k, 0) + 1
    java = cnt.get("java-kotlin", 0) > 0
    cq = {k: v for k, v in cnt.items() if k in PACKS}
    primary = "java-kotlin" if java else (max(cq, key=cq.get) if cq else None)
    langs = dict(cnt)
    label = ", ".join(sorted(kinds) + [f"{k} ({v})" for k, v in sorted(langs.items(), key=lambda x: -x[1])]) or "nothing recognised"
    return {"langs": langs, "primary": primary, "java": java, "kinds": sorted(kinds), "label": label}


# ───────────────────────── job / live log ─────────────────────────
class Skip(Exception):
    pass


class Fail(Exception):
    pass


class Job:
    def __init__(self):
        self.lines, self.steps = [], {}
        self.cond = threading.Condition()
        self.ver = 0
        self.running = self.cancel = False
        self.proc = None
        self.logfile = None
        self.sonar_link = ""

    def log(self, msg, lvl="info"):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        with self.cond:
            self.lines.append([lvl, line])
            self.ver += 1
            self.cond.notify_all()
        if self.logfile:
            try:
                self.logfile.write(line + "\n")
                self.logfile.flush()
            except Exception:
                pass

    def step(self, name, state):
        with self.cond:
            self.steps[name] = state
            self.ver += 1
            self.cond.notify_all()


JOBS = {}


def get_job(pid):
    with LOCK:
        if pid not in JOBS:
            j = Job()
            prj = PROJECTS.get(pid)
            if prj:
                j.steps = dict(prj.get("last", {}).get("steps", {}))
                lf = Path(prj["dest"]) / f"{safe(prj['name'])}_scan.log"
                try:
                    for ln in lf.read_text("utf-8", "replace").splitlines()[-600:]:
                        j.lines.append(["info", ln])
                except Exception:
                    pass
            JOBS[pid] = j
        return JOBS[pid]


def kill_tree(p):
    try:
        if IS_WIN:
            subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
        else:
            os.killpg(os.getpgid(p.pid), signal.SIGTERM)
    except Exception:
        pass


def run_cmd(job, cmd, cwd=None):
    tok = CFG.get("sonar_token") or None
    mask = lambda c: re.sub(r"(sonar\.(token|login|password)=).*", r"\1****", c).replace(tok, "****") if tok else \
        re.sub(r"(sonar\.(token|login|password)=).*", r"\1****", c)
    job.log("$ " + " ".join(mask(c) for c in cmd), "cmd")
    kw = dict(cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
              encoding="utf-8", errors="replace", bufsize=1)
    if IS_WIN:
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    try:
        p = subprocess.Popen(cmd, **kw)
    except Exception as e:
        raise Fail(f"Cannot start {cmd[0]}: {e}")
    job.proc = p
    state = {"last": time.time(), "done": False}

    def beat():  # tools like Semgrep print nothing while they work; show that we are alive
        t0 = time.time()
        while not state["done"]:
            time.sleep(5)
            if not state["done"] and time.time() - state["last"] >= 30:
                job.log(f"... still running ({int(time.time() - t0)}s), no output yet", "warn")
                state["last"] = time.time()
    threading.Thread(target=beat, daemon=True).start()
    for line in p.stdout:
        state["last"] = time.time()
        job.log(line.rstrip(), "out")
    p.wait()
    state["done"] = True
    job.proc = None
    if job.cancel:
        raise Fail("Cancelled")
    return p.returncode


# ───────────────────────── step: prepare ─────────────────────────
ARCH = {".war", ".jar", ".ear", ".apk", ".zip", ".aar"}
BIN_PAT = ("*.class", "*.jar", "*.dex", "*.so", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico",
           "*.ttf", "*.woff", "*.woff2", "*.eot", "*.mp3", "*.mp4", "*.webp")


def prepare(job, prj, work):
    srcs = [Path(s) for s in get_sources(prj)]
    if not srcs:
        raise Fail("No source set. Add a file or folder first.")
    for s in srcs:
        if not s.exists():
            raise Fail(f"Source not found: {s}")
    ctx = {"scan": None, "bin": None, "libs": [], "java_input": False}
    if len(srcs) == 1 and srcs[0].is_dir():
        job.log(f"Source is a folder, scanning in place: {srcs[0]}")
        ctx.update(scan=srcs[0], bin=srcs[0])
        return ctx
    root, multi, bins, used = work / "src", len(srcs) > 1, [], set()
    shutil.rmtree(root, ignore_errors=True)
    shutil.rmtree(work / "extracted", ignore_errors=True)
    for i, s in enumerate(srcs, 1):
        stem = safe(s.stem if s.is_file() else s.name)
        while stem in used:
            stem += "_"
        used.add(stem)
        if multi:
            job.log(f"[{i}/{len(srcs)}] {s.name}  ->  {stem}/")
        prepare_one(job, s, work / "extracted" / stem, root / stem if multi else root, work, stem, ctx, bins)
    ctx["scan"] = root
    ctx["bin"] = ",".join(bins) or str(root)
    n = sum(1 for _ in root.rglob("*") if _.is_file())
    job.log(f"Ready to scan: {n} files in {root}")
    return ctx


def prepare_one(job, src, ext, scan, work, stem, ctx, bins):
    if src.is_dir():
        job.log(f"Copying folder {src.name} ...")
        shutil.copytree(src, scan, ignore=shutil.ignore_patterns(".git", "node_modules"))
        bins.append(str(scan))
        return
    suf = src.suffix.lower()
    if suf not in ARCH:
        raise Fail(f"Unsupported file type '{suf}' ({src.name}). Use WAR, JAR, EAR, APK, ZIP or a folder.")
    ext.mkdir(parents=True)
    job.log(f"Extracting {src.name} ...")
    try:
        with zipfile.ZipFile(src) as z:
            z.extractall(ext)
    except zipfile.BadZipFile:
        raise Fail(f"{src.name} is not a valid archive")
    if suf == ".zip":
        job.log("ZIP treated as source code")
        shutil.copytree(ext, scan)
        bins.append(str(scan))
        return
    ctx["java_input"] = True
    shutil.copytree(ext, scan, ignore=shutil.ignore_patterns(*BIN_PAT))
    special = [ext / p for p in ("WEB-INF/classes", "BOOT-INF/classes") if (ext / p).is_dir()]
    for lib in ("WEB-INF/lib", "BOOT-INF/lib"):
        if (ext / lib).is_dir():
            ctx["libs"].append(str(ext / lib / "*.jar"))
    jin = None
    if suf == ".apk" or (suf in (".jar", ".aar") and not special):
        jin = src
        bins.append(str(scan if suf == ".apk" else ext))
    elif special:
        jin = work / f"classes_{stem}.jar"
        with zipfile.ZipFile(jin, "w", zipfile.ZIP_DEFLATED) as z:
            for d in special:
                for f in d.rglob("*.class"):
                    z.write(f, f.relative_to(d))
        bins.append(str(special[0]))
    else:
        bins.append(str(ext))
        job.log(f"{src.name}: no compiled classes found; only text files (JSP, XML, JS ...) will be scanned", "warn")
    if jin:
        jx = find_tool("jadx")
        if not jx:
            if suf == ".apk":
                raise Fail("jadx not found. Install jadx (brew install jadx) or set its path in Settings.")
            job.log("jadx not found: skipping decompile (only text files scanned)", "warn")
        else:
            out = scan / "_decompiled"
            cmd = [jx, "-d", str(out)] + ([] if suf == ".apk" else ["--no-res"]) + [str(jin)]
            rc = run_cmd(job, cmd, cwd=str(work))
            if not out.exists() or not any(out.rglob("*.*")):
                raise Fail(f"jadx produced no output for {src.name}")
            if rc:
                job.log("jadx reported errors on some classes (this is normal)", "warn")


# ───────────────────────── editable command templates ─────────────────────────
PLACEHOLDERS = ["semgrep", "codeql", "sonar", "scan", "out", "work", "db", "lang", "suite", "buildmode",
                "key", "name", "url", "token", "wd", "bin", "libs"]


def default_cmds(prj=None):
    """Commands shown in the box. With a project, they are adapted to what is detected in its inputs."""
    prof = detect_profile(get_sources(prj)) if prj and get_sources(prj) else None
    cfgs = [c.strip() for c in CFG["semgrep_configs"].split(",") if c.strip()]
    if prof:
        for lang in prof["langs"]:
            cfgs += [x for x in SEMGREP_PACKS.get(lang, []) if x not in cfgs]
    packs = " ".join(f"--config {c}" for c in cfgs)
    excl = " ".join(f"--exclude {x}" for x in (VENDOR_EXCLUDES if prof else VENDOR_EXCLUDES[:2]))
    lang = prof["primary"] if prof else None
    cq_lang, cq_suite, cq_mode = "{lang}", "{suite}", " {buildmode}"
    if lang:
        pack = PACKS[lang]
        cq_lang, cq_suite = lang, f"codeql/{pack}-queries:codeql-suites/{pack}-security-extended.qls"
        cq_mode = " --build-mode=none" if lang in ("java-kotlin", "csharp") else ""
    sonar = ("{sonar} -Dsonar.projectKey={key} -Dsonar.projectName={name} -Dsonar.sources={scan} "
             "-Dsonar.host.url={url} -Dsonar.token={token} -Dsonar.working.directory={wd} -Dsonar.sourceEncoding=UTF-8")
    if not prof or prof["java"]:
        sonar += " -Dsonar.java.binaries={bin} {libs}"
    return {
        # --timeout/--max-target-bytes/--exclude stop huge libraries (jquery, fusioncharts, giant decompiled files) from stalling the scan
        "semgrep": ("{semgrep} scan --metrics off --disable-version-check " + packs +
                    " --timeout 20 --timeout-threshold 3 --max-target-bytes 1000000 " + excl + " --json -o {out} ."),
        "codeql": (f"{{codeql}} database create {{db}} --language={cq_lang} --source-root {{scan}} --overwrite{cq_mode}\n"
                   f"{{codeql}} database analyze {{db}} {cq_suite} --format=sarif-latest --output {{out}} --threads=0"),
        "sonarqube": sonar,
    }


def get_tpl(prj, k):
    return ((prj.get("cmds") or {}).get(k) or default_cmds(prj)[k]).strip()


def build_args(line, v):
    out = []
    for t in shlex.split(line):  # split first, then fill placeholders (keeps Windows paths safe)
        t = re.sub(r"\{(\w+)\}", lambda m: str(v.get(m.group(1), m.group(0))), t)
        if t:
            out.append(t)
    return out


def run_lines(job, tpl, v, cwd, ok=(0,)):
    for line in tpl.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        args = build_args(line, v)
        if not args:
            continue
        rc = run_cmd(job, args, cwd=cwd)
        if rc not in ok:
            raise Fail(f"Command exited with code {rc}: {args[0]}")


def do_semgrep(job, prj, ctx, out, work):
    tpl, exe = get_tpl(prj, "semgrep"), find_tool("semgrep")
    if "{semgrep}" in tpl and not exe:
        raise Skip("Semgrep not found. Install it or set its path in Settings.")
    v = {"semgrep": exe, "out": out, "scan": ctx["scan"], "work": work, "name": prj["name"]}
    run_lines(job, tpl, v, str(ctx["scan"]), ok=(0, 1))
    if not out.exists():
        raise Fail("Semgrep produced no report file")


LANGS = {"java-kotlin": (".java", ".kt"), "javascript-typescript": (".js", ".jsx", ".ts", ".tsx", ".mjs"),
         "python": (".py",), "csharp": (".cs",), "go": (".go",),
         "cpp": (".c", ".cc", ".cpp", ".h", ".hpp"), "ruby": (".rb",), "swift": (".swift",)}
PACKS = {"java-kotlin": "java", "javascript-typescript": "javascript", "python": "python",
         "csharp": "csharp", "go": "go", "cpp": "cpp", "ruby": "ruby", "swift": "swift"}


def detect_lang(scan, java_input):
    cnt = {k: 0 for k in LANGS}
    for root, dirs, files in os.walk(scan):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git")]
        for f in files:
            e = os.path.splitext(f)[1].lower()
            for k, exts in LANGS.items():
                if e in exts:
                    cnt[k] += 1
    if java_input and cnt["java-kotlin"]:
        return "java-kotlin"
    best = max(cnt, key=cnt.get)
    return best if cnt[best] else None


def do_codeql(job, prj, ctx, out, work):
    tpl, exe = get_tpl(prj, "codeql"), find_tool("codeql")
    if "{codeql}" in tpl and not exe:
        raise Skip("CodeQL not found. Install it or set its path in Settings.")
    lang = detect_lang(ctx["scan"], ctx["java_input"])
    if "{lang}" in tpl or "{suite}" in tpl:
        if not lang:
            raise Skip("CodeQL: no supported source language found (CodeQL has no PHP support; Semgrep and SonarQube cover it). "
                       "Type the language in the command to force it.")
        job.log(f"CodeQL language: {lang}")
    pack = PACKS.get(lang, "java")
    m = re.search(r"codeql/([\w-]+)-queries", tpl)
    if m:
        pack = m.group(1)  # concrete command (auto-generated or hand-edited): check the pack it names
    if ("{suite}" in tpl or m) and exe:
        try:
            have = subprocess.run([exe, "resolve", "packs"], capture_output=True, text=True, timeout=120).stdout
        except Exception:
            have = None  # cannot check; let CodeQL itself report any problem
        if have is not None and f"codeql/{pack}-queries" not in have:
            raise Skip(f"CodeQL query pack codeql/{pack}-queries is not installed. Run once in a terminal:\n"
                       f"    codeql pack download codeql/{pack}-queries\nthen run the scan again.")
    v = {"codeql": exe, "scan": ctx["scan"], "out": out, "work": work, "db": work / "codeql-db", "lang": lang or "",
         "suite": f"codeql/{pack}-queries:codeql-suites/{pack}-security-extended.qls",
         "buildmode": "--build-mode=none" if lang in ("java-kotlin", "csharp") else "", "name": prj["name"]}
    run_lines(job, tpl, v, str(work))
    if not out.exists():
        raise Fail("CodeQL produced no SARIF file")


def sonar_get(path_or_url, params=None):
    url = path_or_url if path_or_url.startswith("http") else CFG["sonar_url"].rstrip("/") + path_or_url
    if params:
        url += "?" + urllib.parse.urlencode(params)
    auth = base64.b64encode((CFG["sonar_token"] + ":").encode()).decode()
    req = urllib.request.Request(url, headers={"Authorization": "Basic " + auth})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def do_sonar(job, prj, ctx, out, work):
    exe = find_tool("sonar")
    if "{sonar}" in get_tpl(prj, "sonarqube") and not exe:
        raise Skip("sonar-scanner not found. Install it or set its path in Settings.")
    if not CFG["sonar_token"]:
        raise Skip("SonarQube token missing. Add it in Settings.")
    try:
        st = sonar_get("/api/system/status")
        job.log(f"SonarQube server status: {st.get('status')} (version {st.get('version')})")
        if st.get("status") != "UP":
            raise Fail("SonarQube server is not UP yet. Wait a minute and run again.")
    except Fail:
        raise
    except Exception as e:
        raise Fail(f"Cannot reach SonarQube at {CFG['sonar_url']}: {e}")
    key = "scanhub_" + re.sub(r"[^A-Za-z0-9_.-]", "_", prj["name"])
    wd = work / ".scannerwork"
    shutil.rmtree(wd, ignore_errors=True)
    tpl = get_tpl(prj, "sonarqube")
    v = {"sonar": exe, "key": key, "name": prj["name"], "scan": ctx["scan"], "url": CFG["sonar_url"], "token": CFG["sonar_token"],
         "wd": wd, "bin": ctx["bin"] or ctx["scan"], "work": work,
         "libs": ("-Dsonar.java.libraries=" + ",".join(ctx["libs"])) if ctx["libs"] else ""}
    run_lines(job, tpl, v, str(work))
    job.sonar_link = f"{CFG['sonar_url'].rstrip('/')}/dashboard?id={key}"
    job.log("Waiting for SonarQube to finish processing ...")
    props = dict(l.split("=", 1) for l in (wd / "report-task.txt").read_text("utf-8").splitlines() if "=" in l)
    t0 = time.time()
    while True:
        if job.cancel:
            raise Fail("Cancelled")
        task = sonar_get(props["ceTaskUrl"]).get("task", {})
        if task.get("status") in ("SUCCESS", "FAILED", "CANCELED"):
            break
        if time.time() - t0 > 900:
            raise Fail("Timed out waiting for SonarQube")
        time.sleep(2)
    if task["status"] != "SUCCESS":
        raise Fail(f"SonarQube analysis {task['status']}")
    issues, hotspots, p = [], [], 1
    while p <= 20:
        d = sonar_get("/api/issues/search", {"componentKeys": key, "ps": 500, "p": p, "resolved": "false"})
        issues += d.get("issues", [])
        if len(issues) >= d.get("total", 0) or not d.get("issues"):
            break
        p += 1
    try:
        p = 1
        while p <= 20:
            d = sonar_get("/api/hotspots/search", {"projectKey": key, "ps": 500, "p": p})
            hotspots += d.get("hotspots", [])
            if len(hotspots) >= d.get("paging", {}).get("total", 0) or not d.get("hotspots"):
                break
            p += 1
    except Exception as e:
        job.log(f"Security hotspots not fetched: {e}", "warn")
    out.write_text(json.dumps({"projectKey": key, "issues": issues, "hotspots": hotspots}, indent=1), "utf-8")
    job.log(f"SonarQube: {len(issues)} issues, {len(hotspots)} hotspots. Dashboard: {job.sonar_link}")


# ───────────────────────── parse + compare ─────────────────────────
def cwes(*vals):
    s = set()
    for v in vals:
        for m in re.finditer(r"(?i)cwe[-_/: ]*0*(\d+)", json.dumps(v)):
            s.add(int(m.group(1)))
    return s


def rel_file(p, base):
    p = (p or "").replace("\\", "/")
    p = re.sub(r"^file:/*", "/", p)
    b = str(base or "").replace("\\", "/").rstrip("/")
    if b and p.lower().startswith(b.lower() + "/"):
        p = p[len(b) + 1:]
    if p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def mk(tool, rule, file, line, sev, msg, cw, base):
    f = rel_file(file, base)
    return {"tool": tool, "rule": rule or "", "file": f, "fkey": f.lower(), "line": int(line or 0),
            "sev": sev, "msg": (msg or "").strip().replace("\n", " ")[:400], "cwe": cw}


def parse_semgrep(path, base):
    d = json.loads(Path(path).read_text("utf-8"))
    sev = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
    out = []
    for r in d.get("results", []):
        x = r.get("extra", {})
        out.append(mk("Semgrep", r.get("check_id", "").split(".")[-1], r.get("path"), r.get("start", {}).get("line"),
                      sev.get(x.get("severity"), "Info"), x.get("message"),
                      cwes(x.get("metadata", {}).get("cwe")), base))
    return out


def parse_sarif(path, base):
    d = json.loads(Path(path).read_text("utf-8"))
    out = []
    for run in d.get("runs", []):
        tl = run.get("tool", {})
        rules = {}
        for r in tl.get("driver", {}).get("rules", []) + [r for e in tl.get("extensions", []) for r in e.get("rules", [])]:
            rules[r.get("id")] = r
        for res in run.get("results", []):
            rid = res.get("ruleId", "")
            rule = rules.get(rid, {})
            props = rule.get("properties", {})
            ss = props.get("security-severity")
            try:
                ss = float(ss)
                sev = "Critical" if ss >= 9 else "High" if ss >= 7 else "Medium" if ss >= 4 else "Low"
            except (TypeError, ValueError):
                sev = {"error": "High", "warning": "Medium", "note": "Low"}.get(res.get("level", rule.get("defaultConfiguration", {}).get("level")), "Info")
            pl = ((res.get("locations") or [{}])[0]).get("physicalLocation", {})
            out.append(mk("CodeQL", rid, pl.get("artifactLocation", {}).get("uri"), pl.get("region", {}).get("startLine"),
                          sev, res.get("message", {}).get("text"), cwes(props.get("tags"), rid), base))
    return out


def parse_sonar(path, base):
    d = json.loads(Path(path).read_text("utf-8"))
    sev = {"BLOCKER": "Critical", "CRITICAL": "High", "MAJOR": "Medium", "MINOR": "Low", "INFO": "Info"}
    out = []
    for i in d.get("issues", []):
        if i.get("type") != "VULNERABILITY":
            continue
        comp = i.get("component", "")
        out.append(mk("SonarQube", i.get("rule"), comp.split(":", 1)[-1], i.get("line"),
                      sev.get(i.get("severity"), "Info"), i.get("message"), set(), base))
    hp = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
    for h in d.get("hotspots", []):
        comp = h.get("component", "")
        out.append(mk("SonarQube", "hotspot:" + str(h.get("securityCategory", "")), comp.split(":", 1)[-1], h.get("line"),
                      hp.get(h.get("vulnerabilityProbability"), "Info"), h.get("message"), set(), base))
    return out


SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def compare(allf):
    byfile = {}
    for f in allf:
        byfile.setdefault(f["fkey"], []).append(f)
    common, unique = [], []
    for items in byfile.values():
        items.sort(key=lambda x: x["line"])
        clusters = []
        for f in items:
            for c in clusters:
                r = c[0]
                if abs(r["line"] - f["line"]) <= LINE_TOL and (not r["cwe"] or not f["cwe"] or r["cwe"] & f["cwe"]):
                    c.append(f)
                    break
            else:
                clusters.append([f])
        for c in clusters:
            if len({x["tool"] for x in c}) > 1:
                common.append(c)
            else:
                unique.extend(c)
    best = lambda c: min(SEV_RANK[x["sev"]] for x in c)
    common.sort(key=lambda c: (-len({x["tool"] for x in c}), best(c), c[0]["fkey"], c[0]["line"]))
    unique.sort(key=lambda x: (SEV_RANK[x["sev"]], x["tool"], x["fkey"], x["line"]))
    return common, unique


TOOLS = ["Semgrep", "CodeQL", "SonarQube"]
E = html.escape


def build_report(prj, dest, name, files, base, job):
    parsers = {"Semgrep": parse_semgrep, "CodeQL": parse_sarif, "SonarQube": parse_sonar}
    allf, counts = [], {}
    for t in TOOLS:
        p = dest / files[t]
        if p.exists():
            try:
                items = parsers[t](p, base)
                allf += items
                counts[t] = len(items)
            except Exception as e:
                job.log(f"Could not read {p.name}: {e}", "err")
    if not counts:
        raise Skip("No scanner reports found to compare.")
    common, unique = compare(allf)
    with open(dest / f"{name}_comparison.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Category", "File", "Line", "Severity", "Found by", "Rules", "Message"])
        for c in common:
            w.writerow(["COMMON", c[0]["file"], c[0]["line"], min((x["sev"] for x in c), key=SEV_RANK.get),
                        "+".join(sorted({x["tool"] for x in c})), " | ".join(f"{x['tool']}:{x['rule']}" for x in c), c[0]["msg"]])
        for x in unique:
            w.writerow(["UNIQUE", x["file"], x["line"], x["sev"], x["tool"], x["rule"], x["msg"]])
    badge = lambda s: f'<span class="b {s}">{s}</span>'
    cards = "".join(f'<div class="card"><b>{counts[t]}</b><span>{t}</span></div>' if t in counts else
                    f'<div class="card off"><b>-</b><span>{t} (no report)</span></div>' for t in TOOLS)
    cards += f'<div class="card ok"><b>{len(common)}</b><span>Common</span></div><div class="card warn"><b>{len(unique)}</b><span>Unique</span></div>'
    crow = ""
    for i, c in enumerate(common, 1):
        tl = sorted({x["tool"] for x in c})
        cells = "".join("<td>" + ("<br>".join(f"{E(x['rule'])}" for x in c if x["tool"] == t) or "-") + "</td>" for t in TOOLS)
        crow += (f"<tr><td>{i}</td><td>{E(c[0]['file'])}:{c[0]['line']}</td>"
                 f"<td>{badge(min((x['sev'] for x in c), key=SEV_RANK.get))}</td><td>{len(tl)}/3 {E(', '.join(tl))}</td>{cells}"
                 f"<td>{E(c[0]['msg'])}</td></tr>")
    urow = "".join(f"<tr><td>{i}</td><td>{E(x['tool'])}</td><td>{badge(x['sev'])}</td><td>{E(x['rule'])}</td>"
                   f"<td>{E(x['file'])}:{x['line']}</td><td>{E(x['msg'])}</td></tr>" for i, x in enumerate(unique, 1))
    page = f"""<!doctype html><meta charset=utf-8><title>{E(prj['name'])} - combined report</title>
<style>body{{font:14px system-ui,sans-serif;margin:24px;color:#1b1f24}}h1{{margin:0 0 4px}}h2{{margin-top:28px}}
.cards{{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}}.card{{border:1px solid #d0d7de;border-radius:8px;padding:10px 16px;min-width:110px}}
.card b{{display:block;font-size:24px}}.card.ok{{border-color:#1a7f37}}.card.warn{{border-color:#bf8700}}.card.off{{opacity:.5}}
table{{border-collapse:collapse;width:100%;margin-top:8px}}th,td{{border:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}}
th{{background:#f6f8fa}}.b{{padding:1px 8px;border-radius:10px;color:#fff;font-size:12px}}.Critical{{background:#8250df}}.High{{background:#cf222e}}
.Medium{{background:#bf8700}}.Low{{background:#0969da}}.Info{{background:#6e7781}}input{{padding:6px;width:300px;margin:8px 0}}small{{color:#57606a}}</style>
<h1>{E(prj['name'])} - combined scan report</h1>
<small>Input: {E(src_label(prj))} &middot; Generated {time.strftime('%Y-%m-%d %H:%M')} by ScanHub {E(VERSION)} &middot; Same file and lines within {LINE_TOL} of each other (and matching CWE when both tools give one) = same finding.</small>
<div class=cards>{cards}</div>
<input id=q placeholder="Filter tables..." oninput="f()">
<h2>Common findings (reported by 2 or more tools)</h2>
<table id=t1><tr><th>#</th><th>File:Line</th><th>Severity</th><th>Found by</th><th>Semgrep</th><th>CodeQL</th><th>SonarQube</th><th>Message</th></tr>{crow or '<tr><td colspan=8>None</td></tr>'}</table>
<h2>Unique findings (reported by only one tool)</h2>
<table id=t2><tr><th>#</th><th>Tool</th><th>Severity</th><th>Rule</th><th>File:Line</th><th>Message</th></tr>{urow or '<tr><td colspan=6>None</td></tr>'}</table>
<script>function f(){{var q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('table tr:not(:first-child)').forEach(function(r){{r.style.display=r.textContent.toLowerCase().indexOf(q)<0?'none':''}})}}</script>"""
    (dest / f"{name}_combined_report.html").write_text(page, "utf-8")
    job.log(f"Report: {len(common)} common, {len(unique)} unique findings -> {name}_combined_report.html")


# ───────────────────────── pipeline ─────────────────────────
def pipeline(pid, sel, report_only):
    prj, job = PROJECTS[pid], get_job(pid)
    dest = Path(prj["dest"])
    name = safe(prj["name"])
    work = dest / f"{name}_work"
    files = {"Semgrep": f"{name}_semgrep.json", "CodeQL": f"{name}_codeql.sarif", "SonarQube": f"{name}_sonarqube.json"}
    try:
        dest.mkdir(parents=True, exist_ok=True)
        work.mkdir(exist_ok=True)
        job.logfile = open(dest / f"{name}_scan.log", "a", encoding="utf-8")
        job.cancel = False
        job.running = True
        wanted = ["report"] if report_only else ["prepare"] + [s for s in ("semgrep", "codeql", "sonarqube") if s in sel] + ["report"]
        job.steps = {s: "pending" for s in wanted}
        job.log(f"===== Scan started: {prj['name']} ({src_label(prj)}) - ScanHub {VERSION} =====")
        job.log("Detected: " + detect_profile(get_sources(prj))["label"])
        ctx = {"scan": work / "src"}

        def attempt(step, fn):
            if job.cancel:
                job.step(step, "skipped")
                return None
            job.step(step, "running")
            job.log(f"---- {step.upper()} ----", "step")
            try:
                r = fn()
                job.step(step, "done")
                return r if r is not None else True
            except Skip as e:
                job.log(str(e), "warn")
                job.step(step, "skipped")
            except Fail as e:
                job.log(str(e), "err")
                job.step(step, "failed")
            except Exception as e:
                job.log(f"{type(e).__name__}: {e}", "err")
                job.step(step, "failed")
            return None

        if not report_only:
            c = attempt("prepare", lambda: prepare(job, prj, work))
            if not c:
                job.log("Preparation failed, stopping.", "err")
                return
            ctx = c
            if "semgrep" in sel:
                attempt("semgrep", lambda: do_semgrep(job, prj, ctx, dest / files["Semgrep"], work))
            if "codeql" in sel:
                attempt("codeql", lambda: do_codeql(job, prj, ctx, dest / files["CodeQL"], work))
            if "sonarqube" in sel:
                attempt("sonarqube", lambda: do_sonar(job, prj, ctx, dest / files["SonarQube"], work))
        attempt("report", lambda: build_report(prj, dest, name, files, ctx["scan"], job))
        job.log("===== Finished =====" if not job.cancel else "===== Cancelled =====")
    except Exception as e:
        job.log(f"Unexpected error: {e}", "err")
    finally:
        job.running = False
        with LOCK:
            prj["last"] = {"time": time.strftime("%Y-%m-%d %H:%M"), "steps": dict(job.steps)}
        save_projects()
        job.log("")  # wake listeners
        if job.logfile:
            job.logfile.close()
            job.logfile = None


def snapshot(pid):
    prj, job = PROJECTS[pid], get_job(pid)
    name = safe(prj["name"])
    dest = Path(prj["dest"])
    try:
        fl = sorted(f.name for f in dest.iterdir() if f.is_file() and f.name.startswith(name + "_"))
    except Exception:
        fl = []
    return {"id": pid, "running": job.running, "steps": job.steps, "files": fl, "sonar_link": job.sonar_link}


# ───────────────────────── web server ─────────────────────────
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, body, ctype="application/json", code=200, extra=None):
        if not isinstance(body, bytes):
            body = (json.dumps(body) if ctype == "application/json" else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text") else ""))
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def err(self, msg, code=400):
        self.send({"error": msg}, code=code)

    def guard(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost"):
            self.err("bad host", 403)
            return False
        if self.command == "POST" and self.headers.get("X-ScanHub") != "1":
            self.err("bad request", 403)
            return False
        return True

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def do_GET(self):
        if not self.guard():
            return
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/":
            return self.send(INDEX.replace("__VERSION__", VERSION), "text/html")
        if u.path == "/version":  # server only listens on 127.0.0.1 and guard() checks the Host header
            return self.send({"version": VERSION, "build": version_line()})
        if u.path == "/api/projects":
            return self.send([{**p, "snap": snapshot(i)} for i, p in PROJECTS.items()])
        if u.path == "/api/config":
            c = {k: v for k, v in CFG.items() if k != "sonar_token"}
            c["sonar_token_set"] = bool(CFG["sonar_token"])
            c["found"] = {k: find_tool(k) for k in ("semgrep", "codeql", "sonar", "jadx")}
            c["build"] = version_line()
            return self.send(c)
        if u.path == "/api/cmds" and q.get("id") in PROJECTS:
            prj = PROJECTS[q["id"]]
            d = default_cmds(prj)
            return self.send({"cmds": {k: get_tpl(prj, k) for k in d}, "defaults": d, "vars": PLACEHOLDERS,
                              "detected": detect_profile(get_sources(prj))["label"] if get_sources(prj) else ""})
        if u.path == "/api/logs" and q.get("id") in PROJECTS:
            return self.sse(q["id"], int(q.get("from", 0) or 0))
        if u.path == "/api/file" and q.get("id") in PROJECTS:
            prj = PROJECTS[q["id"]]
            fn = os.path.basename(q.get("name", ""))
            p = Path(prj["dest"]) / fn
            if not fn.startswith(safe(prj["name"]) + "_") or not p.is_file():
                return self.err("not found", 404)
            data = p.read_bytes()
            if q.get("view") and fn.endswith(".html"):
                return self.send(data, "text/html", extra={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"})
            return self.send(data, "application/octet-stream", extra={"Content-Disposition": f'attachment; filename="{fn}"'})
        self.err("not found", 404)

    def sse(self, pid, start):
        job = get_job(pid)
        self.send_response(200)
        for k, v in (("Content-Type", "text/event-stream"), ("Cache-Control", "no-cache"), ("Connection", "close")):
            self.send_header(k, v)
        self.end_headers()
        i, seen = start, -1
        try:
            while True:
                with job.cond:
                    if job.ver == seen and i >= len(job.lines):
                        job.cond.wait(15)
                    chunk, i, seen = job.lines[i:], len(job.lines), job.ver
                out = ""
                if chunk:
                    out += "event: log\ndata: " + json.dumps(chunk) + "\n\n"
                out += "event: status\ndata: " + json.dumps(snapshot(pid)) + "\n\n"
                self.wfile.write(out.encode())
                self.wfile.flush()
        except Exception:
            pass

    def do_POST(self):
        if not self.guard():
            return
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        try:
            if u.path == "/api/upload":
                return self.upload(q)
            b = self.body_json()
            if u.path == "/api/config":
                for k in DEFAULT_CFG:
                    if k in b and (k != "sonar_token" or b[k]):
                        CFG[k] = str(b[k]).strip()
                jsave(CFG_FILE, CFG)
                return self.send({"ok": True})
            if u.path == "/api/project":
                name = safe(b.get("name", ""))[:60]
                if not b.get("name", "").strip():
                    return self.err("Project name is required")
                if any(safe(p["name"]) == name for p in PROJECTS.values()):
                    return self.err("A project with this name already exists")
                dest = Path(os.path.expanduser(b.get("dest") or str(Path.home() / "ScanHub" / name)))
                dest.mkdir(parents=True, exist_ok=True)
                pid = uuid.uuid4().hex[:8]
                with LOCK:
                    PROJECTS[pid] = {"name": b["name"].strip()[:60], "dest": str(dest), "sources": [], "source": "", "created": time.strftime("%Y-%m-%d %H:%M")}
                set_sources(PROJECTS[pid], split_paths(b.get("source", "")))
                save_projects()
                return self.send({"id": pid})
            pid = b.get("id")
            if pid not in PROJECTS:
                return self.err("unknown project", 404)
            prj, job = PROJECTS[pid], get_job(pid)
            if u.path == "/api/source":
                if job.running:
                    return self.err("Scan is running", 409)
                new = b["sources"] if isinstance(b.get("sources"), list) else split_paths(b.get("source", ""))
                set_sources(prj, new)
                save_projects()
                return self.send({"ok": True})
            if u.path == "/api/run":
                if job.running:
                    return self.err("Already running", 409)
                srcs = get_sources(prj)
                if not srcs or not all(Path(s).exists() for s in srcs):
                    return self.err("Add at least one source file or folder first (all listed paths must exist)")
                if isinstance(b.get("cmds"), dict):
                    d = default_cmds(prj)
                    prj["cmds"] = {k: v.strip() for k, v in b["cmds"].items() if k in d and v.strip() and v.strip() != d[k].strip()}
                    save_projects()
                job.running = True
                threading.Thread(target=pipeline, args=(pid, b.get("steps", []), bool(b.get("report_only"))), daemon=True).start()
                return self.send({"ok": True})
            if u.path == "/api/cancel":
                job.cancel = True
                if job.proc:
                    kill_tree(job.proc)
                job.log("Cancel requested ...", "warn")
                return self.send({"ok": True})
            if u.path == "/api/delete":
                if job.running:
                    return self.err("Scan is running", 409)
                PROJECTS.pop(pid, None)
                JOBS.pop(pid, None)
                save_projects()
                return self.send({"ok": True})
        except Exception as e:
            return self.err(f"{type(e).__name__}: {e}", 500)
        self.err("not found", 404)

    def upload(self, q):
        pid = q.get("id")
        if pid not in PROJECTS:
            return self.err("unknown project", 404)
        prj = PROJECTS[pid]
        if get_job(pid).running:
            return self.err("Scan is running", 409)
        fn = safe(os.path.basename(q.get("name", "upload.bin")))
        d = Path(prj["dest"]) / f"{safe(prj['name'])}_input"
        d.mkdir(parents=True, exist_ok=True)
        left = int(self.headers.get("Content-Length") or 0)
        with open(d / fn, "wb") as fh:
            while left > 0:
                chunk = self.rfile.read(min(1 << 20, left))
                if not chunk:
                    break
                fh.write(chunk)
                left -= len(chunk)
        set_sources(prj, get_sources(prj) + [str(d / fn)])  # add to the list: several files can be scanned together
        save_projects()
        self.send({"ok": True, "source": prj["source"]})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


INDEX = r"""<!doctype html><html><head><meta charset=utf-8><title>ScanHub</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{margin:0;font:14px system-ui,sans-serif;background:#0f1419;color:#d7dde4}
header{display:flex;align-items:center;gap:12px;padding:10px 16px;background:#161b22;border-bottom:1px solid #2a313a}
header h1{font-size:16px;margin:0}header .sp{flex:1}.chip{font-size:12px;padding:2px 8px;border-radius:10px;background:#1f6f43}.chip.no{background:#7d2b2b}
.wrap{display:flex;height:calc(100vh - 47px)}aside{width:230px;border-right:1px solid #2a313a;padding:10px;overflow:auto}
main{flex:1;padding:14px;overflow:auto;display:flex;flex-direction:column;gap:10px;min-width:0}
button{background:#2b6cb0;color:#fff;border:0;border-radius:6px;padding:7px 12px;cursor:pointer;font:inherit}button.g{background:#2a313a}button.r{background:#a33}button:disabled{opacity:.5;cursor:default}
input[type=text],input[type=password]{width:100%;padding:7px;background:#0b0f14;border:1px solid #2a313a;color:inherit;border-radius:6px;font:inherit}
.proj{padding:8px;border-radius:6px;cursor:pointer;margin-top:6px;border:1px solid transparent}.proj:hover{background:#1c232c}.proj.on{border-color:#2b6cb0;background:#1c232c}.proj small{display:block;color:#8b98a5}
#drop{border:2px dashed #3a4450;border-radius:10px;padding:18px;text-align:center;color:#8b98a5;cursor:pointer}#drop.over{border-color:#2b6cb0;background:#14202e}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.pill{padding:3px 10px;border-radius:10px;background:#2a313a;font-size:12px}
.pill.running{background:#b7791f;animation:p 1s infinite}.pill.done{background:#1f6f43}.pill.failed{background:#a33}.pill.skipped{background:#5a6572}@keyframes p{50%{opacity:.5}}
#log{flex:1;min-height:260px;background:#0b0f14;border:1px solid #2a313a;border-radius:8px;padding:8px;overflow:auto;font:12px ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
.l-err{color:#ff7b72}.l-warn{color:#e3b341}.l-step{color:#58a6ff;font-weight:bold}.l-cmd{color:#7ee787}
textarea{width:100%;padding:7px;background:#0b0f14;border:1px solid #2a313a;color:#7ee787;border-radius:6px;font:12px ui-monospace,Menlo,Consolas,monospace}
a{color:#58a6ff}dialog{background:#161b22;color:inherit;border:1px solid #2a313a;border-radius:10px;width:min(480px,92vw)}dialog::backdrop{background:#0008}
label{display:block;margin:10px 0 4px;color:#8b98a5;font-size:12px}.muted{color:#8b98a5}
</style></head><body>
<header><h1>ScanHub</h1><span id=chips class=row></span><span class=sp></span><span class=muted id=ver title="About this build">v__VERSION__</span><button class=g onclick="openSettings()">Settings</button></header>
<div class=wrap><aside><button style="width:100%" onclick="openNew()">+ New project</button><div id=list></div></aside>
<main id=main><p class=muted>Create a project to begin.</p></main></div>

<dialog id=dNew><form method=dialog onsubmit="return false"><b>New project</b>
<label>Project name</label><input type=text id=nName>
<label>Destination folder for reports (blank = ~/ScanHub/name)</label><input type=text id=nDest>
<label>Sources: drop one or more WAR / JAR / EAR / APK / ZIP files, or type file/folder paths</label>
<div id=nDrop style="border:2px dashed #3a4450;border-radius:8px;padding:14px;text-align:center;cursor:pointer" class=muted>Drop file here or click</div>
<input type=file id=nFile hidden multiple><textarea id=nPath rows=2 placeholder="or paths, one per line: /path/to/app.war" style="margin-top:8px;color:#d7dde4"></textarea>
<div class=row style="margin-top:14px;justify-content:flex-end"><button class=g onclick="dNew.close()">Cancel</button><button onclick="createProject()">Create</button></div></form></dialog>

<dialog id=dSet><form method=dialog onsubmit="return false"><b>Settings</b>
<label>Semgrep path (blank = auto)</label><input type=text id=sSem><label>CodeQL path</label><input type=text id=sCq>
<label>sonar-scanner path</label><input type=text id=sSc><label>jadx path (APK/JAR/WAR decompile)</label><input type=text id=sJx>
<label>Semgrep rule packs (comma separated)</label><input type=text id=sCfg>
<label>SonarQube URL</label><input type=text id=sUrl><label>SonarQube token <span id=tokSet class=muted></span></label><input type=password id=sTok placeholder="paste to change">
<label>About this build</label><div class=muted id=sBuild></div>
<div class=row style="margin-top:14px;justify-content:flex-end"><button class=g onclick="dSet.close()">Close</button><button onclick="saveSettings()">Save</button></div></form></dialog>

<script>
const $=s=>document.querySelector(s);
const h=(t,a,...c)=>{const e=document.createElement(t);for(const k in a||{})k.startsWith('on')?e[k]=a[k]:e.setAttribute(k,a[k]);c.flat().forEach(x=>e.append(x));return e};
async function api(p,b){const r=await fetch(p,b===undefined?{}:{method:'POST',headers:{'X-ScanHub':'1','Content-Type':'application/json'},body:JSON.stringify(b)});const d=await r.json();if(d.error){alert(d.error);throw d.error}return d}
let P=[],cur=null,es=null,n=0,follow=true,pending=null;
const STEPS=['prepare','semgrep','codeql','sonarqube','report'];

async function load(keep){P=await api('/api/projects');renderList();if(cur&&!P.find(p=>p.snap.id==cur))cur=null;if(!keep)show(cur||(P[0]&&P[0].snap.id))}
function renderList(){const l=$('#list');l.replaceChildren(...P.map(p=>h('div',{class:'proj'+(p.snap.id==cur?' on':''),onclick:()=>show(p.snap.id)},p.name,h('small',{},p.snap.running?'running...':(p.last?'last: '+p.last.time:'not run yet')))))}
async function chips(){const c=await api('/api/config');$('#chips').replaceChildren(...Object.entries(c.found).map(([k,v])=>h('span',{class:'chip'+(v?'':' no'),title:v||'not found'},k+(v?' ✓':' ✗'))));$('#ver').title=c.build;return c}

function show(id){
  cur=id;renderList();if(es){es.close();es=null}
  const m=$('#main');const p=P.find(x=>x.snap.id==id);
  if(!p){m.replaceChildren(h('p',{class:'muted'},'Create a project to begin.'));return}
  const drop=h('div',{id:'drop'},'Drop one or more WAR / JAR / EAR / APK / ZIP files here (or click) - they are added to the sources');
  const fi=h('input',{type:'file',hidden:'',multiple:''});
  drop.onclick=()=>fi.click();fi.onchange=()=>fi.files.length&&upAll(p.snap.id,[...fi.files],drop);
  drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')};drop.ondragleave=()=>drop.classList.remove('over');
  drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');e.dataTransfer.files.length&&upAll(p.snap.id,[...e.dataTransfer.files],drop)};
  const sp=h('textarea',{rows:Math.max(2,Math.min(6,(p.sources||[]).length+1)),spellcheck:'false',placeholder:'Sources, one file or folder path per line'});sp.value=(p.sources||(p.source?[p.source]:[])).join('\n');sp.style.color='#d7dde4';
  const cb=k=>{const i=h('input',{type:'checkbox',checked:'',id:'c_'+k});return h('label',{style:'margin:0;color:inherit'},i,' '+k)};
  m.replaceChildren(
    h('div',{class:'row'},h('b',{style:'font-size:16px'},p.name),h('span',{class:'sp',style:'flex:1'}),h('button',{class:'g',onclick:async()=>{if(confirm('Remove this project from the list? (files stay on disk)')){await api('/api/delete',{id});cur=null;load()}}},'Remove')),
    h('div',{class:'muted'},'Reports folder: '+p.dest),drop,
    h('div',{class:'row'},sp,h('button',{class:'g',onclick:async()=>{await api('/api/source',{id,source:sp.value});await load(1);show(id)}},'Set sources')),
    h('div',{class:'row'},cb('semgrep'),cb('codeql'),cb('sonarqube'),h('button',{id:'run',onclick:()=>run(id,false)},'▶ Run scan'),h('button',{id:'rep',class:'g',onclick:()=>run(id,true)},'Report only'),h('button',{id:'stop',class:'r',onclick:()=>api('/api/cancel',{id})},'Stop')),
    cmdPanel(id),h('div',{id:'steps',class:'row'}),h('div',{id:'files',class:'row'}),
    h('div',{class:'row'},h('b',{},'Live log'),h('label',{style:'margin:0'},h('input',{type:'checkbox',checked:'',onchange:e=>follow=e.target.checked}),' follow'),h('button',{class:'g',onclick:()=>$('#log').replaceChildren()},'Clear')),
    h('div',{id:'log'}));
  setStatus(p.snap);n=0;connect(id)}

function connect(id){
  if(es)es.close();es=new EventSource('/api/logs?id='+id+'&from='+n);
  es.addEventListener('log',e=>{const L=$('#log');if(!L)return;const rows=JSON.parse(e.data);n+=rows.length;
    rows.forEach(([lv,t])=>{if(t==='')return;const d=h('div',{class:'l-'+lv});d.textContent=t;L.append(d)});
    while(L.childElementCount>5000)L.firstChild.remove();if(follow)L.scrollTop=L.scrollHeight});
  es.addEventListener('status',e=>{if(cur==id)setStatus(JSON.parse(e.data))});
  es.onerror=()=>{es.close();setTimeout(()=>cur==id&&connect(id),2000)}}

function setStatus(s){
  const st=$('#steps');if(!st)return;
  st.replaceChildren(...STEPS.filter(k=>s.steps[k]).map(k=>h('span',{class:'pill '+s.steps[k]},k+': '+s.steps[k])));
  const f=$('#files');f.replaceChildren(...(s.files.length?[h('span',{class:'muted'},'Files:')]:[]),...s.files.map(x=>h('a',{href:'/api/file?id='+s.id+'&name='+encodeURIComponent(x)+(x.endsWith('.html')?'&view=1':''),target:'_blank'},x)),...(s.sonar_link?[h('a',{href:s.sonar_link,target:'_blank'},'SonarQube dashboard ↗')]:[]));
  ['run','rep'].forEach(i=>$('#'+i)&&($('#'+i).disabled=s.running));$('#stop')&&($('#stop').disabled=!s.running)}

let lastTa=null;
function ins(t){const ta=lastTa||$('#t_semgrep');if(!ta)return;const a=ta.selectionStart,b=ta.selectionEnd;ta.value=ta.value.slice(0,a)+t+ta.value.slice(b);ta.focus();ta.selectionStart=ta.selectionEnd=a+t.length}
function cmdPanel(id){
  const d=h('details',{open:''},h('summary',{style:'cursor:pointer;margin-bottom:6px'},'Commands (edit the options, then press Run)'),h('div',{id:'det',class:'muted',style:'margin-bottom:6px'}));
  const chips=h('div',{class:'row'},h('span',{class:'muted'},'Drag or click a placeholder into a command:'));const box=h('div',{});
  d.append(chips,box,h('div',{class:'muted',style:'font-size:12px;margin-top:6px'},'{scan}=source folder, {out}=report file, {work}=work folder, {db}=CodeQL database, {lang}/{suite}=auto-detected CodeQL language/queries, {key}=Sonar project key, {token}=Sonar token (hidden in logs). One command per line. Lines starting with # are ignored. You can replace any option or type your own flags.'));
  api('/api/cmds?id='+id).then(c=>{
    $('#det').textContent=c.detected?'Detected: '+c.detected+' - commands below are set from this (editing a command overrides it; changing the sources regenerates them).':'Add a source and the commands adapt to what is detected.';
    c.vars.forEach(v=>{const t='{'+v+'}';const ch=h('span',{class:'pill',draggable:'true',style:'cursor:grab'},t);ch.ondragstart=e=>e.dataTransfer.setData('text/plain',t);ch.onclick=()=>ins(t);chips.append(ch)});
    ['semgrep','codeql','sonarqube'].forEach(k=>{const ta=h('textarea',{id:'t_'+k,rows:k=='codeql'?3:2,spellcheck:'false'});ta.value=c.cmds[k];ta.onfocus=()=>lastTa=ta;
      box.append(h('div',{class:'row',style:'margin-top:8px'},h('b',{},k),h('button',{class:'g',onclick:()=>{ta.value=c.defaults[k]}},'Reset to default')),ta)})});
  return d}
async function run(id,ro){const steps=['semgrep','codeql','sonarqube'].filter(k=>$('#c_'+k).checked);const cmds={};['semgrep','codeql','sonarqube'].forEach(k=>{const t=$('#t_'+k);if(t)cmds[k]=t.value});await api('/api/run',{id,steps,report_only:ro,cmds})}
async function upAll(id,files,box){for(const f of files)await up(id,f,box)}
function up(id,file,box){return new Promise(res=>{const x=new XMLHttpRequest();x.open('POST','/api/upload?id='+id+'&name='+encodeURIComponent(file.name));x.setRequestHeader('X-ScanHub','1');
  x.upload.onprogress=e=>box&&(box.textContent='Uploading '+file.name+' '+Math.round(e.loaded*100/e.total)+'%');
  x.onload=async()=>{const d=JSON.parse(x.responseText);if(d.error)alert(d.error);await load(1);if(cur==id)show(id);res()};x.send(file)})}

function openNew(){$('#nName').value='';$('#nDest').value='';$('#nPath').value='';pending=null;$('#nDrop').textContent='Drop files here or click';dNew.showModal()}
const nd=$('#nDrop');nd.onclick=()=>$('#nFile').click();$('#nFile').onchange=e=>setPending([...e.target.files]);
nd.ondragover=e=>e.preventDefault();nd.ondrop=e=>{e.preventDefault();setPending([...e.dataTransfer.files])};
function setPending(fs){pending=fs.length?fs:null;nd.textContent=pending?'Selected: '+fs.map(f=>f.name).join(', '):'Drop files here or click';if(pending&&!$('#nName').value)$('#nName').value=fs[0].name.replace(/\.[^.]+$/,'')}
async function createProject(){const d=await api('/api/project',{name:$('#nName').value,dest:$('#nDest').value,source:$('#nPath').value});dNew.close();
  await load(1);cur=d.id;if(pending)await upAll(d.id,pending,null);await load(1);show(d.id)}

async function openSettings(){const c=await chips();sSem.value=c.semgrep;sCq.value=c.codeql;sSc.value=c.sonar_scanner;sJx.value=c.jadx;sCfg.value=c.semgrep_configs;sUrl.value=c.sonar_url;sTok.value='';tokSet.textContent=c.sonar_token_set?'(saved)':'(not set)';sBuild.textContent=c.build;dSet.showModal()}
async function saveSettings(){await api('/api/config',{semgrep:sSem.value,codeql:sCq.value,sonar_scanner:sSc.value,jadx:sJx.value,semgrep_configs:sCfg.value,sonar_url:sUrl.value,sonar_token:sTok.value});dSet.close();chips()}
chips();load();setInterval(()=>load(1),5000);
</script></body></html>"""


def main():
    if any(a in ("--version", "-v", "version") for a in sys.argv[1:]):
        print(version_line())
        return
    HOME.mkdir(parents=True, exist_ok=True)
    srv, port = None, PORT
    for port in range(PORT, PORT + 20):  # first free port from PORT upward
        try:
            srv = Server(("127.0.0.1", port), H)
            break
        except OSError:
            print(f"Port {port} is in use, trying {port + 1} ...")
    if not srv:
        sys.exit(f"No free port in {PORT}-{PORT + 19}. Set SCANHUB_PORT to another number.")
    url = f"http://127.0.0.1:{port}"
    print(f"{version_line()} running at {url}  (Ctrl+C to stop)")
    if not os.environ.get("SCANHUB_NO_BROWSER"):
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
