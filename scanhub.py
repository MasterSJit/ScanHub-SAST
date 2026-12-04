#!/usr/bin/env python3
"""ScanHub - tiny local web app (Python standard library only).

Drag & drop a WAR / JAR / EAR / APK / ZIP (or give a folder), then run
Semgrep -> CodeQL -> SonarQube one by one. Live logs, reports saved to the
destination folder, then a comparison report (common vs unique findings).

Run:  python scanhub.py        (opens http://127.0.0.1:8765)
      python scanhub.py --version
"""
import base64, csv, hashlib, html, json, os, platform, re, shlex, shutil, signal, subprocess, sys, threading, time, uuid
import urllib.error, urllib.parse, urllib.request, webbrowser, zipfile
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
    "semgrep": "", "codeql": "", "sonar_scanner": "", "jadx": "", "snyk": "",
    "semgrep_configs": "p/security-audit,p/owasp-top-ten",
    "sonar_url": "http://localhost:9000", "sonar_token": "",
    "sonar_mode": "",  # docker | direct | external ("" = not chosen yet)
    "sonar_home": "~/sonarqube", "setup_done": "",
    "update_url": "", "update_auto": "1",  # manifest URL / folder, and whether to look for updates by itself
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


OSNAME = {"Darwin": "mac", "Windows": "windows"}.get(platform.system(), "linux")


def EXTRA_BIN_DIRS():
    h = Path.home()
    if OSNAME == "windows":
        return [Path(sys.executable).parent / "Scripts", h / "AppData/Roaming/Python/Scripts", h / "scoop/shims"]
    return [Path("/opt/homebrew/bin"), Path("/usr/local/bin"), h / ".local/bin"]


def find_tool(kind):
    key = {"semgrep": "semgrep", "codeql": "codeql", "sonar": "sonar_scanner", "jadx": "jadx", "snyk": "snyk"}[kind]
    p = (CFG.get(key) or "").strip()
    if p and Path(p).is_file():
        return p
    names = {"semgrep": ["semgrep"], "codeql": ["codeql"],
             "sonar": ["sonar-scanner", "sonar-scanner.bat"], "jadx": ["jadx", "jadx.bat"], "snyk": ["snyk", "snyk.cmd"]}[kind]
    for n in names:
        w = shutil.which(n)
        if w:
            return w
    for d in EXTRA_BIN_DIRS():  # fresh installs are often not on this process's PATH yet
        for n in names + [x + ".exe" for x in names]:
            if (d / n).is_file():
                return str(d / n)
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
        "snyk": "{snyk} code test {scan} --sarif-file-output={out}",  # optional: uploads the code to Snyk's cloud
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


def do_snyk(job, prj, ctx, out, work):
    tpl, exe = get_tpl(prj, "snyk"), find_tool("snyk")
    if "{snyk}" in tpl and not exe:
        raise Skip("Snyk CLI not found. Install it (brew install snyk-cli, or npm install -g snyk), run 'snyk auth' once, "
                   "or set its path in Settings.")
    v = {"snyk": exe, "scan": ctx["scan"], "out": out, "work": work, "name": prj["name"]}
    job.log("Note: Snyk Code uploads the source code to Snyk's cloud for analysis.", "warn")
    try:
        run_lines(job, tpl, v, str(ctx["scan"]), ok=(0, 1))  # snyk: 0 = no issues, 1 = issues found
    except Fail as e:
        recent = " ".join(l[1] for l in job.lines[-25:]).lower()
        if "authenticat" in recent or "snyk-0005" in recent or "api token" in recent or "snyk auth" in recent:
            raise Fail("Snyk is not logged in. Run 'snyk auth' once in a terminal (it opens your browser), then run again.")
        if "not enabled" in recent or "snyk code is" in recent:
            raise Fail("Snyk Code is not enabled for your Snyk account. Turn it on in the Snyk web settings (Settings > Snyk Code).")
        if "code 3" in str(e):
            raise Fail("Snyk found no supported source files to test.")
        raise
    if not out.exists():
        raise Fail("Snyk produced no report file.")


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
    if sonar_status() != "UP" and CFG.get("sonar_mode") in ("docker", "direct"):
        job.log("SonarQube is not running - starting it first ...", "warn")
        sonar_start(job)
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


def parse_sarif(path, base, tool="CodeQL"):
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
            out.append(mk(tool, rid, pl.get("artifactLocation", {}).get("uri"), pl.get("region", {}).get("startLine"),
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


TOOLS = ["Semgrep", "CodeQL", "SonarQube", "Snyk"]
E = html.escape


def build_report(prj, dest, name, files, base, job):
    parsers = {"Semgrep": parse_semgrep, "CodeQL": parse_sarif, "SonarQube": parse_sonar,
               "Snyk": lambda p, b: parse_sarif(p, b, "Snyk")}
    allf, counts = [], {}
    for t in TOOLS:
        p = dest / files[t] if t in files else None
        if p is None:
            continue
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
    shown = [t for t in TOOLS if t in counts or t != "Snyk"]  # Snyk only appears when it was run
    ths = "".join(f"<th>{t}</th>" for t in shown)
    empty_c, empty_u = f"<tr><td colspan={5 + len(shown)}>None</td></tr>", "<tr><td colspan=6>None</td></tr>"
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
                    f'<div class="card off"><b>-</b><span>{t} (no report)</span></div>' for t in shown)
    cards += f'<div class="card ok"><b>{len(common)}</b><span>Common</span></div><div class="card warn"><b>{len(unique)}</b><span>Unique</span></div>'
    crow = ""
    for i, c in enumerate(common, 1):
        tl = sorted({x["tool"] for x in c})
        cells = "".join("<td>" + ("<br>".join(f"{E(x['rule'])}" for x in c if x["tool"] == t) or "-") + "</td>" for t in shown)
        crow += (f"<tr><td>{i}</td><td>{E(c[0]['file'])}:{c[0]['line']}</td>"
                 f"<td>{badge(min((x['sev'] for x in c), key=SEV_RANK.get))}</td><td>{len(tl)}/{len(shown)} {E(', '.join(tl))}</td>{cells}"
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
<table id=t1><tr><th>#</th><th>File:Line</th><th>Severity</th><th>Found by</th>{ths}<th>Message</th></tr>{crow or empty_c}</table>
<h2>Unique findings (reported by only one tool)</h2>
<table id=t2><tr><th>#</th><th>Tool</th><th>Severity</th><th>Rule</th><th>File:Line</th><th>Message</th></tr>{urow or empty_u}</table>
<script>function f(){{var q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('table tr:not(:first-child)').forEach(function(r){{r.style.display=r.textContent.toLowerCase().indexOf(q)<0?'none':''}})}}</script>"""
    (dest / f"{name}_combined_report.html").write_text(page, "utf-8")
    job.log(f"Report: {len(common)} common, {len(unique)} unique findings -> {name}_combined_report.html")


# ───────────────────────── pipeline ─────────────────────────
def pipeline(pid, sel, report_only):
    prj, job = PROJECTS[pid], get_job(pid)
    dest = Path(prj["dest"])
    name = safe(prj["name"])
    work = dest / f"{name}_work"
    files = {"Semgrep": f"{name}_semgrep.json", "CodeQL": f"{name}_codeql.sarif", "SonarQube": f"{name}_sonarqube.json",
             "Snyk": f"{name}_snyk.sarif"}
    try:
        dest.mkdir(parents=True, exist_ok=True)
        work.mkdir(exist_ok=True)
        job.logfile = open(dest / f"{name}_scan.log", "a", encoding="utf-8")
        job.cancel = False
        job.running = True
        wanted = ["report"] if report_only else ["prepare"] + [s for s in ("semgrep", "codeql", "sonarqube", "snyk") if s in sel] + ["report"]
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
            if "snyk" in sel:
                attempt("snyk", lambda: do_snyk(job, prj, ctx, dest / files["Snyk"], work))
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
    if pid in ("_setup", "_update"):
        j = get_job(pid)
        return {"id": pid, "running": j.running, "steps": j.steps, "files": [], "sonar_link": ""}
    prj, job = PROJECTS[pid], get_job(pid)
    name = safe(prj["name"])
    dest = Path(prj["dest"])
    try:
        fl = sorted(f.name for f in dest.iterdir() if f.is_file() and f.name.startswith(name + "_"))
    except Exception:
        fl = []
    return {"id": pid, "running": job.running, "steps": job.steps, "files": fl, "sonar_link": job.sonar_link}


# ───────────────────────── first-run setup + SonarQube server ─────────────────────────
SONAR_LIST = "https://binaries.sonarsource.com/s3api?prefix=Distribution/sonarqube/&delimiter=/"
SONAR_DL = "https://binaries.sonarsource.com/Distribution/sonarqube/"
LINKS = {"codeql": "https://github.com/github/codeql-action/releases (download the codeql bundle for your system, unpack it, add the codeql folder to PATH)",
         "sonar-scanner": "https://docs.sonarsource.com/sonarqube-server/latest/analyzing-source-code/scanners/sonarscanner/ (unzip, add bin to PATH)",
         "jadx": "https://github.com/skylot/jadx/releases (unzip, add bin to PATH)",
         "snyk": "https://docs.snyk.io/snyk-cli/install-or-update-the-snyk-cli (then run 'snyk auth' once)",
         "docker": "https://www.docker.com/products/docker-desktop/ (install and start Docker Desktop)"}


def sonar_dir():
    return Path(os.path.expanduser(CFG.get("sonar_home") or "~/sonarqube"))


def sonar_script(d=None):
    d = d or sonar_dir()
    if OSNAME == "windows":
        return d / "bin" / "windows-x86-64" / "StartSonar.bat"
    return d / "bin" / ("macosx-universal-64" if OSNAME == "mac" else "linux-x86-64") / "sonar.sh"


def sonar_status():
    """'UP', another SonarQube status, or None when nothing answers."""
    try:
        with urllib.request.urlopen(CFG["sonar_url"].rstrip("/") + "/api/system/status", timeout=3) as r:
            return json.loads(r.read().decode()).get("status")
    except Exception:
        return None


def java_major():
    try:
        out = subprocess.run(["java", "-version"], capture_output=True, text=True, timeout=10)
        m = re.search(r'version "(\d+)(?:\.(\d+))?', out.stdout + out.stderr)
        if m:
            return int(m.group(2) or 0) if m.group(1) == "1" else int(m.group(1))
    except Exception:
        pass
    return None


def disk_info(path=None):
    p = Path(path or Path.home())
    while not p.exists() and p != p.parent:
        p = p.parent
    u = shutil.disk_usage(p)
    return {"free_gb": round(u.free / 1e9, 1), "free_pct": round(100 * u.free / u.total, 1), "total_gb": round(u.total / 1e9)}


def setup_info(mode=None):
    mode = mode or CFG.get("sonar_mode") or ("docker" if shutil.which("docker") else "direct")
    brew = shutil.which("brew") if OSNAME == "mac" else None
    pip = [sys.executable, "-m", "pip", "install", "--user", "semgrep"]
    steps = []

    def add(sid, title, present, cmd=None, manual=None, internal=False, optional=False):
        steps.append({"id": sid, "title": title, "present": bool(present), "cmd": cmd, "internal": internal, "optional": optional,
                      "manual": manual or ("" if cmd or internal else LINKS.get(sid, ""))})

    add("semgrep", "Semgrep", find_tool("semgrep"), pip if not (brew and OSNAME == "mac") else [brew, "install", "semgrep"])
    cq = find_tool("codeql")
    add("codeql", "CodeQL", cq, [brew, "install", "--cask", "codeql"] if brew else None,
        None if brew else (LINKS["codeql"] if OSNAME != "mac" else "Install Homebrew from https://brew.sh, then reopen Setup"))
    add("codeql-packs", "CodeQL query packs (needed once per language)", False, ["codeql pack download"] if cq else None,
        None if cq else "Install CodeQL first")
    add("sonar-scanner", "sonar-scanner", find_tool("sonar"), [brew, "install", "sonar-scanner"] if brew else None,
        None if brew else (LINKS["sonar-scanner"] if OSNAME != "mac" else "Install Homebrew from https://brew.sh, then reopen Setup"))
    add("jadx", "jadx (decompiler for APK / JAR / WAR)", find_tool("jadx"), [brew, "install", "jadx"] if brew else None,
        None if brew else (LINKS["jadx"] if OSNAME != "mac" else "Install Homebrew from https://brew.sh, then reopen Setup"))
    npm = shutil.which("npm")
    add("snyk", "Snyk CLI - optional; Snyk Code uploads your code to Snyk's cloud. After installing run 'snyk auth' once", find_tool("snyk"),
        [brew, "install", "snyk-cli"] if brew else ([npm, "install", "-g", "snyk"] if npm else None), None, optional=True)
    if mode == "docker":
        add("docker", "Docker", shutil.which("docker"), None, LINKS["docker"])
    if mode == "direct":
        add("sonar-install", f"SonarQube Community Build (download about 1 GB into {sonar_dir()})", sonar_script().is_file(), internal=True)
    if mode in ("docker", "direct"):
        add("sonar-start", "Start the SonarQube server", sonar_status() == "UP", internal=True)
    return {"os": OSNAME, "os_label": platform.platform(), "mode": mode, "java": java_major(), "docker": shutil.which("docker"),
            "brew": brew, "disk": disk_info(), "sonar": {"status": sonar_status(), "url": CFG["sonar_url"], "dir": str(sonar_dir()),
            "installed": sonar_script().is_file()}, "steps": steps}


def sonar_latest():
    with urllib.request.urlopen(SONAR_LIST, timeout=30) as r:
        keys = re.findall(r"<Key>Distribution/sonarqube/sonarqube-(\d+(?:\.\d+){3})\.zip</Key>", r.read().decode())
    if not keys:
        raise Fail("Could not find a SonarQube download")
    return max(keys, key=lambda k: tuple(int(x) for x in k.split(".")))


def sonar_install(job):
    d = sonar_dir()
    if sonar_script(d).is_file():
        job.log(f"SonarQube is already installed in {d}")
        return
    if d.exists() and any(d.iterdir()):
        raise Fail(f"{d} exists but has no SonarQube start script. Move it away or change 'sonar_home'.")
    di = disk_info(d.parent)
    if di["free_gb"] < 4:
        raise Fail(f"Only {di['free_gb']} GB free; the download and unpacking need about 4 GB. Free some space first.")
    jm = java_major()
    if not jm or jm < 17:
        job.log(f"Java 17 or newer is needed to run SonarQube (found: {jm or 'none'}). Install it before starting the server.", "warn")
    ver = sonar_latest()
    url = f"{SONAR_DL}sonarqube-{ver}.zip"
    tmp = d.parent / ".scanhub-sonar-dl"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    zp = tmp / "sonarqube.zip"
    job.log(f"Downloading SonarQube {ver} from binaries.sonarsource.com ...")
    sha, last = hashlib.sha256(), -10
    with urllib.request.urlopen(url, timeout=60) as r, open(zp, "wb") as fh:
        total = int(r.headers.get("Content-Length") or 0)
        got = 0
        while True:
            if job.cancel:
                raise Fail("Cancelled")
            b = r.read(1 << 20)
            if not b:
                break
            fh.write(b)
            sha.update(b)
            got += len(b)
            if total and got * 100 // total >= last + 10:
                last = got * 100 // total
                job.log(f"  downloaded {last}% ({got // 1048576} MB)")
    with urllib.request.urlopen(url + ".sha256", timeout=30) as r:
        want = r.read().decode().split()[0].lower()
    if sha.hexdigest() != want:
        raise Fail("Checksum of the download does not match. Nothing was installed; try again.")
    job.log("Checksum OK. Unpacking ...")
    with zipfile.ZipFile(zp) as z:
        z.extractall(tmp / "x")
        for i in z.infolist():
            mode = (i.external_attr >> 16) & 0o777
            if mode and not i.is_dir():
                os.chmod(tmp / "x" / i.filename, mode)
    top = next((tmp / "x").iterdir())
    for s in top.glob("bin/*/*.sh"):
        os.chmod(s, 0o755)
    shutil.move(str(top), str(d))
    shutil.rmtree(tmp, ignore_errors=True)
    job.log(f"SonarQube {ver} installed in {d}")


def relax_es_disk(job):
    """SonarQube's search engine refuses to create its index when the disk is more than ~90% full.
    On such a machine, switch its disk check off (stored in the local index, so it is a one-time change)."""
    body = json.dumps({"persistent": {"cluster.routing.allocation.disk.threshold_enabled": False}}).encode()
    t0 = time.time()
    while time.time() - t0 < 120 and not job.cancel:
        try:
            req = urllib.request.Request("http://127.0.0.1:9001/_cluster/settings", data=body, method="PUT",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=3) as r:
                if r.status == 200:
                    job.log("Disk is more than 85% full: switched off the search engine's disk-space check so SonarQube can start "
                            "(free some disk space when you can).", "warn")
                    return
        except Exception:
            pass
        time.sleep(1)


def sonar_start(job, _retried=False):
    if sonar_status() == "UP":
        job.log("SonarQube is already running.")
        return
    mode = CFG.get("sonar_mode")
    proc = None
    if mode == "docker":
        dk = shutil.which("docker")
        if not dk:
            raise Fail("Docker was not found. Start Docker Desktop, or choose 'direct install' in Setup.")
        have = subprocess.run([dk, "ps", "-a", "--filter", "name=^sonarqube$", "--format", "{{.Names}}"],
                              capture_output=True, text=True).stdout.strip()
        cmd = [dk, "start", "sonarqube"] if have else [dk, "run", "-d", "--name", "sonarqube", "-p", "9000:9000", "sonarqube:community"]
        if run_cmd(job, cmd) != 0:
            raise Fail("Docker could not start SonarQube (is Docker Desktop running?)")
    elif mode == "direct":
        d, sc = sonar_dir(), sonar_script()
        if not sc.is_file():
            raise Fail("SonarQube is not installed yet. Open Setup and run 'SonarQube Community Build'.")
        di = disk_info(d)
        if di["free_gb"] < 2:
            raise Fail(f"Only {di['free_gb']} GB of disk is free; SonarQube needs a little room to start. Free some space and try again.")
        (d / "logs").mkdir(exist_ok=True)
        lf = open(d / "logs" / "scanhub-start.log", "ab")
        kw = dict(cwd=str(d), stdout=lf, stderr=subprocess.STDOUT)
        if IS_WIN:
            kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "DETACHED_PROCESS", 0)
            cmd = [str(sc)]
        else:
            kw["start_new_session"] = True  # keeps running after ScanHub is closed
            cmd = [str(sc), "console"]
        job.log("$ " + " ".join(cmd), "cmd")
        proc = subprocess.Popen(cmd, **kw)
        if di["free_pct"] < 15:
            threading.Thread(target=relax_es_disk, args=(job,), daemon=True).start()
    else:
        raise Fail("SonarQube mode is not set. Open Setup and choose Docker, direct install, or 'I run it myself'.")
    job.log("Waiting for SonarQube to come up (first start takes 1-3 minutes) ...")
    t0, lastlog = time.time(), 0
    while time.time() - t0 < 360:
        if job.cancel:
            raise Fail("Cancelled")
        st = sonar_status()
        if st == "UP":
            job.log(f"SonarQube is UP at {CFG['sonar_url']}")
            return
        if proc and proc.poll() is not None:
            tail, broken = "", False
            try:
                tail = "\n".join((sonar_dir() / "logs" / "sonar.log").read_text("utf-8", "replace").splitlines()[-6:])
                broken = "no_shard_available" in (sonar_dir() / "logs" / "web.log").read_text("utf-8", "replace")[-20000:]
            except Exception:
                pass
            if broken and not _retried:  # search index left half-built by an earlier failed start; SonarQube rebuilds it from its database
                aside = sonar_dir() / "data" / f"es-broken-{time.strftime('%H%M%S')}"
                aside.mkdir(exist_ok=True)
                for e in (sonar_dir() / "data").glob("es[0-9]*"):
                    if e.is_dir():
                        e.rename(aside / e.name)
                job.log(f"Search index looked damaged; moved it to {aside.name} and starting again ...", "warn")
                return sonar_start(job, True)
            raise Fail(f"SonarQube stopped right after starting (exit {proc.returncode}). Last log lines:\n{tail}")
        if time.time() - lastlog >= 15:
            lastlog = time.time()
            job.log(f"  still starting ({int(time.time() - t0)}s, status: {st or 'no answer yet'})")
        time.sleep(3)
    raise Fail("SonarQube did not become ready within 6 minutes. Check its logs folder.")


def run_setup(steps, mode, packs):
    job = get_job("_setup")
    try:
        job.cancel, job.running = False, True
        job.steps = {s: "pending" for s in steps}
        CFG["sonar_mode"] = mode
        CFG["setup_done"] = "1"
        jsave(CFG_FILE, CFG)
        job.log(f"===== Setup ({OSNAME}, SonarQube mode: {mode}) =====")
        plan = {s["id"]: s for s in setup_info(mode)["steps"]}
        for sid in steps:
            st = plan.get(sid)
            if not st or job.cancel:
                job.step(sid, "skipped")
                continue
            job.step(sid, "running")
            job.log(f"---- {st['title']} ----", "step")
            try:
                if sid == "sonar-install":
                    sonar_install(job)
                elif sid == "sonar-start":
                    sonar_start(job)
                elif sid == "codeql-packs":
                    cq = find_tool("codeql")
                    if not cq:
                        raise Skip("CodeQL is not installed yet.")
                    for p in [x.strip() for x in packs.split(",") if x.strip()]:
                        rc = run_cmd(job, [cq, "pack", "download", f"codeql/{p}-queries"])
                        if rc:
                            raise Fail(f"Could not download codeql/{p}-queries (exit {rc})")
                elif st["cmd"]:
                    rc = run_cmd(job, st["cmd"])
                    if rc:
                        raise Fail(f"Command exited with code {rc}")
                else:
                    raise Skip("Install this one yourself: " + (st["manual"] or "no automatic install on this system"))
                job.step(sid, "done")
            except Skip as e:
                job.log(str(e), "warn")
                job.step(sid, "skipped")
            except Exception as e:
                job.log(f"{type(e).__name__}: {e}" if not isinstance(e, Fail) else str(e), "err")
                job.step(sid, "failed")
        job.log("===== Setup finished =====")
    except Exception as e:
        job.log(f"Unexpected error: {e}", "err")
    finally:
        job.running = False
        job.log("")


# ───────────────────────── self-update ─────────────────────────
# The update source is a small manifest (version.json) that you host anywhere: a web server, a shared folder, a release page.
# scripts/make-release.sh builds it. Nothing is ever installed without the user pressing "Update now".
UPD = {"found": False, "latest": "", "notes": "", "checked": "", "error": "", "checking": False}
ALLOWED_UPDATE = re.compile(r"^(scanhub\.py|VERSION|CHANGELOG\.md|README\.md|tests/[\w\-]+\.py|scripts/[\w\-]+\.sh)$")


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3]) or (0,)


def upd_fetch(src, token=None, timeout=30):
    """Read bytes from a local path, file:// URL or https:// URL (http:// only for localhost)."""
    if re.match(r"^https?://", src):
        u = urllib.parse.urlparse(src)
        if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1"):
            raise Fail("Update source must use https:// (plain http is only allowed for localhost).")
        hdr = {"User-Agent": "scanhub-updater"}
        if token:
            hdr["Authorization"] = "Bearer " + token
        try:
            with urllib.request.urlopen(urllib.request.Request(src, headers=hdr), timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 404) and not token:
                raise Fail(f"The update source answered {e.code}. If it is private, enter an access token in the update window.")
            raise Fail(f"The update source answered {e.code}.")
    path = urllib.request.url2pathname(urllib.parse.urlparse(src).path) if src.startswith("file:") else src
    try:
        return Path(os.path.expanduser(path)).read_bytes()
    except OSError as e:
        raise Fail(f"Cannot read {src}: {e}")


def upd_manifest_src():
    s = (CFG.get("update_url") or "").strip()
    if not s:
        return ""
    if not re.match(r"^https?://|^file:", s) and Path(os.path.expanduser(s)).is_dir():
        return str(Path(os.path.expanduser(s)) / "version.json")
    return s


def upd_join(base, rel):
    if re.match(r"^https?://", rel):
        return rel
    if re.match(r"^https?://", base):
        return urllib.parse.urljoin(base, rel)
    b = urllib.request.url2pathname(urllib.parse.urlparse(base).path) if base.startswith("file:") else base
    return str(Path(os.path.expanduser(b)).parent / rel)


def check_update(token=None):
    UPD["checking"] = True
    try:
        src = upd_manifest_src()
        if not src:
            UPD.update(found=False, error="No update source set. Add one in Settings.")
            return UPD
        m = json.loads(upd_fetch(src, token).decode("utf-8"))
        latest = str(m["version"])
        UPD.update(found=vtuple(latest) > vtuple(VERSION), latest=latest, notes=str(m.get("notes", ""))[:4000], error="",
                   checked=time.strftime("%H:%M"))
    except Fail as e:
        UPD.update(found=False, error=str(e), checked=time.strftime("%H:%M"))
    except Exception as e:
        UPD.update(found=False, error=f"Could not read the update manifest: {type(e).__name__}: {e}", checked=time.strftime("%H:%M"))
    finally:
        UPD["checking"] = False
    return UPD


def update_loop():
    time.sleep(8)
    while True:
        if CFG.get("update_auto", "1") != "0" and CFG.get("update_url"):
            check_update()
        time.sleep(6 * 3600)


def run_update(token, restart, backup):
    job = get_job("_update")
    try:
        job.cancel, job.running = False, True
        job.steps = {"download": "pending", "verify": "pending", "install": "pending"}
        job.log(f"===== Update {VERSION} -> ? =====")
        busy = [k for k, j in JOBS.items() if j.running and k != "_update"]
        if busy:
            raise Fail("A scan or setup is running. Wait until it finishes, then update.")
        src = upd_manifest_src()
        job.step("download", "running")
        job.log("Reading the update manifest ...")
        m = json.loads(upd_fetch(src, token).decode("utf-8"))
        new = str(m["version"])
        job.log(f"===== Update {VERSION} -> {new} =====")
        if vtuple(new) <= vtuple(VERSION):
            raise Fail(f"Already up to date ({VERSION}).")
        files, blobs = m.get("files") or [], {}
        if not any(f.get("path") == "scanhub.py" for f in files):
            raise Fail("The manifest does not contain scanhub.py.")
        for f in files:
            rel = str(f.get("path", ""))
            if not ALLOWED_UPDATE.match(rel):
                raise Fail(f"The manifest wants to write '{rel}', which updates are not allowed to touch.")
            job.log(f"Downloading {rel} ...")
            blobs[rel] = upd_fetch(upd_join(src, f.get("url") or rel), token, timeout=120)
        job.step("download", "done")
        job.step("verify", "running")
        for f in files:
            rel = f["path"]
            got = hashlib.sha256(blobs[rel]).hexdigest()
            want = str(f.get("sha256", "")).lower()
            if not want:
                raise Fail(f"The manifest has no checksum for {rel}. Refusing to install it.")
            if got != want:
                raise Fail(f"Checksum mismatch for {rel}. Nothing was installed.")
            job.log(f"  {rel}: checksum OK")
        compile(blobs["scanhub.py"].decode("utf-8"), "scanhub.py", "exec")
        job.log("New scanhub.py compiles.")
        job.step("verify", "done")
        job.step("install", "running")
        if backup:
            bd = HERE / ".scanhub-backup" / VERSION
            for rel in blobs:
                if (HERE / rel).is_file():
                    (bd / rel).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(HERE / rel, bd / rel)
            job.log(f"Backup of the old files: {bd}")
        for rel, data in blobs.items():
            dst = HERE / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            tmp = dst.with_name(dst.name + ".new")
            tmp.write_bytes(data)
            if rel.endswith(".sh"):
                os.chmod(tmp, 0o755)
            os.replace(tmp, dst)
        job.log(f"Installed ScanHub {new}.")
        job.step("install", "done")
        UPD.update(found=False, latest=new)
        if restart:
            job.log("Restarting ScanHub ... this page reloads by itself.", "warn")
            threading.Thread(target=restart_self, daemon=True).start()
        else:
            job.log("Restart ScanHub (Ctrl+C, then start it again) to use the new version.", "warn")
    except Exception as e:
        job.log(str(e) if isinstance(e, Fail) else f"{type(e).__name__}: {e}", "err")
        for s, v in list(job.steps.items()):
            if v == "running":
                job.step(s, "failed")
    finally:
        job.running = False
        job.log("")


def restart_self():
    time.sleep(1.2)  # let the last log lines reach the browser
    env = dict(os.environ, SCANHUB_NO_BROWSER="1", SCANHUB_PORT=str(CUR_PORT[0]))
    args = [sys.executable, str(HERE / "scanhub.py")] + [a for a in sys.argv[1:]]
    if IS_WIN:
        subprocess.Popen(args, env=env)
        os._exit(0)
    os.execve(sys.executable, args, env)


CUR_PORT = [PORT]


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
            c["found"] = {k: find_tool(k) for k in ("semgrep", "codeql", "sonar", "jadx", "snyk")}
            c["build"] = version_line()
            c["sonar_status"] = sonar_status()
            return self.send(c)
        if u.path == "/api/cmds" and q.get("id") in PROJECTS:
            prj = PROJECTS[q["id"]]
            d = default_cmds(prj)
            return self.send({"cmds": {k: get_tpl(prj, k) for k in d}, "defaults": d, "vars": PLACEHOLDERS,
                              "detected": detect_profile(get_sources(prj))["label"] if get_sources(prj) else ""})
        if u.path == "/api/update":
            return self.send({**UPD, "current": VERSION, "source_set": bool(CFG.get("update_url")), "auto": CFG.get("update_auto", "1") != "0",
                              "log_len": len(get_job("_update").lines)})
        if u.path == "/api/setup":
            return self.send(setup_info(q.get("mode")))
        if u.path == "/api/logs" and (q.get("id") in PROJECTS or q.get("id") in ("_setup", "_update")):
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
            if u.path == "/api/update/check":
                return self.send({**check_update(str(b.get("token") or "") or None), "current": VERSION,
                                  "source_set": bool(CFG.get("update_url"))})
            if u.path == "/api/update/apply":
                uj = get_job("_update")
                if uj.running:
                    return self.err("An update is already running", 409)
                uj.running = True
                threading.Thread(target=run_update, args=(str(b.get("token") or "") or None, bool(b.get("restart")), bool(b.get("backup", True))),
                                 daemon=True).start()
                return self.send({"ok": True})
            if u.path == "/api/setup/run":
                sj = get_job("_setup")
                if sj.running:
                    return self.err("Setup is already running", 409)
                mode = b.get("mode") if b.get("mode") in ("docker", "direct", "external") else "external"
                sj.running = True
                threading.Thread(target=run_setup, args=([str(s) for s in b.get("steps", [])], mode, str(b.get("packs") or "java")), daemon=True).start()
                return self.send({"ok": True})
            if u.path == "/api/sonar/start":
                sj = get_job("_setup")
                if sj.running:
                    return self.err("Setup is busy", 409)
                sj.running, sj.cancel = True, False
                sj.steps = {"sonar-start": "running"}

                def _go():
                    try:
                        sonar_start(sj)
                        sj.step("sonar-start", "done")
                    except Exception as e:
                        sj.log(str(e), "err")
                        sj.step("sonar-start", "failed")
                    finally:
                        sj.running = False
                        sj.log("")
                threading.Thread(target=_go, daemon=True).start()
                return self.send({"ok": True})
            if u.path == "/api/setup/cancel":
                sj = get_job("_setup")
                sj.cancel = True
                if sj.proc:
                    kill_tree(sj.proc)
                return self.send({"ok": True})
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
                if "snyk" in b.get("steps", []) and not b.get("report_only") and not b.get("snyk_ack"):
                    return self.err("Snyk Code uploads source code to Snyk's cloud. Confirm that in the app before running it.")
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

    def handle_error(self, request, client_address):
        # A browser tab closing or refreshing drops its live-log connection; that is normal, not an error worth a traceback.
        if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


INDEX = r"""<!doctype html><html><head><meta charset=utf-8><title>ScanHub</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<script>(function(){try{var t=localStorage.getItem('sh-theme');if(!t)t=matchMedia('(prefers-color-scheme: light)').matches?'light':'dark';document.documentElement.dataset.theme=t}catch(e){document.documentElement.dataset.theme='dark'}try{if(localStorage.getItem('sh-nav')==='c')document.documentElement.dataset.nav='c'}catch(e){}})()</script>
<style>
:root{--ease:cubic-bezier(.2,.8,.2,1);--r:14px;--a1:#6d7cff;--a2:#9b5cf6}
:root[data-theme=dark]{color-scheme:dark;--bg:#0a0d14;--bg2:#10141d;--card:#131825;--line:#212a3a;--line2:#2f3b50;--text:#e7ebf3;--muted:#8793a7;--glass:rgba(14,18,28,.72);
 --in:#0b0f17;--ok:#34d399;--okbg:rgba(52,211,153,.12);--bad:#f87171;--badbg:rgba(248,113,113,.12);--warn:#fbbf24;--warnbg:rgba(251,191,36,.12);--info:#7aa2ff;--shadow:0 10px 30px rgba(0,0,0,.35);
 --log:#080b11;--logt:#c5cddb;--code:#7ee0a8;--glow:rgba(109,124,255,.35);--blob1:rgba(109,124,255,.12);--blob2:rgba(155,92,246,.10)}
:root[data-theme=light]{color-scheme:light;--bg:#f3f5fb;--bg2:#ffffff;--card:#ffffff;--line:#e4e8f1;--line2:#ced6e5;--text:#18202f;--muted:#64708a;--glass:rgba(255,255,255,.78);
 --in:#f6f8fc;--ok:#0f9d58;--okbg:rgba(15,157,88,.10);--bad:#d92d20;--badbg:rgba(217,45,32,.09);--warn:#b45309;--warnbg:rgba(180,83,9,.10);--info:#3b5bdb;--shadow:0 8px 24px rgba(30,45,90,.08);
 --log:#f7f9fd;--logt:#2b3548;--code:#0b7a45;--glow:rgba(79,107,255,.28);--blob1:rgba(109,124,255,.14);--blob2:rgba(155,92,246,.10)}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,system-ui,sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased;transition:background .3s,color .3s;
 background-image:radial-gradient(900px 500px at 8% -10%,var(--blob1),transparent 60%),radial-gradient(800px 500px at 100% 0%,var(--blob2),transparent 60%);background-attachment:fixed}
header,aside,.card,input,textarea,button,dialog,.proj,#log,.chip{transition:background-color .3s,border-color .3s,color .3s,box-shadow .25s,transform .2s var(--ease)}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:12px;padding:10px 18px;background:var(--glass);backdrop-filter:saturate(1.5) blur(14px);-webkit-backdrop-filter:saturate(1.5) blur(14px);border-bottom:1px solid var(--line)}
header::after{content:"";position:absolute;left:0;bottom:-1px;height:2px;width:100%;opacity:0;background:linear-gradient(90deg,transparent,var(--a1),var(--a2),transparent);background-size:50% 100%;background-repeat:no-repeat;transition:opacity .3s}
body.busy header::after{opacity:1;animation:sweep 1.3s linear infinite}
@keyframes sweep{from{background-position:-60% 0}to{background-position:160% 0}}
.brand{display:flex;align-items:center;gap:10px}.logo{width:28px;height:28px;border-radius:9px;display:grid;place-items:center;color:#fff;font-weight:700;font-size:15px;background:linear-gradient(135deg,var(--a1),var(--a2));box-shadow:0 4px 14px var(--glow)}
header h1{font-size:16px;margin:0;font-weight:650;letter-spacing:.2px}header .sp{flex:1}
.chip{font-size:12px;padding:3px 10px;border-radius:999px;background:var(--okbg);color:var(--ok);border:1px solid transparent;font-weight:500}.chip:hover{transform:translateY(-1px)}
.chip.no{background:var(--badbg);color:var(--bad)}.chip[onclick],.chip[style*=pointer]{cursor:pointer}
.chip.no[style*=pointer]{animation:ping 2.4s ease-out infinite}@keyframes ping{0%{box-shadow:0 0 0 0 var(--badbg)}70%{box-shadow:0 0 0 8px transparent}100%{box-shadow:0 0 0 0 transparent}}
.wrap{display:flex;min-height:calc(100vh - 53px)}
aside{width:250px;flex:none;border-right:1px solid var(--line);padding:14px;background:var(--glass);position:sticky;top:53px;height:calc(100vh - 53px);overflow:auto}
main{flex:1;padding:20px 24px 40px;display:flex;flex-direction:column;gap:16px;min-width:0;max-width:1200px}
button{background:linear-gradient(135deg,var(--a1),var(--a2));color:#fff;border:0;border-radius:10px;padding:8px 14px;cursor:pointer;font:inherit;font-weight:550;box-shadow:0 2px 10px var(--glow)}
button:hover:not(:disabled){transform:translateY(-1px);box-shadow:0 6px 18px var(--glow)}button:active:not(:disabled){transform:scale(.97)}
button.g{background:var(--bg2);color:var(--text);border:1px solid var(--line2);box-shadow:none}button.g:hover:not(:disabled){border-color:var(--a1);box-shadow:0 4px 14px var(--glow)}
button.r{background:var(--badbg);color:var(--bad);box-shadow:none;border:1px solid transparent}button.r:hover:not(:disabled){border-color:var(--bad);box-shadow:none}
button{white-space:nowrap}button:disabled{opacity:.45;cursor:default}button:focus-visible,input:focus-visible,textarea:focus-visible,summary:focus-visible{outline:2px solid var(--a1);outline-offset:2px}
#themeBtn{padding:7px 9px;line-height:0}#themeBtn svg{width:17px;height:17px;transition:transform .5s var(--ease)}#themeBtn:hover svg{transform:rotate(25deg)}
:root[data-theme=dark] .moon,:root[data-theme=light] .sun{display:none}
input[type=text],input[type=password],textarea{width:100%;padding:9px 11px;background:var(--in);border:1px solid var(--line);color:var(--text);border-radius:10px;font:inherit}
input[type=text]:focus,input[type=password]:focus,textarea:focus{border-color:var(--a1);box-shadow:0 0 0 3px var(--glow);outline:none}
input[type=checkbox],input[type=radio]{accent-color:var(--a1);width:15px;height:15px;vertical-align:-3px;cursor:pointer}
.proj{position:relative;padding:10px 12px 10px 16px;border-radius:12px;cursor:pointer;margin-top:8px;border:1px solid var(--line);background:var(--card);animation:rise .4s var(--ease) both}
.proj:hover{transform:translateX(3px);border-color:var(--line2);box-shadow:var(--shadow)}
.proj::before{content:"";position:absolute;left:0;top:10px;bottom:10px;width:3px;border-radius:3px;background:transparent;transition:background .25s}
.proj.on{border-color:var(--a1);box-shadow:0 0 0 3px var(--glow)}.proj.on::before{background:linear-gradient(var(--a1),var(--a2))}
.proj small{display:block;color:var(--muted);font-size:12px;margin-top:1px}
.proj{display:flex;align-items:center;gap:11px}.proj .meta{min-width:0;overflow:hidden;white-space:nowrap}.proj .nm{font-weight:560;overflow:hidden;text-overflow:ellipsis}
.av{position:relative;flex:none;width:34px;height:34px;border-radius:11px;display:grid;place-items:center;font-weight:700;color:var(--a1);background:var(--in);border:1px solid var(--line2)}
.av .dot{position:absolute;right:-4px;bottom:-4px;width:11px;height:11px;border-radius:50%;background:var(--line2);border:2px solid var(--card)}
.av .dot.run{background:var(--warn);animation:pulse 1.1s ease-in-out infinite}.proj.on .av{background:linear-gradient(135deg,var(--a1),var(--a2));color:#fff;border-color:transparent}
#newBtn{width:100%;display:flex;align-items:center;justify-content:center;gap:6px;white-space:nowrap}
aside{overflow-x:hidden;transition:width .32s var(--ease),padding .32s var(--ease)}
:root[data-nav=c] aside{width:74px;padding:14px 12px}:root[data-nav=c] .proj .meta,:root[data-nav=c] #newBtn .lbl{display:none}
:root[data-nav=c] .proj{justify-content:center;padding:9px 6px}:root[data-nav=c] .proj::before{display:none}
#navBtn{padding:7px 9px;line-height:0}#navBtn svg{width:18px;height:18px}
#updBtn{animation:ping 2.4s ease-out infinite;box-shadow:none}
.upd-notes{max-height:170px;overflow:auto;white-space:pre-wrap;background:var(--in);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;color:var(--text);margin-top:8px}
.need{border-color:var(--warn)!important;box-shadow:0 0 0 3px var(--warnbg)!important}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:16px 18px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:12px;animation:rise .5s var(--ease) both}
main>.card:nth-child(2){animation-delay:.06s}main>.card:nth-child(3){animation-delay:.12s}main>.card:nth-child(4){animation-delay:.18s}
main>.card:last-child{flex:1;min-height:340px}
.card h3{margin:0;font-size:12px;font-weight:650;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.title{font-size:20px;font-weight:650;letter-spacing:.2px}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
#drop,#nDrop{position:relative;border:1.5px dashed var(--line2);border-radius:12px;padding:22px 16px 18px;text-align:center;color:var(--muted);cursor:pointer;background:var(--in);transition:all .25s var(--ease)}
#drop::before,#nDrop::before{content:"⬆";display:block;font-size:20px;margin-bottom:4px;color:var(--a1);animation:float 2.6s ease-in-out infinite}
#drop:hover,#nDrop:hover{border-color:var(--a1);color:var(--text)}#drop.over,#nDrop.over{border-color:var(--a1);background:var(--glow);transform:scale(1.012);color:var(--text);box-shadow:0 0 0 4px var(--glow)}
@keyframes float{50%{transform:translateY(-4px)}}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.row>label{margin:0}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 11px;border-radius:999px;background:var(--in);border:1px solid var(--line);color:var(--muted);font-size:12px;font-weight:500;animation:pop .3s var(--ease) both}
.pill.running{background:var(--warnbg);color:var(--warn);border-color:transparent}.pill.running::before{content:"";width:10px;height:10px;border-radius:50%;border:2px solid currentColor;border-right-color:transparent;animation:spin .7s linear infinite}
.pill.done{background:var(--okbg);color:var(--ok);border-color:transparent}.pill.done::before{content:"✓"}
.pill.failed{background:var(--badbg);color:var(--bad);border-color:transparent}.pill.failed::before{content:"✕"}.pill.skipped::before{content:"–"}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes pulse{50%{opacity:.35}}@keyframes pop{from{opacity:0;transform:scale(.85)}to{opacity:1;transform:none}}
#log,#slog,#ulog{flex:1;min-height:260px;max-height:62vh;background:var(--log);color:var(--logt);border:1px solid var(--line);border-radius:12px;padding:12px 14px;overflow:auto;font:12px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
#log>div,#slog>div,#ulog>div{animation:fadein .25s ease both}@keyframes fadein{from{opacity:0;transform:translateX(-4px)}to{opacity:1;transform:none}}
.l-err{color:var(--bad)}.l-warn{color:var(--warn)}.l-step{color:var(--info);font-weight:700;margin-top:6px}.l-cmd{color:var(--code)}
::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:var(--line2);border-radius:10px;border:2px solid transparent;background-clip:content-box}::-webkit-scrollbar-thumb:hover{background:var(--muted);background-clip:content-box;border:2px solid transparent}
.srow{display:flex;gap:10px;align-items:flex-start;margin:8px 0;color:var(--text);padding:8px 10px;border-radius:10px;transition:background .2s}.srow:hover{background:var(--in)}
.srow small{display:block;color:var(--muted);font:11px ui-monospace,Menlo,Consolas,monospace;margin-top:2px}.ok{color:var(--ok)}.bad{color:var(--bad)}
textarea{color:var(--code);font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;resize:vertical}
a{color:var(--info);text-decoration:none;border-bottom:1px solid transparent;transition:border-color .2s}a:hover{border-bottom-color:currentColor}
#files a{padding:2px 9px;border:1px solid var(--line);border-radius:8px;background:var(--in);font-size:12px}#files a:hover{border-color:var(--a1);transform:translateY(-1px)}
details>summary{cursor:pointer;font-weight:600;list-style:none;display:flex;align-items:center;gap:8px;user-select:none}details>summary::before{content:"▸";color:var(--muted);transition:transform .25s var(--ease)}details[open]>summary::before{transform:rotate(90deg)}
details>summary::-webkit-details-marker{display:none}
dialog{background:var(--card);color:var(--text);border:1px solid var(--line2);border-radius:18px;width:min(520px,94vw);padding:20px 22px;box-shadow:0 30px 80px rgba(0,0,0,.45)}
dialog[open]{animation:dpop .28s var(--ease)}dialog::backdrop{background:rgba(5,8,14,.55);backdrop-filter:blur(5px);animation:fadebd .25s ease}
@keyframes dpop{from{opacity:0;transform:translateY(14px) scale(.96)}to{opacity:1;transform:none}}@keyframes fadebd{from{opacity:0}to{opacity:1}}
dialog>form>b:first-child{font-size:16px;font-weight:650}
label{display:block;margin:12px 0 5px;color:var(--muted);font-size:12px;font-weight:500}.muted{color:var(--muted)}
.empty{margin:auto;text-align:center;padding:60px 20px;animation:rise .6s var(--ease) both;max-width:420px}
.empty .big{font-size:46px;display:inline-grid;place-items:center;width:84px;height:84px;border-radius:26px;margin-bottom:14px;color:#fff;background:linear-gradient(135deg,var(--a1),var(--a2));box-shadow:0 14px 40px var(--glow);animation:float 3.2s ease-in-out infinite}
.empty h2{margin:0 0 6px;font-size:20px}.empty p{margin:0 0 18px;color:var(--muted)}
@media (max-width:820px){:root[data-nav=c] aside{display:none}.wrap{flex-direction:column}aside{width:auto;position:static;height:auto;border-right:0;border-bottom:1px solid var(--line)}main{padding:14px}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}
</style></head><body>
<header><button class=g id=navBtn onclick="toggleNav()" title="Collapse / expand the sidebar ( [ )"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 6h16M4 12h16M4 18h10"/></svg></button><div class=brand><div class=logo>S</div><h1>ScanHub</h1></div><span id=chips class=row></span><span class=sp></span><button class=g id=updBtn style="display:none" onclick="showUpd()">⬆ Update</button><span class=muted id=ver title="About this build">v__VERSION__</span><button class=g id=themeBtn onclick="toggleTheme()" title="Switch light / dark"><svg class=sun viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx=12 cy=12 r=4.2 /><path d="M12 2v2.5M12 19.5V22M4.2 4.2l1.8 1.8M18 18l1.8 1.8M2 12h2.5M19.5 12H22M4.2 19.8L6 18M18 6l1.8-1.8"/></svg><svg class=moon viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A8.5 8.5 0 1 1 11.2 3a6.7 6.7 0 0 0 9.8 9.8z"/></svg></button><button class=g onclick="openSetup()">Setup</button><button class=g onclick="openSettings()">Settings</button></header>
<div class=wrap><aside><button id=newBtn onclick="openNew()" title="New project"><span>+</span><span class=lbl> New project</span></button><div id=list></div></aside>
<main id=main><div class=empty><div class=big>⌁</div><h2>No project yet</h2><p>Create a project, drop your WAR / JAR / APK and let Semgrep, CodeQL and SonarQube do the rest.</p><button onclick="openNew()">+ New project</button></div></main></div>

<dialog id=dNew><form method=dialog onsubmit="return false"><b>New project</b>
<label>Project name</label><input type=text id=nName>
<label>Destination folder for reports (blank = ~/ScanHub/name)</label><input type=text id=nDest>
<label>Sources: drop one or more WAR / JAR / EAR / APK / ZIP files, or type file/folder paths</label>
<div id=nDrop class=muted>Drop file here or click</div>
<input type=file id=nFile hidden multiple><textarea id=nPath rows=2 placeholder="or paths, one per line: /path/to/app.war" style="margin-top:8px"></textarea>
<div class=row style="margin-top:14px;justify-content:flex-end"><button class=g onclick="dNew.close()">Cancel</button><button onclick="createProject()">Create</button></div></form></dialog>

<dialog id=dSetup style="width:min(780px,95vw)"><form method=dialog onsubmit="return false"><b>Setup - install the tools and start SonarQube</b>
<div id=setupBody class=muted style="margin-top:8px">Loading ...</div>
<div class=row style="margin-top:12px"><button id=sRun onclick="runSetup()">Run selected</button><button id=sStart class=g onclick="startSonar()">Start SonarQube now</button><button id=sStop class=r onclick="api('/api/setup/cancel',{})">Stop</button><span class=sp style="flex:1"></span><button class=g onclick="closeSetup()">Close</button></div>
<div id=slog style="margin-top:12px;height:210px;flex:none;min-height:0"></div></form></dialog>

<dialog id=dUpd style="width:min(660px,95vw)"><form method=dialog onsubmit="return false"><b id=uTitle>Update available</b>
<div id=uBody class=muted style="margin-top:8px"></div>
<div id=uInputs>
<label>Access token - only if your update source is private (used for this update only, never saved)</label><input type=password id=uTok placeholder="optional" autocomplete=off>
<label style="display:flex;gap:8px;align-items:center;color:var(--text)"><input type=checkbox id=uRestart checked> Restart ScanHub when done (this page reloads by itself)</label>
<label style="display:flex;gap:8px;align-items:center;color:var(--text);margin-top:4px"><input type=checkbox id=uBackup checked> Keep a backup of the old files</label></div>
<div id=uSteps class=row style="margin-top:10px"></div>
<div class=row style="margin-top:12px"><button id=uGo onclick="applyUpdate()">Update now</button><button id=uAgain class=g onclick="checkUpdNow()">Check again</button><span class=sp style="flex:1"></span><button class=g onclick="closeUpd()">Later</button></div>
<div id=ulog style="margin-top:12px;height:190px;flex:none;min-height:0"></div></form></dialog>

<dialog id=dSet><form method=dialog onsubmit="return false"><b>Settings</b>
<label>Semgrep path (blank = auto)</label><input type=text id=sSem><label>CodeQL path</label><input type=text id=sCq>
<label>sonar-scanner path</label><input type=text id=sSc><label>jadx path (APK/JAR/WAR decompile)</label><input type=text id=sJx>
<label>Semgrep rule packs (comma separated)</label><input type=text id=sCfg>
<label>SonarQube URL</label><input type=text id=sUrl><label>SonarQube token <span id=tokSet class=muted></span></label><input type=password id=sTok placeholder="paste to change">
<label>Update source - URL of version.json, or a folder that contains it (see scripts/make-release.sh)</label><input type=text id=sUpd placeholder="https://example.com/scanhub/version.json">
<label style="display:flex;gap:8px;align-items:center;color:var(--text)"><input type=checkbox id=sUpdAuto> Check for updates automatically</label>
<div class=row style="margin-top:6px"><button type=button class=g onclick="checkUpdNow(true)">Check now</button><span id=sUpdMsg class=muted></span></div>
<label>About this build</label><div class=muted id=sBuild></div>
<div class=row style="margin-top:14px;justify-content:flex-end"><button class=g onclick="dSet.close()">Close</button><button onclick="saveSettings()">Save</button></div></form></dialog>

<script>
const $=s=>document.querySelector(s);
const h=(t,a,...c)=>{const e=document.createElement(t);for(const k in a||{})k.startsWith('on')?e[k]=a[k]:e.setAttribute(k,a[k]);c.flat().forEach(x=>e.append(x));return e};
async function api(p,b){const r=await fetch(p,b===undefined?{}:{method:'POST',headers:{'X-ScanHub':'1','Content-Type':'application/json'},body:JSON.stringify(b)});const d=await r.json();if(d.error){alert(d.error);throw d.error}return d}
let P=[],cur=null,es=null,n=0,follow=true,pending=null;
const STEPS=['prepare','semgrep','codeql','sonarqube','snyk','report'];

async function load(keep){P=await api('/api/projects');renderList();if(cur&&!P.find(p=>p.snap.id==cur))cur=null;if(!keep)show(cur||(P[0]&&P[0].snap.id))}
function renderList(){const l=$('#list');l.replaceChildren(...P.map(p=>h('div',{class:'proj'+(p.snap.id==cur?' on':''),style:'animation-delay:'+(P.indexOf(p)*.05)+'s',onclick:()=>show(p.snap.id),title:p.name},h('span',{class:'av'},(p.name.trim()[0]||'?').toUpperCase(),h('i',{class:'dot'+(p.snap.running?' run':'')})),h('div',{class:'meta'},h('div',{class:'nm'},p.name),h('small',{},p.snap.running?'running...':(p.last?'last: '+p.last.time:'not run yet'))))))}
async function chips(){const c=await api('/api/config');const up=c.sonar_status==='UP';
  $('#chips').replaceChildren(...Object.entries(c.found).map(([k,v])=>h('span',{class:'chip'+(v?'':' no'),title:v||'not found'},k+(v?' ✓':' ✗'))),
    h('span',{class:'chip'+(up?'':' no'),style:'cursor:pointer',title:up?'SonarQube server is running':'SonarQube is not running - click to start it or open Setup',onclick:()=>sqClick(c)},'sonarqube server '+(up?'✓':'✗')));
  $('#ver').title=c.build;return c}
async function sqClick(c){if(c.sonar_status==='UP')return;await openSetup();if(c.sonar_mode==='docker'||c.sonar_mode==='direct')await startSonar()}
let sMode=null,sES=null,sN=0,sIds=[];
async function openSetup(mode){
  const s=await api('/api/setup'+(mode?'?mode='+mode:''));sMode=s.mode;sIds=[];
  const B=$('#setupBody');
  const radio=(v,l)=>{const a={type:'radio',name:'smode',value:v};if(s.mode==v)a.checked='';const i=h('input',a);i.onchange=()=>openSetup(v);return h('label',{style:'display:block;margin:3px 0;color:var(--text);font-size:13px'},i,' '+l)};
  const low=s.disk.free_pct<15&&s.mode!=='external';
  B.replaceChildren(
    h('div',{},'This computer: '+s.os_label+'  |  Java: '+(s.java||'not found')+'  |  Docker: '+(s.docker?'found':'not found')+'  |  free disk: '+s.disk.free_gb+' GB ('+s.disk.free_pct+'%)'),
    ...(low?[h('div',{class:'bad',style:'margin-top:4px'},'Disk is more than 85% full. SonarQube\'s search engine would normally refuse to start; ScanHub switches its disk check off so it can, but free some space when you can.')]:[]),
    h('div',{style:'margin-top:10px;color:var(--text)'},'How should SonarQube run? (the scanners are installed directly in every case)'),
    radio('docker','Docker  - one container, easy to remove'+(s.docker?'':'  (Docker not found: install it first)')),
    radio('direct','Direct install - download SonarQube (about 1 GB) and run it on this computer, needs Java 17+'),
    radio('external','I run it myself / it is on another server - ScanHub will not start it (set the URL in Settings)'),
    h('div',{style:'margin-top:10px;color:var(--text)'},'Steps (tick what you want ScanHub to do):'),
    ...s.steps.map(x=>{const can=!!(x.cmd||x.internal);const a={type:'checkbox',id:'st_'+x.id};if(!x.present&&can&&!x.optional)a.checked='';if(!can)a.disabled='';const cb=h('input',a);sIds.push(x.id);
      return h('div',{class:'srow'},cb,h('div',{},h('span',{},x.title+'  '),h('span',{class:x.present?'ok':'bad'},x.present?'✓ ready':(x.id==='codeql-packs'?'':'✗ missing')),h('span',{id:'ss_'+x.id,class:'muted'}),
        ...(x.id==='codeql-packs'&&x.cmd?[h('div',{},h('small',{},'packs, comma separated:'),h('input',{type:'text',id:'packs',value:'java',style:'width:260px;margin-top:3px'}))]:[]),
        ...(x.cmd&&x.id!=='codeql-packs'?[h('small',{},'$ '+x.cmd.join(' '))]:[]),...(x.internal?[h('small',{},x.id==='sonar-install'?'downloads from binaries.sonarsource.com, checks the checksum, unpacks':(s.mode==='docker'?'docker start / docker run sonarqube:community':'runs the SonarQube start script in the background'))]:[]),
        ...(!can&&!x.present?[h('small',{style:'color:var(--warn)'},'install yourself: '+x.manual)]:[])))}));
  if(!$('#dSetup').open)$('#dSetup').showModal();
  $('#sStart').style.display=s.mode==='external'?'none':'';
  connectSetup()}
function connectSetup(){
  if(sES)sES.close();sN=0;$('#slog').replaceChildren();sES=new EventSource('/api/logs?id=_setup&from=0');
  sES.addEventListener('log',e=>{const L=$('#slog');JSON.parse(e.data).forEach(([lv,t])=>{if(t==='')return;const d=h('div',{class:'l-'+lv});d.textContent=t;L.append(d)});L.scrollTop=L.scrollHeight});
  sES.addEventListener('status',e=>{const s=JSON.parse(e.data);sIds.forEach(i=>{const el=$('#ss_'+i);if(el)el.textContent=s.steps[i]?'  ['+s.steps[i]+']':''});$('#sRun').disabled=s.running;$('#sStop').disabled=!s.running;$('#sStart').disabled=s.running;if(!s.running)chips()});
  sES.onerror=()=>{sES.close()}}
async function runSetup(){const steps=sIds.filter(i=>{const e=$('#st_'+i);return e&&e.checked&&!e.disabled});if(!steps.length){alert('Tick at least one step');return}
  await api('/api/setup/run',{steps,mode:sMode,packs:($('#packs')||{}).value||'java'})}
async function startSonar(){if(sMode&&sMode!=='external'){await api('/api/config',{sonar_mode:sMode})}await api('/api/sonar/start',{})}
async function closeSetup(){if(sES){sES.close();sES=null}$('#dSetup').close();await api('/api/config',{setup_done:'1'});chips()}

function show(id){
  cur=id;renderList();if(es){es.close();es=null}
  const m=$('#main');const p=P.find(x=>x.snap.id==id);
  if(!p){m.replaceChildren(h('div',{class:'empty'},h('div',{class:'big'},'⌁'),h('h2',{},'No project yet'),h('p',{},'Create a project, drop your WAR / JAR / APK and let Semgrep, CodeQL and SonarQube do the rest.'),h('button',{onclick:openNew},'+ New project')));return}
  const drop=h('div',{id:'drop'},'Drop one or more WAR / JAR / EAR / APK / ZIP files here (or click) - they are added to the sources');
  const fi=h('input',{type:'file',hidden:'',multiple:''});
  drop.onclick=()=>fi.click();fi.onchange=()=>fi.files.length&&upAll(p.snap.id,[...fi.files],drop);
  drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')};drop.ondragleave=()=>drop.classList.remove('over');
  drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');e.dataTransfer.files.length&&upAll(p.snap.id,[...e.dataTransfer.files],drop)};
  const sp=h('textarea',{rows:Math.max(2,Math.min(6,(p.sources||[]).length+1)),spellcheck:'false',placeholder:'Sources, one file or folder path per line'});sp.value=(p.sources||(p.source?[p.source]:[])).join('\n');
  const cb=(k,on=true)=>{const a={type:'checkbox',id:'c_'+k};if(on)a.checked='';return h('label',{style:'margin:0;color:inherit',title:k=='snyk'?'Snyk Code uploads the source code to Snyk\'s cloud':''},h('input',a),' '+k+(k=='snyk'?' (cloud)':''))};
  m.replaceChildren(
  h('section',{class:'card'},
    h('div',{class:'row'},h('div',{class:'title'},p.name),h('span',{class:'sp',style:'flex:1'}),h('button',{class:'g',onclick:async()=>{if(confirm('Remove this project from the list? (files stay on disk)')){await api('/api/delete',{id});cur=null;load()}}},'Remove')),
    h('div',{class:'muted'},'Reports folder: '+p.dest),h('h3',{},'Sources'),drop,
    h('div',{class:'row'},sp,h('button',{class:'g',onclick:async()=>{await api('/api/source',{id,source:sp.value});await load(1);show(id)}},'Set sources'))),
  h('section',{class:'card'},h('h3',{},'Scan'),
    h('div',{class:'row'},cb('semgrep'),cb('codeql'),cb('sonarqube'),cb('snyk',false),h('button',{id:'run',onclick:()=>run(id,false)},'▶ Run scan'),h('button',{id:'rep',class:'g',onclick:()=>run(id,true)},'Report only'),h('button',{id:'stop',class:'r',onclick:()=>api('/api/cancel',{id})},'Stop')),
    cmdPanel(id)),
  h('section',{class:'card'},h('div',{id:'steps',class:'row'}),h('div',{id:'files',class:'row'}),
    h('div',{class:'row'},h('h3',{},'Live log'),h('label',{style:'margin:0'},h('input',{type:'checkbox',checked:'',onchange:e=>follow=e.target.checked}),' follow'),h('button',{class:'g',onclick:()=>$('#log').replaceChildren()},'Clear')),
    h('div',{id:'log'})));
  setStatus(p.snap);n=0;connect(id)}

function connect(id){
  if(es)es.close();es=new EventSource('/api/logs?id='+id+'&from='+n);
  es.addEventListener('log',e=>{const L=$('#log');if(!L)return;const rows=JSON.parse(e.data);n+=rows.length;
    rows.forEach(([lv,t])=>{if(t==='')return;const d=h('div',{class:'l-'+lv});d.textContent=t;L.append(d)});
    while(L.childElementCount>5000)L.firstChild.remove();if(follow)L.scrollTop=L.scrollHeight});
  es.addEventListener('status',e=>{if(cur==id)setStatus(JSON.parse(e.data))});
  es.onerror=()=>{es.close();setTimeout(()=>cur==id&&connect(id),2000)}}

function setStatus(s){
  document.body.classList.toggle('busy',!!s.running);
  const st=$('#steps');if(!st)return;
  st.replaceChildren(...STEPS.filter(k=>s.steps[k]).map(k=>h('span',{class:'pill '+s.steps[k]},k+': '+s.steps[k])));
  const f=$('#files');f.replaceChildren(...(s.files.length?[h('span',{class:'muted'},'Files:')]:[]),...s.files.map(x=>h('a',{href:'/api/file?id='+s.id+'&name='+encodeURIComponent(x)+(x.endsWith('.html')?'&view=1':''),target:'_blank'},x)),...(s.sonar_link?[h('a',{href:s.sonar_link,target:'_blank'},'SonarQube dashboard ↗')]:[]));
  ['run','rep'].forEach(i=>$('#'+i)&&($('#'+i).disabled=s.running));$('#stop')&&($('#stop').disabled=!s.running)}

function toggleNav(){const r=document.documentElement;if(r.dataset.nav==='c')delete r.dataset.nav;else r.dataset.nav='c';try{localStorage.setItem('sh-nav',r.dataset.nav||'')}catch(e){}}
document.addEventListener('keydown',e=>{if(e.key==='['&&!/INPUT|TEXTAREA|SELECT/.test((document.activeElement||{}).tagName||''))toggleNav()});
let uES=null,uCur=null;
function laterKey(){try{return sessionStorage.getItem('sh-later')}catch(e){return null}}
async function updPoll(){let s;try{s=await fetch('/api/update').then(r=>r.json())}catch(e){return}
  uCur=s;const b=$('#updBtn');b.style.display=s.found?'':'none';if(s.found)b.textContent='⬆ Update to v'+s.latest;
  if(s.found&&laterKey()!==s.latest&&!document.querySelector('dialog[open]'))showUpd(s)}
async function showUpd(s){s=s||await fetch('/api/update').then(r=>r.json());uCur=s;
  $('#uTitle').textContent=s.found?'Update available':'Updates';
  $('#uBody').replaceChildren(h('div',{style:'color:var(--text)'},s.found?'ScanHub v'+s.current+'  →  v'+s.latest:'You are on v'+s.current+(s.error?'':' - up to date.')),
    ...(s.error?[h('div',{class:'bad',style:'margin-top:6px'},s.error)]:[]),...(s.found&&s.notes?[h('div',{class:'upd-notes'},s.notes)]:[]),
    h('div',{style:'margin-top:8px;font-size:12px'},'Only update from a source you trust: the update replaces ScanHub\'s own program file. Checksums are verified before anything is installed.'));
  $('#uGo').disabled=!s.found;$('#uTok').classList.remove('need');$('#ulog').replaceChildren();$('#uSteps').replaceChildren();
  if(!$('#dUpd').open)$('#dUpd').showModal();connectUpd(s.log_len||0)}
function connectUpd(from){if(uES)uES.close();uES=new EventSource('/api/logs?id=_update&from='+from);
  uES.addEventListener('log',e=>{const L=$('#ulog');JSON.parse(e.data).forEach(([lv,t])=>{if(t==='')return;const d=h('div',{class:'l-'+lv});d.textContent=t;L.append(d);
    if(/access token/i.test(t)){$('#uTok').classList.add('need');$('#uTok').focus()}if(/Restarting ScanHub/.test(t))waitRestart()});L.scrollTop=L.scrollHeight});
  uES.addEventListener('status',e=>{const s=JSON.parse(e.data);$('#uSteps').replaceChildren(...['download','verify','install'].filter(k=>s.steps[k]).map(k=>h('span',{class:'pill '+s.steps[k]},k)));$('#uGo').disabled=s.running||!(uCur&&uCur.found);$('#uAgain').disabled=s.running});
  uES.onerror=()=>{if(uES)uES.close()}}
async function applyUpdate(){$('#uTok').classList.remove('need');await api('/api/update/apply',{token:$('#uTok').value,restart:$('#uRestart').checked,backup:$('#uBackup').checked});connectUpd(uCur.log_len||0)}
function waitRestart(){let n=0;const t=setInterval(async()=>{n++;try{const v=await fetch('/version',{cache:'no-store'}).then(r=>r.json());if(n>2&&v.version&&uCur&&v.version===uCur.latest){clearInterval(t);location.reload()}}catch(e){}if(n>90)clearInterval(t)},1000)}
async function checkUpdNow(fromSettings){const m=$('#sUpdMsg');if(fromSettings&&m)m.textContent='checking ...';
  const s=await api('/api/update/check',{token:$('#uTok').value});uCur=s;await updPoll();
  if(fromSettings&&m)m.textContent=!s.source_set?'Set the update source first and press Save.':s.error?s.error:(s.found?'v'+s.latest+' is available':'Up to date (v'+s.current+', checked '+s.checked+')');
  if(!fromSettings)await showUpd(s)}
function closeUpd(){try{if(uCur&&uCur.found)sessionStorage.setItem('sh-later',uCur.latest)}catch(e){}if(uES){uES.close();uES=null}$('#dUpd').close()}
function toggleTheme(){const r=document.documentElement;const n=r.dataset.theme==='dark'?'light':'dark';r.dataset.theme=n;try{localStorage.setItem('sh-theme',n)}catch(e){}}
let lastTa=null;
function ins(t){const ta=lastTa||$('#t_semgrep');if(!ta)return;const a=ta.selectionStart,b=ta.selectionEnd;ta.value=ta.value.slice(0,a)+t+ta.value.slice(b);ta.focus();ta.selectionStart=ta.selectionEnd=a+t.length}
function cmdPanel(id){
  const d=h('details',{open:''},h('summary',{style:'cursor:pointer;margin-bottom:6px'},'Commands (edit the options, then press Run)'),h('div',{id:'det',class:'muted',style:'margin-bottom:6px'}));
  const chips=h('div',{class:'row'},h('span',{class:'muted'},'Drag or click a placeholder into a command:'));const box=h('div',{});
  d.append(chips,box,h('div',{class:'muted',style:'font-size:12px;margin-top:6px'},'{scan}=source folder, {out}=report file, {work}=work folder, {db}=CodeQL database, {lang}/{suite}=auto-detected CodeQL language/queries, {key}=Sonar project key, {token}=Sonar token (hidden in logs). One command per line. Lines starting with # are ignored. You can replace any option or type your own flags.'));
  api('/api/cmds?id='+id).then(c=>{
    $('#det').textContent=c.detected?'Detected: '+c.detected+' - commands below are set from this (editing a command overrides it; changing the sources regenerates them).':'Add a source and the commands adapt to what is detected.';
    c.vars.forEach(v=>{const t='{'+v+'}';const ch=h('span',{class:'pill',draggable:'true',style:'cursor:grab'},t);ch.ondragstart=e=>e.dataTransfer.setData('text/plain',t);ch.onclick=()=>ins(t);chips.append(ch)});
    ['semgrep','codeql','sonarqube','snyk'].forEach(k=>{const ta=h('textarea',{id:'t_'+k,rows:k=='codeql'?3:2,spellcheck:'false'});ta.value=c.cmds[k];ta.onfocus=()=>lastTa=ta;
      box.append(h('div',{class:'row',style:'margin-top:8px'},h('b',{},k),h('button',{class:'g',onclick:()=>{ta.value=c.defaults[k]}},'Reset to default')),ta)})});
  return d}
async function run(id,ro){const all=['semgrep','codeql','sonarqube','snyk'];const steps=all.filter(k=>$('#c_'+k).checked);
  if(steps.includes('snyk')&&!ro&&!confirm('Snyk Code uploads your source code to Snyk\'s cloud servers for analysis.\nDo not use it on client code you are not allowed to upload.\n\nRun Snyk anyway?'))return;
  const cmds={};all.forEach(k=>{const t=$('#t_'+k);if(t)cmds[k]=t.value});await api('/api/run',{id,steps,report_only:ro,cmds,snyk_ack:true})}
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

async function openSettings(){const c=await chips();sSem.value=c.semgrep;sCq.value=c.codeql;sSc.value=c.sonar_scanner;sJx.value=c.jadx;sCfg.value=c.semgrep_configs;sUrl.value=c.sonar_url;sTok.value='';tokSet.textContent=c.sonar_token_set?'(saved)':'(not set)';sBuild.textContent=c.build;sUpd.value=c.update_url||'';sUpdAuto.checked=c.update_auto!=='0';$('#sUpdMsg').textContent='';dSet.showModal()}
async function saveSettings(){await api('/api/config',{semgrep:sSem.value,codeql:sCq.value,sonar_scanner:sSc.value,jadx:sJx.value,semgrep_configs:sCfg.value,sonar_url:sUrl.value,sonar_token:sTok.value,update_url:sUpd.value,update_auto:sUpdAuto.checked?'1':'0'});updPoll();dSet.close();chips()}
chips().then(c=>{if(!c.setup_done)openSetup()});load();setInterval(()=>load(1),5000);setInterval(chips,15000);setTimeout(updPoll,12000);setInterval(updPoll,60000);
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
    CUR_PORT[0] = port
    threading.Thread(target=update_loop, daemon=True).start()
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
