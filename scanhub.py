#!/usr/bin/env python3
"""ScanHub - tiny local web app (Python standard library only).

Drag & drop a WAR / JAR / EAR / APK / ZIP (or give a folder), then run
Semgrep -> CodeQL -> SonarQube one by one. Live logs, reports saved to the
destination folder, then a comparison report (common vs unique findings).

Run:  python scanhub.py        (opens http://127.0.0.1:8765, also reachable on Wi-Fi / LAN with an access key)
      python scanhub.py --version
      python scanhub.py --no-install   (skip the first-run install of requirements.txt)
"""
import base64, csv, hashlib, hmac, html, io, json, os, platform, re, shlex, shutil, secrets, signal, socket, subprocess, sys, tempfile, threading, time, uuid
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
            return _build_file() or "nogit"
        d = subprocess.run(["git", "-C", str(HERE), "status", "--porcelain"], capture_output=True, text=True, timeout=3).stdout.strip()
        return r.stdout.strip() + ("-dirty" if d else "")
    except Exception:
        return _build_file() or "nogit"


def _build_file():
    """Commit of an install that came from latest.zip (no .git folder)."""
    try:
        return (HERE / "BUILD").read_text("utf-8").strip()[:12]
    except Exception:
        return ""


def version_line():
    built = time.strftime("%Y-%m-%d %H:%M", time.localtime((HERE / "scanhub.py").stat().st_mtime))
    return f"ScanHub {VERSION} (commit {_commit()}, built {built})"


HOME = Path(os.environ.get("SCANHUB_HOME") or (Path.home() / ".scanhub"))
CFG_FILE, PRJ_FILE, FLD_FILE = HOME / "config.json", HOME / "projects.json", HOME / "folders.json"
PORT = int(os.environ.get("SCANHUB_PORT", "8765"))
IS_WIN = os.name == "nt"
LINE_TOL = 3  # findings in the same file within this many lines count as the same issue
STEPS = ["prepare", "semgrep", "codeql", "sonarqube", "report"]
DEFAULT_CFG = {
    "semgrep": "", "codeql": "", "sonar_scanner": "", "jadx": "", "snyk": "", "bearer": "",
    "semgrep_configs": "p/security-audit,p/owasp-top-ten",
    "sonar_url": "http://localhost:9000", "sonar_token": "", "aikido": "", "aikido_key": "",
    "auto_clean": "1",  # delete the scan work files (extracted copy, CodeQL database, caches) once a scan finishes
    "sonar_mode": "",  # docker | direct | external ("" = not chosen yet)
    "sonar_home": "~/sonarqube", "setup_done": "",
    "lan": "1",  # listen on 0.0.0.0 so phones / other PCs on the same Wi-Fi or LAN can open ScanHub (they need lan_key)
    "lan_key": "",  # access key for other devices, made on first start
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


# ───────────────────────── folders (a tree in the sidebar; they only group projects, nothing moves on disk) ─────────────────────────
FOLDERS = [f for f in jload(FLD_FILE, []) if isinstance(f, str)]


def norm_folder(p):
    """'A / B//C' -> 'A/B/C' ('' = the top level)."""
    parts = [re.sub(r"[\\/:*?\"<>|]", "_", x).strip()[:60] for x in str(p or "").replace("\\", "/").split("/")]
    return "/".join(x for x in parts if x and x not in (".", ".."))


def save_folders():
    with LOCK:
        jsave(FLD_FILE, sorted(set(FOLDERS)))


def add_folder(path):
    """Create a folder and its parents."""
    parts = norm_folder(path).split("/") if norm_folder(path) else []
    for i in range(1, len(parts) + 1):
        f = "/".join(parts[:i])
        if f not in FOLDERS:
            FOLDERS.append(f)
    return "/".join(parts)


def heal_folders():
    """A project whose folder is not in folders.json (the file was deleted or edited) goes back to the top level."""
    with LOCK:
        bad = [p for p in PROJECTS.values() if p.get("folder") and p["folder"] not in FOLDERS]
        for p in bad:
            p["folder"] = ""
    if bad:
        save_projects()


def in_folder(f, root):
    return f == root or f.startswith(root + "/")


def move_folder(src, dst):
    """Move or rename folder `src` to the full new path `dst`, with everything inside it."""
    src, dst = norm_folder(src), norm_folder(dst)
    if not src or not dst:
        raise ValueError("Folder name is required")
    if in_folder(dst, src):
        if dst == src:
            return
        raise ValueError("A folder cannot be moved into itself")
    if dst in FOLDERS:
        raise ValueError("A folder with that name already exists there")
    with LOCK:
        for i, f in enumerate(FOLDERS):
            if in_folder(f, src):
                FOLDERS[i] = dst + f[len(src):]
        for p in PROJECTS.values():
            if in_folder(p.get("folder", ""), src):
                p["folder"] = dst + p["folder"][len(src):]
    add_folder(dst)


def delete_folder(path):
    """Delete a folder: its projects and sub-folders move up one level, nothing is deleted from disk."""
    path = norm_folder(path)
    parent = path.rsplit("/", 1)[0] if "/" in path else ""
    up = lambda f: (parent + "/" if parent else "") + f[len(path) + 1:]  # 'path/x/y' -> 'parent/x/y'
    with LOCK:
        FOLDERS[:] = [up(f) if f != path and in_folder(f, path) else f for f in FOLDERS if f != path]
        for p in PROJECTS.values():
            if in_folder(p.get("folder", ""), path):
                p["folder"] = up(p["folder"]) if p["folder"] != path else parent


def copy_project(pid, folder=None):
    """Duplicate a project (name + ' copy', its own output folder, same sources and commands). Results are not copied."""
    src = PROJECTS[pid]
    base, n = src["name"][:50] + " copy", 1
    names = {safe(p["name"]) for p in PROJECTS.values()}
    name = base
    while safe(name) in names:
        n += 1
        name = f"{base} {n}"
    nid = uuid.uuid4().hex[:8]
    dest = Path(src["dest"]).parent / safe(name)  # next to the original (normally ~/ScanHub)
    new = {**json.loads(json.dumps(src)), "name": name, "dest": str(dest), "created": time.strftime("%Y-%m-%d %H:%M"),
           "folder": norm_folder(folder if folder is not None else src.get("folder", ""))}
    new.pop("last", None)
    dest.mkdir(parents=True, exist_ok=True)
    with LOCK:
        PROJECTS[nid] = new
    save_projects()
    return nid


def safe(s):
    return re.sub(r"[^\w.\- ]", "_", s or "").strip(" .") or "x"


OSNAME = {"Darwin": "mac", "Windows": "windows"}.get(platform.system(), "linux")


def EXTRA_BIN_DIRS():
    h = Path.home()
    if OSNAME == "windows":
        return [Path(sys.executable).parent / "Scripts", h / "AppData/Roaming/Python/Scripts", h / "scoop/shims", h / ".dotnet/tools"]
    return ([Path("/opt/homebrew/bin"), Path("/usr/local/bin"), h / ".local/bin", h / "go/bin", h / ".composer/vendor/bin",
             h / ".config/composer/vendor/bin", h / ".gem/ruby/bin", h / ".dotnet/tools"] + sorted(h.glob("Library/Python/*/bin")) + sorted(h.glob(".gem/ruby/*/bin")))


MORE_TOOLS = {"bandit": ["bandit"], "gosec": ["gosec"], "brakeman": ["brakeman"], "spotbugs": ["spotbugs"], "mobsf": ["mobsf"],
              "psalm": ["psalm"], "phpstan": ["phpstan"], "phpcs": ["phpcs"], "devskim": ["devskim"], "securityscan": ["security-scan"], "aikido": ["aikido-local-scanner"]}


def find_tool(kind):
    if kind == "aikido":
        cp = (CFG.get("aikido") or "").strip()
        if cp and Path(cp).is_file():
            return cp
    m = from_manifest(kind)  # installed by Setup into Tools/ (or a Docker image)
    if kind in MORE_TOOLS:
        if m:
            return m
        for n in MORE_TOOLS[kind]:
            w = shutil.which(n) or next((str(d / x) for d in EXTRA_BIN_DIRS() for x in (n, n + ".exe", n + ".bat") if (d / x).is_file()), None)
            if w:
                return w
        return None
    key = {"semgrep": "semgrep", "codeql": "codeql", "sonar": "sonar_scanner", "jadx": "jadx", "snyk": "snyk", "bearer": "bearer"}[kind]
    p = (CFG.get(key) or "").strip()
    if p and Path(p).is_file():
        return p
    if m:
        return m
    names = {"semgrep": ["semgrep"], "codeql": ["codeql"],
             "sonar": ["sonar-scanner", "sonar-scanner.bat"], "jadx": ["jadx", "jadx.bat"], "snyk": ["snyk", "snyk.cmd"], "bearer": ["bearer", "bearer.exe"]}[kind]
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


EXTRA_LANGS = {  # languages Semgrep / Sonar / Bearer know but CodeQL does not (detected so they show up and get their rule packs)
    "php": (".php", ".phtml"), "html-templates": (".html", ".htm", ".jsp", ".jspx", ".ejs", ".hbs", ".twig", ".vue", ".svelte", ".erb", ".cshtml", ".razor"),
    "css": (".css", ".scss", ".less"), "shell": (".sh", ".bash", ".zsh", ".ps1", ".bat"), "terraform": (".tf", ".tfvars"),
    "docker": ("dockerfile",), "yaml-config": (".yml", ".yaml", ".json", ".xml", ".properties", ".toml", ".ini", ".env"),
    "scala": (".scala",), "dart": (".dart",), "elixir": (".ex", ".exs"), "lua": (".lua",), "perl": (".pl", ".pm"), "r": (".r",),
    "sql": (".sql",), "solidity": (".sol",), "apex": (".cls", ".trigger"), "objective-c": (".m", ".mm"), "groovy": (".groovy", ".gradle")}
SEMGREP_PACKS = {"java-kotlin": ["p/java", "p/kotlin"], "javascript-typescript": ["p/javascript"], "python": ["p/python"],
                 "csharp": ["p/csharp"], "go": ["p/golang"], "cpp": ["p/c"], "ruby": ["p/ruby"], "swift": ["p/swift"],
                 "php": ["p/php"], "html-templates": ["p/xss"], "terraform": ["p/terraform"], "docker": ["p/dockerfile"],
                 "yaml-config": ["p/kubernetes"], "rust": ["p/rust"]}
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
                if e in exts or base in exts or (base.startswith("dockerfile") and k == "docker"):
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
        self.cur = ""  # name of the step / tool that is running; tags every log line

    def log(self, msg, lvl="info"):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        with self.cond:
            self.lines.append([lvl, line, self.cur])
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
            if state == "running":
                self.cur = name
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


def kill_tree(p, force=False):
    try:
        if IS_WIN:
            subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
        else:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL if force else signal.SIGTERM)
    except Exception:
        pass


def run_cmd(job, cmd, cwd=None):
    cmd, xenv = expand_cmd(cmd, cwd)  # Docker image / interpreter + script recorded by Setup
    tok = CFG.get("sonar_token") or None
    mask = lambda c: re.sub(r"(sonar\.(token|login|password)=).*", r"\1****", c).replace(tok, "****") if tok else \
        re.sub(r"(sonar\.(token|login|password)=).*", r"\1****", c)
    job.log("$ " + " ".join(mask(c) for c in cmd), "cmd")
    kw = dict(cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
              encoding="utf-8", errors="replace", bufsize=1, env={**os.environ, "PYTHONUNBUFFERED": "1", "NO_COLOR": "1", "TERM": "dumb", "DOTNET_ROLL_FORWARD": os.environ.get("DOTNET_ROLL_FORWARD", "Major"), "DOTNET_NOLOGO": "1", **({"AIKIDO_API_KEY": CFG["aikido_key"]} if CFG.get("aikido_key") else {}), **tool_env(), **xenv})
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
            if not state["done"] and time.time() - state["last"] >= 20:
                job.log(f"... {Path(cmd[0]).name} is still working ({int(time.time() - t0)}s); it prints nothing while it analyses", "warn")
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


def pick_folder():
    """Native folder chooser on the machine running ScanHub (a browser never reveals a dropped folder's path). '' = cancelled / unavailable."""
    try:
        if OSNAME == "mac":
            cmd = ["osascript", "-e", 'POSIX path of (choose folder with prompt "Choose the project folder to scan")']
        elif OSNAME == "windows":
            cmd = ["powershell", "-NoProfile", "-Command", "Add-Type -AssemblyName System.Windows.Forms;$d=New-Object System.Windows.Forms.FolderBrowserDialog;"
                   "if($d.ShowDialog() -eq 'OK'){$d.SelectedPath}"]
        elif shutil.which("zenity"):
            cmd = ["zenity", "--file-selection", "--directory"]
        else:
            return ""
        return subprocess.run(cmd, capture_output=True, text=True, timeout=300).stdout.strip().rstrip("/") if cmd else ""
    except Exception:
        return ""


def prepare_one(job, src, ext, scan, work, stem, ctx, bins):
    if src.is_dir():
        job.log(f"Copying folder {src.name} ...")
        shutil.copytree(src, scan, ignore=shutil.ignore_patterns(".git", "node_modules"))
        bins.append(str(scan))
        return
    suf = src.suffix.lower()
    if src.stat().st_size == 0 and not suf:
        raise Fail(f"{src.name} is an empty file. This usually means a folder was dropped into the browser (browsers upload folders as empty files). "
                   "Remove it and use 'Pick folder...' or type the folder path in the Sources box.")
    if suf not in ARCH:
        job.log(f"{src.name}: not an archive, scanning it as a source file")
        scan.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, scan / src.name)
        bins.append(str(scan))
        return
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
            try:
                job.log("jadx is not installed - downloading it into Tools/jadx first ...", "warn")
                install_tool(job, "jadx")
                jx = find_tool("jadx")
            except Exception as e:
                job.log(f"Could not install jadx: {e}", "warn")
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
PLACEHOLDERS = ["semgrep", "codeql", "sonar", "snyk", "bearer", "aikido", "bandit", "gosec", "brakeman", "spotbugs", "psalm", "phpstan", "phpcs", "devskim", "securityscan", "proj", "sdk", "dotnet", "fx", "dll", "scan", "out", "work", "db", "lang", "suite", "buildmode",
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
        "semgrep": ("{semgrep} scan --verbose --metrics off --disable-version-check " + packs + " --config p/secrets" * ("p/secrets" not in packs) +
                    " --timeout 20 --timeout-threshold 3 --max-target-bytes 1000000 " + excl + " --json -o {out} ."),
        "codeql": ("# ScanHub runs the two lines below once for EVERY detected language (go, python, java, js, rust, ...) and merges the results.\n" +
                   f"{{codeql}} database create {{db}} --language={cq_lang} --source-root {{scan}} --overwrite{cq_mode}\n"
                   f"{{codeql}} database analyze {{db}} {cq_suite} --format=sarif-latest --output {{out}} --threads=0"),
        "sonarqube": sonar,
        "bearer": "{bearer} scan {scan} --format sarif --output {out} --quiet --disable-version-check --exit-code 0",  # local, nothing uploaded
        "snyk": "{snyk} code test {scan} --sarif-file-output={out}",  # optional: uploads the code to Snyk's cloud
        **{k: v[2] for k, v in EXTRA.items()},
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


def do_bearer(job, prj, ctx, out, work):
    tpl, exe = get_tpl(prj, "bearer"), find_tool("bearer")
    if "{bearer}" in tpl and not exe:
        raise Skip("Bearer CLI not found. Install it (brew install bearer/tap/bearer, or see https://docs.bearer.com/guides/installation/), "
                   "or set its path in Settings.")
    v = {"bearer": exe, "scan": ctx["scan"], "out": out, "work": work, "name": prj["name"]}
    run_lines(job, tpl, v, str(ctx["scan"]), ok=(0, 1))
    if not out.exists():
        raise Fail("Bearer produced no report file.")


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
         "python": (".py",), "csharp": (".cs", ".cshtml", ".razor", ".aspx", ".ascx", ".ashx", ".asmx"), "go": (".go",),
         "cpp": (".c", ".cc", ".cpp", ".h", ".hpp"), "ruby": (".rb",), "swift": (".swift",), "rust": (".rs",)}
PACKS = {"java-kotlin": "java", "javascript-typescript": "javascript", "python": "python",
         "csharp": "csharp", "go": "go", "cpp": "cpp", "ruby": "ruby", "swift": "swift", "rust": "rust"}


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


def detect_langs(scan, java_input):
    """Every CodeQL-supported language present, most files first (Java first for decompiled input)."""
    cnt = {k: 0 for k in LANGS}
    for root, dirs, files in os.walk(scan):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "vendor", "target")]
        for f in files:
            e = os.path.splitext(f)[1].lower()
            for k, exts in LANGS.items():
                if e in exts:
                    cnt[k] += 1
    order = sorted((k for k in cnt if cnt[k]), key=lambda k: -cnt[k])
    if java_input and "java-kotlin" in order:
        order.remove("java-kotlin")
        order.insert(0, "java-kotlin")
    return order, cnt


def codeql_all(job, prj, ctx, out, work, exe):
    """Default CodeQL run: one database + analysis per detected language, results merged into one SARIF."""
    langs, cnt = detect_langs(ctx["scan"], ctx["java_input"])
    if not langs:
        raise Skip("CodeQL: no CodeQL-supported language found (it has no PHP / HTML / CSS support; Semgrep and SonarQube cover those).")
    job.log("CodeQL languages: " + ", ".join(f"{l} ({cnt[l]} files)" for l in langs))
    try:
        have = subprocess.run([exe, "resolve", "packs"], capture_output=True, text=True, timeout=120).stdout
    except Exception:
        have = ""
    runs, done = [], []
    for lang in langs:
        if job.cancel:
            break
        pack = PACKS[lang]
        if f"codeql/{pack}-queries" not in have:
            job.log(f"Downloading CodeQL query pack codeql/{pack}-queries ...", "warn")
            try:
                run_lines(job, f"{{codeql}} pack download codeql/{pack}-queries", {"codeql": exe}, str(work))
            except Fail:
                job.log(f"Skipping {lang}: could not download codeql/{pack}-queries.", "err")
                continue
        part = work / f"codeql-{lang}.sarif"
        mode = " --build-mode=none" if lang in ("java-kotlin", "csharp", "rust") else ""
        tpl = (f"{{codeql}} database create {{db}} --language={lang} --source-root {{scan}} --overwrite{mode}\n"
               f"{{codeql}} database analyze {{db}} codeql/{pack}-queries:codeql-suites/{pack}-security-extended.qls "
               f"--format=sarif-latest --output {{out}} --threads=0")
        job.log(f"---- CodeQL: {lang} ----", "step")
        try:
            run_lines(job, tpl, {"codeql": exe, "scan": ctx["scan"], "out": part, "work": work, "db": work / f"codeql-db-{lang}"}, str(work))
        except Fail as e:
            job.log(f"CodeQL {lang} failed: {e}", "err")
            continue
        if part.exists():
            try:
                runs += json.loads(part.read_text("utf-8")).get("runs", [])
                done.append(lang)
            except Exception as e:
                job.log(f"Could not read {part.name}: {e}", "err")
    if not runs and not done:
        raise Fail("CodeQL produced no results for any language (see the messages above).")
    out.write_text(json.dumps({"version": "2.1.0", "runs": runs}), "utf-8")
    job.log(f"CodeQL finished for: {', '.join(done)}")


def do_codeql(job, prj, ctx, out, work):
    tpl, exe = get_tpl(prj, "codeql"), find_tool("codeql")
    if exe and not (prj.get("cmds") or {}).get("codeql"):
        return codeql_all(job, prj, ctx, out, work, exe)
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


# ───────────────────────── extra scanners (Bandit, gosec, Brakeman, SpotBugs, Psalm, PHPStan, PHP_CodeSniffer) ─────────────────────────
# key -> display name, result file suffix, command, accepted exit codes, file extensions that make it relevant
EXTRA = {
    "bandit": ("Bandit", "bandit.sarif", "{bandit} -r {scan} -f sarif -o {out} --exit-zero", (0, 1), (".py",)),
    "gosec": ("gosec", "gosec.sarif", "{gosec} -fmt sarif -out {out} -no-fail ./...", (0, 1), (".go",)),
    "brakeman": ("Brakeman", "brakeman.sarif", "{brakeman} -q -f sarif -o {out} -p {scan} --no-exit-on-warn --no-exit-on-error", (0, 3, 4), (".rb", ".erb")),
    "spotbugs": ("SpotBugs", "spotbugs.sarif", "{spotbugs} -textui -sarif={out} {bin}", (0, 1), (".class", ".jar", ".java")),
    "psalm": ("Psalm", "psalm.sarif", "{psalm} --root={scan} --taint-analysis --report={out} --no-progress --no-cache", (0, 1, 2), (".php", ".phtml")),
    "phpstan": ("PHPStan", "phpstan.json", "{phpstan} analyse {scan} --error-format=json --no-progress --level=5 --memory-limit=1G", (0, 1), (".php", ".phtml")),
    "aikido": ("Aikido", "aikido.json", "{aikido} ephemeral-scan {scan} --result-output {out} --no-snippets --disable-telemetry", (0, 1), ()),  # uploads code to Aikido; the result may be JSON or SARIF
    "devskim": ("DevSkim", "devskim.sarif", "{devskim} analyze -I {scan} -f sarif -O {out} -x Error -g **/.git/**,**/bin/**,**/obj/**,**/node_modules/**,**/packages/**,**/dist/**,**/.vs/**,**/*.min.js", (0, 1), (".cs", ".vb", ".cshtml", ".razor", ".aspx", ".ascx", ".ashx", ".asmx", ".master")),
    "securityscan": ("SecurityCodeScan", "securityscan.sarif", "{securityscan} {proj} --export={out} --sdk-path={sdk}", (0, 1, 2, 3), (".cs", ".vb", ".cshtml")),
    "phpcs": ("PHPCS", "phpcs.json", "{phpcs} --report=json --report-file={out} --ignore=*/vendor/*,*/node_modules/* {scan}", (0, 1, 2), (".php", ".phtml")),
}
# scanner key -> id of its install step in the Setup widget
INSTALL_ID = {"semgrep": "semgrep", "codeql": "codeql", "sonar": "sonar-scanner", "snyk": "snyk", "bearer": "bearer", **{k: k for k in EXTRA}}


def has_ext(scan, exts):
    for root, dirs, files in os.walk(scan):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        if any(os.path.splitext(f)[1].lower() in exts for f in files):
            return True
    return False


def ensure_tool(job, kind):
    """Install a missing scanner first (the same way Setup does: Tools/<tool> or its Docker image), then carry on.
    Also says which copy runs: the Docker image or the Tools/ / system copy."""
    v = find_tool(kind)
    if any(isinstance(c, dict) and c.get("docker") for c in manifest_choices(kind)) and not docker_running():
        job.log(f"{kind}: Docker is not running, so its Docker image is skipped" + ("." if v else " and no other copy was found."), "warn")
    if v:
        job.log(f"{kind}: using {tool_label(v)}")
        return
    sid = INSTALL_ID.get(kind, kind)
    if sid not in PORTABLE:
        raise Skip(f"{kind} is not installed and cannot be installed automatically; install it yourself.")
    job.log(f"{kind} is not installed - installing it first ...", "warn")
    mode = "docker" if CFG.get("sonar_mode") == "docker" and docker_running() else "direct"
    try:
        install_tool(job, sid, mode)
    except Skip:
        raise
    except Exception as e:
        raise Skip(f"Installing {kind} failed: {e} Install it from Setup or by hand.")
    if not find_tool(kind):
        raise Skip(f"{kind} was installed but cannot be found; open Setup > Tool paths.")


def dotnet_sdk():
    """Folder of the newest installed .NET SDK (Security Code Scan needs it to find MSBuild), or ''."""
    dn = shutil.which("dotnet") or (tools_dotnet() and str(Path(tools_dotnet(), "dotnet" + EXE))) or next((str(p / "dotnet") for p in (Path.home() / ".dotnet", Path("/usr/local/share/dotnet"), Path("/usr/share/dotnet"),
                                                                      Path("/opt/homebrew/opt/dotnet/libexec"), Path("C:/Program Files/dotnet")) if (p / "dotnet").exists()), "")
    if not dn:
        return ""
    try:
        r = subprocess.run([dn, "--list-sdks"], capture_output=True, text=True, timeout=30)
    except Exception:
        return ""
    found = []
    for ln in r.stdout.splitlines():
        m = re.match(r"\s*(\S+)\s+\[(.+)\]", ln)
        if m and (Path(m.group(2)) / m.group(1)).is_dir():
            found.append((m.group(1), str(Path(m.group(2)) / m.group(1))))  # --list-sdks prints oldest first
    stable = [p for v, p in found if re.match(r"(6|7|8|9)\.", v) and "-" not in v]  # the tool cannot load a preview/newer SDK
    return (stable or [p for _, p in found] or [""])[-1]


def dotnet_exe():
    return shutil.which("dotnet") or (tools_dotnet() and str(Path(tools_dotnet(), "dotnet" + EXE))) or next((str(p / "dotnet") for p in (Path.home() / ".dotnet", Path("/usr/local/share/dotnet"), Path("/usr/share/dotnet"),
                                                                       Path("/opt/homebrew/opt/dotnet/libexec"), Path("C:/Program Files/dotnet")) if (p / "dotnet").exists()), "")


def scs_launch(sdk):
    """Security Code Scan targets .NET 6 and breaks when a newer SDK is used with that runtime, so start it on the runtime that matches the SDK:
    'dotnet exec --fx-version <runtime> security-scan.dll'. Returns (dotnet, fx_version, dll) or None."""
    dn = dotnet_exe()
    dlls = sorted([*Path.home().glob(".dotnet/tools/.store/security-scan/*/security-scan/*/tools/net*/any/security-scan.dll"),
                   *TOOLS_DIR.glob("securityscan/.store/security-scan/*/security-scan/*/tools/net*/any/security-scan.dll")], key=lambda p: (p.parent.parent.name, p.as_posix()))
    major = Path(sdk).name.split(".")[0] if sdk else ""
    if not (dn and dlls and major):
        return None
    try:
        r = subprocess.run([dn, "--list-runtimes"], capture_output=True, text=True, timeout=30).stdout
    except Exception:
        return None
    fx = [m.group(1) for m in re.finditer(r"Microsoft\.NETCore\.App (" + re.escape(major) + r"\.\S+) \[", r) if "-" not in m.group(1)]
    pref = [d for d in dlls if "/net6.0/" in d.as_posix()] or dlls[-1:]
    return (dn, fx[-1], str(pref[-1])) if fx else None


def do_extra(job, prj, ctx, key, out, work):
    name, _, _, ok, exts = EXTRA[key]
    if key == "brakeman" and not any((Path(ctx["scan"]) / x).exists() for x in ("config/routes.rb", "Gemfile", "app")):
        raise Skip("Brakeman only scans Ruby on Rails apps; none found.")
    if key == "spotbugs" and not ctx.get("java_input") and not has_ext(ctx["scan"], (".class", ".jar")):
        raise Skip("SpotBugs needs compiled Java classes (a WAR/JAR/APK); only source was found.")
    if key == "aikido" and not (CFG.get("aikido_key") or os.environ.get("AIKIDO_API_KEY")):
        raise Skip("Aikido needs your API key: Settings > Aikido API key (create one in Aikido: Settings > Integrations > Local Scanner).")
    if key == "securityscan":
        projs = sorted(Path(ctx["scan"]).rglob("*.sln")) or sorted(Path(ctx["scan"]).rglob("*.csproj"))
        if not projs:
            raise Skip("Security Code Scan builds a .NET project; no .sln/.csproj found (compiled or decompiled-only code cannot be built).")
        ctx = dict(ctx, proj=str(projs[0]), sdk=dotnet_sdk())
        if not ctx["sdk"]:
            raise Skip("Security Code Scan needs the .NET SDK (MSBuild). Install it from https://dotnet.microsoft.com/download and make sure 'dotnet --list-sdks' works.")
    if key != "aikido" and not has_ext(ctx["scan"], exts):
        raise Skip(f"{name}: no matching files ({', '.join(exts)}) in this project.")
    ensure_tool(job, key)
    exe = find_tool(key)
    tpl = get_tpl(prj, key)
    if key == "securityscan" and tpl == EXTRA[key][2] and (la := scs_launch(ctx.get("sdk", ""))):
        tpl = "{dotnet} exec --fx-version {fx} {dll} {proj} --export={out} --sdk-path={sdk}"
        job.log(f"Running Security Code Scan on the .NET {la[1]} runtime to match SDK {Path(ctx['sdk']).name}.")
    else:
        la = ("", "", "")
    v = {key: exe, "dotnet": la[0], "fx": la[1], "dll": la[2], "scan": ctx["scan"], "out": out, "work": work, "bin": ctx["bin"] or ctx["scan"], "name": prj["name"], "proj": ctx.get("proj", ""), "sdk": ctx.get("sdk", "")}
    if key == "psalm" and not (Path(ctx["scan"]) / "psalm.xml").exists():
        run_cmd(job, [exe, "--init", ".", "3"], cwd=str(ctx["scan"]))  # psalm needs a config file
    stage = None
    if key == "spotbugs" and (" " in str(out) or " " in v["bin"]):
        # SpotBugs' launcher script does not quote its arguments: a path with a space (e.g. a project named "my app v3") makes it
        # fail with "No files to analyze could be opened". Give it space-free paths (links to the class folders and a temp report).
        stage = Path(tempfile.mkdtemp(prefix="shsb"))
        links = []
        for i, p in enumerate(x for x in str(v["bin"]).split(",") if x):
            ln = stage / f"in{i}"
            try:
                ln.symlink_to(p, target_is_directory=Path(p).is_dir())
            except OSError:
                shutil.copytree(p, ln) if Path(p).is_dir() else shutil.copy2(p, ln)
            links.append(str(ln))
        v["bin"], v["out"] = ",".join(links), stage / "out.sarif"
    try:
        run_lines(job, tpl, v, str(ctx["scan"]), ok=ok)
    finally:
        if stage:
            if (stage / "out.sarif").exists():
                shutil.copy2(stage / "out.sarif", out)
            shutil.rmtree(stage, ignore_errors=True)
    if not out.exists():
        if key == "securityscan":
            raise Skip("Security Code Scan could not build this solution (it needs a matching stable .NET SDK such as 6 or 8, and old .NET Framework "
                       "projects often cannot be built with dotnet). DevSkim and the other scanners still cover the code.")
        if key == "devskim":
            raise Skip("DevSkim crashed: the installed .NET runtimes are not compatible with it (a preview runtime such as 11 lacks libraries it needs). "
                       "Install the stable .NET 10 runtime from https://dotnet.microsoft.com/download/dotnet/10.0 and scan again.")
        raise Fail(f"{name} produced no report file.")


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


def mk(tool, rule, file, line, sev, msg, cw, base, link="", fix=""):
    f = rel_file(file, base)
    return {"tool": tool, "rule": rule or "", "file": f, "fkey": f.lower(), "line": int(line or 0),
            "sev": sev, "msg": (msg or "").strip().replace("\n", " ")[:600], "cwe": cw,
            "link": link or "", "fix": (fix or "")[:1500]}


def parse_semgrep(path, base):
    d = json.loads(Path(path).read_text("utf-8"))
    sev = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
    out = []
    for r in d.get("results", []):
        x = r.get("extra", {})
        out.append(mk("Semgrep", r.get("check_id", "").split(".")[-1], r.get("path"), r.get("start", {}).get("line"),
                      sev.get(x.get("severity"), "Info"), x.get("message"),
                      cwes(x.get("metadata", {}).get("cwe")), base,
                      link=x.get("metadata", {}).get("shortlink") or x.get("metadata", {}).get("source") or "",
                      fix=x.get("fix") or ""))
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
            hlp = rule.get("help", {}).get("text") or rule.get("fullDescription", {}).get("text") or ""
            out.append(mk(tool, rid, pl.get("artifactLocation", {}).get("uri"), pl.get("region", {}).get("startLine"),
                          sev, res.get("message", {}).get("text"), cwes(props.get("tags"), rid), base,
                          link=rule.get("helpUri") or "", fix=hlp if tool == "Snyk" else ""))
    return out


def parse_aikido(path, base):
    """Aikido results: SARIF (an export) or the local scanner's JSON (its layout is not documented, so look for issue-like objects)."""
    data = json.loads(Path(path).read_text("utf-8", errors="replace"))
    if isinstance(data, dict) and "runs" in data:
        return parse_sarif(path, base, "Aikido")
    pick = lambda d, *ks: next((d[k] for k in ks if d.get(k) not in (None, "")), "")
    sevmap = {"critical": "Critical", "high": "High", "medium": "Medium", "moderate": "Medium", "low": "Low", "info": "Info"}
    out = []

    def walk(o):
        if isinstance(o, dict):
            f = pick(o, "file", "path", "file_path", "filename", "affected_file", "location_path")
            if isinstance(f, dict):
                f = pick(f, "path", "name")
            if f and isinstance(f, str):
                sev = pick(o, "aikido_severity", "severity", "severity_level", "level")
                if isinstance(sev, str) and sev.strip().replace(".", "", 1).isdigit():
                    sev = float(sev)
                if isinstance(sev, (int, float)):  # Aikido scores run 0-100; plain 0-10 scores are also handled
                    sc = sev / 10 if sev > 10 else sev
                    sev = "critical" if sc >= 9 else "high" if sc >= 7 else "medium" if sc >= 4 else "low"
                cw = set()
                for c in re.findall(r"(\d{2,4})", str(pick(o, "cwe", "cwe_id", "cwes"))):
                    cw.add(int(c))
                if str(o.get("type", "")).lower() in ("leaked_secret", "secret", "secrets"):
                    cw.add(798)  # hard-coded credentials
                ttl, dsc = str(pick(o, "title", "message", "summary", "name")), str(pick(o, "description"))
                out.append(mk("Aikido", str(pick(o, "rule", "rule_id", "ruleId", "type", "kind", "issue_type", "name")), f,
                              pick(o, "line", "start_line", "startLine", "line_number", "row") or 0, sevmap.get(str(sev).lower(), "Medium"),
                              (ttl + (" - " + dsc[:300] if dsc and dsc not in ttl else "")) or dsc, cw, base,
                              str(pick(o, "background_info_url", "url", "link", "help_url")), str(pick(o, "remediation", "fix", "recommendation"))))
                return
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(data)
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
                      sev.get(i.get("severity"), "Info"), i.get("message"), set(), base,
                      link=f"{CFG['sonar_url'].rstrip('/')}/coding_rules?open={urllib.parse.quote(str(i.get('rule', '')))}"))
    hp = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
    for h in d.get("hotspots", []):
        comp = h.get("component", "")
        out.append(mk("SonarQube", "hotspot:" + str(h.get("securityCategory", "")), comp.split(":", 1)[-1], h.get("line"),
                      hp.get(h.get("vulnerabilityProbability"), "Info"), h.get("message"), set(), base,
                      link=f"{CFG['sonar_url'].rstrip('/')}/security_hotspots?id={urllib.parse.quote(str(d.get('projectKey', '')))}"))
    return out


def parse_phpstan(path, base):
    d = json.loads(Path(path).read_text("utf-8"))
    return [mk("PHPStan", m.get("identifier") or "phpstan", f, m.get("line"), "Low", m.get("message"), set(), base)
            for f, v in (d.get("files") or {}).items() for m in v.get("messages", [])]


def parse_phpcs(path, base):
    d = json.loads(Path(path).read_text("utf-8"))
    return [mk("PHPCS", m.get("source") or "phpcs", f, m.get("line"), "Low" if m.get("type") == "ERROR" else "Info", m.get("message"), set(), base)
            for f, v in (d.get("files") or {}).items() for m in v.get("messages", [])]


SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def compare(allf, tol=None):
    tol = LINE_TOL if tol is None else tol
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
                if abs(r["line"] - f["line"]) <= tol and (not r["cwe"] or not f["cwe"] or r["cwe"] & f["cwe"]):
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


# ───────────────────────── fix knowledge base + code snippets ─────────────────────────
# One entry per weakness (CWE). Plain advice, not tool output; shown in the report's "How to fix" popup.
FIX_KB = {
    89: ("SQL injection", "User input is joined into an SQL string, so an attacker can change the query (read, change or delete data).",
         ["Use prepared statements / parameterised queries; never build SQL with + or String.format.",
          "If a table or column name must vary, pick it from a fixed allow-list.",
          "Run the database account with the least rights it needs."],
         'String q = "SELECT * FROM users WHERE name = \'" + name + "\'";\nstmt.executeQuery(q);',
         'PreparedStatement ps = con.prepareStatement("SELECT * FROM users WHERE name = ?");\nps.setString(1, name);\nps.executeQuery();', "A03 Injection"),
    78: ("OS command injection", "Input reaches a shell command, so an attacker can run their own commands on the server.",
         ["Avoid running shell commands; use a library API instead.",
          "If you must, pass arguments as a list (no shell) and validate each one against an allow-list.",
          "Never concatenate input into a command string."],
         'Runtime.getRuntime().exec("ping " + host);',
         'new ProcessBuilder("ping", "-c", "1", validatedHost).start();', "A03 Injection"),
    79: ("Cross-site scripting (XSS)", "Input is written into the page without encoding, so an attacker can run script in another user's browser.",
         ["Encode output for where it lands (HTML, attribute, JS, URL): JSTL <c:out>, OWASP Java Encoder, or the template engine's auto-escape.",
          "Do not use innerHTML / document.write with input; use textContent.",
          "Add a Content-Security-Policy header as a second layer."],
         'out.println("<p>" + request.getParameter("q") + "</p>");',
         'out.println("<p>" + Encode.forHtml(request.getParameter("q")) + "</p>");', "A03 Injection"),
    22: ("Path traversal", "A file name from the user is used as a path, so ../ lets an attacker read or write other files.",
         ["Do not build paths from user input; map an id to a known file instead.",
          "Resolve the final path (getCanonicalPath / Path.normalize) and check it is still inside the allowed folder.",
          "Reject names containing .. or path separators."],
         'new File(baseDir, request.getParameter("f"))',
         'Path p = base.resolve(name).normalize();\nif (!p.startsWith(base)) throw new SecurityException("bad path");', "A01 Broken Access Control"),
    90: ("LDAP injection", "Input is placed into an LDAP filter, so an attacker can change what the directory returns.",
         ["Escape filter values (e.g. Spring LdapEncoder.filterEncode) or use parameterised filters.", "Validate input against an allow-list."],
         '"(uid=" + user + ")"', 'String f = "(uid=" + LdapEncoder.filterEncode(user) + ")";', "A03 Injection"),
    643: ("XPath injection", "Input is placed into an XPath query.",
          ["Use parameterised XPath (XPathVariableResolver) instead of string concatenation.", "Validate input against an allow-list."],
          '"//user[name=\'" + n + "\']"', 'xpath.setXPathVariableResolver(...); // use $name in the expression', "A03 Injection"),
    611: ("XML external entity (XXE)", "The XML parser resolves external entities, so an attacker can read local files or call internal URLs.",
          ["Disable DTDs and external entities on every parser (DocumentBuilderFactory, SAXParserFactory, XMLInputFactory, TransformerFactory).",
           "Set FEATURE_SECURE_PROCESSING."],
          'DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);',
          'DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\nf.setXIncludeAware(false);', "A05 Security Misconfiguration"),
    94: ("Code injection", "Input is evaluated as code (eval, script engine, expression language).",
         ["Do not evaluate user input; use a data format (JSON) and a fixed set of actions.", "If a script engine is unavoidable, sandbox it and allow-list the inputs."],
         'engine.eval(request.getParameter("expr"));', '// map the input to a fixed set of operations\nswitch (op) { case "sum": ...; }', "A03 Injection"),
    117: ("Log injection / forging", "Input containing line breaks is written to a log, so an attacker can fake log lines.",
          ["Strip or encode CR/LF in logged values.", "Use structured logging (JSON) with parameters."],
          'log.info("login " + user);', 'log.info("login {}", user.replaceAll("[\\r\\n]", "_"));', "A09 Logging Failures"),
    93: ("CRLF injection", "Input with CR/LF is used in a header or log.", ["Remove \\r and \\n from the value before use.", "Use the framework's header APIs, which reject them."],
         'response.setHeader("X", v);', 'response.setHeader("X", v.replaceAll("[\\r\\n]", ""));', "A03 Injection"),
    798: ("Hard-coded credentials", "A password, key or token is in the source, so anyone with the code or the compiled file has it.",
          ["Move secrets to environment variables or a secret manager (Vault, AWS/Azure/GCP secrets).", "Rotate the exposed secret now; treat it as leaked.",
           "Add secret scanning to CI."],
          'String password = "Admin@123";', 'String password = System.getenv("DB_PASSWORD");', "A07 Authentication Failures"),
    327: ("Weak cryptography", "A broken or weak algorithm (MD5, SHA-1, DES, RC4, ECB mode) is used.",
          ["Use AES-256-GCM for encryption and SHA-256 or better for hashing.", "For passwords use bcrypt, scrypt or Argon2, with a salt.", "Do not invent your own crypto."],
          'MessageDigest.getInstance("MD5");\nCipher.getInstance("DES");', 'MessageDigest.getInstance("SHA-256");\nCipher.getInstance("AES/GCM/NoPadding");', "A02 Cryptographic Failures"),
    328: ("Weak hash", "A weak hash is used for something security-related.", ["Use SHA-256+ for integrity; bcrypt/Argon2 for passwords."],
          'MessageDigest.getInstance("SHA-1");', 'MessageDigest.getInstance("SHA-256");', "A02 Cryptographic Failures"),
    330: ("Insecure randomness", "A predictable random generator is used for tokens, passwords or ids.",
          ["Use SecureRandom (Java) / secrets (Python) / crypto.randomBytes (Node) for anything security related."],
          'new Random().nextInt();', 'new SecureRandom().nextInt();', "A02 Cryptographic Failures"),
    295: ("Certificate / hostname not validated", "TLS checks are switched off, so a man-in-the-middle can read and change traffic.",
          ["Remove the trust-all TrustManager and the allow-all HostnameVerifier.", "Use the default verifier; add your CA to the trust store if you use a private CA."],
          'HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);', '// delete the override; use the platform default', "A02 Cryptographic Failures"),
    319: ("Cleartext transmission", "Data is sent over plain HTTP / an unencrypted channel.",
          ["Use HTTPS/TLS everywhere; add HSTS.", "Redirect HTTP to HTTPS."], 'new URL("http://api.example.com")', 'new URL("https://api.example.com")', "A02 Cryptographic Failures"),
    352: ("Cross-site request forgery (CSRF)", "A state-changing request has no token, so another site can make the user's browser send it.",
          ["Use the framework's CSRF protection (token per session/request).", "Set SameSite=Lax/Strict on session cookies.", "Require re-auth for sensitive actions."],
          '<form method="post" action="/transfer">', '<form method="post" action="/transfer">\n  <input type="hidden" name="_csrf" value="${csrfToken}">', "A01 Broken Access Control"),
    502: ("Unsafe deserialization", "Untrusted data is turned back into objects, which can run attacker code.",
          ["Do not deserialize untrusted data; use JSON with fixed types.", "If unavoidable, use an allow-list ObjectInputFilter and sign the data."],
          'new ObjectInputStream(in).readObject();', 'ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.app.dto.*;!*"));', "A08 Integrity Failures"),
    601: ("Open redirect", "The redirect target comes from the user, so phishing links can use your domain.",
          ["Redirect only to relative paths or to an allow-list of hosts.", "Map ids to targets instead of accepting URLs."],
          'response.sendRedirect(request.getParameter("next"));', 'if (!ALLOWED.contains(next)) next = "/home";\nresponse.sendRedirect(next);', "A01 Broken Access Control"),
    918: ("Server-side request forgery (SSRF)", "The server fetches a URL chosen by the user, so it can be pointed at internal services.",
          ["Allow-list the hosts and schemes; block private/link-local IPs after DNS resolution.", "Do not follow redirects blindly; do not return raw responses."],
          'new URL(request.getParameter("u")).openStream();', 'if (!ALLOWED_HOSTS.contains(url.getHost())) throw new SecurityException();', "A10 SSRF"),
    614: ("Cookie without Secure flag", "The cookie can be sent over plain HTTP.", ["cookie.setSecure(true); or <secure>true</secure> in web.xml."],
          'Cookie c = new Cookie("sid", id);', 'c.setSecure(true);', "A05 Security Misconfiguration"),
    1004: ("Cookie without HttpOnly", "Script in the page can read the cookie.", ["cookie.setHttpOnly(true); also set SameSite."],
           'Cookie c = new Cookie("sid", id);', 'c.setHttpOnly(true);', "A05 Security Misconfiguration"),
    434: ("Unrestricted file upload", "Uploaded files are accepted without checks, so an attacker can upload a script.",
          ["Allow-list extensions and content types, check magic bytes, limit size.", "Store outside the web root with a random name; never execute uploads."],
          'file.transferTo(new File(dir, file.getOriginalFilename()));', 'String name = UUID.randomUUID() + ".png"; // after type + size checks', "A04 Insecure Design"),
    209: ("Sensitive data in error messages", "Stack traces or internal details are shown to the user.",
          ["Return a generic error to the user and log the details on the server.", "Turn off debug and stack traces in production."],
          'e.printStackTrace(); out.print(e);', 'log.error("failed", e);\nout.print("Something went wrong");', "A05 Security Misconfiguration"),
    200: ("Information exposure", "Data is exposed to people who should not see it.", ["Return only the fields needed; check authorisation before returning data."],
          '', '', "A01 Broken Access Control"),
    1021: ("Clickjacking", "The page can be framed by another site.", ["Send X-Frame-Options: DENY (or CSP frame-ancestors 'self')."],
           '', 'response.setHeader("Content-Security-Policy", "frame-ancestors \'self\'");', "A05 Security Misconfiguration"),
    942: ("Permissive CORS", "Any site is allowed to call the API from a browser.", ["Allow-list the exact origins; do not combine * with credentials."],
          'Access-Control-Allow-Origin: *', 'Access-Control-Allow-Origin: https://app.example.com', "A05 Security Misconfiguration"),
    639: ("Insecure direct object reference (IDOR)", "A record id from the request is used without checking the user may access it.",
          ["Check ownership / role on the server for every object access.", "Use per-user scoped queries (WHERE owner = :user)."],
          'repo.findById(request.getParameter("id"))', 'repo.findByIdAndOwner(id, currentUser)', "A01 Broken Access Control"),
}
FIX_KB[259] = FIX_KB[321] = FIX_KB[798]
FIX_KB[338] = FIX_KB[330]
FIX_KB[916] = FIX_KB[326] = FIX_KB[327]
FIX_KB[297] = FIX_KB[295]
FIX_KB[23] = FIX_KB[36] = FIX_KB[73] = FIX_KB[22]
FIX_KB[564] = FIX_KB[89]
FIX_KB[80] = FIX_KB[79]
FIX_KB[776] = FIX_KB[611]
KEYWORDS = [  # (regex on rule + message, CWE) used when a tool gives no CWE (SonarQube)
    (r"sql", 89), (r"xss|cross.site scripting|script injection", 79), (r"path.?traversal|path.?injection|directory traversal", 22),
    (r"hard.?coded|hardcoded|credential|password", 798), (r"random", 330), (r"md5|sha-?1\b|weak (hash|crypto|cipher)|\bdes\b|\becb\b|rc4", 327),
    (r"xxe|xml external|doctype|entity", 611), (r"deserializ", 502), (r"csrf|cross.site request", 352), (r"redirect", 601), (r"ssrf|server.side request", 918),
    (r"command|exec\(|shell", 78), (r"ldap", 90), (r"xpath", 643), (r"log.?inj|crlf|forg", 117), (r"secure flag|cookie.*secure", 614),
    (r"httponly", 1004), (r"tls|ssl|certificate|trustmanager|hostname", 295), (r"cors", 942), (r"cleartext|http://|unencrypted", 319),
    (r"stack ?trace|printstacktrace|error message", 209), (r"upload", 434), (r"frame|clickjack", 1021), (r"code injection|eval", 94),
]


def infer_cwe(f):
    for c in sorted(f["cwe"]):
        if c in FIX_KB:
            return c
    txt = (f["rule"] + " " + f["msg"]).lower()
    for rx, c in KEYWORDS:
        if re.search(rx, txt):
            return c
    return 0


_SRC_CACHE = {}


def read_src(base, rel):
    """Lines of a scanned source file, or None. Falls back to a suffix search because Sonar/CodeQL paths can lack the sub-folder."""
    key = (str(base), rel.lower())
    if key in _SRC_CACHE:
        return _SRC_CACHE[key]
    lines = None
    try:
        b = Path(base)
        p = b / rel
        if not p.is_file():
            p = None
            tail = rel.replace("\\", "/").lower()
            for q in b.rglob(Path(rel).name):
                if str(q).replace("\\", "/").lower().endswith(tail):
                    p = q
                    break
        if p and p.stat().st_size < 5_000_000:
            lines = p.read_text("utf-8", errors="replace").splitlines()
    except Exception:
        lines = None
    _SRC_CACHE[key] = lines
    return lines


def snippet(base, rel, line, ctx):
    ls = read_src(base, rel)
    if not ls or line < 1 or line > len(ls):
        return None
    a, z = max(1, line - ctx), min(len(ls), line + ctx)
    return {"s": a, "l": [x[:300] for x in ls[a - 1:z]]}


TOOLS = ["Semgrep", "CodeQL", "SonarQube", "Snyk", "Bearer", "Aikido"] + [v[0] for v in EXTRA.values() if v[0] != "Aikido"]
E = html.escape
PARSERS = {"Semgrep": parse_semgrep, "CodeQL": parse_sarif, "SonarQube": parse_sonar, "Snyk": lambda p, b: parse_sarif(p, b, "Snyk"),
           "Bearer": lambda p, b: parse_sarif(p, b, "Bearer"), "Aikido": lambda p, b: parse_sarif(p, b, "Aikido"),
           **{v[0]: (lambda p, b, n=v[0]: parse_sarif(p, b, n)) for k, v in EXTRA.items() if v[1].endswith(".sarif")},
           "PHPStan": parse_phpstan, "PHPCS": parse_phpcs, "Aikido": lambda p, b: parse_aikido(p, b)}


def tool_files(prj):
    """The scanner result files that exist for a project, with finding counts (used by the Export dialog)."""
    name, dest, base = safe(prj["name"]), Path(prj["dest"]), Path(prj["dest"]) / f"{safe(prj['name'])}_work" / "src"
    names = {"Semgrep": f"{name}_semgrep.json", "CodeQL": f"{name}_codeql.sarif", "SonarQube": f"{name}_sonarqube.json", "Snyk": f"{name}_snyk.sarif",
             "Bearer": f"{name}_bearer.sarif", "Aikido": f"{name}_aikido.sarif",
             **{v[0]: f"{name}_{v[1]}" for v in EXTRA.values()}}
    out = []
    for t in TOOLS:
        p = dest / names[t]
        if t == "Aikido" and not p.is_file() and p.with_suffix(".sarif").is_file():
            p = p.with_suffix(".sarif")  # an exported SARIF the user saved here
        item = {"tool": t, "file": p.name, "exists": p.is_file()}
        if p.is_file():
            item["size"] = p.stat().st_size
            item["time"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(p.stat().st_mtime))
            try:
                item["count"] = len(PARSERS[t](p, base))
            except Exception:
                item["count"] = None
        out.append(item)
    return out


def build_report(prj, dest, name, files, base, job, opts=None):
    opts = opts or {}
    ctx = max(0, min(int(opts.get("context", 5) or 0), 30))
    tol = max(0, min(int(opts.get("tol", LINE_TOL) or 0), 50))
    allf, counts = [], {}
    for t in TOOLS:
        p = dest / files[t] if t in files else None
        if t == "Aikido" and p is not None and not p.exists() and p.with_suffix(".sarif").exists():
            p = p.with_suffix(".sarif")
        if p is not None and p.exists():
            try:
                items = PARSERS[t](p, base)
                allf += items
                counts[t] = len(items)
            except Exception as e:
                job.log(f"Could not read {p.name}: {e}", "err")
    if not counts:
        raise Skip("No scanner reports found to compare.")
    want = opts.get("tools")
    on = [t for t in counts if not want or t in want] or list(counts)
    common, unique = compare([f for f in allf if f["tool"] in on], tol)
    with open(dest / f"{name}_comparison.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Category", "File", "Line", "Severity", "Found by", "Rules", "Message"])
        for c in common:
            w.writerow(["COMMON", c[0]["file"], c[0]["line"], min((x["sev"] for x in c), key=SEV_RANK.get),
                        "+".join(sorted({x["tool"] for x in c})), " | ".join(f"{x['tool']}:{x['rule']}" for x in c), c[0]["msg"]])
        for x in unique:
            w.writerow(["UNIQUE", x["file"], x["line"], x["sev"], x["tool"], x["rule"], x["msg"]])
    snips, rows, kb, miss = {}, [], {}, 0
    for f in allf:
        k = infer_cwe(f)
        if k:
            v = FIX_KB[k]
            kb[str(k)] = [v[0], v[1], v[2], v[3], v[4], v[5]]
        r = {"tool": f["tool"], "rule": f["rule"], "file": f["file"], "fk": f["fkey"], "line": f["line"], "sev": f["sev"], "msg": f["msg"],
             "cwe": sorted(f["cwe"]), "link": f["link"], "fix": f["fix"], "k": k}
        key = f"{f['fkey']}|{f['line']}"
        if key not in snips:
            snips[key] = snippet(base, f["file"], f["line"], ctx) if ctx >= 0 and f["line"] else None
        if snips[key]:
            r["sn"] = key
        else:
            miss += 1
        rows.append(r)
    data = {"meta": {"name": safe(prj["name"]), "input": src_label(prj), "time": time.strftime("%Y-%m-%d %H:%M"), "ver": VERSION, "ctx": ctx, "tol": tol},
            "tools": [{"name": t, "n": counts[t], "on": t in on} for t in TOOLS if t in counts],
            "f": rows, "sn": {k: v for k, v in snips.items() if v}, "kb": kb}
    blob = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    page = REPORT_HTML.replace("__TITLE__", E(prj["name"])).replace("__DATA__", blob)
    (dest / f"{name}_combined_report.html").write_text(page, "utf-8")
    job.log(f"Report: {len(common)} common, {len(unique)} unique findings from {', '.join(on)} -> {name}_combined_report.html")
    if miss:
        job.log(f"{miss} finding(s) have no code snippet (source file not found under the scan folder).", "warn")



REPORT_HTML = r'''<!doctype html><html lang=en data-theme=light><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>__TITLE__ - ScanHub report</title>
<style>
:root{--bg:#f5f7fb;--card:#fff;--tx:#1b2330;--mu:#667085;--bd:#e3e8ef;--ac:#4f46e5;--code:#0f172a;--codetx:#e2e8f0;--hit:#7f1d1d55}
html[data-theme=dark]{--bg:#0b1020;--card:#131a2e;--tx:#e6ebf5;--mu:#93a0b8;--bd:#243049;--ac:#818cf8;--code:#070b17;--codetx:#dbe4f3;--hit:#ef444455}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--tx)}
header{padding:10px 28px;position:sticky;top:0;z-index:20;background:var(--bg);border-bottom:1px solid var(--bd);display:flex;align-items:center;gap:14px;flex-wrap:wrap}header .bar{margin:0;margin-left:auto}h1{margin:0;font-size:20px}.fbar{position:sticky;top:var(--hh,56px);z-index:15;background:var(--bg);padding:8px 0;margin:8px 0;border-bottom:1px solid var(--bd)}small,.mu{color:var(--mu)}main{padding:0 28px 60px;max-width:1500px;margin:auto}
.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:10px 0}
button,select,input{font:inherit;color:inherit}button{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:6px 12px;cursor:pointer}
button:hover{border-color:var(--ac)}button.p{background:var(--ac);color:#fff;border-color:var(--ac)}button.on{background:var(--ac);color:#fff;border-color:var(--ac)}
input[type=search],input[type=number],select{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:6px 10px}input[type=search]{min-width:260px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:14px;margin:14px 0}
.box{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:14px 16px}.box h3{margin:0 0 10px;font-size:13px;color:var(--mu);text-transform:uppercase;letter-spacing:.05em}
.cards{display:flex;gap:12px;flex-wrap:wrap}.kpi{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:10px 18px;min-width:120px}.kpi b{display:block;font-size:26px}
.kpi.ok{border-color:#16a34a}.kpi.wn{border-color:#d97706}
.br{display:flex;align-items:center;gap:8px;margin:5px 0;font-size:13px}.br i{display:block;height:10px;border-radius:5px;min-width:2px}.br span:first-child{width:92px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tc label{display:inline-flex;gap:6px;align-items:center;background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:5px 10px;cursor:pointer}
.tc label.off{opacity:.55}.tc input{accent-color:var(--ac)}
.sb{padding:1px 9px;border-radius:99px;color:#fff;font-size:12px;font-weight:600;white-space:nowrap}
.Critical{background:#7c3aed}.High{background:#dc2626}.Medium{background:#d97706}.Low{background:#2563eb}.Info{background:#64748b}
.tg{display:inline-block;padding:0 8px;border-radius:6px;background:var(--bg);border:1px solid var(--bd);font-size:12px;margin-right:4px}
.row{background:var(--card);border:1px solid var(--bd);border-radius:10px;margin:6px 0;overflow:hidden}.row.open{border-color:var(--ac)}
.hd{display:flex;gap:10px;align-items:center;padding:9px 12px;cursor:pointer;flex-wrap:wrap}.hd:hover{background:var(--bg)}
.chev{transition:transform .15s;color:var(--mu)}.row.open .chev{transform:rotate(90deg)}
.fl{font:13px ui-monospace,Menlo,monospace;font-weight:600}.ms{color:var(--mu);flex:1 1 0;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.hd{flex-wrap:nowrap}.hd>*:not(.ms){flex:none}.hd .fl{min-width:0;overflow:hidden;text-overflow:ellipsis;flex:0 1 auto}.row.open .hd{flex-wrap:wrap}.row.open .ms{flex-basis:100%}.row.open .ms{white-space:normal;overflow:visible;overflow-wrap:anywhere}
.bd{display:none;padding:4px 14px 14px;border-top:1px solid var(--bd)}.row.open .bd{display:block}
pre.code{background:var(--code);color:var(--codetx);border-radius:8px;padding:8px 0;overflow:auto;font:12.5px/1.55 ui-monospace,Menlo,monospace;margin:8px 0}
.ln{display:flex}.ln.hit{background:var(--hit)}.ln span:first-child{width:52px;flex:none;text-align:right;padding-right:12px;color:#64748b;user-select:none}.ln span:last-child{white-space:pre;padding-right:12px}
table.it{width:100%;border-collapse:collapse;margin:6px 0}.it td,.it th{text-align:left;padding:5px 8px;border-bottom:1px solid var(--bd);vertical-align:top}.it th{color:var(--mu);font-weight:500}
a{color:var(--ac)}.act{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px}
.modal{position:fixed;inset:0;background:#0009;display:none;align-items:center;justify-content:center;padding:20px;z-index:1000}.modal.show{display:flex}
.dlg{background:var(--card);border-radius:14px;max-width:760px;width:100%;max-height:90vh;overflow:auto;padding:20px 24px;border:1px solid var(--bd)}
.dlg h2{margin:0 0 4px}.dlg h4{margin:16px 0 4px}.dlg ol{margin:4px 0 4px 20px;padding:0}.dlg pre{white-space:pre-wrap;margin:4px 0}
.good{border-left:3px solid #16a34a;padding-left:6px}.badc{border-left:3px solid #dc2626;padding-left:6px}
.st{border-radius:6px;border:1px solid var(--bd);padding:3px 6px;background:var(--card)}
@media(max-width:720px){header{padding:14px 12px 4px}main{padding:0 12px 40px}.grid{grid-template-columns:1fr}.kpi{min-width:44%;flex:1}.hd{flex-wrap:wrap}.ms{flex:1 1 100%}.hd .fl{flex:1 1 auto}input[type=search]{min-width:0;width:100%}.dlg{padding:14px}.ln span:first-child{width:38px}}
.fixp{border-top:1px dashed var(--bd);margin-top:8px;padding-top:2px;font-size:13px}.fixp h4{margin:6px 0 2px}.vl{margin-top:8px}
@media print{header button,.bar,.act,.modal,.fbar{display:none!important}header{position:static}.bd{display:block!important}.row{break-inside:avoid;page-break-inside:avoid}.ms{white-space:normal;overflow:visible}body{background:#fff}}
</style></head><body>
<header><h1>__TITLE__ - scan report</h1><small id=meta></small>
<div class=bar><button id=th>Dark / light</button><button onclick=print()>Print / PDF</button><button id=csv>Download CSV</button><button id=tri>Download triage</button><button id=sar>Download SARIF</button><button id=jsn>Download JSON</button><button id=msk class=on>Secrets: masked</button></div></header>
<main>
<div class=cards id=kpis></div>
<div class=grid><div class=box><h3>Severity</h3><div id=c_sev></div></div><div class=box><h3>Findings per tool</h3><div id=c_tool></div></div>
<div class=box><h3>Most affected files</h3><div id=c_file></div></div><div class=box><h3>Tool overlap (shared findings)</h3><div id=c_ov></div></div><div class=box><h3>Top weaknesses (CWE)</h3><div id=c_cwe></div></div></div>
<div class=box><h3>Compare these tools (tick / untick, results update)</h3><div class="bar tc" id=tools></div>
<div class=bar><span class=mu>Same finding when in the same file and within</span><input id=tol type=number min=0 max=50 style="width:70px"><span class=mu>lines (and matching CWE when both tools give one)</span></div></div>
<div class="bar fbar"><input id=q type=search placeholder="Search file, rule, message ...  ( / )">
<span id=cats></span><span id=sevs></span>
<select id=stf><option value="">Any status</option><option>Open</option><option>Confirmed</option><option>False positive</option><option>Fixed</option><option>Accepted risk</option></select>
<select id=sort><option value=sev>Sort: severity</option><option value=file>Sort: file</option><option value=tools>Sort: most tools</option></select>
<button id=grp>Group by file</button><button id=exp>Expand all</button><button id=col>Collapse all</button><span class=mu id=cnt></span></div>
<div id=list></div>
</main>
<div class=modal id=md><div class=dlg id=mdc></div></div>
<script type="application/json" id=data>__DATA__</script>
<script>
function sh(){document.documentElement.style.setProperty('--hh',document.querySelector('header').offsetHeight+'px')}addEventListener('resize',sh);addEventListener('load',sh);sh();
const D=JSON.parse(document.getElementById('data').textContent),$=s=>document.querySelector(s),SEV=['Critical','High','Medium','Low','Info'],RK={Critical:0,High:1,Medium:2,Low:3,Info:4};
const SC={Critical:'#7c3aed',High:'#dc2626',Medium:'#d97706',Low:'#2563eb',Info:'#64748b'},TC={Semgrep:'#0ea5e9',CodeQL:'#16a34a',SonarQube:'#f59e0b',Snyk:'#a855f7',Bearer:'#ec4899',Aikido:'#14b8a6'};
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const TK='sh-tri-'+D.meta.name;let TRI={};try{TRI=JSON.parse(localStorage.getItem(TK)||'{}')}catch(e){}
const S={tools:new Set(D.tools.filter(t=>t.on).map(t=>t.name)),tol:D.meta.tol,cat:'all',sev:new Set(SEV),q:'',st:'',sort:'sev',grp:false,lim:1e9,open:new Set()};
let CL=[];S.mask=true;
function cluster(){const by={};D.f.forEach(f=>{if(S.tools.has(f.tool))(by[f.fk]=by[f.fk]||[]).push(f)});CL=[];
 Object.values(by).forEach(it=>{it.sort((a,b)=>a.line-b.line);const cs=[];
  it.forEach(f=>{let hit=null;for(const c of cs){const r=c[0];if(Math.abs(r.line-f.line)<=S.tol&&(!r.cwe.length||!f.cwe.length||r.cwe.some(x=>f.cwe.includes(x)))){hit=c;break}}hit?hit.push(f):cs.push([f])});
  cs.forEach(c=>{const tl=[...new Set(c.map(x=>x.tool))];const sev=c.map(x=>x.sev).sort((a,b)=>RK[a]-RK[b])[0];
   const k=c.find(x=>x.k);CL.push({items:c,file:c[0].file,line:c[0].line,tools:tl,sev:sev,common:tl.length>1,kb:k?k.k:0,key:c[0].fk+'|'+c[0].line+'|'+c[0].rule})})});
 CL.forEach((c,i)=>c.id=i)}
const stOf=c=>TRI[c.key]||'Open';
function vis(){const q=S.q.toLowerCase();let r=CL.filter(c=>S.sev.has(c.sev)&&(S.cat==='all'||(S.cat==='common'?c.common:S.cat==='unique'?!c.common:c.tools.length>=+S.cat))&&(!S.st||stOf(c)===S.st)&&(!q||(c.file+' '+c.items.map(x=>x.rule+' '+x.msg).join(' ')).toLowerCase().includes(q)));
 r.sort((a,b)=>S.sort==='file'?a.file.localeCompare(b.file)||a.line-b.line:S.sort==='tools'?b.tools.length-a.tools.length||RK[a.sev]-RK[b.sev]:RK[a.sev]-RK[b.sev]||b.tools.length-a.tools.length||a.file.localeCompare(b.file));return r}
function bars(el,rows,col){const m=Math.max(1,...rows.map(r=>r[1]));$(el).innerHTML=rows.length?rows.map(r=>`<div class=br><span title="${esc(r[0])}">${esc(r[0])}</span><i style="width:${Math.max(2,r[1]/m*60)}%;background:${col(r[0])}"></i><b>${r[1]}</b></div>`).join(''):'<span class=mu>none</span>'}
function stats(){const com=CL.filter(c=>c.common).length;$('#kpis').innerHTML=`<div class=kpi><b>${CL.length}</b>Issues</div><div class=kpi title="Critical 10, High 5, Medium 2, Low 1"><b>${CL.reduce((a,c)=>a+({Critical:10,High:5,Medium:2,Low:1}[c.sev]||0),0)}</b>Risk score</div><div class="kpi ok"><b>${com}</b>Common (2+ tools)</div><div class="kpi wn"><b>${CL.length-com}</b>Unique (1 tool)</div>`+
 D.tools.map(t=>`<div class=kpi style="opacity:${S.tools.has(t.name)?1:.4}"><b>${t.n}</b>${t.name}</div>`).join('');
 bars('#c_sev',SEV.map(s=>[s,CL.filter(c=>c.sev===s).length]),k=>SC[k]);
 bars('#c_tool',[...S.tools].map(t=>[t,CL.filter(c=>c.tools.includes(t)).length]),k=>TC[k]||'#64748b');
 const fc={};CL.forEach(c=>fc[c.file]=(fc[c.file]||0)+1);bars('#c_file',Object.entries(fc).sort((a,b)=>b[1]-a[1]).slice(0,8).map(([f,n])=>[f.split('/').slice(-2).join('/'),n]),()=>'#4f46e5');
 const cw={};CL.forEach(c=>[...new Set(c.items.flatMap(x=>x.cwe))].forEach(n=>cw[n]=(cw[n]||0)+1));bars('#c_cwe',Object.entries(cw).sort((a,b)=>b[1]-a[1]).slice(0,8).map(([n,k])=>['CWE-'+n,k]),()=>'#d97706');
 const ts=[...S.tools],ov=[];for(let i=0;i<ts.length;i++)for(let j=i+1;j<ts.length;j++)ov.push([ts[i]+' + '+ts[j],CL.filter(c=>c.tools.includes(ts[i])&&c.tools.includes(ts[j])).length]);bars('#c_ov',ov,()=>'#16a34a')}
const MK=[/((?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|auth(?:orization)?|bearer|private[_-]?key|access[_-]?key)["']?\s*[:=]\s*["']?)([^\s"',;)]{4,})/gi,/\bAKIA[0-9A-Z]{16}\b/g,/\b[A-Za-z0-9+\/_-]{40,}={0,2}/g];
function mask(t){if(!S.mask)return t;t=t.replace(MK[0],(m,a)=>a+'********');return t.replace(MK[1],'AKIA****************').replace(MK[2],'****************')}
function snip(c){let it=c.items.find(x=>x.sn);if(!it)return '<div class=mu>Source file not found in the scanned files, so no snippet.</div>';
 const sn=D.sn[it.sn],hits=new Set(c.items.map(x=>x.line));return `<div class=mu>${esc(it.file)} - lines ${sn.s}-${sn.s+sn.l.length-1}</div><pre class=code>`+sn.l.map((t,i)=>{const n=sn.s+i;return `<div class="ln${hits.has(n)?' hit':''}"><span>${n}</span><span>${esc(mask(t))||' '}</span></div>`}).join('')+'</pre>'}
function vline(c){const it=c.items.find(x=>x.sn);if(!it)return '';const sn=D.sn[it.sn],i=c.line-sn.s;return i>=0&&i<sn.l.length?mask(sn.l[i].trim()):''}
function fixText(c){const k=D.kb[c.kb];let t=[];if(k){t.push(k[0]+': '+k[1]);k[2].forEach((x,i)=>t.push((i+1)+'. '+x));if(k[4])t.push('Prefer: '+k[4])}else t.push('See the tool message and review the code around the line.');
 c.items.filter(x=>x.fix).forEach(x=>t.push('Tool suggestion ('+x.tool+'): '+x.fix));return t}
function fixInline(c){return '<div class=fixp><h4>How to fix</h4>'+fixText(c).map(x=>'<div>'+esc(x)+'</div>').join('')+'</div>'}
function body(c){const v=vline(c);return `<div class=vl><b>Line ${c.line}${c.items.some(x=>x.cwe.length)?' &middot; CWE-'+[...new Set(c.items.flatMap(x=>x.cwe))].join(', CWE-'):''}</b>${v?'<pre class=code style="padding:6px 12px;margin:4px 0">'+esc(v)+'</pre>':''}</div>`+snip(c)+`<table class=it><tr><th>Tool</th><th>Severity</th><th>Rule</th><th>Line</th><th>Message</th></tr>`+c.items.map(x=>`<tr><td>${esc(x.tool)}</td><td><span class="sb ${x.sev}">${x.sev}</span></td><td>${x.link?`<a href="${esc(x.link)}" target=_blank rel=noopener>${esc(x.rule)}</a>`:esc(x.rule)}</td><td>${x.line}</td><td>${esc(x.msg)}</td></tr>`).join('')+'</table>'+
 `<div class=act><button class=p onclick="fix(${c.id})">How to fix</button><button onclick="cp(${c.id})">Copy details</button><label>Status <select class=st onchange="setSt(${c.id},this.value)">`+['Open','Confirmed','False positive','Fixed','Accepted risk'].map(s=>`<option${stOf(c)===s?' selected':''}>${s}</option>`).join('')+'</select></label></div>'+fixInline(c)}
function row(c){const o=S.open.has(c.id);return `<div class="row${o?' open':''}" id=r${c.id}><div class=hd onclick="tg(${c.id})"><span class=chev>&#9656;</span><span class="sb ${c.sev}">${c.sev}</span><span class=fl>${esc(c.file.split('/').slice(-2).join('/'))}:${c.line}</span>${c.tools.map(t=>`<span class=tg style="border-color:${TC[t]||'#888'}">${t}</span>`).join('')}${c.common?`<span class=tg>${c.tools.length}/${S.tools.size}</span>`:''}${stOf(c)!=='Open'?`<span class=tg>${esc(stOf(c))}</span>`:''}<span class=ms>${esc(c.items[0].msg)}</span></div><div class=bd>${o?body(c):''}</div></div>`}
let V=[];function render(){V=vis();$('#cnt').textContent=V.length+' shown';let h='',last=null;V.slice(0,S.lim).forEach(c=>{if(S.grp&&c.file!==last){h+=`<h4 class=fl style="margin:14px 0 2px">${esc(c.file)}</h4>`;last=c.file}h+=row(c)});$('#list').innerHTML=h||'<div class="box mu">Nothing matches.</div>'}
function refresh(){cluster();stats();render()}
function tg(id){const e=$('#r'+id),c=CL[id];if(S.open.has(id)){S.open.delete(id);e.classList.remove('open')}else{S.open.add(id);e.classList.add('open');e.querySelector('.bd').innerHTML=body(c)}}
function setSt(id,v){TRI[CL[id].key]=v;localStorage.setItem(TK,JSON.stringify(TRI))}
function kbHtml(c){const k=D.kb[c.kb];let h=`<h2>How to fix</h2><div><span class="sb ${c.sev}">${c.sev}</span> <b>${esc(c.file)}:${c.line}</b></div>`;
 if(k){h+=`<h4>${esc(k[0])}</h4><p>${esc(k[1])}</p><h4>What to do</h4><ol>${k[2].map(s=>`<li>${esc(s)}</li>`).join('')}</ol>`;
  if(k[3])h+=`<h4>Avoid</h4><pre class="code badc">${esc(k[3])}</pre>`;if(k[4])h+=`<h4>Prefer</h4><pre class="code good">${esc(k[4])}</pre>`;
  h+=`<h4>References</h4><div>${c.items.flatMap(x=>x.cwe).filter((v,i,a)=>a.indexOf(v)===i).map(n=>`<a target=_blank rel=noopener href="https://cwe.mitre.org/data/definitions/${n}.html">CWE-${n}</a>`).join(' &middot; ')}${k[5]?' &middot; OWASP Top 10: '+esc(k[5]):''}</div>`}
 else h+=`<p>No built-in advice for this rule. Read the tool's own description below and the code around the line.</p>`;
 const tf=c.items.filter(x=>x.fix);if(tf.length)h+='<h4>Suggested by the tool</h4>'+tf.map(x=>`<div class=mu>${esc(x.tool)}</div><pre class=code>${esc(x.fix)}</pre>`).join('');
 const ln=c.items.filter(x=>x.link);if(ln.length)h+='<h4>Rule pages</h4>'+ln.map(x=>`<div><a target=_blank rel=noopener href="${esc(x.link)}">${esc(x.tool)}: ${esc(x.rule)}</a></div>`).join('');
 return h+'<div class=act><button onclick="$(\'#md\').classList.remove(\'show\')" class=p>Close</button></div>'}
function fix(id){$('#mdc').innerHTML=kbHtml(CL[id]);$('#md').classList.add('show');$('#mdc').scrollTop=0}
function cp(id){const c=CL[id];navigator.clipboard.writeText(`${c.sev} ${c.file}:${c.line}\n`+c.items.map(x=>`[${x.tool}] ${x.rule}: ${x.msg}`).join('\n'))}
$('#md').onclick=e=>{if(e.target.id==='md')e.target.classList.remove('show')};
function dl(n,t,m){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([t],{type:m}));a.download=n;a.click()}
const q2=s=>'"'+String(s).replace(/"/g,'""')+'"';
$('#csv').onclick=()=>dl(D.meta.name+'_view.csv','\ufeff'+['Category,File,Line,Severity,Found by,Status,CWE,Rules,Message,Vulnerable code,How to fix'].concat(V.map(c=>[c.common?'COMMON':'UNIQUE',c.file,c.line,c.sev,c.tools.join('+'),stOf(c),[...new Set(c.items.flatMap(x=>x.cwe))].map(n=>'CWE-'+n).join(' '),c.items.map(x=>x.tool+':'+x.rule).join(' | '),c.items.map(x=>x.tool+': '+x.msg).join(' || '),vline(c),fixText(c).join(' ')].map(q2).join(','))).join('\r\n'),'text/csv;charset=utf-8');
let _pl=0;addEventListener('beforeprint',()=>{_pl=S.lim;S.lim=1e9;V=vis();let h='';V.forEach(c=>h+=row(c).replace('class="row','class="row open').replace('<div class=bd></div>','<div class=bd>'+body(c)+'</div>'));$('#list').innerHTML=h});
addEventListener('afterprint',()=>{S.lim=_pl;render()});
$('#sar').onclick=()=>{const rs=[];V.forEach(c=>c.items.forEach(x=>rs.push({ruleId:x.tool+':'+x.rule,level:({Critical:'error',High:'error',Medium:'warning',Low:'note',Info:'note'})[x.sev]||'warning',message:{text:x.msg},locations:[{physicalLocation:{artifactLocation:{uri:x.file},region:{startLine:x.line}}}],properties:{severity:x.sev,tool:x.tool,cwe:x.cwe,common:c.common,status:stOf(c)}})));
 dl(D.meta.name+'_combined.sarif',JSON.stringify({version:'2.1.0',$schema:'https://json.schemastore.org/sarif-2.1.0.json',runs:[{tool:{driver:{name:'ScanHub',version:D.meta.ver}},results:rs}]},null,1),'application/json')};
$('#jsn').onclick=()=>dl(D.meta.name+'_combined.json',JSON.stringify({meta:D.meta,findings:V.map(c=>({file:c.file,line:c.line,severity:c.sev,common:c.common,tools:c.tools,status:stOf(c),vulnerable_code:vline(c),how_to_fix:fixText(c),items:c.items.map(x=>({tool:x.tool,rule:x.rule,line:x.line,message:x.msg,cwe:x.cwe}))}))},null,1),'application/json');
$('#msk').onclick=e=>{S.mask=!S.mask;e.target.textContent=S.mask?'Secrets: masked':'Secrets: shown';e.target.classList.toggle('on',S.mask);render()};
let ACT=-1;function actv(d){const r=[...document.querySelectorAll('#list .row')];if(!r.length)return;ACT=Math.max(0,Math.min(r.length-1,ACT+d));r.forEach(x=>x.style.outline='');r[ACT].style.outline='2px solid var(--ac)';r[ACT].scrollIntoView({block:'center'})}
addEventListener('keydown',e=>{if(/INPUT|TEXTAREA|SELECT/.test((document.activeElement||{}).tagName||'')||e.metaKey||e.ctrlKey)return;const r=[...document.querySelectorAll('#list .row')];
 if(e.key==='j')actv(1);else if(e.key==='k')actv(-1);else if((e.key==='Enter'||e.key==='o')&&r[ACT])tg(+r[ACT].id.slice(1));else if(e.key==='f'&&r[ACT])fix(+r[ACT].id.slice(1))});
$('#tri').onclick=()=>dl(D.meta.name+'_triage.json',JSON.stringify(TRI,null,1),'application/json');
$('#th').onclick=()=>{const h=document.documentElement,t=h.dataset.theme==='dark'?'light':'dark';h.dataset.theme=t;localStorage.setItem('sh-rtheme',t)};
if(localStorage.getItem('sh-rtheme'))document.documentElement.dataset.theme=localStorage.getItem('sh-rtheme');else if(matchMedia('(prefers-color-scheme:dark)').matches)document.documentElement.dataset.theme='dark';
$('#meta').textContent=`Input: ${D.meta.input} - generated ${D.meta.time} by ScanHub ${D.meta.ver} - snippets show ${D.meta.ctx} lines above and below`;
$('#tools').innerHTML=D.tools.map(t=>`<label class="${t.on?'':'off'}"><input type=checkbox data-t="${t.name}" ${t.on?'checked':''}>${t.name} <span class=mu>(${t.n})</span></label>`).join('');
$('#tools').onchange=e=>{const t=e.target.dataset.t;e.target.checked?S.tools.add(t):S.tools.delete(t);e.target.parentNode.classList.toggle('off',!e.target.checked);refresh()};
$('#tol').value=S.tol;$('#tol').onchange=e=>{S.tol=Math.max(0,+e.target.value||0);refresh()};
function chips(){$('#cats').innerHTML=[['all','All'],['common','Common'],['unique','Unique']].concat(S.tools.size>2?[['3','3+ tools']]:[]).map(([k,l])=>`<button class="${S.cat===k?'on':''}" data-c="${k}">${l}</button>`).join(' ');
 $('#sevs').innerHTML=SEV.map(s=>`<button class="${S.sev.has(s)?'on':''}" data-s="${s}">${s}</button>`).join(' ')}
$('#cats').onclick=e=>{if(e.target.dataset.c){S.cat=e.target.dataset.c;chips();render()}};
$('#sevs').onclick=e=>{const s=e.target.dataset.s;if(s){S.sev.has(s)?S.sev.delete(s):S.sev.add(s);chips();render()}};
$('#q').oninput=e=>{S.q=e.target.value;render()};$('#stf').onchange=e=>{S.st=e.target.value;render()};$('#sort').onchange=e=>{S.sort=e.target.value;render()};
$('#grp').onclick=e=>{S.grp=!S.grp;e.target.classList.toggle('on',S.grp);render()};
$('#exp').onclick=()=>{V.slice(0,S.lim).forEach(c=>S.open.add(c.id));render()};$('#col').onclick=()=>{S.open.clear();render()};

document.addEventListener('keydown',e=>{if(e.key==='/'&&document.activeElement.tagName!=='INPUT'){e.preventDefault();$('#q').focus()}if(e.key==='Escape')$('#md').classList.remove('show')});
chips();refresh();
</script></body></html>
'''


# ───────────────────────── clean up ─────────────────────────
def _size(p):
    p = Path(p)
    try:
        if p.is_file() or p.is_symlink():
            return p.lstat().st_size
        return sum(f.lstat().st_size for f in p.rglob("*") if f.is_file() and not f.is_symlink())
    except OSError:
        return 0


def _protected(path, prj):
    """True when a source file/folder of the project is this path or lives inside it (never delete the user's sources)."""
    try:
        rp = Path(path).resolve()
        return any(rp == Path(x).resolve() or rp in Path(x).resolve().parents for x in get_sources(prj))
    except OSError:
        return True


def clean_project(prj):
    """Delete the scan work files (extracted copy, CodeQL database, caches, temp files). Reports, results and logs stay.
    The extracted copy is rebuilt from the source whenever the report is regenerated. Returns the bytes freed."""
    dest, name, freed = Path(prj["dest"]), safe(prj["name"]), 0
    work = dest / f"{name}_work"
    if work.exists() and not _protected(work, prj):
        freed += _size(work)
        shutil.rmtree(work, ignore_errors=True)
    if dest.is_dir():
        for f in dest.iterdir():
            if f.name.startswith(name + "_") and f.suffix in (".tmp", ".partial", ".part") and not _protected(f, prj):
                freed += _size(f)
                f.unlink(missing_ok=True)
    return freed


def delete_project_files(prj):
    """Delete everything ScanHub made for the project (work files, results, reports, logs) but never the source files."""
    dest, name, n, freed = Path(prj["dest"]), safe(prj["name"]), 0, 0
    if dest.is_dir():
        for f in list(dest.iterdir()):
            if not f.name.startswith(name + "_") or f.name == f"{name}_input" or _protected(f, prj):
                continue
            freed += _size(f)
            shutil.rmtree(f, ignore_errors=True) if f.is_dir() and not f.is_symlink() else f.unlink(missing_ok=True)
            n += 1
        try:
            dest.rmdir()  # only succeeds when nothing else (e.g. the uploaded sources) is left
        except OSError:
            pass
    return n, freed


def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


# ───────────────────────── pipeline ─────────────────────────
def pipeline(pid, sel, report_only, opts=None):
    prj, job = PROJECTS[pid], get_job(pid)
    dest = Path(prj["dest"])
    name = safe(prj["name"])
    work = dest / f"{name}_work"
    files = {"Semgrep": f"{name}_semgrep.json", "CodeQL": f"{name}_codeql.sarif", "SonarQube": f"{name}_sonarqube.json",
             "Snyk": f"{name}_snyk.sarif", "Bearer": f"{name}_bearer.sarif", "Aikido": f"{name}_aikido.sarif",
             **{v[0]: f"{name}_{v[1]}" for v in EXTRA.values()}}
    try:
        dest.mkdir(parents=True, exist_ok=True)
        work.mkdir(exist_ok=True)
        job.logfile = open(dest / f"{name}_scan.log", "a", encoding="utf-8")
        job.cancel = False
        job.running = True
        _SRC_CACHE.clear()
        # regenerating needs the source for the code snippets: reuse the extracted copy, else rebuild it
        rebuild = bool(report_only and get_sources(prj) and not (ctx_dir := work / "src").is_dir() and not (len(get_sources(prj)) == 1 and Path(get_sources(prj)[0]).is_dir()))
        wanted = ["report"] if report_only and not rebuild else (["prepare", "report"] if report_only else ["prepare"] + [s for s in ("semgrep", "codeql", "sonarqube", "snyk", "bearer", *EXTRA) if s in sel] + ["report"])
        job.steps = {s: "pending" for s in wanted}
        job.log(f"===== Scan started: {prj['name']} ({src_label(prj)}) - ScanHub {VERSION} =====")
        console_hint()
        if get_sources(prj):
            job.log("Detected: " + detect_profile(get_sources(prj))["label"])
        ctx = {"scan": work / "src"}
        if report_only and get_sources(prj):
            one = Path(get_sources(prj)[0])
            if len(get_sources(prj)) == 1 and one.is_dir():
                ctx["scan"] = one  # a folder is scanned in place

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

        if report_only and rebuild:
            job.log("Source copy for snippets is missing, extracting it again ...")
            c = attempt("prepare", lambda: prepare(job, prj, work))
            if c:
                ctx = c
        if not report_only:
            c = attempt("prepare", lambda: prepare(job, prj, work))
            if not c:
                job.log("Preparation failed, stopping.", "err")
                return
            ctx = c
            def pre(kind, fn):  # install the tool first if it is missing
                def go():
                    ensure_tool(job, kind)
                    return fn()
                return go
            if "semgrep" in sel:
                attempt("semgrep", pre("semgrep", lambda: do_semgrep(job, prj, ctx, dest / files["Semgrep"], work)))
            if "codeql" in sel:
                attempt("codeql", pre("codeql", lambda: do_codeql(job, prj, ctx, dest / files["CodeQL"], work)))
            if "sonarqube" in sel:
                attempt("sonarqube", pre("sonar", lambda: do_sonar(job, prj, ctx, dest / files["SonarQube"], work)))
            if "snyk" in sel:
                attempt("snyk", pre("snyk", lambda: do_snyk(job, prj, ctx, dest / files["Snyk"], work)))
            if "bearer" in sel:
                attempt("bearer", pre("bearer", lambda: do_bearer(job, prj, ctx, dest / files["Bearer"], work)))
            for k, v in EXTRA.items():
                if k in sel:
                    attempt(k, lambda k=k, v=v: do_extra(job, prj, ctx, k, dest / files[v[0]], work))
        attempt("report", lambda: build_report(prj, dest, name, files, ctx["scan"], job, opts))
        job.log("===== Finished =====" if not job.cancel else "===== Cancelled =====")
        if CFG.get("auto_clean", "1") != "0":
            try:
                job.logfile and job.logfile.flush()
                job.log(f"Cleaned up the scan work files, freed {human(clean_project(prj))} (reports and results are kept).")
            except Exception as e:
                job.log(f"Clean-up skipped: {e}", "warn")
        console_hint()
    except Exception as e:
        job.log(f"Unexpected error: {e}", "err")
    finally:
        job.running = False
        job.cur = ""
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


# ───────────────────────── tool installs: portable downloads into Tools/<tool>, or Docker images ─────────────────────────
# Direct install puts every tool in its own folder next to scanhub.py (Tools/codeql, Tools/jadx, ...), on macOS, Linux and Windows.
# Docker mode pulls the official image where one exists; tools without an official image are downloaded into Tools/ the same way.
# Tools/tools.json remembers what was installed, and find_tool() reads it, so nothing has to be on PATH.
TOOLS_DIR = Path(os.environ.get("SCANHUB_TOOLS") or (HERE / "Tools"))
TOOLS_MANIFEST = TOOLS_DIR / "tools.json"
MACH = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
EXE = ".exe" if IS_WIN else ""
STEP_KIND = {"sonar-scanner": "sonar"}  # setup step id -> find_tool kind (all others are the same)
DOCKER_IMG = {  # official images; "argv" = words after the image name, "env" = variables passed in
    "semgrep": {"docker": "semgrep/semgrep", "argv": ["semgrep"]},
    "sonar": {"docker": "sonarsource/sonar-scanner-cli", "env": ["SONAR_USER_HOME=/tmp/.sonar"]},
    "snyk": {"docker": "snyk/snyk:linux", "argv": ["snyk"], "env": ["SNYK_TOKEN"]},
    "bearer": {"docker": "bearer/bearer"},
    "gosec": {"docker": "securego/gosec"},
    "brakeman": {"docker": "presidentbeef/brakeman"},
    "phpstan": {"docker": "ghcr.io/phpstan/phpstan"},
    "aikido": {"docker": "aikidosecurity/local-scanner", "env": ["AIKIDO_API_KEY"], **({"platform": "linux/amd64"} if MACH == "arm64" else {})},
}
PHP_IMG = "php:8.3-cli"


def manifest():
    m = jload(TOOLS_MANIFEST, {})
    return m if isinstance(m, dict) else {}


def set_manifest(key, val):
    with LOCK:
        m = manifest()
        if val is None:
            m.pop(key, None)
        else:
            m[key] = val
            if key not in ("java", "dotnet"):  # keep the Docker copy and the Tools/ copy apart, so each stays usable
                m[key + ("@docker" if isinstance(val, dict) and val.get("docker") else "@tools")] = val
        TOOLS_DIR.mkdir(parents=True, exist_ok=True)
        TOOLS_MANIFEST.write_text(json.dumps(m, indent=1), "utf-8")


_DOCKER_UP = {"t": 0.0, "up": False}


def docker_running():
    """True when the Docker engine answers (not just when the docker command exists). Cached 30 s: find_tool runs often."""
    if time.time() - _DOCKER_UP["t"] < 30:
        return _DOCKER_UP["up"]
    dk, up = shutil.which("docker"), False
    if dk:
        try:
            up = subprocess.run([dk, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=5).returncode == 0
        except Exception:
            up = False
    _DOCKER_UP.update(t=time.time(), up=up)
    return up


def _manifest_value(v):
    """'tool:{json}' / path for one tools.json entry, or None when it cannot run now."""
    if isinstance(v, str):
        return v if Path(v).exists() else None
    if isinstance(v, dict):
        if v.get("docker") and not docker_running():
            return None
        if v.get("argv") and not v.get("docker") and not all(Path(a).exists() or shutil.which(a) for a in v["argv"][:2]):
            return None
        return "tool:" + json.dumps(v)
    return None


def manifest_choices(kind):
    """Entries recorded for a tool, best first: the Docker image first (used only while Docker is running), then the Tools/ copy."""
    m, out = manifest(), []
    for v in (m.get(kind + "@docker"), m.get(kind + "@tools"), m.get(kind)):
        if v and v not in out:
            out.append(v)
    return sorted(out, key=lambda v: not (isinstance(v, dict) and bool(v.get("docker"))))


def from_manifest(kind):
    """Tool recorded by Setup: a path, or 'tool:{json}' for a Docker image / an interpreter + script (run_cmd expands it).
    When a tool has both a Docker image and a Tools/ copy, the one that can run now is used (Docker only when the engine is up)."""
    for v in manifest_choices(kind):
        r = _manifest_value(v)
        if r:
            return r
    return None


def tool_label(v):
    """Readable form of a find_tool() value."""
    if v and v.startswith("tool:"):
        d = json.loads(v[5:])
        return ("docker image " + d["docker"]) if d.get("docker") else " ".join(d.get("argv", []))
    return v or ""


def java_home():
    h = manifest().get("java")
    return h if isinstance(h, str) and Path(h, "bin", "java" + EXE).is_file() else None


def tools_dotnet():
    d = manifest().get("dotnet")
    return d if isinstance(d, str) and Path(d, "dotnet" + EXE).is_file() else None


def tool_env():
    """Environment for every tool run: the Java / .NET that Setup downloaded into Tools/, plus the Snyk token for its Docker image."""
    e, path = {}, os.environ.get("PATH", "")
    jh = java_home()
    if jh:
        e.update(JAVA_HOME=jh, SONAR_JAVA_PATH=str(Path(jh, "bin", "java" + EXE)))
        path = str(Path(jh, "bin")) + os.pathsep + path
    dn = tools_dotnet()
    if dn:
        e["DOTNET_ROOT"] = dn
        path = dn + os.pathsep + path
    e["PATH"] = path
    if not os.environ.get("SNYK_TOKEN"):
        try:
            tok = json.loads((Path.home() / ".config/configstore/snyk.json").read_text("utf-8")).get("api")
            if tok:
                e["SNYK_TOKEN"] = tok
        except Exception:
            pass
    return e


def docker_cmd(d, args, cwd):
    """Turn a tool call into 'docker run': every folder named in the arguments is mounted at the same path
    (on Windows C:\\x becomes /c/x), so the tool reads the sources and writes its report as if it ran here."""
    dk = shutil.which("docker") or "docker"

    def cpath(p):
        if not IS_WIN:
            return p
        p = p.replace("\\", "/")
        m = re.match(r"^([A-Za-z]):/(.*)", p)
        return f"/{m.group(1).lower()}/{m.group(2)}" if m else p

    mounts = set()

    def visit(piece):
        if not piece or not (piece.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", piece)):
            return piece
        q = Path(piece)
        while not q.exists() and q != q.parent:
            q = q.parent
        if q.is_file():
            q = q.parent
        if q != Path(q.anchor):  # never mount a whole drive
            mounts.add(str(q))
        return cpath(piece)

    def conv(t):
        pre, sep, val = t.partition("=") if (t.startswith("-") and "=" in t) else ("", "", t)
        val = ",".join(visit(x) for x in val.split(","))
        val = re.sub(r"//(localhost|127\.0\.0\.1)(?=[:/]|$)", "//host.docker.internal", val)  # the host, seen from inside the container
        return pre + sep + val

    inner = [conv(a) for a in d.get("argv", [])]
    out = [conv(str(t)) for t in args]
    if cwd:
        mounts.add(str(Path(cwd)))
    ms = sorted(mounts, key=len)
    keep = [m for i, m in enumerate(ms) if not any(m == k or m.startswith(k.rstrip("/\\") + os.sep) for k in ms[:i])]
    c = [dk, "run", "--rm", "-i", "--add-host=host.docker.internal:host-gateway"]
    if d.get("platform"):
        c += ["--platform", d["platform"]]
    if OSNAME == "linux":  # files written by the container belong to you, not root
        c += ["--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp"]
    for m in keep:
        c += ["-v", f"{m}:{cpath(m)}"]
    if cwd:
        c += ["-w", cpath(str(cwd))]
    for e in d.get("env", []):
        c += ["-e", e]
    return c + [d["docker"]] + inner + out


def expand_cmd(cmd, cwd):
    """('tool:{json}', args...) -> the real command line and extra environment."""
    c0 = str(cmd[0])
    if not c0.startswith("tool:"):
        return [str(c) for c in cmd], {}
    d = json.loads(c0[5:])
    if d.get("docker"):
        return docker_cmd(d, list(cmd[1:]), cwd), {}
    return list(d.get("argv", [])) + [str(c) for c in cmd[1:]], dict(d.get("env") or {})


# ---- download helpers ----
def http_open(url, timeout=60):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ScanHub", "Accept": "*/*"}), timeout=timeout)


def http_json(url):
    with http_open(url, 30) as r:
        return json.loads(r.read().decode())


def gh_release(repo):
    try:
        return http_json(f"https://api.github.com/repos/{repo}/releases/latest")
    except urllib.error.HTTPError as e:
        raise Fail(f"GitHub did not answer for {repo} (HTTP {e.code}{', rate limit - try again in an hour' if e.code == 403 else ''})")


def gh_asset(rel, pattern):
    a = next((a for a in rel.get("assets", []) if re.fullmatch(pattern, a["name"])), None)
    if not a:
        raise Fail(f"No download matching {pattern} in release {rel.get('tag_name')}")
    return a


def gh_checksum(rel, asset_name):
    """sha256 from the release's checksum file, if it has one."""
    for a in rel.get("assets", []):
        n = a["name"].lower()
        if n in (asset_name.lower() + ".checksum.txt", asset_name.lower() + ".sha256") or n.endswith("checksums.txt"):
            try:
                with http_open(a["browser_download_url"], 30) as r:
                    txt = r.read().decode("utf-8", "replace")
            except Exception:
                return None
            for ln in txt.splitlines():
                m = re.match(r"\s*([0-9a-fA-F]{64})\s+\*?(\S+)?", ln)
                if m and (not m.group(2) or m.group(2).endswith(asset_name)):
                    return m.group(1).lower()
    return None


def download(job, url, dest, sha256=None, label=""):
    dest.parent.mkdir(parents=True, exist_ok=True)
    job.log(f"Downloading {label or Path(urllib.parse.urlparse(url).path).name} from {urllib.parse.urlparse(url).netloc} ...")
    sha, last, got = hashlib.sha256(), -10, 0
    with http_open(url, 120) as r, open(dest, "wb") as fh:
        total = int(r.headers.get("Content-Length") or 0)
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
                job.log(f"  {last}% ({got // 1048576} of {total // 1048576} MB)")
    if sha256:
        if sha.hexdigest() != sha256.lower():
            dest.unlink(missing_ok=True)
            raise Fail("Checksum of the download does not match. Nothing was installed; try again.")
        job.log("  checksum OK")
    return dest


def unpack(job, arc, into):
    job.log(f"Unpacking {arc.name} ...")
    into.mkdir(parents=True, exist_ok=True)
    n = arc.name.lower()
    if n.endswith(".zip"):
        with zipfile.ZipFile(arc) as z:
            z.extractall(into)
            for i in z.infolist():
                mode = (i.external_attr >> 16) & 0o777
                if mode and not i.is_dir():
                    os.chmod(into / i.filename, mode)
    elif n.endswith((".tar.gz", ".tgz")):
        import tarfile
        with tarfile.open(arc) as t:
            root = into.resolve()
            for m in t.getmembers():  # refuse paths that leave the folder
                if not (root / m.name).resolve().is_relative_to(root):
                    raise Fail(f"Unsafe path in archive: {m.name}")
            try:
                t.extractall(into, filter="tar")
            except TypeError:
                t.extractall(into)
    else:
        raise Fail(f"Unknown archive type: {arc.name}")
    arc.unlink(missing_ok=True)


def staging(name):
    """Install into Tools/<name>.new and swap it in at the end, so a failed download never breaks a working tool."""
    tmp = TOOLS_DIR / f"{name}.new"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    return tmp


def swap_in(tmp, name):
    d = TOOLS_DIR / name
    shutil.rmtree(d, ignore_errors=True)
    tmp.rename(d)
    return d


def first(d, *globs):
    for g in globs:
        for p in sorted(Path(d).glob(g)):
            if p.is_file():
                if not IS_WIN:
                    os.chmod(p, p.stat().st_mode | 0o755)
                return str(p)
    raise Fail(f"The download has no {globs[0]} in {d}")


# ---- runtimes the tools need ----
def ensure_java(job, need=17):
    jm = java_major()
    if jm and jm >= need:
        return
    job.log(f"Java {need}+ is needed (found: {jm or 'none'}): downloading a JDK into {TOOLS_DIR / 'java'} ...", "warn")
    install_java(job)


def install_java(job):
    osn = {"mac": "mac", "linux": "linux", "windows": "windows"}[OSNAME]
    info = http_json(f"https://api.adoptium.net/v3/assets/latest/21/hotspot?os={osn}&architecture={'aarch64' if MACH == 'arm64' else 'x64'}&image_type=jdk")
    pkg = info[0]["binary"]["package"]
    tmp = staging("java")
    unpack(job, download(job, pkg["link"], tmp / pkg["name"], pkg.get("checksum"), "Eclipse Temurin JDK 21"), tmp)
    d = swap_in(tmp, "java")
    top = next(p for p in d.iterdir() if p.is_dir())
    home = top / "Contents" / "Home" if (top / "Contents" / "Home").is_dir() else top
    set_manifest("java", str(home))
    job.log(f"JDK ready: {home}")
    return str(home)


def ensure_dotnet(job):
    """A .NET SDK for the dotnet tools: the installed one, or SDK 8 (LTS) downloaded into Tools/dotnet with Microsoft's dotnet-install script."""
    if dotnet_exe() and dotnet_sdk():
        return dotnet_exe()
    return install_dotnet(job)


def install_dotnet(job):
    d = TOOLS_DIR / "dotnet"
    d.mkdir(parents=True, exist_ok=True)
    if IS_WIN:
        sc = download(job, "https://dot.net/v1/dotnet-install.ps1", TOOLS_DIR / "dotnet-install.ps1", label="dotnet-install.ps1 (Microsoft)")
        cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(sc), "-Channel", "8.0", "-InstallDir", str(d)]
    else:
        sc = download(job, "https://dot.net/v1/dotnet-install.sh", TOOLS_DIR / "dotnet-install.sh", label="dotnet-install.sh (Microsoft)")
        os.chmod(sc, 0o755)
        cmd = ["bash", str(sc), "--channel", "8.0", "--install-dir", str(d), "--no-path"]
    if run_cmd(job, cmd):
        raise Fail("The .NET SDK download failed (see above).")
    sc.unlink(missing_ok=True)
    set_manifest("dotnet", str(d))
    return str(d / ("dotnet" + EXE))


def venv_tool(job, name, pkg, exe):
    """Python tools get their own virtual environment in Tools/<name>, made with the Python that runs ScanHub."""
    d = TOOLS_DIR / name
    shutil.rmtree(d, ignore_errors=True)
    if run_cmd(job, [sys.executable, "-m", "venv", str(d)]):
        raise Fail("Could not create a Python virtual environment (on Debian/Ubuntu: sudo apt install python3-venv).")
    py = d / ("Scripts/python.exe" if IS_WIN else "bin/python")
    run_cmd(job, [str(py), "-m", "pip", "install", "-q", "--upgrade", "pip"])
    if run_cmd(job, [str(py), "-m", "pip", "install", pkg]):
        raise Fail(f"pip could not install {pkg}")
    return str(d / ("Scripts" if IS_WIN else "bin") / (exe + EXE))


def phar_tool(job, name, repo, asset):
    rel = gh_release(repo)
    a = gh_asset(rel, asset)
    tmp = staging(name)
    download(job, a["browser_download_url"], tmp / a["name"], gh_checksum(rel, a["name"]), f"{name} {rel['tag_name']}")
    return str(swap_in(tmp, name) / a["name"])


def gh_archive_tool(job, name, repo, pattern, bins, java=False):
    if java:
        ensure_java(job, 11)
    rel = gh_release(repo)
    a = gh_asset(rel, pattern)
    tmp = staging(name)
    unpack(job, download(job, a["browser_download_url"], tmp / a["name"], gh_checksum(rel, a["name"]), f"{name} {rel['tag_name']}"), tmp)
    return first(swap_in(tmp, name), *bins)


# ---- one installer per setup step: returns what find_tool() should use (a path, or a dict for interpreter / Docker) ----
def inst_codeql(job):
    asset = {"mac": "codeql-bundle-osx64.tar.gz", "windows": "codeql-bundle-win64.tar.gz",
             "linux": "codeql-bundle-linux-arm64.tar.gz" if MACH == "arm64" else "codeql-bundle-linux64.tar.gz"}[OSNAME]
    job.log("The CodeQL bundle is big (0.7-1.2 GB) but already contains the standard query packs for every language.")
    return gh_archive_tool(job, "codeql", "github/codeql-action", re.escape(asset), ["codeql/codeql" + EXE])


def inst_sonar_scanner(job):
    v = gh_release("SonarSource/sonar-scanner-cli")["tag_name"]
    plat = {"mac": f"macosx-{'aarch64' if MACH == 'arm64' else 'x64'}", "linux": f"linux-{'aarch64' if MACH == 'arm64' else 'x64'}", "windows": "windows-x64"}[OSNAME]
    url = f"https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-{v}-{plat}.zip"
    with http_open(url + ".sha256", 30) as r:
        want = r.read().decode().split()[0]
    tmp = staging("sonar-scanner")
    unpack(job, download(job, url, tmp / "sonar-scanner.zip", want, f"sonar-scanner {v} (with its own Java)"), tmp)
    return first(swap_in(tmp, "sonar-scanner"), "*/bin/sonar-scanner" + (".bat" if IS_WIN else ""))


def inst_snyk(job):
    f = {"mac": "snyk-macos-arm64" if MACH == "arm64" else "snyk-macos", "linux": "snyk-linux-arm64" if MACH == "arm64" else "snyk-linux",
         "windows": "snyk-win.exe"}[OSNAME]
    url = "https://static.snyk.io/cli/latest/" + f
    with http_open(url + ".sha256", 30) as r:
        want = r.read().decode().split()[0]
    tmp = staging("snyk")
    download(job, url, tmp / ("snyk" + EXE), want, "Snyk CLI")
    p = swap_in(tmp, "snyk") / ("snyk" + EXE)
    os.chmod(p, 0o755)
    job.log("Snyk needs a login once: run  " + str(p) + " auth  in a terminal (it opens your browser).", "warn")
    return str(p)


def inst_bearer(job):
    if IS_WIN:
        raise Skip("Bearer has no Windows build. Choose Docker in Setup to run it in a container.")
    return gh_archive_tool(job, "bearer", "Bearer/bearer", rf"bearer_[\d.]+_{'darwin' if OSNAME == 'mac' else 'linux'}_{'arm64' if MACH == 'arm64' else 'amd64'}\.tar\.gz", ["bearer"])


def inst_gosec(job):
    osn = {"mac": "darwin", "linux": "linux", "windows": "windows"}[OSNAME]
    return gh_archive_tool(job, "gosec", "securego/gosec", rf"gosec_[\d.]+_{osn}_{'arm64' if MACH == 'arm64' else 'amd64'}\.tar\.gz", ["gosec" + EXE])


def php_or_docker(job, name, phar):
    php = shutil.which("php")
    if php:
        return {"argv": [php, phar]}
    if shutil.which("docker"):
        job.log(f"PHP is not installed here: {name} will run with PHP from the official Docker image {PHP_IMG}.", "warn")
        run_cmd(job, [shutil.which("docker"), "pull", PHP_IMG])
        return {"docker": PHP_IMG, "argv": ["php", phar]}
    raise Fail(f"{name} is downloaded to {phar} but needs PHP 8+ to run. Install PHP (https://www.php.net/downloads), or Docker, then run Setup again.")


def inst_brakeman(job):
    gem = shutil.which("gem")
    if not gem:
        if shutil.which("docker"):
            return docker_pull(job, "brakeman")
        raise Fail("Brakeman needs Ruby (https://www.ruby-lang.org/en/downloads/) or Docker. Install one, then run Setup again.")
    d = TOOLS_DIR / "brakeman"
    shutil.rmtree(d, ignore_errors=True)
    if run_cmd(job, [gem, "install", "brakeman", "--no-document", "--install-dir", str(d), "--bindir", str(d / "bin")]):
        raise Fail("gem install brakeman failed")
    return {"argv": [first(d, "bin/brakeman.bat" if IS_WIN else "bin/brakeman")], "env": {"GEM_HOME": str(d), "GEM_PATH": str(d)}}


def inst_dotnet_tool(job, name, pkg, exe):
    dn = ensure_dotnet(job)
    d = TOOLS_DIR / name
    shutil.rmtree(d, ignore_errors=True)
    if run_cmd(job, [dn, "tool", "install", "--tool-path", str(d), pkg]):
        raise Fail(f"dotnet tool install {pkg} failed")
    return first(d, exe + EXE)


def inst_aikido(job):
    if shutil.which("docker"):
        return docker_pull(job, "aikido")
    raise Skip("Aikido does not publish a public download. Download the Local Scanner from your Aikido account "
               "(https://app.aikido.dev/settings/integrations/localscan), then set its path in Settings - or install Docker and run Setup again "
               "to use the official image aikidosecurity/local-scanner.")


def inst_mobsf(job):
    dk = shutil.which("docker")
    if not dk:
        raise Fail("MobSF runs only in Docker. Install Docker Desktop (https://www.docker.com/products/docker-desktop/) and run Setup again.")
    if run_cmd(job, [dk, "pull", "opensecurity/mobile-security-framework-mobsf:latest"]):
        raise Fail("docker pull failed")
    return None


def docker_pull(job, kind):
    dk = shutil.which("docker")
    if not dk:
        raise Fail("Docker was not found. Install and start Docker Desktop (https://www.docker.com/products/docker-desktop/), then run Setup again.")
    d = DOCKER_IMG[kind]
    if run_cmd(job, [dk, "pull"] + (["--platform", d["platform"]] if d.get("platform") else []) + [d["docker"]]):
        raise Fail(f"docker pull {d['docker']} failed (is Docker Desktop running?)")
    return dict(d)


PORTABLE = {
    "java": lambda j: install_java(j),
    "dotnet": lambda j: install_dotnet(j),
    "semgrep": lambda j: venv_tool(j, "semgrep", "semgrep", "semgrep"),
    "codeql": inst_codeql,
    "sonar-scanner": inst_sonar_scanner,
    "jadx": lambda j: gh_archive_tool(j, "jadx", "skylot/jadx", r"jadx-[\d.]+\.zip", ["bin/jadx.bat" if IS_WIN else "bin/jadx"], java=True),
    "bearer": inst_bearer,
    "snyk": inst_snyk,
    "aikido": inst_aikido,
    "bandit": lambda j: venv_tool(j, "bandit", "bandit[sarif]", "bandit"),
    "gosec": inst_gosec,
    "brakeman": inst_brakeman,
    "spotbugs": lambda j: gh_archive_tool(j, "spotbugs", "spotbugs/spotbugs", r"spotbugs-[\d.]+\.zip", ["*/bin/spotbugs.bat" if IS_WIN else "*/bin/spotbugs"], java=True),
    "psalm": lambda j: php_or_docker(j, "Psalm", phar_tool(j, "psalm", "vimeo/psalm", r"psalm\.phar")),
    "phpstan": lambda j: php_or_docker(j, "PHPStan", phar_tool(j, "phpstan", "phpstan/phpstan", r"phpstan\.phar")),
    "phpcs": lambda j: php_or_docker(j, "PHP_CodeSniffer", phar_tool(j, "phpcs", "PHPCSStandards/PHP_CodeSniffer", r"phpcs\.phar")),
    "devskim": lambda j: inst_dotnet_tool(j, "devskim", "Microsoft.CST.DevSkim.CLI", "devskim"),
    "securityscan": lambda j: inst_dotnet_tool(j, "securityscan", "security-scan", "security-scan"),
    "mobsf": inst_mobsf,
}


def install_tool(job, sid, mode=None):
    """Install one setup step's tool the way the chosen mode says, and remember where it is."""
    mode = mode or CFG.get("sonar_mode") or "direct"
    kind = STEP_KIND.get(sid, sid)
    if mode == "docker" and kind in DOCKER_IMG:
        val = docker_pull(job, kind)
    elif mode == "docker" and sid in ("psalm", "phpcs"):  # no official image: the phar runs with the official PHP image
        phar = phar_tool(job, sid, {"psalm": "vimeo/psalm", "phpcs": "PHPCSStandards/PHP_CodeSniffer"}[sid], rf"{sid}\.phar")
        val = php_or_docker(job, sid, phar) if not shutil.which("docker") else None
        if val is None:
            if run_cmd(job, [shutil.which("docker"), "pull", PHP_IMG]):
                raise Fail(f"docker pull {PHP_IMG} failed")
            val = {"docker": PHP_IMG, "argv": ["php", phar]}
    else:
        if mode == "docker":
            job.log(f"{sid} has no official Docker image, so it is downloaded into {TOOLS_DIR / sid} instead.")
        val = PORTABLE[sid](job)
    if val is not None and sid not in ("java", "dotnet"):
        set_manifest(kind, val)
    job.log(f"{sid} ready: {tool_label(val if isinstance(val, str) or val is None else 'tool:' + json.dumps(val))}")
    return val


def tool_paths():
    """Where every tool is, for the 'Tool paths' window (and to add to PATH by hand)."""
    rows = []
    names = [("java", "Java (JDK)"), ("dotnet", ".NET SDK"), ("semgrep", "Semgrep"), ("codeql", "CodeQL"), ("sonar", "sonar-scanner"),
             ("jadx", "jadx"), ("bearer", "Bearer"), ("snyk", "Snyk"), ("aikido", "Aikido"), ("bandit", "Bandit"), ("gosec", "gosec"),
             ("brakeman", "Brakeman"), ("spotbugs", "SpotBugs"), ("psalm", "Psalm"), ("phpstan", "PHPStan"), ("phpcs", "PHP_CodeSniffer"),
             ("devskim", "DevSkim"), ("securityscan", "Security Code Scan")]
    for k, label in names:
        if k == "java":
            v = str(Path(java_home(), "bin", "java" + EXE)) if java_home() else shutil.which("java")
        elif k == "dotnet":
            v = dotnet_exe() or None
        else:
            v = find_tool(k)
        how = "missing"
        if v and v.startswith("tool:"):
            how = "docker" if json.loads(v[5:]).get("docker") else "Tools"
            p = json.loads(v[5:]).get("argv", [""])
            path = p[-1] if how == "Tools" else ""
        else:
            path = v or ""
            if v:
                how = "Tools" if Path(v).resolve().is_relative_to(TOOLS_DIR.resolve()) else "system"
        rows.append({"key": k, "name": label, "how": how, "value": tool_label(v), "path": path,
                     "dir": str(Path(path).parent) if path and how != "docker" else ""})
    return {"tools_dir": str(TOOLS_DIR), "os": OSNAME, "rows": rows}


# ───────────────────────── first-run setup + SonarQube server ─────────────────────────
SONAR_LIST = "https://binaries.sonarsource.com/s3api?prefix=Distribution/sonarqube/&delimiter=/"
SONAR_DL = "https://binaries.sonarsource.com/Distribution/sonarqube/"
LINKS = {"codeql": "https://github.com/github/codeql-action/releases (download the codeql bundle for your system, unpack it, add the codeql folder to PATH)",
         "sonar-scanner": "https://docs.sonarsource.com/sonarqube-server/latest/analyzing-source-code/scanners/sonarscanner/ (unzip, add bin to PATH)",
         "jadx": "https://github.com/skylot/jadx/releases (unzip, add bin to PATH)",
         "snyk": "https://docs.snyk.io/snyk-cli/install-or-update-the-snyk-cli (then run 'snyk auth' once)",
         "docker": "https://www.docker.com/products/docker-desktop/ (install and start Docker Desktop)"}


def sonar_dir():
    if CFG.get("sonar_home"):
        return Path(os.path.expanduser(CFG["sonar_home"]))
    old = Path.home() / "sonarqube"  # where earlier versions installed it
    return old if sonar_script(old).is_file() else TOOLS_DIR / "sonarqube"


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
        jh = java_home()
        out = subprocess.run([str(Path(jh, "bin", "java" + EXE)) if jh else "java", "-version"], capture_output=True, text=True, timeout=10)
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


SETUP_TOOLS = [  # (step id, title, what it is for, download size)
    ("java", "Java 21 (Eclipse Temurin JDK)", "needed by SonarQube, jadx and SpotBugs", "~190 MB"),
    ("semgrep", "Semgrep", "main scanner, 30+ languages, runs locally", "~150 MB"),
    ("codeql", "CodeQL", "main scanner, deep data-flow analysis; the bundle already has the query packs", "0.7-1.2 GB"),
    ("codeql-packs", "CodeQL query packs", "newest query packs for the languages you tick (optional with the bundle)", "~20 MB each"),
    ("sonar-scanner", "sonar-scanner", "sends the code to your SonarQube server (brings its own Java)", "~60 MB"),
    ("jadx", "jadx", "decompiles APK / JAR / WAR classes to Java before scanning", "~70 MB"),
    ("bearer", "Bearer CLI", "privacy and security scanner, runs locally", "~16 MB"),
    ("snyk", "Snyk CLI", "Snyk Code uploads the code to Snyk's cloud; run 'snyk auth' once", "~100 MB"),
    ("aikido", "Aikido Local Scanner", "uploads the code to Aikido; needs your API key in Settings", "Docker image"),
    ("bandit", "Bandit", "Python security linter", "~10 MB"),
    ("gosec", "gosec", "Go security checker", "~35 MB"),
    ("brakeman", "Brakeman", "Ruby on Rails scanner (needs Ruby, or Docker)", "~5 MB"),
    ("spotbugs", "SpotBugs", "Java bytecode bug finder", "~15 MB"),
    ("psalm", "Psalm", "PHP taint analysis (needs PHP, or Docker)", "~75 MB"),
    ("phpstan", "PHPStan", "PHP static analysis (needs PHP, or Docker)", "~30 MB"),
    ("phpcs", "PHP_CodeSniffer", "PHP coding standard checker (needs PHP, or Docker)", "~1 MB"),
    ("dotnet", ".NET SDK 8", "needed by DevSkim and Security Code Scan", "~220 MB"),
    ("devskim", "DevSkim", ".NET / C# / ASP.NET scanner, no build needed", "~20 MB"),
    ("securityscan", "Security Code Scan", ".NET taint analysis, needs a buildable .sln/.csproj", "~10 MB"),
    ("mobsf", "MobSF", "mobile app (APK/IPA) framework, Docker only (install only)", "~1.5 GB"),
]
CODEQL_PACK_INFO = [  # pack, language, files, what it finds
    ("java", "Java / Kotlin", ".java .kt .jsp (and decompiled WAR/JAR/APK)", "SQL / LDAP / XPath injection, XSS, path traversal, XXE, unsafe deserialization, SSRF, weak crypto, hard-coded credentials"),
    ("javascript", "JavaScript / TypeScript", ".js .jsx .ts .tsx .mjs .vue .html", "XSS, prototype pollution, code / command injection, open redirect, ReDoS, insecure randomness"),
    ("python", "Python", ".py", "SQL / command / code injection, path traversal, SSRF, unsafe deserialization, weak crypto"),
    ("go", "Go", ".go", "SQL / command injection, path traversal, SSRF, open redirect, insecure TLS"),
    ("csharp", "C# / ASP.NET", ".cs .cshtml .razor .aspx", "SQL injection, XSS, path traversal, XXE, unsafe deserialization, weak crypto"),
    ("cpp", "C / C++", ".c .cpp .cc .h .hpp", "buffer overflows, use-after-free, format strings, integer overflows, command injection"),
    ("ruby", "Ruby", ".rb .erb", "SQL / code / command injection, XSS, unsafe deserialization, path traversal"),
    ("swift", "Swift", ".swift (macOS only)", "injection, insecure storage, weak crypto, cleartext transmission"),
    ("rust", "Rust", ".rs", "SQL injection, path traversal, cleartext logging, weak crypto"),
    ("actions", "GitHub Actions", ".github/workflows/*.yml", "workflow injection, untrusted checkout, excessive permissions"),
]


def setup_how(sid, mode):
    kind = STEP_KIND.get(sid, sid)
    if sid == "codeql-packs":
        return "codeql pack download codeql/<language>-queries"
    if mode == "docker" and kind in DOCKER_IMG:
        return "docker pull " + DOCKER_IMG[kind]["docker"]
    if mode == "docker" and sid in ("psalm", "phpcs"):
        return f"download {sid}.phar into {TOOLS_DIR / sid}, run it with docker image {PHP_IMG}"
    if sid == "aikido":
        return "no public download: docker image aikidosecurity/local-scanner when Docker is present, else download it from your Aikido account"
    if sid == "mobsf":
        return "docker pull opensecurity/mobile-security-framework-mobsf"
    if sid == "dotnet":
        return f"Microsoft dotnet-install script, SDK 8.0 into {TOOLS_DIR / 'dotnet'}"
    if sid in ("devskim", "securityscan"):
        return f"dotnet tool install --tool-path {TOOLS_DIR / sid}"
    if sid in ("semgrep", "bandit"):
        return f"own Python virtual environment in {TOOLS_DIR / sid}"
    if sid == "brakeman":
        return f"gem install into {TOOLS_DIR / sid} (Docker image presidentbeef/brakeman when Ruby is missing)"
    src = {"java": "api.adoptium.net", "codeql": "github.com/github/codeql-action", "sonar-scanner": "binaries.sonarsource.com",
           "jadx": "github.com/skylot/jadx", "bearer": "github.com/Bearer/bearer", "snyk": "static.snyk.io", "gosec": "github.com/securego/gosec",
           "spotbugs": "github.com/spotbugs/spotbugs", "psalm": "github.com/vimeo/psalm", "phpstan": "github.com/phpstan/phpstan",
           "phpcs": "github.com/PHPCSStandards/PHP_CodeSniffer"}.get(sid, "")
    return f"download from {src} into {TOOLS_DIR / sid}" + (" (checksum checked)" if sid not in ("psalm", "phpstan", "phpcs", "jadx", "spotbugs") else "")


def setup_info(mode=None):
    mode = mode or CFG.get("sonar_mode") or ("docker" if shutil.which("docker") else "direct")
    dk = shutil.which("docker")
    steps = []
    for sid, title, desc, size in SETUP_TOOLS:
        kind = STEP_KIND.get(sid, sid)
        if sid == "java":
            jm = java_major()
            have, where = bool(jm and jm >= 17), (f"Java {jm}" if jm else "")
        elif sid == "dotnet":
            have, where = bool(dotnet_exe() and dotnet_sdk()), dotnet_sdk()
        elif sid == "codeql-packs":
            have, where = False, ""
        elif sid == "mobsf":
            have = bool(dk) and subprocess.run([dk, "image", "inspect", "opensecurity/mobile-security-framework-mobsf"], capture_output=True).returncode == 0
            where = "docker image" if have else ""
        else:
            v = find_tool(kind)
            have, where = bool(v), tool_label(v)
        steps.append({"id": sid, "title": title, "desc": desc, "size": size, "present": have, "where": where, "how": setup_how(sid, mode),
                      "optional": sid in ("aikido", "mobsf", "codeql-packs", "snyk"), "internal": True, "cmd": None, "manual": ""})
    if mode == "docker":
        steps.append({"id": "docker", "title": "Docker", "desc": "runs SonarQube and the tools that have an official image", "size": "",
                      "present": bool(dk), "where": dk or "", "how": "install Docker Desktop yourself (needs admin rights): " + LINKS["docker"],
                      "optional": False, "internal": True, "cmd": None, "manual": LINKS["docker"]})
    if mode == "direct":
        steps.append({"id": "sonar-install", "title": "SonarQube Community Build", "desc": "the SonarQube server (needs Java 17+, set up above)",
                      "size": "~1 GB", "present": sonar_script().is_file(), "where": str(sonar_dir()) if sonar_script().is_file() else "",
                      "how": f"download from binaries.sonarsource.com into {sonar_dir()} (checksum checked)", "optional": False, "internal": True,
                      "cmd": None, "manual": ""})
    if mode in ("docker", "direct"):
        steps.append({"id": "sonar-start", "title": "Start the SonarQube server", "desc": "first start takes 1-3 minutes", "size": "",
                      "present": sonar_status() == "UP", "where": CFG["sonar_url"] if sonar_status() == "UP" else "",
                      "how": "docker run sonarqube:community" if mode == "docker" else "runs the SonarQube start script in the background",
                      "optional": False, "internal": True, "cmd": None, "manual": ""})
    return {"os": OSNAME, "os_label": platform.platform(), "mode": mode, "java": java_major(), "docker": dk, "arch": MACH,
            "tools_dir": str(TOOLS_DIR), "disk": disk_info(), "packs": [{"id": p, "lang": l, "files": f, "finds": w} for p, l, f, w in CODEQL_PACK_INFO],
            "sonar": {"status": sonar_status(), "url": CFG["sonar_url"], "dir": str(sonar_dir()), "installed": sonar_script().is_file()}, "steps": steps}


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
    ensure_java(job, 17)  # SonarQube needs Java 17+; downloads a JDK into Tools/java when there is none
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
        ensure_java(job, 17)
        (d / "logs").mkdir(exist_ok=True)
        lf = open(d / "logs" / "scanhub-start.log", "ab")
        kw = dict(cwd=str(d), stdout=lf, stderr=subprocess.STDOUT, env={**os.environ, **tool_env()})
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
                elif sid == "docker":
                    if not shutil.which("docker"):
                        raise Fail("Docker is not installed. Docker Desktop needs admin rights, so install it yourself: " + LINKS["docker"] +
                                   " - then press Run again. Until then the tools are downloaded into Tools/ instead.")
                    job.log("Docker found: " + shutil.which("docker"))
                elif sid in PORTABLE:
                    install_tool(job, sid, "docker" if mode == "docker" and shutil.which("docker") else "direct")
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
# The update source is a small manifest (version.json). By default it is the "latest" GitHub release, which GitHub Actions
# rebuilds on every push to main (scripts/make-release.sh + .github/workflows/release.yml): version.json + latest.zip.
# Settings > Update source can point elsewhere (any URL or folder with a version.json). Nothing is installed until the
# user presses "Update now".
DEFAULT_UPDATE_URL = "https://github.com/MasterSJit/ScanHub-SAST/releases/download/latest/version.json"
UPD = {"found": False, "latest": "", "notes": "", "checked": "", "error": "", "checking": False, "commit": "", "built": ""}
ALLOWED_UPDATE = re.compile(r"^(scanhub\.py|VERSION|BUILD|CHANGELOG\.md|README\.md|FEATURES\.md|requirements\.txt|tests/[\w\-]+\.py|"
                            r"scripts/[\w\-]+\.sh|docs/changes/[\w.\-]+\.md)$")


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
    s = (CFG.get("update_url") or "").strip() or DEFAULT_UPDATE_URL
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
    src = upd_manifest_src()
    try:
        m = json.loads(upd_fetch(src, token).decode("utf-8"))
        latest = str(m["version"])
        UPD.update(found=upd_is_newer(m), latest=latest, notes=str(m.get("notes", ""))[:4000], error="", commit=str(m.get("commit", ""))[:12],
                   built=str(m.get("built", "")), checked=time.strftime("%H:%M"))
    except Fail as e:
        msg = str(e)
        if src == DEFAULT_UPDATE_URL and "answered 404" in msg:
            msg = "No build on GitHub yet: the 'latest' release appears after the next push to main has been built."
        UPD.update(found=False, error=msg, checked=time.strftime("%H:%M"))
    except Exception as e:
        UPD.update(found=False, error=f"Could not read the update manifest: {type(e).__name__}: {e}", checked=time.strftime("%H:%M"))
    finally:
        UPD["checking"] = False
    return UPD


def upd_is_newer(m):
    """A higher version is newer. The same version with another commit counts too, but only for an install that came from
    latest.zip (no .git folder), so a developer's checkout is never 'updated' to an older pushed build."""
    v = vtuple(m.get("version"))
    if v != vtuple(VERSION):
        return v > vtuple(VERSION)
    c = str(m.get("commit", ""))[:12]
    return bool(c) and not (HERE / ".git").exists() and _build_file() not in ("", c)


def update_loop():
    time.sleep(8)
    while True:
        if CFG.get("update_auto", "1") != "0":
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
        if not upd_is_newer(m):
            raise Fail(f"Already up to date ({VERSION}).")
        files, blobs = m.get("files") or [], {}
        if not any(f.get("path") == "scanhub.py" for f in files):
            raise Fail("The manifest does not contain scanhub.py.")
        for f in files:
            rel = str(f.get("path", ""))
            if not ALLOWED_UPDATE.match(rel):
                raise Fail(f"The manifest wants to write '{rel}', which updates are not allowed to touch.")
        if m.get("zip"):
            job.log(f"Downloading {m['zip']} ...")
            zb = upd_fetch(upd_join(src, m["zip"]), token, timeout=300)
            job.log(f"  {len(zb) // 1024} KB")
            if not m.get("zip_sha256") or hashlib.sha256(zb).hexdigest() != str(m["zip_sha256"]).lower():
                raise Fail("Checksum mismatch for the zip. Nothing was installed.")
            with zipfile.ZipFile(io.BytesIO(zb)) as z:
                names = set(z.namelist())
                for f in files:
                    if f["path"] not in names:
                        raise Fail(f"{f['path']} is missing from the zip.")
                    blobs[f["path"]] = z.read(f["path"])
        else:
            for f in files:
                rel = f["path"]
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
LISTEN = ["127.0.0.1"]
LOOPBACK = ("127.0.0.1", "::1", "::ffff:127.0.0.1")
PROXY_HEADERS = ("Cf-Connecting-Ip", "Cf-Ray", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-Ip", "Forwarded")


def listen_host():
    """0.0.0.0 (this computer + Wi-Fi / LAN) unless Settings, --local or SCANHUB_HOST say otherwise."""
    if os.environ.get("SCANHUB_HOST"):
        return os.environ["SCANHUB_HOST"]
    if "--local" in sys.argv[1:]:
        return "127.0.0.1"
    return "0.0.0.0" if CFG.get("lan", "1") != "0" else "127.0.0.1"


_IPS = [0.0, []]


def lan_ips():
    """IPv4 addresses of this computer on its networks (Wi-Fi, Ethernet), cached for 30 s."""
    if time.time() - _IPS[0] < 30:
        return _IPS[1]
    ips = []
    try:  # the address the default route would use; a UDP connect sends nothing
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.connect(("10.255.255.255", 1))
            ips.append(u.getsockname()[0])
    except OSError:
        pass
    try:
        ips += [a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    except OSError:
        pass
    _IPS[:] = [time.time(), list(dict.fromkeys(i for i in ips if not i.startswith(("127.", "169.254.", "0."))))]
    return _IPS[1]


def lan_key():
    if not CFG.get("lan_key"):
        CFG["lan_key"] = secrets.token_urlsafe(9)
        jsave(CFG_FILE, CFG)
    return CFG["lan_key"]


def lan_urls():
    return [f"http://{ip}:{CUR_PORT[0]}" for ip in lan_ips()] if LISTEN[0] != "127.0.0.1" else []


LOGIN_HTML = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>ScanHub</title>
<style>body{font:15px system-ui,sans-serif;background:#0b0f17;color:#e6e9ef;display:grid;place-items:center;min-height:100vh;margin:0}
form{background:#121826;padding:26px;border-radius:16px;width:min(340px,90vw);border:1px solid #232b3b}input,button{width:100%;box-sizing:border-box;padding:10px 12px;
border-radius:10px;border:1px solid #2b3447;background:#0b0f17;color:inherit;font:inherit;margin-top:10px}button{background:#6d7cff;border:0;cursor:pointer}
p{color:#98a2b3;font-size:13px}.bad{color:#f87171}</style><form method=post action=/login><b>ScanHub</b><p>This ScanHub runs on another computer.
Enter its access key (shown in its terminal and in Settings on that computer).</p>__MSG__<input type=password name=key autofocus autocomplete=current-password
placeholder="access key"><button>Open ScanHub</button></form>"""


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

    def host(self):
        return (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()

    def is_local(self):
        """This computer itself: loopback client, a localhost Host, and no proxy/tunnel headers.
        cloudflared, nginx and similar connect from 127.0.0.1 too, so their visitors are remote."""
        return (self.client_address[0] in LOOPBACK and self.host() in ("127.0.0.1", "localhost", "::1")
                and not any(self.headers.get(h) for h in PROXY_HEADERS))

    def has_key(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sh_key" and CFG.get("lan_key") and hmac.compare_digest(v, CFG["lan_key"]):
                return True
        return False

    def guard(self):
        # Any host name works (LAN IP, Cloudflare Tunnel / reverse-proxy domain); only this computer
        # skips the key, so a DNS-rebinding page (foreign Host) gets the login page like any visitor
        if not self.is_local():  # another device, tunnel or proxy: needs the access key
            path = urllib.parse.urlparse(self.path).path
            if path == "/login":
                self.login()
                return False
            if not self.has_key():
                if self.command == "GET" and path == "/":
                    self.send(LOGIN_HTML.replace("__MSG__", ""), "text/html")
                else:
                    self.err("access key needed - open ScanHub's main page to enter it", 401)
                return False
        if self.command == "POST" and self.headers.get("X-ScanHub") != "1":
            self.err("bad request", 403)
            return False
        return True

    def https(self):
        return "https" in (self.headers.get("X-Forwarded-Proto") or "") + (self.headers.get("Cf-Visitor") or "")

    def login(self):
        if self.command != "POST":
            return self.send(LOGIN_HTML.replace("__MSG__", ""), "text/html")
        n = min(int(self.headers.get("Content-Length") or 0), 4096)
        key = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace")).get("key", [""])[0].strip()
        if CFG.get("lan_key") and hmac.compare_digest(key, CFG["lan_key"]):
            return self.send(b"", "text/plain", 303, {"Location": "/", "Set-Cookie": f"sh_key={key}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000" + ("; Secure" if self.https() else "")})
        time.sleep(1)  # slow down guessing
        self.send(LOGIN_HTML.replace("__MSG__", "<p class=bad>Wrong key.</p>"), "text/html", 401)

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
        if u.path == "/version":  # this computer only (no version for other devices: fingerprinting)
            if not self.is_local():
                return self.err("not found", 404)
            return self.send({"version": VERSION, "build": version_line()})
        if u.path == "/api/folders":
            return self.send(sorted(set(FOLDERS)))
        if u.path == "/api/projects":
            heal_folders()
            return self.send([{**p, "snap": snapshot(i)} for i, p in PROJECTS.items()])
        if u.path == "/api/config":
            c = {k: v for k, v in CFG.items() if k not in ("sonar_token", "aikido_key", "lan_key")}
            c["lan_urls"], c["lan_on"] = lan_urls(), LISTEN[0] != "127.0.0.1"
            c["lan_key"] = lan_key() if self.is_local() else ""  # only shown on this computer
            c["local"] = self.is_local()
            c["sonar_token_set"] = bool(CFG["sonar_token"])
            c["aikido_key_set"] = bool(CFG["aikido_key"])
            c["found"] = {k: tool_label(find_tool(k)) for k in ("semgrep", "codeql", "sonar", "jadx", "snyk", "bearer", *EXTRA)}
            c["build"] = version_line()
            c["sonar_status"] = sonar_status()
            return self.send(c)
        if u.path == "/api/cmds" and q.get("id") in PROJECTS:
            prj = PROJECTS[q["id"]]
            d = default_cmds(prj)
            return self.send({"cmds": {k: get_tpl(prj, k) for k in d}, "defaults": d, "vars": PLACEHOLDERS,
                              "detected": detect_profile(get_sources(prj))["label"] if get_sources(prj) else "",
                              "langs": list(detect_profile(get_sources(prj))["langs"]) if get_sources(prj) else [],
                              "installed": {k: bool(find_tool(k)) for k in ("semgrep", "codeql", "sonar", "snyk", "bearer", *EXTRA)}})
        if u.path == "/api/toolfiles" and q.get("id") in PROJECTS:
            return self.send(tool_files(PROJECTS[q["id"]]))
        if u.path == "/api/update":
            return self.send({**UPD, "current": VERSION, "source_set": True, "source": upd_manifest_src(), "build": _commit(), "auto": CFG.get("update_auto", "1") != "0",
                              "log_len": len(get_job("_update").lines)})
        if u.path == "/api/setup":
            return self.send(setup_info(q.get("mode")))
        if u.path == "/api/toolpaths":
            return self.send(tool_paths())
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
            if u.path == "/api/pick":
                return self.send({"path": pick_folder()})
            if u.path == "/api/restart":
                threading.Thread(target=restart_self, daemon=True).start()
                return self.send({"ok": True})
            if u.path == "/api/config":
                for k in DEFAULT_CFG:
                    if k == "lan_key" or (k == "lan" and not self.is_local()):  # network access is changed only on this computer
                        continue
                    if k in b and (k not in ("sonar_token", "aikido_key") or b[k]):
                        CFG[k] = str(b[k]).strip()
                jsave(CFG_FILE, CFG)
                return self.send({"ok": True})
            if u.path == "/api/folder":
                op, path = b.get("op"), norm_folder(b.get("path", ""))
                try:
                    if op == "create":
                        if not path:
                            return self.err("Folder name is required")
                        add_folder(path)
                    elif op == "move":  # also used to rename: to = the full new path
                        move_folder(path, b.get("to", ""))
                    elif op == "delete":
                        delete_folder(path)
                    else:
                        return self.err("unknown folder operation")
                except ValueError as e:
                    return self.err(str(e))
                save_folders()
                save_projects()
                return self.send({"ok": True})
            if u.path == "/api/move":
                dst = add_folder(b.get("folder", "")) if b.get("folder") else ""
                for i in b.get("ids", []):
                    if i in PROJECTS:
                        PROJECTS[i]["folder"] = dst
                save_folders()
                save_projects()
                return self.send({"ok": True})
            if u.path == "/api/copy":
                dst = add_folder(b.get("folder", "")) if b.get("folder") else ""
                ids = [copy_project(i, dst) for i in b.get("ids", []) if i in PROJECTS]
                save_folders()
                return self.send({"ok": True, "ids": ids})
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
                    PROJECTS[pid] = {"name": b["name"].strip()[:60], "dest": str(dest), "sources": [], "source": "", "created": time.strftime("%Y-%m-%d %H:%M"),
                                    "folder": add_folder(b.get("folder", "")) if b.get("folder") else ""}
                set_sources(PROJECTS[pid], split_paths(b.get("source", "")))
                save_folders()
                save_projects()
                return self.send({"id": pid})
            if u.path == "/api/update/check":
                return self.send({**check_update(str(b.get("token") or "") or None), "current": VERSION,
                                  "source_set": True, "source": upd_manifest_src(), "build": _commit(), "log_len": len(get_job("_update").lines)})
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
                bad = [x for x in srcs if Path(x).is_file() and Path(x).stat().st_size == 0 and not Path(x).suffix]
                if bad:  # a folder that was dropped into the browser arrives as an empty file; it can never be scanned
                    set_sources(prj, [x for x in srcs if x not in bad])
                    save_projects()
                    srcs = get_sources(prj)
                    if not b.get("report_only"):
                        return self.err("Removed " + ", ".join(Path(x).name for x in bad) + " from the sources: it is an empty file (a dropped folder). "
                                        "Press 'Pick folder...' and choose the real folder, then run again.")
                if not b.get("report_only") and (not srcs or not all(Path(s).exists() for s in srcs)):
                    return self.err("Add at least one source file or folder first (all listed paths must exist)")
                if isinstance(b.get("cmds"), dict):
                    d = default_cmds(prj)
                    prj["cmds"] = {k: v.strip() for k, v in b["cmds"].items() if k in d and v.strip() and v.strip() != d[k].strip()}
                    save_projects()
                if "snyk" in b.get("steps", []) and not b.get("report_only") and not b.get("snyk_ack"):
                    return self.err("Snyk Code uploads source code to Snyk's cloud. Confirm that in the app before running it.")
                job.running = True
                threading.Thread(target=pipeline, args=(pid, b.get("steps", []), bool(b.get("report_only")), b.get("opts") if isinstance(b.get("opts"), dict) else None), daemon=True).start()
                return self.send({"ok": True})
            if u.path == "/api/reveal":
                d = str(Path(prj["dest"]))
                cmd = ["open", d] if OSNAME == "mac" else ["explorer", d] if OSNAME == "windows" else ["xdg-open", d]
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return self.send({"ok": True})
            if u.path == "/api/kill":
                job.cancel = True
                if job.proc:
                    kill_tree(job.proc, force=True)
                job.log("KILLED: the running tool was stopped forcefully.", "err")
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
                n = freed = 0
                if b.get("files", True):
                    n, freed = delete_project_files(prj)
                PROJECTS.pop(pid, None)
                JOBS.pop(pid, None)
                save_projects()
                return self.send({"ok": True, "files": n, "freed": human(freed)})
            if u.path == "/api/clean":
                if job.running:
                    return self.err("Scan is running", 409)
                return self.send({"ok": True, "freed": human(clean_project(prj))})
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
        if int(self.headers.get("Content-Length") or 0) == 0:
            return self.err("That item is empty (0 bytes). If it was a folder, use 'Pick folder...' or type its path instead.")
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
:root{--ease:cubic-bezier(.2,.8,.2,1);--r:14px;--a1:#6d7cff;--a2:#9b5cf6;--m-up:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12'/%3E%3C/svg%3E");--m-ok:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M20 6 9 17l-5-5'/%3E%3C/svg%3E");--m-x:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M18 6 6 18M6 6l12 12'/%3E%3C/svg%3E");--m-chev:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m9 18 6-6-6-6'/%3E%3C/svg%3E")}
.ic{width:16px;height:16px;flex:none;vertical-align:-3px;display:inline-block}.ic.sm{width:13px;height:13px;vertical-align:-2px}button .ic{pointer-events:none}.empty .big .ic{width:44px;height:44px;color:var(--a1)}
.tool .tk .ic{width:12px;height:12px;stroke-width:3}.fold .ico .ic{color:var(--a1)}.chip .ic{margin-left:2px}#ftool button{display:inline-flex;align-items:center;gap:4px}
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
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:12px;padding:10px 18px;background:var(--glass);;border-bottom:1px solid var(--line)}
header::after{content:"";position:absolute;left:0;bottom:-1px;height:2px;width:100%;opacity:0;background:linear-gradient(90deg,transparent,var(--a1),var(--a2),transparent);background-size:50% 100%;background-repeat:no-repeat;transition:opacity .3s}
body.busy header::after{opacity:1;animation:sweep 1.3s linear infinite}
@keyframes sweep{from{background-position:-60% 0}to{background-position:160% 0}}
.brand{display:flex;align-items:center;gap:10px}.logo{width:28px;height:28px;border-radius:9px;display:grid;place-items:center;color:#fff;font-weight:700;font-size:15px;background:linear-gradient(135deg,var(--a1),var(--a2));box-shadow:0 4px 14px var(--glow)}
header h1{font-size:16px;margin:0;font-weight:650;letter-spacing:.2px}header .sp{flex:1}
.chip{font-size:12px;padding:3px 10px;border-radius:999px;background:var(--okbg);color:var(--ok);border:1px solid transparent;font-weight:500}.chip:hover{transform:translateY(-1px)}
#chips{position:relative;flex-wrap:wrap}#toolpop{display:none;position:absolute;top:calc(100% + 8px);left:0;z-index:20;width:min(420px,88vw);padding:12px;gap:6px;flex-wrap:wrap;background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:0 12px 40px #0004}#toolpop.show{display:flex}
.chip.no{background:var(--badbg);color:var(--bad)}.chip[onclick],.chip[style*=pointer]{cursor:pointer}
.chip.no[style*=pointer]{animation:ping 2.4s ease-out 4}@keyframes ping{0%{box-shadow:0 0 0 0 var(--badbg)}70%{box-shadow:0 0 0 8px transparent}100%{box-shadow:0 0 0 0 transparent}}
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
.proj{position:relative;padding:10px 12px 10px 16px;border-radius:12px;cursor:pointer;margin-top:8px;border:1px solid var(--line);background:var(--card);animation:rise .4s var(--ease) both}#list.ready .proj{animation:none}
.proj:hover{transform:translateX(3px);border-color:var(--line2);box-shadow:var(--shadow)}
.proj::before{content:"";position:absolute;left:0;top:10px;bottom:10px;width:3px;border-radius:3px;background:transparent;transition:background .25s}
.fold{display:flex;align-items:center;gap:6px;padding:7px 10px;border-radius:10px;cursor:pointer;margin-top:6px;border:1px dashed var(--line);user-select:none}.fold:hover{border-color:var(--line2)}.fold.on{border-color:var(--a1);border-style:solid}.fold .nm{flex:1;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.fold small{opacity:.7}.fold .arw{width:12px;opacity:.7}
.drop{outline:2px dashed var(--a1);outline-offset:1px;background:var(--glow)}
#ftool{display:flex;flex-wrap:wrap;gap:4px;margin-top:8px;padding:6px 0;align-items:center;position:sticky;top:-1px;z-index:3;background:var(--bg)}#ftool button{padding:3px 8px}#ftool button:disabled{opacity:.4;cursor:default}#ftool .fpath{flex-basis:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#list{min-height:60px}
.lg{color:var(--muted);font-size:11px;margin-left:6px}.inf{all:unset;cursor:pointer;margin-left:6px;width:16px;height:16px;line-height:16px;text-align:center;border-radius:50%;border:1px solid var(--line2);font:italic 700 11px serif;color:var(--muted)}.inf:hover{background:var(--a1);border-color:var(--a1);color:#fff}
.ftip{position:fixed;z-index:2000;max-width:280px;padding:9px 12px;border-radius:10px;font-size:12px;line-height:1.5;background:var(--card);color:var(--text);border:1px solid var(--line2);box-shadow:var(--shadow);pointer-events:none;opacity:0;transform:translateY(6px) scale(.97);transition:opacity .15s,transform .18s var(--ease,ease)}
.ftip.on{opacity:1;transform:none}.ftip.dn{transform:translateY(-6px) scale(.97)}.ftip.dn.on{transform:none}.ftip b{display:block;margin-bottom:2px}
.ftip:after{content:'';position:absolute;left:var(--ax);bottom:-5px;width:8px;height:8px;margin-left:-4px;background:inherit;border:1px solid var(--line2);border-top:0;border-left:0;transform:rotate(45deg)}.ftip.dn:after{bottom:auto;top:-5px;transform:rotate(225deg)}
.lgp{grid-column:1/-1;flex-basis:100%;font-size:12px;border:1px solid var(--line2);border-radius:8px;padding:8px 10px;margin:4px 0;background:var(--card);color:var(--text)}
.proj.on{border-color:var(--a1);box-shadow:0 0 0 3px var(--glow)}.proj.on::before{background:linear-gradient(var(--a1),var(--a2))}
.proj small{display:block;color:var(--muted);font-size:12px;margin-top:1px}
.proj{display:flex;align-items:center;gap:11px}.proj .meta{min-width:0;overflow:hidden;white-space:nowrap}.proj .nm{font-weight:560;overflow:hidden;text-overflow:ellipsis}
.av{position:relative;flex:none;width:34px;height:34px;border-radius:11px;display:grid;place-items:center;font-weight:700;color:var(--a1);background:var(--in);border:1px solid var(--line2)}
.av .dot{position:absolute;right:-4px;bottom:-4px;width:11px;height:11px;border-radius:50%;background:var(--line2);border:2px solid var(--card)}
.av .dot.run{background:var(--warn);animation:pulse 1.1s ease-in-out infinite}.proj.on .av{background:linear-gradient(135deg,var(--a1),var(--a2));color:#fff;border-color:transparent}
#newBtn{width:100%;display:flex;align-items:center;justify-content:center;gap:6px;white-space:nowrap}
aside{overflow-x:hidden;transition:width .32s var(--ease),padding .32s var(--ease)}
:root[data-nav=c] #ftool{display:none}:root[data-nav=c] aside{width:74px;padding:14px 12px}:root[data-nav=c] .proj .meta,:root[data-nav=c] #newBtn .lbl{display:none}
:root[data-nav=c] .proj{justify-content:center;padding:9px 6px}:root[data-nav=c] .proj::before{display:none}
#navBtn{padding:7px 9px;line-height:0}#navBtn svg{width:18px;height:18px}
#updBtn:not(.g){animation:ping 2.4s ease-out 4;box-shadow:none}
.upd-notes{max-height:170px;overflow:auto;white-space:pre-wrap;background:var(--in);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;color:var(--text);margin-top:8px}
.need{border-color:var(--warn)!important;box-shadow:0 0 0 3px var(--warnbg)!important}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:16px 18px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:12px;animation:rise .5s var(--ease) both}
main>.card:nth-child(2){animation-delay:.06s}main>.card:nth-child(3){animation-delay:.12s}main>.card:nth-child(4){animation-delay:.18s}
main>.card:last-child{flex:1;min-height:340px}
.card h3{margin:0;font-size:12px;font-weight:650;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.title{font-size:20px;font-weight:650;letter-spacing:.2px}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
#drop,#nDrop{position:relative;border:1.5px dashed var(--line2);border-radius:12px;padding:22px 16px 18px;text-align:center;color:var(--muted);cursor:pointer;background:var(--in);transition:all .25s var(--ease)}
#drop::before,#nDrop::before{content:"";display:block;width:22px;height:22px;margin:0 auto 6px;background:var(--a1);-webkit-mask:var(--m-up) center/contain no-repeat;mask:var(--m-up) center/contain no-repeat;animation:float 2.6s ease-in-out infinite}
#drop:hover,#nDrop:hover{border-color:var(--a1);color:var(--text)}#drop.over,#nDrop.over{border-color:var(--a1);background:var(--glow);transform:scale(1.012);color:var(--text);box-shadow:0 0 0 4px var(--glow)}
@keyframes float{50%{transform:translateY(-4px)}}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.row>label{margin:0}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 11px;border-radius:999px;background:var(--in);border:1px solid var(--line);color:var(--muted);font-size:12px;font-weight:500;animation:pop .3s var(--ease) both}
.pill.running{background:var(--warnbg);color:var(--warn);border-color:transparent}.pill.running::before{content:"";width:10px;height:10px;border-radius:50%;border:2px solid currentColor;border-right-color:transparent;animation:spin .7s linear infinite}
.pill.done{background:var(--okbg);color:var(--ok);border-color:transparent}.pill.done::before{content:"";width:11px;height:11px;background:currentColor;-webkit-mask:var(--m-ok) center/contain no-repeat;mask:var(--m-ok) center/contain no-repeat}
.pill.failed{background:var(--badbg);color:var(--bad);border-color:transparent}.pill.failed::before{content:"";width:11px;height:11px;background:currentColor;-webkit-mask:var(--m-x) center/contain no-repeat;mask:var(--m-x) center/contain no-repeat}.pill.skipped::before{content:"–"}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes pulse{50%{opacity:.35}}@keyframes pop{from{opacity:0;transform:scale(.85)}to{opacity:1;transform:none}}
#log,#slog,#ulog{flex:1;min-height:260px;max-height:62vh;background:var(--log);color:var(--logt);border:1px solid var(--line);border-radius:12px;padding:12px 14px;overflow:auto;font:12px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
.term{position:fixed;left:0;right:0;bottom:0;height:var(--th,280px);z-index:25;display:flex;flex-direction:column;background:var(--log);border-top:2px solid var(--a1);box-shadow:0 -10px 40px #0004}
.term #log{flex:1;min-height:0;max-height:none;border-radius:0}.term.max{height:calc(100vh - 56px)}.term.hid{display:none}
.term.min{height:auto}.term.min #log,.term.min .tstat,.term.min .rsz{display:none}
.term:focus{outline:none}.term:focus-within .tbar{box-shadow:inset 0 -2px 0 var(--a1)}
.khint{position:relative;display:inline-grid;place-items:center;width:20px;height:20px;border-radius:50%;border:1px solid var(--line);color:var(--muted);font-size:12px;font-weight:700;cursor:help;flex:none}
.khint:hover{border-color:var(--a1);color:var(--text)}.kpop{display:none;position:absolute;left:0;bottom:calc(100% + 8px);z-index:30;min-width:300px;max-height:calc(100vh - var(--th,280px) - 80px);overflow:auto;text-align:left;background:var(--card);color:var(--text);border:1px solid var(--line);border-radius:12px;padding:10px 16px;box-shadow:0 12px 40px #0008;font-weight:400;cursor:default}
.khint:hover .kpop,.khint:focus .kpop{display:block}.kpop small{display:block;color:var(--muted);margin-bottom:6px}.kpop td{padding:2px 14px 2px 0;font-size:13px;white-space:nowrap}.kpop kbd{background:var(--bg);border:1px solid var(--line);border-bottom-width:2px;border-radius:5px;padding:0 6px;font:12px ui-monospace,Menlo,monospace}
#khelp{position:absolute;z-index:6;left:50%;top:50%;transform:translate(-50%,-50%);max-height:90%;overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 18px;box-shadow:0 12px 40px #0008;font-size:13px}#khelp td{padding:2px 12px 2px 0}#khelp kbd{background:var(--bg);border:1px solid var(--line);border-bottom-width:2px;border-radius:5px;padding:0 6px;font:12px ui-monospace,Menlo,monospace}
.selbar{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}.selbar .sp{flex:1}button.sm{padding:3px 11px;font-size:12px}
.tools{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px;margin-bottom:10px}
.tool{display:flex;align-items:center;gap:8px;padding:8px 11px;border-radius:12px;border:1px solid var(--line);background:var(--in);cursor:pointer;user-select:none;margin:0;color:var(--text);transition:border-color .15s,background .15s,transform .1s;position:relative;flex-wrap:wrap}
.tool:hover{border-color:var(--a1);transform:translateY(-1px)}.tool .tk{width:18px;height:18px;border-radius:6px;border:1.5px solid var(--line);display:grid;place-items:center;font-size:12px;color:transparent;flex:none}
.tool.on{border-color:var(--a1);background:var(--okbg,rgba(99,102,241,.12))}.tool.on .tk{background:linear-gradient(135deg,var(--a1),var(--a2));border-color:transparent;color:#fff}
.tool .tn{font-weight:560}.tool .ts{flex-basis:100%;margin-left:26px;font-size:11px;color:var(--muted);margin-top:-4px}.tool .cloud{font-size:10px;padding:0 6px;border-radius:99px;background:var(--warnbg);color:var(--warn)}
.jump{position:absolute;right:22px;bottom:34px;z-index:3;padding:5px 12px;border-radius:999px;font-size:12px;box-shadow:0 4px 16px #0006}.term.min .jump{display:none!important}
.rsz{position:absolute;left:0;right:0;top:-6px;height:10px;cursor:ns-resize;z-index:2}.rsz:hover,.rsz.drag{background:linear-gradient(transparent,var(--a1) 45%,transparent)}
body.docked .wrap{min-height:0}
body{padding-bottom:var(--dock,0px)}
@media (min-width:821px){html,body{height:100%}body{overflow:hidden;padding-bottom:0}.wrap{height:max(120px,calc(100vh - var(--hh,53px) - var(--dock,0px)));min-height:0}
 aside{position:static;top:auto;height:100%;overflow-y:auto;overscroll-behavior:contain}main{max-width:none;height:100%;overflow-y:auto;overscroll-behavior:contain}main>*{flex-shrink:0;max-width:1200px;width:100%}}
.tbar{display:flex;align-items:center;gap:8px;padding:7px 10px;background:#0002;border-bottom:1px solid var(--line);flex-wrap:wrap;font-size:12px;color:var(--logt)}
.dots{display:flex;gap:6px}.dots i{width:12px;height:12px;border-radius:50%;cursor:pointer;display:block}.dots .r{background:#ff5f57}.dots .y{background:#febc2e}.dots .g{background:#28c840}.dots i:hover{filter:brightness(1.25)}
.tbar b{font-weight:600}.tbar .tabs{display:flex;gap:4px;flex-wrap:wrap}.tbar button,.tbar input[type=search]{padding:2px 8px;font-size:12px;border-radius:6px;background:#0003;color:var(--logt);border:1px solid var(--line)}
.tbar button.on{background:var(--a1);color:#fff}.tbar .sp2{flex:1}.tbar label{margin:0;color:var(--logt);font-size:12px}.tbar input[type=search]{width:130px}
#log{border:0;border-radius:0;min-height:260px}#log.nowrap{white-space:pre;word-break:normal}
.ln{padding:0 2px;border-left:3px solid transparent}.ln .tg{display:inline-block;min-width:68px;margin-right:8px;padding:0 6px;border:1px solid;border-radius:5px;font-size:10.5px;text-align:center;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}
.ln.l-cmd{background:#38bdf81a;border-left-color:#38bdf8;font-weight:600}.ln.l-step{background:#6366f126;border-left-color:#818cf8;padding:2px 6px;margin:8px 0 4px;border-radius:4px}
.ln.k-err,.ln.l-err{background:#ef44441f;border-left-color:#ef4444;color:#fca5a5}.ln.k-warn,.ln.l-warn{background:#f59e0b1a;border-left-color:#f59e0b;/*color:#fcd34d*/}
.ln.k-hit{border-left-color:#a78bfa;color:#ddd6fe}.ln.k-ok{border-left-color:#22c55e;color:#86efac}.ln.l-out{color:var(--logt)}
.tstat{display:flex;gap:14px;padding:5px 12px;font-size:11px;color:var(--logt);border-top:1px solid var(--line);background:#0002}#showlog{position:fixed;right:16px;bottom:16px;z-index:30;display:none;box-shadow:0 6px 24px #0006}
#log:empty::before{content:"No output yet. Press Run scan: every line each tool prints shows here, tagged and coloured per tool.";color:#64748b}
#log>div,#slog>div,#ulog>div{animation:fadein .25s ease}#log,#slog,#ulog{contain:content}#log>.ln{content-visibility:auto;contain-intrinsic-size:auto 18px}@keyframes fadein{from{opacity:0;transform:translateX(-4px)}to{opacity:1;transform:none}}
.l-err{color:var(--bad)}.l-warn{color:var(--warn)}.l-step{color:var(--info);font-weight:700;margin-top:6px}.l-cmd{color:var(--code)}
::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:var(--line2);border-radius:10px;border:2px solid transparent;background-clip:content-box}::-webkit-scrollbar-thumb:hover{background:var(--muted);background-clip:content-box;border:2px solid transparent}
.srow{display:flex;gap:10px;align-items:flex-start;margin:8px 0;color:var(--text);padding:8px 10px;border-radius:10px;transition:background .2s}.srow:hover{background:var(--in)}
.mcards{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:8px 0 4px}.mcard{border:1px solid var(--line);border-radius:12px;padding:10px 12px;cursor:pointer;color:var(--text);transition:border-color .2s,background .2s}
.mcard:hover{background:var(--in)}.mcard.on{border-color:var(--a1);box-shadow:0 0 0 1px var(--a1) inset;background:var(--in)}.mcard b{display:block;margin-bottom:4px}.mcard span{display:block;font-size:12px;color:var(--muted)}.mcard em{display:block;font-size:11.5px;color:var(--warn);font-style:normal;margin-top:4px}
@media (max-width:620px){.mcards{grid-template-columns:1fr}}
.ptab{width:100%;border-collapse:collapse;margin-top:10px;font-size:12.5px;color:var(--text)}.ptab th{text-align:left;color:var(--muted);font-weight:500;padding:4px 6px}.ptab td{padding:5px 6px;border-top:1px solid var(--line);vertical-align:top}.ptab code{font:11.5px ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
.srow small{display:block;color:var(--muted);font:11px ui-monospace,Menlo,Consolas,monospace;margin-top:2px}.ok{color:var(--ok)}.bad{color:var(--bad)}
textarea{color:var(--code);font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;resize:vertical}
a{color:var(--info);text-decoration:none;border-bottom:1px solid transparent;transition:border-color .2s}a:hover{border-bottom-color:currentColor}
#files a{padding:2px 9px;border:1px solid var(--line);border-radius:8px;background:var(--in);font-size:12px}#files a:hover{border-color:var(--a1);transform:translateY(-1px)}
details>summary{cursor:pointer;font-weight:600;list-style:none;display:flex;align-items:center;gap:8px;user-select:none}details>summary::before{content:"";width:12px;height:12px;flex:none;background:var(--muted);-webkit-mask:var(--m-chev) center/contain no-repeat;mask:var(--m-chev) center/contain no-repeat;transition:transform .25s var(--ease)}details[open]>summary::before{transform:rotate(90deg)}
details>summary::-webkit-details-marker{display:none}
dialog{background:var(--card);color:var(--text);border:1px solid var(--line2);border-radius:18px;width:min(520px,94vw);padding:20px 22px;box-shadow:0 30px 80px rgba(0,0,0,.45)}
dialog[open]{animation:dpop .28s var(--ease)}dialog::backdrop{background:rgba(5,8,14,.6);animation:fadebd .25s ease}
@keyframes dpop{from{opacity:0;transform:translateY(14px) scale(.96)}to{opacity:1;transform:none}}@keyframes fadebd{from{opacity:0}to{opacity:1}}
dialog>form>b:first-child{font-size:16px;font-weight:650}
label{display:block;margin:12px 0 5px;color:var(--muted);font-size:12px;font-weight:500}.muted{color:var(--muted)}
.empty{margin:auto;text-align:center;padding:60px 20px;animation:rise .6s var(--ease) both;max-width:420px}
.empty .big{font-size:46px;display:inline-grid;place-items:center;width:84px;height:84px;border-radius:26px;margin-bottom:14px;color:#fff;background:linear-gradient(135deg,var(--a1),var(--a2));box-shadow:0 14px 40px var(--glow);animation:float 3.2s ease-in-out infinite}
.empty h2{margin:0 0 6px;font-size:20px}.empty p{margin:0 0 18px;color:var(--muted)}
@media (max-width:980px){header{flex-wrap:wrap;gap:8px;padding:8px 12px}header .sp{display:none}#ver{margin-left:auto}}
@media (max-width:640px){.term{--th:42vh}.term .tbar input[type=search]{width:90px}header h1{display:none}#ver{display:none}header button{padding:6px 10px}.card{padding:14px}.row{gap:8px}.row>button{flex:1 1 auto}dialog{width:96vw!important;max-width:96vw;padding:14px}textarea,input[type=text]{font-size:16px}#log{max-height:50vh}}
@media (max-width:820px){:root[data-nav=c] aside{display:none}.wrap{flex-direction:column}aside{width:auto;position:static;height:auto;border-right:0;border-bottom:1px solid var(--line)}main{padding:14px}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}
</style></head><body>
<header><button class=g id=navBtn onclick="toggleNav()" title="Collapse / expand the sidebar ( [ )"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 6h16M4 12h16M4 18h10"/></svg></button><div class=brand><div class=logo>S</div><h1>ScanHub</h1></div><span id=chips class=row></span><span class=sp></span><span class=muted id=ver title="About this build">v__VERSION__</span><button class=g id=themeBtn onclick="toggleTheme()" title="Switch light / dark"><svg class=sun viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx=12 cy=12 r=4.2 /><path d="M12 2v2.5M12 19.5V22M4.2 4.2l1.8 1.8M18 18l1.8 1.8M2 12h2.5M19.5 12H22M4.2 19.8L6 18M18 6l1.8-1.8"/></svg><svg class=moon viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A8.5 8.5 0 1 1 11.2 3a6.7 6.7 0 0 0 9.8 9.8z"/></svg></button><button class=g onclick="openSetup()">Setup</button><button class=g id=updBtn onclick="checkUpdNow()" title="Check GitHub for a newer ScanHub and update"><i data-ic=up></i> Update</button><button class=g onclick="openSettings()">Settings</button></header>
<div class=wrap><aside><button id=newBtn onclick="openNew()" title="New project"><span>+</span><span class=lbl> New project</span></button><div id=ftool></div><div id=list></div></aside>
<main id=main><div class=empty><div class=big><i data-ic=shield></i></div><h2>No project yet</h2><p>Create a project, drop your WAR / JAR / APK and let Semgrep, CodeQL and SonarQube do the rest.</p><button onclick="openNew()">+ New project</button></div></main></div>

<dialog id=dNew><form method=dialog onsubmit="return false"><b>New project</b>
<label>Project name</label><input type=text id=nName>
<label>Destination folder for reports (blank = ~/ScanHub/name)</label><input type=text id=nDest>
<label>Sources: drop one or more WAR / JAR / EAR / APK / ZIP files, or type file/folder paths</label>
<div id=nDrop class=muted>Drop file here or click</div>
<input type=file id=nFile hidden multiple><button type=button class=g style="margin-top:8px" onclick="pickFolder().then(f=>{if(f){nPath.value=(nPath.value.trim()?nPath.value.trim()+'\n':'')+f;if(!nName.value)nName.value=f.split(/[\\/]/).filter(Boolean).pop()}})">Pick folder...</button><textarea id=nPath rows=2 placeholder="or paths, one per line: /path/to/app.war" style="margin-top:8px"></textarea>
<div class=row style="margin-top:14px;justify-content:flex-end"><button class=g onclick="dNew.close()">Cancel</button><button onclick="createProject()">Create</button></div></form></dialog>

<dialog id=dExp style="width:min(640px,95vw)"><form method=dialog onsubmit="return false"><b>Export report</b>
<div class=muted style="margin:4px 0 8px">Tick the tools to compare. Only tools whose result file exists can be ticked; you can change the selection again inside the report.</div>
<div id=xFiles></div>
<div class=row style="margin-top:10px"><label style="margin:0">Code lines above and below each finding <input type=number id=xCtx min=0 max=30 value=5 style="width:70px"></label>
<label style="margin:0">Same finding within <input type=number id=xTol min=0 max=50 value=3 style="width:70px"> lines</label></div>
<div id=xMsg class=muted style="margin-top:8px"></div>
<div class=row style="margin-top:14px;justify-content:flex-end"><button class=g onclick="dExp.close()">Close</button><button class=g onclick="api('/api/reveal',{id:xId})">Open folder</button><button id=xGo onclick="doExport()">Generate report</button></div></form></dialog>

<dialog id=dSetup style="width:min(780px,95vw)"><form method=dialog onsubmit="return false"><b>Setup - install the tools and start SonarQube</b>
<div id=setupBody class=muted style="margin-top:8px">Loading ...</div>
<div class=row style="margin-top:12px"><button id=sRun onclick="runSetup()">Run selected</button><button id=sStart class=g onclick="startSonar()">Start SonarQube now</button><button id=sStop class=r onclick="api('/api/setup/cancel',{})">Stop</button><span class=sp style="flex:1"></span><button class=g onclick="openPaths()">Tool paths</button><button class=g onclick="closeSetup()">Close</button></div>
<div id=slog style="margin-top:12px;height:210px;flex:none;min-height:0"></div></form></dialog>

<dialog id=dPaths style="width:min(860px,95vw)"><form method=dialog onsubmit="return false"><b>Tool paths</b>
<div id=pBody class=muted style="margin-top:8px">Loading ...</div>
<div class=row style="margin-top:12px;justify-content:flex-end"><button class=g onclick="cpPaths()">Copy PATH line</button><button class=g onclick="dPaths.close()">Close</button></div></form></dialog>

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
<label>SonarQube URL</label><input type=text id=sUrl><label>SonarQube token <span id=tokSet class=muted></span></label><input type=password id=sTok placeholder="paste to change"><label>Aikido API key <span id=aikSet class=muted></span></label><input type=password id=sAik placeholder="paste to change (stored only on this computer; sent to Aikido, never logged)"><label>Aikido scanner path (optional)</label><input type=text id=sAikP placeholder="aikido-local-scanner">
<label>Update source - leave empty for the official GitHub release (rebuilt on every push), or the URL / folder of another version.json</label><input type=text id=sUpd placeholder="empty = GitHub latest release">
<label style="display:flex;gap:8px;align-items:center;color:var(--text)"><input type=checkbox id=sClean> Clean up work files (extracted copy, CodeQL database, caches) after every scan</label>
<label style="display:flex;gap:8px;align-items:center;color:var(--text)"><input type=checkbox id=sUpdAuto> Check for updates automatically</label>
<div class=row style="margin-top:6px"><button type=button class=g onclick="checkUpdNow(true)">Check now</button><span id=sUpdMsg class=muted></span></div>
<label style="display:flex;gap:8px;align-items:center;color:var(--text)"><input type=checkbox id=sLan> Let phones and other computers on my Wi-Fi / network open ScanHub (they need the access key; restart ScanHub to apply)</label>
<div class=muted id=sLanInfo style="font-size:12px;margin-top:4px"></div>
<label>About this build</label><div class=muted id=sBuild></div>
<div class=row style="margin-top:14px;justify-content:flex-end"><button class=g onclick="dSet.close()">Close</button><button onclick="saveSettings()">Save</button></div></form></dialog>

<script>
const $=s=>document.querySelector(s);
const h=(t,a,...c)=>{const e=document.createElement(t);for(const k in a||{})k.startsWith('on')?e[k]=a[k]:e.setAttribute(k,a[k]);c.flat().forEach(x=>e.append(x));return e};
const ICONS={folderPlus:'<path d="M12 10v6M9 13h6"/><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
 folder:'<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
 folderOpen:'<path d="m6 14 1.5-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H18a2 2 0 0 1 2 2v2"/>',
 copy:'<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
 cut:'<circle cx="6" cy="6" r="3"/><path d="M8.12 8.12 12 12M20 4 8.12 15.88"/><circle cx="6" cy="18" r="3"/><path d="M14.8 14.8 20 20"/>',
 paste:'<rect width="8" height="4" x="8" y="2" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>',
 pencil:'<path d="M21.17 6.81a1 1 0 0 0-3.99-3.99L3.84 16.17a2 2 0 0 0-.5.83l-1.32 4.35a.5.5 0 0 0 .62.62l4.35-1.32a2 2 0 0 0 .83-.5z"/>',
 trash:'<path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
 chevR:'<path d="m9 18 6-6-6-6"/>',chevD:'<path d="m6 9 6 6 6-6"/>',check:'<path d="M20 6 9 17l-5-5"/>',x:'<path d="M18 6 6 18M6 6l12 12"/>',
 play:'<path d="M7 4v16l13-8z"/>',stop:'<rect x="6" y="6" width="12" height="12" rx="2"/>',
 refresh:'<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
 ext:'<path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
 terminal:'<path d="m4 17 6-6-6-6M12 19h8"/>',down:'<path d="M12 5v14M19 12l-7 7-7-7"/>',
 up:'<circle cx="12" cy="12" r="10"/><path d="m16 12-4-4-4 4M12 16V8"/>',
 shield:'<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
 download:'<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
 box:'<path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5M12 22V12"/>',
 server:'<rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01M6 18h.01"/>',
 list:'<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',info:'<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
 alert:'<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4M12 17h.01"/>',
 cpu:'<rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2M15 20v2M2 15h2M2 9h2M20 15h2M20 9h2M9 2v2M9 20v2"/>',
 hdd:'<path d="M22 12H2M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11zM6 16h.01M10 16h.01"/>',
 coffee:'<path d="M10 2v2M14 2v2M16 8a1 1 0 0 1 1 1v8a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4V9a1 1 0 0 1 1-1h14a4 4 0 1 1 0 8h-1"/>',
 upload:'<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12"/>',cloud:'<path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>'};
function ic(n,c){const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('class','ic'+(c?' '+c:''));
  s.setAttribute('fill','none');s.setAttribute('stroke','currentColor');s.setAttribute('stroke-width','2');s.setAttribute('stroke-linecap','round');s.setAttribute('stroke-linejoin','round');s.setAttribute('aria-hidden','true');s.innerHTML=ICONS[n]||'';return s}
document.querySelectorAll('i[data-ic]').forEach(i=>i.replaceWith(ic(i.dataset.ic,i.className)));

async function api(p,b){const r=await fetch(p,b===undefined?{}:{method:'POST',headers:{'X-ScanHub':'1','Content-Type':'application/json'},body:JSON.stringify(b)});const d=await r.json();if(d.error){alert(d.error);throw d.error}return d}
let P=[],cur=null,es=null,n=0,follow=true,pending=null;
const XT=['aikido','bandit','gosec','brakeman','spotbugs','psalm','phpstan','phpcs','devskim','securityscan'],ALLT=['semgrep','codeql','sonarqube','snyk','bearer',...XT],INSK={sonarqube:'sonar'};
const REL={aikido:[],bandit:['python'],gosec:['go'],brakeman:['ruby'],spotbugs:['java-kotlin'],psalm:['php'],phpstan:['php'],phpcs:['php'],devskim:['csharp'],securityscan:['csharp']};
const LT={semgrep:['Java','Kotlin','Scala','JavaScript','TypeScript','Python','Go','Ruby','PHP','C#','C / C++','Rust','Swift','Terraform','Docker / YAML'],
  codeql:['Java / Kotlin','JavaScript / TypeScript','Python','Go','C / C++','C#','Ruby','Swift','Rust','GitHub Actions'],
  sonarqube:['Java','Kotlin','Scala','JavaScript / TypeScript','Python','PHP','C#','VB.NET','C / C++','Go','Ruby','Swift','HTML / CSS','XML','Terraform','Docker'],
  snyk:['Java','Kotlin','Scala','JavaScript / TypeScript','Python','Go','C#','PHP','Ruby','Swift / Obj-C','C / C++','Rust'],
  bearer:['JavaScript / TypeScript','Java','Kotlin','Ruby','PHP','Python','Go'],
  aikido:['JavaScript / TypeScript','Python','Java','Kotlin','Go','PHP','Ruby','C#','Swift','Rust','and more (cloud)'],
  bandit:['Python'],gosec:['Go'],brakeman:['Ruby (Rails)'],spotbugs:['Java (bytecode)'],psalm:['PHP'],phpstan:['PHP'],phpcs:['PHP'],
  devskim:['C#','VB.NET','Razor / ASPX','and many others (Java, JavaScript, Python, C / C++, Go ...)'],securityscan:['C#','VB.NET']};
const STEPS=['prepare',...ALLT,'report'];

const SC={get(){try{return JSON.parse(localStorage.getItem('sh-scroll')||'{}')}catch(e){return{}}},set(o){try{localStorage.setItem('sh-scroll',JSON.stringify(o))}catch(e){}}};
let RS=null,svT=null,HOLD=false;
const A0=+(localStorage.getItem('sh-aside')||0);let ARS=A0>0,AT0=Date.now();
(function(){const a=document.querySelector('aside');if(!a)return;['wheel','touchstart','mousedown','keydown'].forEach(e=>a.addEventListener(e,()=>{ARS=false},{passive:true}));
const iv=setInterval(()=>{if(!ARS||Date.now()-AT0>3000){ARS=false;clearInterval(iv);return}if(a.scrollHeight>a.clientHeight)a.scrollTop=A0},80);
a.addEventListener('scroll',()=>{if(ARS)return;clearTimeout(a._t);a._t=setTimeout(()=>{try{localStorage.setItem('sh-aside',a.scrollTop)}catch(e){}},120)});
addEventListener('pagehide',()=>{if(!ARS)try{localStorage.setItem('sh-aside',a.scrollTop)}catch(e){}})})();
function svScroll(now){clearTimeout(svT);const go=()=>{if(RS||HOLD)return;const o=SC.get(),a=document.querySelector('aside'),m=$('#main'),L=$('#log');if(cur&&m)o[cur]={main:m.scrollTop,log:L?L.scrollTop:0,bottom:follow};SC.set(o)};now?go():svT=setTimeout(go,150)}
function rsPrep(id){const o=SC.get()[id];RS=o?{id,main:o.main||0,log:o.log||0,bottom:o.bottom!==false,t0:Date.now(),mainDone:false,logDone:false}:null;if(RS&&!RS.bottom){follow=false;sfol()}}
setInterval(()=>{if(!RS)return;if(RS.id!=cur){RS=null;return}const m=$('#main'),L=$('#log'),late=Date.now()-RS.t0>2500;
  if(!RS.mainDone&&m){m.scrollTop=RS.main;if(Math.abs(m.scrollTop-RS.main)<3||late)RS.mainDone=true}
  if(!RS.logDone&&L){if(RS.bottom)RS.logDone=true;else{L.scrollTop=RS.log;if(Math.abs(L.scrollTop-RS.log)<3||late)RS.logDone=true}}
  if(RS.mainDone&&RS.logDone)RS=null},120);
let LSIG='';
async function load(keep){P=await api('/api/projects');FL=await api('/api/folders');const sig=JSON.stringify([P,FL,cur]);if(!keep||sig!==LSIG){LSIG=sig;renderList()}if(cur&&!P.find(p=>p.snap.id==cur))cur=null;if(!keep){let sv=null;try{sv=sessionStorage.getItem('sh-cur')}catch(e){}show(cur||(sv&&P.find(p=>p.snap.id==sv)?sv:null))}}
let FL=[],curF='',CLIP=null;
const FOLD=()=>{try{return new Set(JSON.parse(localStorage.getItem('sh-fold')||'[]'))}catch(e){return new Set()}},setFold=x=>{try{localStorage.setItem('sh-fold',JSON.stringify([...x]))}catch(e){}};
const parentOf=f=>f.includes('/')?f.slice(0,f.lastIndexOf('/')):'',baseOf=f=>f.slice(f.lastIndexOf('/')+1);
const projFolder=id=>((P.find(p=>p.snap.id==id)||{}).folder||'');
async function dropOn(folder,e){e.preventDefault();e.stopPropagation();document.querySelectorAll('.drop').forEach(x=>x.classList.remove('drop'));let d;try{d=JSON.parse(e.dataTransfer.getData('text/x-sh'))}catch(x){return}
  if(d.t==='p'){await api(d.copy||e.altKey?'/api/copy':'/api/move',{ids:[d.id],folder})}
  else if(d.t==='f'){if(d.id===folder||folder===d.id||folder.startsWith(d.id+'/'))return;const to=(folder?folder+'/':'')+baseOf(d.id);if(to!==d.id)await api('/api/folder',{op:'move',path:d.id,to})}
  if(folder){const c=FOLD();c.delete(folder);setFold(c)}load(true)}
let _as=0;document.querySelector('aside').addEventListener('dragover',e=>{if(![...(e.dataTransfer.types||[])].includes('text/x-sh'))return;const a=e.currentTarget,r=a.getBoundingClientRect(),z=70;
  const v=e.clientY<r.top+z?-(r.top+z-e.clientY):e.clientY>r.bottom-z?(e.clientY-(r.bottom-z)):0;if(v)a.scrollTop+=Math.max(-28,Math.min(28,v/2))},true);
const dz=(el,folder)=>{el.ondragover=e=>{e.preventDefault();e.stopPropagation();el.classList.add('drop');e.dataTransfer.dropEffect=e.altKey?'copy':'move'};el.ondragleave=()=>el.classList.remove('drop');el.ondrop=e=>dropOn(folder,e);return el};
function renderList(){const l=$('#list'),col=FOLD(),rows=[];
  const cnt=f=>P.filter(p=>(p.folder||'')===f||(p.folder||'').startsWith(f+'/')).length;
  const projRow=(p,d)=>{const r=h('div',{class:'proj'+(p.snap.id==cur?' on':''),draggable:'true',style:'margin-left:'+(d*14)+'px',onclick:()=>{curF=p.folder||'';show(p.snap.id)},title:p.name+(p.folder?'  ('+p.folder+')':''),
      ondragstart:e=>{e.dataTransfer.setData('text/x-sh',JSON.stringify({t:'p',id:p.snap.id}));e.dataTransfer.effectAllowed='copyMove'}},
      h('span',{class:'av'},(p.name.trim()[0]||'?').toUpperCase(),h('i',{class:'dot'+(p.snap.running?' run':'')})),h('div',{class:'meta'},h('div',{class:'nm'},p.name),h('small',{},p.snap.running?'running...':(p.last?'last: '+p.last.time:'not run yet'))));return r};
  const walk=(f,d)=>{for(const fo of FL.filter(x=>parentOf(x)===f).sort((a,b)=>a.localeCompare(b))){const open=!col.has(fo);
      const r=h('div',{class:'fold'+(curF===fo?' on':''),draggable:'true',style:'margin-left:'+(d*14)+'px',title:fo+'  (drag projects here; Alt = copy)',
        onclick:()=>{curF=fo;const c=FOLD();open?c.add(fo):c.delete(fo);setFold(c);renderList();tool()},
        ondragstart:e=>{e.dataTransfer.setData('text/x-sh',JSON.stringify({t:'f',id:fo}));e.dataTransfer.effectAllowed='move'}},
        h('span',{class:'arw'},ic(open?'chevD':'chevR','sm')),h('span',{class:'ico'},ic(open?'folderOpen':'folder')),h('span',{class:'nm'},baseOf(fo)),h('small',{},String(cnt(fo))));
      rows.push(dz(r,fo));if(open)walk(fo,d+1)}
    for(const p of P.filter(p=>(p.folder||'')===f))rows.push(projRow(p,d))};
  walk('',0);
  if(!P.length&&!FL.length)rows.push(h('small',{class:'mu'},'No projects yet'));
  l.replaceChildren(...rows);dz(l,'');tool();if(!l.classList.contains('ready'))setTimeout(()=>l.classList.add('ready'),700)}
function tool(){const t=$('#ftool');if(!t)return;const b=(txt,tip,fn,dis)=>{const x=h('button',{class:'g sm',title:tip,onclick:fn},txt);if(dis)x.disabled=true;return x};
  const sel=cur&&P.find(p=>p.snap.id==cur);
  t.replaceChildren(
    b(ic('folderPlus'),'New folder'+(curF?' inside '+curF:' at the top'),async()=>{const n=prompt('Folder name'+(curF?' (inside '+curF+')':''));if(!n||!n.trim())return;await api('/api/folder',{op:'create',path:(curF?curF+'/':'')+n.trim()});load(true)}),
    b('Copy','Copy the open project (then Paste into a folder)',()=>{CLIP={mode:'copy',ids:[cur]};tool()},!sel),
    b('Cut','Move the open project (then Paste into a folder)',()=>{CLIP={mode:'cut',ids:[cur]};tool()},!sel),
    b('Paste',CLIP?('Paste '+CLIP.mode+' into '+(curF||'the top level')):'Nothing copied yet',async()=>{if(!CLIP)return;const m=CLIP.mode;await api(m==='copy'?'/api/copy':'/api/move',{ids:CLIP.ids,folder:curF});if(m==='cut')CLIP=null;load(true)},!CLIP),
    b(ic('pencil'),'Rename the selected folder',async()=>{const n=prompt('New name for '+curF,baseOf(curF));if(!n||!n.trim()||n.trim()===baseOf(curF))return;const to=(parentOf(curF)?parentOf(curF)+'/':'')+n.trim();await api('/api/folder',{op:'move',path:curF,to});curF=to;load(true)},!curF),
    b(ic('trash'),'Delete the selected folder (its projects move up, nothing is deleted from disk)',async()=>{if(!confirm('Delete folder "'+curF+'"?\nIts projects and sub-folders move up one level. Nothing is deleted from disk.'))return;await api('/api/folder',{op:'delete',path:curF});curF=parentOf(curF);load(true)},!curF),
    h('small',{class:'mu fpath'},(CLIP?CLIP.mode+': '+((P.find(p=>p.snap.id==CLIP.ids[0])||{}).name||'')+'  |  ':'')+'in: '+(curF||'top level')))}
async function chips(){const c=await api('/api/config');const up=c.sonar_status==='UP';
  const ent=Object.entries(c.found),have=ent.filter(e=>e[1]).length,pop=h('div',{id:'toolpop'},...ent.map(([k,v])=>h('span',{class:'chip'+(v?'':' no'),title:v||'not installed - it installs when a scan needs it, or from Setup'},[k+' ',ic(v?'check':'x','sm')])));
  const tb=h('span',{class:'chip'+(have>=5?'':' no'),style:'cursor:pointer',title:'Installed tools - click to see all',onclick:e=>{e.stopPropagation();pop.classList.toggle('show')}},['tools '+have+'/'+ent.length+' ',ic('chevD','sm')]);
  document.onclick=e=>{if(!pop.contains(e.target))pop.classList.remove('show')};
  $('#chips').replaceChildren(tb,pop,
    h('span',{class:'chip'+(up?'':' no'),style:'cursor:pointer',title:up?'SonarQube server is running':'SonarQube is not running - click to start it or open Setup',onclick:()=>sqClick(c)},['sonarqube server ',ic(up?'check':'x','sm')]));
  $('#ver').title=c.build;return c}
async function sqClick(c){if(c.sonar_status==='UP')return;await openSetup();if(c.sonar_mode==='docker'||c.sonar_mode==='direct')await startSonar()}
let sMode=null,sES=null,sN=0,sIds=[],sWas=false,pDirs=[],pOS='';
async function openSetup(mode){
  const s=await api('/api/setup'+(mode?'?mode='+mode:''));sMode=s.mode;sIds=[];
  const B=$('#setupBody');
  const card=(v,t,d,note)=>h('div',{class:'mcard'+(s.mode==v?' on':''),role:'radio','aria-checked':s.mode==v?'true':'false',tabindex:0,onclick:()=>{if(s.mode!=v)openSetup(v)},
    onkeydown:e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();if(s.mode!=v)openSetup(v)}}},h('b',{},t),h('span',{},d),...(note?[h('em',{},note)]:[]));
  const low=s.disk.free_pct<15&&s.mode!=='external';
  B.replaceChildren(
    h('div',{},'This computer: '+s.os_label+'  |  Java: '+(s.java||'not found')+'  |  Docker: '+(s.docker?'found':'not found')+'  |  free disk: '+s.disk.free_gb+' GB ('+s.disk.free_pct+'%)'),
    ...(low?[h('div',{class:'bad',style:'margin-top:4px'},'Disk is more than 85% full. SonarQube\'s search engine would normally refuse to start; ScanHub switches its disk check off so it can, but free some space when you can.')]:[]),
    h('div',{style:'margin-top:10px;color:var(--text)'},'How should ScanHub run SonarQube and the tools?'),
    h('div',{class:'mcards'},
      card('docker','Docker','SonarQube and the tools with an official image run as containers. Easy to remove.',s.docker?'':'Docker not found: install it first'),
      card('direct','Direct install','Everything is downloaded into the Tools folder next to ScanHub (SonarQube about 1 GB, needs Java 17+, fetched if missing).',''),
      card('external','I run SonarQube myself','On this or another server. ScanHub will not start it; set the URL in Settings.','')),
    h('div',{style:'margin-top:10px;color:var(--text)'},'Steps (tick what you want ScanHub to do):'),
    ...s.steps.map(x=>{const can=!!(x.cmd||x.internal);const a={type:'checkbox',id:'st_'+x.id};if(!x.present&&can)a.checked='';if(!can)a.disabled='';const cb=h('input',a);sIds.push(x.id);
      return h('div',{class:'srow'},cb,h('div',{},h('span',{},x.title+'  '),h('span',{class:x.present?'ok':'bad'},x.present?'✓ ready':(x.id==='codeql-packs'?'':'✗ missing')),h('span',{id:'ss_'+x.id,class:'muted'}),
        ...(x.id==='aikido'?[h('div',{style:'margin-top:6px'},h('small',{},'Aikido API key: '),(()=>{const k=h('input',{type:'password',id:'aikKey',placeholder:'paste your Aikido API key',style:'width:300px'}),m=h('small',{id:'aikMsg',style:'margin-left:8px'},''),
          b=h('button',{onclick:async()=>{if(!k.value.trim()){m.textContent='paste the key first';return}await api('/api/config',{aikido_key:k.value.trim()});k.value='';m.textContent='saved on this computer';m.style.color='var(--ok,#16a34a)'}},'Save key');
          api('/api/config').then(c=>{if(c.aikido_key_set)m.textContent='(a key is already saved)'}).catch(()=>{});const w=h('span',{});w.append(k,b,m);return w})())]:[]),
        ...(x.id==='codeql-packs'?[h('details',{class:'cqpk',style:'margin-top:6px'},h('summary',{style:'font-weight:500;font-size:12.5px'},'Languages ('+s.packs.length+' query packs) - tick the ones you need'),
          h('table',{style:'width:100%;border-collapse:collapse;margin-top:6px;font-size:12px'},h('tr',{class:'muted',style:'text-align:left'},h('th',{},''),h('th',{},'Pack'),h('th',{},'Language'),h('th',{},'Files'),h('th',{},'What it finds')),
            ...s.packs.map(pk=>{const a={type:'checkbox',class:'cqp',value:pk.id};if(pk.id==='java')a.checked='';return h('tr',{style:'border-top:1px solid var(--line);vertical-align:top'},
              h('td',{style:'padding:5px 6px'},h('input',a)),h('td',{style:'padding:5px 6px;font-family:ui-monospace,Menlo,Consolas,monospace'},'codeql/'+pk.id+'-queries'),
              h('td',{style:'padding:5px 6px;white-space:nowrap'},pk.lang),h('td',{style:'padding:5px 6px'},pk.files),h('td',{style:'padding:5px 6px'},pk.finds))})))]:[]),
        ...(x.cmd&&x.id!=='codeql-packs'?[h('small',{},'$ '+(Array.isArray(x.cmd[0])?x.cmd.map(c=>c.join(' ')).join(' && '):x.cmd.join(' ')))]:[]),...(x.internal&&x.how?[h('small',{},x.how)]:[]),
        ...(!can&&!x.present?[h('small',{style:'color:var(--warn)'},'install yourself: '+x.manual)]:[])))}));
  if(!$('#dSetup').open)$('#dSetup').showModal();
  $('#sStart').style.display=s.mode==='external'?'none':'';
  connectSetup()}
async function openPaths(){const t=await api('/api/toolpaths');pOS=t.os;pDirs=[...new Set(t.rows.filter(r=>r.how==='Tools'&&r.dir).map(r=>r.dir))];
  const cls={Tools:'ok',system:'ok',docker:'ok',missing:'bad'};
  $('#pBody').replaceChildren(h('div',{},'Tools folder: ',h('code',{},t.tools_dir)),h('div',{style:'margin-top:4px'},'ScanHub runs every tool from these paths (Tools/tools.json), so nothing has to be on PATH. Add them to PATH only if you want to run them yourself.'),
    h('table',{class:'ptab'},h('tr',{},h('th',{},'Tool'),h('th',{},'From'),h('th',{},'Path')),
      ...t.rows.map(r=>h('tr',{},h('td',{},r.name),h('td',{class:cls[r.how]||''},r.how),h('td',{},h('code',{},r.how==='docker'?r.value:(r.path||'-')))))));
  if(!$('#dPaths').open)$('#dPaths').showModal()}
function cpPaths(){if(!pDirs.length){alert('No tool is installed in the Tools folder yet');return}
  const line=pOS==='windows'?'setx PATH "%PATH%;'+pDirs.join(';')+'"':'export PATH="'+pDirs.join(':')+':$PATH"';navigator.clipboard.writeText(line).then(()=>alert('Copied:\n'+line))}
function connectSetup(){
  if(sES)sES.close();sN=0;sWas=false;$('#slog').replaceChildren();sES=new EventSource('/api/logs?id=_setup&from=0');
  sES.addEventListener('log',e=>{const L=$('#slog');JSON.parse(e.data).forEach(([lv,t])=>{if(t==='')return;const d=h('div',{class:'l-'+lv});d.textContent=t;L.append(d)});L.scrollTop=L.scrollHeight});
  sES.addEventListener('status',e=>{const s=JSON.parse(e.data);sIds.forEach(i=>{const el=$('#ss_'+i);if(el)el.textContent=s.steps[i]?'  ['+s.steps[i]+']':''});$('#sRun').disabled=s.running;$('#sStop').disabled=!s.running;$('#sStart').disabled=s.running;if(!s.running){chips();if(sWas&&!$('#dPaths').open)openPaths()}sWas=s.running});
  sES.onerror=()=>{sES.close()}}
async function runSetup(){const steps=sIds.filter(i=>{const e=$('#st_'+i);return e&&e.checked&&!e.disabled});if(!steps.length){alert('Tick at least one step');return}
  await api('/api/setup/run',{steps,mode:sMode,packs:[...document.querySelectorAll('.cqp:checked')].map(e=>e.value).join(',')||'java'})}
async function startSonar(){if(sMode&&sMode!=='external'){await api('/api/config',{sonar_mode:sMode})}await api('/api/sonar/start',{})}
let xId=null;
async function openExport(id){xId=id;$('#xMsg').textContent='';const l=await api('/api/toolfiles?id='+id);const box=$('#xFiles');box.replaceChildren();
  l.forEach(t=>{const a=h('input',{type:'checkbox','data-t':t.tool});if(t.exists)a.checked=true;else a.disabled=true;
    box.append(h('label',{style:'display:flex;gap:10px;align-items:center;margin:4px 0;color:inherit;opacity:'+(t.exists?1:.5)},a,h('b',{style:'width:90px'},t.tool),
      h('span',{class:'muted'},t.exists?t.file+' - '+(t.count==null?'unreadable':t.count+' findings')+' - '+t.time:t.file+' (not created'+(t.tool=='Aikido'?' - run the Aikido scan, or export a SARIF from Aikido and save it here as <name>_aikido.sarif':'')+')')))});
  $('#dExp').showModal()}
async function doExport(){const tools=[...document.querySelectorAll('#xFiles input:checked')].map(e=>e.dataset.t);if(!tools.length){alert('Tick at least one tool');return}
  $('#xMsg').textContent='Generating...';$('#xGo').disabled=true;
  try{await api('/api/run',{id:xId,steps:[],report_only:true,opts:{tools,context:+$('#xCtx').value,tol:+$('#xTol').value}})}catch(e){$('#xGo').disabled=false;$('#xMsg').textContent='';return}
  for(let i=0;i<120;i++){await new Promise(r=>setTimeout(r,700));const p=(await api('/api/projects')).find(x=>x.snap.id==xId);if(p&&!p.snap.running){
    const f=p.snap.files.find(x=>x.endsWith('_combined_report.html'));$('#xMsg').replaceChildren(f?h('a',{href:'/api/file?id='+xId+'&name='+encodeURIComponent(f)+'&view=1',target:'_blank'},['Open the report ',ic('ext','sm')]):'Done (see the log).');break}}
  $('#xGo').disabled=false;load(true)}
async function closeSetup(){if(sES){sES.close();sES=null}$('#dSetup').close();await api('/api/config',{setup_done:'1'});chips()}

function show(id){
  if(cur!=null)svScroll(true);cur=id;try{id?sessionStorage.setItem('sh-cur',id):sessionStorage.removeItem('sh-cur')}catch(e){}renderList();if(es){es.close();es=null}
  const m=$('#main');const p=P.find(x=>x.snap.id==id);
  if(!p){m.replaceChildren(P.length?h('div',{class:'empty'},h('div',{class:'big'},ic('shield')),h('h2',{},'Select a project'),h('p',{},'Choose a project from the list on the left to see its sources, scan options and reports - or create a new one.'),h('button',{onclick:openNew},'+ New project')):h('div',{class:'empty'},h('div',{class:'big'},ic('shield')),h('h2',{},'No project yet'),h('p',{},'Create a project, drop your WAR / JAR / APK and let Semgrep, CodeQL and SonarQube do the rest.'),h('button',{onclick:openNew},'+ New project')));return}
  const drop=h('div',{id:'drop'},'Drop one or more WAR / JAR / EAR / APK / ZIP files here (or click) - they are added to the sources');
  const fi=h('input',{type:'file',hidden:'',multiple:''});
  drop.onclick=()=>fi.click();fi.onchange=()=>fi.files.length&&upAll(p.snap.id,[...fi.files],drop);
  drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')};drop.ondragleave=()=>drop.classList.remove('over');
  drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');const fs=dropFiles(e.dataTransfer);fs.length&&upAll(p.snap.id,fs,drop)};
  const sp=h('textarea',{rows:Math.max(2,Math.min(6,(p.sources||[]).length+1)),spellcheck:'false',placeholder:'Sources, one file or folder path per line'});sp.value=(p.sources||(p.source?[p.source]:[])).join('\n');
  const SK='sh-sel-'+id;let saved=[];try{saved=JSON.parse(localStorage.getItem(SK)||'[]')}catch(e){}
  const ftipHide=()=>{const t=document.getElementById('ftip');if(t)t.remove()};
  const ftip=(el,k,L)=>{ftipHide();const t=h('div',{id:'ftip',class:'ftip'},h('b',{},k+' supports'),h('div',{},L.join(', ')));document.body.append(t);
    const r=el.getBoundingClientRect(),w=t.offsetWidth,hh=t.offsetHeight;let x=Math.min(Math.max(8,r.left+r.width/2-w/2),innerWidth-w-8),y=r.top-hh-10,up=true;if(y<8){y=r.bottom+10;up=false}
    t.style.left=x+'px';t.style.top=y+'px';t.classList.toggle('dn',!up);t.style.setProperty('--ax',(r.left+r.width/2-x)+'px');requestAnimationFrame(()=>t.classList.add('on'))};
  const lang=k=>{const L=LT[k]||[];if(!L.length)return '';if(L.length===1)return h('small',{class:'lg',title:'Language this tool scans'},L[0]);
    return h('button',{type:'button',class:'inf',onmouseenter:e=>ftip(e.currentTarget,k,L),onmouseleave:()=>ftipHide(),onfocus:e=>ftip(e.currentTarget,k,L),onblur:()=>ftipHide(),onclick:e=>{e.preventDefault();e.stopPropagation();const x=document.getElementById('lgp');if(x){const same=x.dataset.k===k;x.remove();if(same)return}
      const p=h('div',{id:'lgp',class:'lgp'},h('b',{},k+' supports'),h('div',{},L.join(', ')));p.dataset.k=k;e.currentTarget.parentNode.after(p)}},'i')};
  const cb=(k)=>{const a={type:'checkbox',id:'c_'+k,hidden:''};if(saved.includes(k))a.checked='';const inp=h('input',a);
    const lab=h('label',{class:'tool'+(a.checked===''?' on':''),id:'tl_'+k,title:k=='snyk'?'Snyk Code uploads the source code to Snyk\'s cloud':k=='aikido'?'Aikido uploads the source code to Aikido\'s cloud':'Click to select / unselect'},inp,h('span',{class:'tk'},ic('check')),h('span',{class:'tn'},k),
      (k=='snyk'||k=='aikido')?h('span',{class:'cloud'},'cloud'):'',h('small',{id:'cl_'+k,class:'ts'},''),lang(k));
    inp.onchange=()=>{selSync(id)};setTimeout(()=>selSync(id),0);return lab};
  m.replaceChildren(
  h('section',{class:'card'},
    h('div',{class:'row'},h('div',{class:'title'},p.name),h('span',{class:'sp',style:'flex:1'}),h('button',{class:'g',onclick:async()=>{if(confirm('Delete this project?\n\nThis deletes its results, reports, logs and work files from disk.\nYour source files are NOT deleted.')){const r=await api('/api/delete',{id,files:true});cur=null;load();alert('Deleted '+r.files+' item(s), freed '+r.freed)}}},'Delete'),h('button',{class:'g',title:'Delete the scan work files (extracted copy, CodeQL database, caches). Reports and results stay.',onclick:async()=>{const r=await api('/api/clean',{id});alert('Cleaned, freed '+r.freed)}},'Clean')),
    h('div',{class:'muted'},'Reports folder: '+p.dest),h('h3',{},'Sources'),drop,
    h('div',{class:'row'},sp,h('button',{class:'g',onclick:async()=>{await api('/api/source',{id,source:sp.value});await load(1);show(id)}},'Set sources'),h('button',{class:'g',onclick:async()=>{const f=await pickFolder();if(f){sp.value=(sp.value.trim()?sp.value.trim()+'\n':'')+f;await api('/api/source',{id,source:sp.value});await load(1);show(id)}}},'Pick folder...'))),
  h('section',{class:'card'},h('h3',{},'Scan'),
    h('div',{class:'selbar'},h('b',{},'Tools'),h('span',{id:'selcnt',class:'muted'},'none selected'),h('span',{class:'sp'}),
      h('button',{class:'g sm',onclick:()=>selSet(id,k=>true),title:'Select every tool'},'All'),h('button',{class:'g sm',onclick:()=>selSet(id,k=>(CINFO[id]||{}).installed&&CINFO[id].installed[INSK[k]||k]),title:'Only tools already installed'},'Installed'),
      h('button',{class:'g sm',onclick:()=>selSet(id,k=>['semgrep','codeql','sonarqube'].includes(k)||(((CINFO[id]||{}).langs||[]).some(x=>(REL[k]||[]).includes(x)))),title:'The main scanners plus the tools that match the languages found'},'Recommended'),
      h('button',{class:'g sm',onclick:()=>selSet(id,k=>false),title:'Unselect everything'},'None')),
    h('div',{class:'tools'},...ALLT.map(cb)),
    h('div',{class:'row'},h('button',{id:'run',onclick:()=>run(id,false)},ic('play'),' Run scan'),h('button',{id:'regen',class:'g',title:'Rebuild the combined report from the results already on disk, without scanning again',onclick:()=>api('/api/run',{id,steps:[],report_only:true})},ic('refresh'),' Regenerate report'),h('button',{id:'rep',class:'g',onclick:()=>openExport(id)},'Export report…'),h('button',{id:'stop',class:'r',onclick:()=>api('/api/cancel',{id})},'Stop')),
    cmdPanel(id)),
  h('section',{class:'card'},h('div',{id:'steps',class:'row'}),h('div',{id:'files',class:'row'}),
    ));
  rsPrep(id);setStatus(p.snap);n=0;LOG=[];LF='all';LQ='';LTAGS=new Set();ensureTerm();ltabs();lredraw();connect(id)}

let LOG=[],LF='all',LQ='',LTAGS=new Set();const LMAX=1500;  // lines kept on screen (layout cost grows with every line); LOG keeps the rest for search, filters and copy
const TCOL={prepare:'#94a3b8',semgrep:'#38bdf8',codeql:'#4ade80',sonarqube:'#fbbf24',snyk:'#c084fc',bearer:'#f472b6',report:'#2dd4bf'};
const tcol=t=>TCOL[t]||('hsl('+([...t].reduce((a,c)=>a+c.charCodeAt(0)*7,0)%360)+',70%,65%)');
function kcls(lv,t){if(lv!=='out'&&lv!=='info')return '';if(/\b(error|fail(ed|ure)?|exception|traceback|fatal|denied|cannot)\b/i.test(t))return ' k-err';if(/\bwarn(ing)?\b/i.test(t))return ' k-warn';if(/\b(finding|vulnerab\w*|issues?)\b/i.test(t))return ' k-hit';if(/\b(done|finished|success\w*|completed?|✓)\b/i.test(t))return ' k-ok';return ''}
function lineEl(r){const d=h('div',{class:'ln l-'+r[0]+kcls(r[0],r[1])});if(r[2]){const b=h('span',{class:'tg'},r[2]);b.style.color=b.style.borderColor=tcol(r[2]);d.append(b)}const t=h('span',{});t.textContent=r[1];d.append(t);return d}
const lmatch=r=>(LF==='all'||r[2]===LF)&&(!LQ||r[1].toLowerCase().includes(LQ));
function ltabs(){const t=$('#ttabs');if(!t)return;t.replaceChildren(...['all',...LTAGS].map(k=>{const b=h('button',{class:LF===k?'on':'',onclick:()=>{LF=k;ltabs();lredraw()}},k);if(k!=='all')b.style.borderColor=tcol(k);return b}))}
function sfol(){const c=$('#fol'),j=$('#jump');if(c)c.checked=follow;if(j)j.style.display=follow?'none':'block'}
function lredraw(){LQ_=[];const L=$('#log');if(!L)return;const keep=L.scrollTop;L.replaceChildren(...LOG.filter(lmatch).slice(-LMAX).map(lineEl));L.scrollTop=follow?L.scrollHeight:keep;lstat()}
let LSC={a:null,n:0,e:0,w:0},LST=0,LQ_=[],LQN=false,LFT=0;
// new log lines are added once per frame (one layout + one scroll), and not at all while the tab is hidden
function lflush(){if(LFT||document.hidden)return;LFT=requestAnimationFrame(()=>{LFT=0;const L=$('#log');if(!L){LQ_=[];return}
  const q=LQ_.length>LMAX?LQ_.slice(-LMAX):LQ_;LQ_=[];if(q.length){const f=document.createDocumentFragment();q.forEach(r=>f.append(lineEl(r)));L.append(f)}
  let x=L.childElementCount-LMAX;while(x-->0)L.firstChild.remove();if(LQN){LQN=false;ltabs()}lstat0();if(follow)L.scrollTop=L.scrollHeight})}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)lflush()});
function lstat(){if(LST)return;LST=requestAnimationFrame(()=>{LST=0;lstat0()})}
function lstat0(){const e=$('#tstat');if(!e)return;if(LSC.a!==LOG||LSC.n>LOG.length)LSC={a:LOG,n:0,e:0,w:0};
  for(let i=LSC.n;i<LOG.length;i++){const r=LOG[i],k=kcls(r[0],r[1]);if(r[0]==='err'||k===' k-err')LSC.e++;else if(r[0]==='warn'||k===' k-warn')LSC.w++}LSC.n=LOG.length;const er=LSC.e,w=LSC.w;e.textContent=LOG.length+' lines'+(LOG.length>LMAX?' (last '+LMAX+' shown, search finds all)':'')+'  |  '+er+' errors  |  '+w+' warnings'+(LF!=='all'?'  |  showing: '+LF:'')}
function pad(){const T=$('#term'),R=document.documentElement.style;R.setProperty('--dock',(T&&!T.classList.contains('hid'))?(T.offsetHeight+8)+'px':'0px');const H=document.querySelector('header');if(H)R.setProperty('--hh',H.offsetHeight+'px')}
try{new ResizeObserver(()=>pad()).observe(document.querySelector('header'))}catch(e){}
addEventListener('load',pad);
function tstate(c){const T=$('#term');if(!T)return;if(c==='min')T.classList.remove('max');if(c==='max')T.classList.remove('min');T.classList.toggle(c);try{localStorage.setItem('sh-term',['min','max','hid'].find(x=>T.classList.contains(x))||'')}catch(e){}$('#showlog').style.display=T.classList.contains('hid')?'block':'none';pad()}
let TRO=null;function ensureTerm(){if(!$('#term'))document.body.append(termBox());pad();try{if(!TRO){TRO=new ResizeObserver(()=>pad());TRO.observe($('#term'))}}catch(e){}}addEventListener('resize',()=>pad());
window.addEventListener('resize',pad);
function termBox(){
  if(!$('#showlog'))document.body.append(h('button',{id:'showlog',onclick:()=>{$('#term').classList.remove('hid');$('#showlog').style.display='none'}},ic('terminal'),' Show log'));
  const T=h('div',{id:'term',class:'term',tabindex:'0'},
    h('div',{class:'tbar'},h('span',{class:'dots'},h('i',{class:'r',title:'Hide the log (button bottom-right brings it back)',onclick:()=>tstate('hid')}),h('i',{class:'y',title:'Minimize / restore',onclick:()=>tstate('min')}),h('i',{class:'g',title:'Maximize / restore (Esc)',onclick:()=>tstate('max')})),
      h('b',{},'live log'),h('span',{class:'khint',tabindex:'-1'},'?',h('div',{class:'kpop'},h('b',{},'Log keyboard shortcuts'),h('small',{},'click the log first, then press a key'),h('table',{},...KEYS.map(k=>h('tr',{},h('td',{},h('kbd',{},k[0])),h('td',{},k[1])))))),h('span',{class:'tabs',id:'ttabs'}),h('span',{class:'sp2'}),
      h('input',{type:'search',placeholder:'search...',oninput:e=>{LQ=e.target.value.toLowerCase();lredraw()}}),
      h('label',{},h('input',{type:'checkbox',id:'fol',checked:'',onchange:e=>{follow=e.target.checked;if(follow)$('#log').scrollTop=$('#log').scrollHeight;sfol()}}),' follow'),
      h('label',{},h('input',{type:'checkbox',checked:'',onchange:e=>$('#log').classList.toggle('nowrap',!e.target.checked)}),' wrap'),
      h('button',{title:'Smaller text',onclick:()=>{const L=$('#log');L.style.fontSize=(parseFloat(getComputedStyle(L).fontSize)-1)+'px'}},'A-'),
      h('button',{title:'Larger text',onclick:()=>{const L=$('#log');L.style.fontSize=(parseFloat(getComputedStyle(L).fontSize)+1)+'px'}},'A+'),
      h('button',{onclick:()=>navigator.clipboard.writeText(LOG.filter(lmatch).map(r=>(r[2]?'['+r[2]+'] ':'')+r[1]).join('\n'))},'Copy'),
      h('button',{onclick:()=>{const a=h('a',{href:URL.createObjectURL(new Blob([LOG.map(r=>(r[2]?'['+r[2]+'] ':'')+r[1]).join('\n')],{type:'text/plain'})),download:'scanhub-log.txt'});a.click()}},'Save'),
      h('button',{onclick:()=>{LOG=[];LTAGS=new Set();LF='all';ltabs();lredraw()}},'Clear')),
    h('div',{id:'log'}),h('button',{id:'jump',class:'jump',style:'display:none',onclick:()=>{follow=true;const L=$('#log');L.scrollTop=L.scrollHeight;sfol()}},ic('down','sm'),' Latest'),h('div',{class:'tstat'},h('span',{id:'tstat'},'drag the top edge to resize  -  click the log, then press ? for keyboard shortcuts')));
  T.addEventListener('keydown',tkey);
  const LG=T.querySelector('#log');LG.onscroll=()=>{svScroll();if(RS&&!RS.logDone)return;const near=LG.scrollHeight-LG.scrollTop-LG.clientHeight<30;if(near!==follow){follow=near;sfol()}};
  const rz=h('div',{class:'rsz',title:'Drag to resize'});T.prepend(rz);
  try{const hh=localStorage.getItem('sh-term-h');if(hh)T.style.setProperty('--th',hh+'px')}catch(e){}
  rz.onmousedown=e=>{e.preventDefault();rz.classList.add('drag');const mv=ev=>{const v=Math.max(110,Math.min(innerHeight*.85,innerHeight-ev.clientY));T.style.setProperty('--th',v+'px');pad()};
    const up=()=>{rz.classList.remove('drag');removeEventListener('mousemove',mv);removeEventListener('mouseup',up);try{localStorage.setItem('sh-term-h',Math.round(T.offsetHeight))}catch(e){}};addEventListener('mousemove',mv);addEventListener('mouseup',up)};
  rz.ontouchstart=e=>{const mv=ev=>{const v=Math.max(110,Math.min(innerHeight*.85,innerHeight-ev.touches[0].clientY));T.style.setProperty('--th',v+'px');pad()};
    const up=()=>{removeEventListener('touchmove',mv);removeEventListener('touchend',up)};addEventListener('touchmove',mv);addEventListener('touchend',up)};
  try{const st=localStorage.getItem('sh-term');if(st)T.classList.add(st);if(st==='hid')setTimeout(()=>{$('#showlog').style.display='block'},0)}catch(e){}
  setTimeout(()=>{ltabs();lstat();pad()},0);return T}
document.addEventListener('keydown',e=>{if(e.key==='Escape'){const T=$('#term');if(T&&T.classList.contains('max'))tstate('max')}});
const KEYS=[['Shift+?','This help'],['s','Stop the scan (graceful)'],['Shift+K','Kill the running tool forcefully'],['r','Run scan (ticked tools)'],['g','Regenerate the combined report'],['Shift+R','Restart ScanHub (stops running scans)'],
 ['f','Follow on / off'],['End','Jump to the latest line'],['Home','Jump to the top'],['/','Search the log'],['c','Clear the log'],['w','Wrap lines on / off'],['+  -','Bigger / smaller text'],
 ['y','Copy the log'],['v','Save the log to a file'],['0 - 9','Tab: 0 = all, 1... = a tool'],['m','Maximize / restore'],['n','Minimize / restore'],['h','Hide the log']];
function tnote(t){const e=$('#tstat');if(!e)return;e.textContent=t;clearTimeout(tnote.t);tnote.t=setTimeout(()=>e.textContent='drag the top edge to resize  -  click the log, then press ? for keyboard shortcuts',4000)}
function khelp(){let H=$('#khelp');if(H){H.remove();return}H=h('div',{id:'khelp',onclick:()=>H.remove()},h('b',{},'Log keyboard shortcuts (click the log first)'),h('table',{},...KEYS.map(k=>h('tr',{},h('td',{},h('kbd',{},k[0])),h('td',{},k[1])))),h('small',{},'click or press ? / Esc to close'));$('#term').append(H)}
async function tkey(e){
  if(e.metaKey||e.ctrlKey||e.altKey)return;const tg=(e.target.tagName||'');
  if(/INPUT|TEXTAREA|SELECT/.test(tg)){if(e.key==='Escape'){e.target.blur();$('#term').focus()}return}
  const k=e.key,L=$('#log'),need=()=>{if(cur==null){tnote('open a project first');return false}return true};let used=true;
  try{
  if(k==='?'){khelp()}else if(k==='Escape'){$('#khelp')&&$('#khelp').remove()}
  else if(k==='s'){if(need()){await api('/api/cancel',{id:cur});tnote('stop requested')}}
  else if(k==='K'){if(need()){await api('/api/kill',{id:cur});tnote('killed')}}
  else if(k==='r'){if(need()){if($('#run')&&$('#run').disabled)tnote('a scan is already running (s = stop)');else{await run(cur,false);tnote('scan started')}}}
  else if(k==='g'){if(need()){await api('/api/run',{id:cur,steps:[],report_only:true});tnote('regenerating the report')}}
  else if(k==='R'){if(confirm('Restart ScanHub now?\nAny running scan is stopped, the page reconnects by itself.')){await api('/api/restart',{});tnote('restarting ...');setTimeout(()=>location.reload(),4000)}}
  else if(k==='f'){follow=!follow;if(follow)L.scrollTop=L.scrollHeight;sfol();tnote('follow '+(follow?'on':'off'))}
  else if(k==='End'){follow=true;L.scrollTop=L.scrollHeight;sfol()}
  else if(k==='Home'){L.scrollTop=0}
  else if(k==='/'){const i=$('#term input[type=search]');i&&i.focus()}
  else if(k==='c'){LOG=[];LTAGS=new Set();LF='all';ltabs();lredraw()}
  else if(k==='w'){L.classList.toggle('nowrap');tnote('wrap '+(L.classList.contains('nowrap')?'off':'on'))}
  else if(k==='+'||k==='='){L.style.fontSize=(parseFloat(getComputedStyle(L).fontSize)+1)+'px'}
  else if(k==='-'){L.style.fontSize=(parseFloat(getComputedStyle(L).fontSize)-1)+'px'}
  else if(k==='y'){navigator.clipboard.writeText(LOG.filter(lmatch).map(r=>(r[2]?'['+r[2]+'] ':'')+r[1]).join('\n'));tnote('log copied')}
  else if(k==='v'){h('a',{href:URL.createObjectURL(new Blob([LOG.map(r=>(r[2]?'['+r[2]+'] ':'')+r[1]).join('\n')],{type:'text/plain'})),download:'scanhub-log.txt'}).click()}
  else if(k==='m'){tstate('max')}else if(k==='n'){tstate('min')}else if(k==='h'){tstate('hid')}
  else if(/^[0-9]$/.test(k)){const t=['all',...LTAGS][+k];if(t){LF=t;ltabs();lredraw()}}
  else used=false;
  }catch(err){tnote('failed: '+(err.message||err))}
  if(used)e.preventDefault()}

function connect(id){
  if(es)es.close();es=new EventSource('/api/logs?id='+id+'&from='+n);
  es.addEventListener('log',e=>{const L=$('#log');if(!L)return;const rows=JSON.parse(e.data);n+=rows.length;
    rows.forEach(r=>{if(r[1]==='')return;LOG.push(r);if(r[2]&&!LTAGS.has(r[2])){LTAGS.add(r[2]);LQN=true}if(lmatch(r))LQ_.push(r)});
    if(LOG.length>20000)LOG=LOG.slice(-15000);lflush()});
  es.addEventListener('status',e=>{if(cur==id)setStatus(JSON.parse(e.data))});
  es.onerror=()=>{es.close();setTimeout(()=>cur==id&&connect(id),2000)}}

function setStatus(s){
  document.body.classList.toggle('busy',!!s.running);
  const st=$('#steps');if(!st)return;
  st.replaceChildren(...STEPS.filter(k=>s.steps[k]).map(k=>h('span',{class:'pill '+s.steps[k]},k+': '+s.steps[k])));
  const f=$('#files');f.replaceChildren(...(s.files.length?[h('span',{class:'muted'},'Files:')]:[]),...s.files.map(x=>h('a',{href:'/api/file?id='+s.id+'&name='+encodeURIComponent(x)+(x.endsWith('.html')?'&view=1':''),target:'_blank'},x)),...(s.sonar_link?[h('a',{href:s.sonar_link,target:'_blank'},['SonarQube dashboard ',ic('ext','sm')])]:[]));
  ['run','rep','regen'].forEach(i=>$('#'+i)&&($('#'+i).disabled=s.running));$('#stop')&&($('#stop').disabled=!s.running)}

function toggleNav(){const r=document.documentElement;if(r.dataset.nav==='c')delete r.dataset.nav;else r.dataset.nav='c';try{localStorage.setItem('sh-nav',r.dataset.nav||'')}catch(e){}}
document.addEventListener('keydown',e=>{if(e.key==='['&&!/INPUT|TEXTAREA|SELECT/.test((document.activeElement||{}).tagName||''))toggleNav()});
let uES=null,uCur=null;
function laterKey(){try{return sessionStorage.getItem('sh-later')}catch(e){return null}}
async function updPoll(){let s;try{s=await fetch('/api/update').then(r=>r.json())}catch(e){return}
  uCur=s;const b=$('#updBtn');b.classList.toggle('g',!s.found);b.replaceChildren(ic('up'),s.found?' Update to v'+s.latest:' Update');
  if(s.found&&laterKey()!==s.latest&&!document.querySelector('dialog[open]'))showUpd(s)}
async function showUpd(s){s=s||await fetch('/api/update').then(r=>r.json());uCur=s;
  $('#uTitle').textContent=s.found?'Update available':'Updates';
  $('#uBody').replaceChildren(h('div',{style:'color:var(--text)'},s.found?'ScanHub v'+s.current+' ('+s.build+')  →  v'+s.latest+(s.commit?' ('+s.commit+(s.built?', built '+s.built:'')+')':''):'You are on v'+s.current+' ('+s.build+')'+(s.error?'':' - up to date.')),
    h('div',{style:'margin-top:4px;font-size:12px'},'Source: '+(s.source||'')),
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
  const s=await fetch('/api/update/check',{method:'POST',headers:{'X-ScanHub':'1','Content-Type':'application/json'},body:JSON.stringify({token:$('#uTok').value})}).then(r=>r.json());uCur=s;await updPoll();
  if(fromSettings&&m)m.textContent=!s.source_set?'Set the update source first and press Save.':s.error?s.error:(s.found?'v'+s.latest+' is available':'Up to date (v'+s.current+', checked '+s.checked+')');
  if(!fromSettings)await showUpd(s)}
function closeUpd(){try{if(uCur&&uCur.found)sessionStorage.setItem('sh-later',uCur.latest)}catch(e){}if(uES){uES.close();uES=null}$('#dUpd').close()}
function toggleTheme(){const r=document.documentElement;const n=r.dataset.theme==='dark'?'light':'dark';r.dataset.theme=n;try{localStorage.setItem('sh-theme',n)}catch(e){}}
let lastTa=null;
function ins(t){const ta=lastTa||$('#t_semgrep');if(!ta)return;const a=ta.selectionStart,b=ta.selectionEnd;ta.value=ta.value.slice(0,a)+t+ta.value.slice(b);ta.focus();ta.selectionStart=ta.selectionEnd=a+t.length}
function cmdPanel(id){
  const d=h('details',{},h('summary',{style:'cursor:pointer;margin-bottom:6px'},'Commands (edit the options, then press Run)'),h('div',{id:'det',class:'muted',style:'margin-bottom:6px'}));
  const chips=h('div',{class:'row'},h('span',{class:'muted'},'Drag or click a placeholder into a command:'));const box=h('div',{});
  d.append(chips,box,h('div',{class:'muted',style:'font-size:12px;margin-top:6px'},'{scan}=source folder, {out}=report file, {work}=work folder, {db}=CodeQL database, {lang}/{suite}=auto-detected CodeQL language/queries, {key}=Sonar project key, {token}=Sonar token (hidden in logs). One command per line. Lines starting with # are ignored. You can replace any option or type your own flags.'));
  api('/api/cmds?id='+id).then(c=>{
    ALLT.forEach(k=>{const ok=c.installed[INSK[k]||k],l=$('#cl_'+k),box=$('#c_'+k);if(l){l.textContent=ok?'installed':'installs on run';l.style.color=ok?'var(--ok,#16a34a)':'var(--warn,#b45309)'}
      });CINFO[id]=c;selSync(id);
    $('#det').textContent=c.detected?'Detected: '+c.detected+' - commands below are set from this (editing a command overrides it; changing the sources regenerates them).':'Add a source and the commands adapt to what is detected.';
    c.vars.forEach(v=>{const t='{'+v+'}';const ch=h('span',{class:'pill',draggable:'true',style:'cursor:grab'},t);ch.ondragstart=e=>e.dataTransfer.setData('text/plain',t);ch.onclick=()=>ins(t);chips.append(ch)});
    ALLT.forEach(k=>{const ta=h('textarea',{id:'t_'+k,rows:k=='codeql'?3:2,spellcheck:'false'});ta.value=c.cmds[k];ta.onfocus=()=>lastTa=ta;
      box.append(h('div',{class:'row',style:'margin-top:8px'},h('b',{},k),h('button',{class:'g',onclick:()=>{ta.value=c.defaults[k]}},'Reset to default')),ta)})});
  return d}
const CINFO={};
function selSync(id){let n=0;ALLT.forEach(k=>{const i=$('#c_'+k),l=$('#tl_'+k);if(!i)return;if(i.checked)n++;l&&l.classList.toggle('on',i.checked)});
  const c=$('#selcnt');if(c)c.textContent=n?n+' of '+ALLT.length+' selected':'none selected - pick the tools to run';const r=$('#run');if(r)r.replaceChildren(ic('play'),n?' Run scan ('+n+')':' Run scan');
  try{localStorage.setItem('sh-sel-'+id,JSON.stringify(ALLT.filter(k=>($('#c_'+k)||{}).checked)))}catch(e){}}
function selSet(id,f){ALLT.forEach(k=>{const i=$('#c_'+k);if(i)i.checked=!!f(k)});selSync(id)}
async function run(id,ro){const all=ALLT;const steps=all.filter(k=>$('#c_'+k).checked);
  if(!ro&&!steps.length){alert('Select at least one tool first (use All, Installed or Recommended for a quick pick).');return}
  if(steps.includes('aikido')&&!ro&&!confirm('The Aikido local scanner uploads your source code to Aikido\'s cloud for analysis.\nDo not use it on client code you are not allowed to upload.\n\nRun Aikido anyway?'))return;
  if(steps.includes('snyk')&&!ro&&!confirm('Snyk Code uploads your source code to Snyk\'s cloud servers for analysis.\nDo not use it on client code you are not allowed to upload.\n\nRun Snyk anyway?'))return;
  const cmds={};all.forEach(k=>{const t=$('#t_'+k);if(t)cmds[k]=t.value});await api('/api/run',{id,steps,report_only:ro,cmds,snyk_ack:true})}
function dropFiles(dt){const it=[...(dt.items||[])],keep=[],dirs=[];[...dt.files].forEach((f,i)=>{const en=it[i]&&it[i].webkitGetAsEntry&&it[i].webkitGetAsEntry();if(en&&en.isDirectory)dirs.push(f.name);else keep.push(f)});
  if(dirs.length)alert('A browser cannot give ScanHub the path of a dropped folder ('+dirs.join(', ')+').\n\nPress "Pick folder..." or type the folder path in the Sources box.');return keep}
async function pickFolder(){const d=await api('/api/pick',{});return d.path||''}
async function upAll(id,files,box){for(const f of files)await up(id,f,box)}
function up(id,file,box){return new Promise(res=>{const x=new XMLHttpRequest();x.open('POST','/api/upload?id='+id+'&name='+encodeURIComponent(file.name));x.setRequestHeader('X-ScanHub','1');
  x.upload.onprogress=e=>box&&(box.textContent='Uploading '+file.name+' '+Math.round(e.loaded*100/e.total)+'%');
  x.onload=async()=>{const d=JSON.parse(x.responseText);if(d.error)alert(d.error);await load(1);if(cur==id)show(id);res()};x.send(file)})}

function openNew(){$('#nName').value='';$('#nDest').value='';$('#nPath').value='';pending=null;$('#nDrop').textContent='Drop files here or click';dNew.showModal()}
const nd=$('#nDrop');nd.onclick=()=>$('#nFile').click();$('#nFile').onchange=e=>setPending([...e.target.files]);
nd.ondragover=e=>e.preventDefault();nd.ondrop=e=>{e.preventDefault();setPending(dropFiles(e.dataTransfer))};
function setPending(fs){pending=fs.length?fs:null;nd.textContent=pending?'Selected: '+fs.map(f=>f.name).join(', '):'Drop files here or click';if(pending&&!$('#nName').value)$('#nName').value=fs[0].name.replace(/\.[^.]+$/,'')}
async function createProject(){const d=await api('/api/project',{name:$('#nName').value,dest:$('#nDest').value,source:$('#nPath').value,folder:curF});dNew.close();if(curF){const c=FOLD();c.delete(curF);setFold(c)}
  await load(1);cur=d.id;if(pending)await upAll(d.id,pending,null);await load(1);show(d.id)}

async function openSettings(){const c=await chips();sSem.value=c.semgrep;sCq.value=c.codeql;sSc.value=c.sonar_scanner;sJx.value=c.jadx;sCfg.value=c.semgrep_configs;sUrl.value=c.sonar_url;sTok.value='';tokSet.textContent=c.sonar_token_set?'(saved)':'(not set)';sAik.value='';aikSet.textContent=c.aikido_key_set?'(saved)':'(not set)';sAikP.value=c.aikido||'';sBuild.textContent=c.build;sUpd.value=c.update_url||'';sUpdAuto.checked=c.update_auto!=='0';sClean.checked=c.auto_clean!=='0';$('#sUpdMsg').textContent='';sLan.checked=c.lan!=='0';sLan.disabled=!c.local;
  $('#sLanInfo').replaceChildren(...(!c.local?['Network access can only be changed on the computer that runs ScanHub.']:!c.lan_on?['Now: this computer only.']:
    [c.lan_urls.length?'Open from another device: ':'Listening on all networks, no address found yet. ',...c.lan_urls.flatMap(u=>[h('code',{},u),'  ']),h('br'),'Access key: ',h('code',{},c.lan_key)]));dSet.showModal()}
async function saveSettings(){await api('/api/config',{semgrep:sSem.value,codeql:sCq.value,sonar_scanner:sSc.value,jadx:sJx.value,semgrep_configs:sCfg.value,sonar_url:sUrl.value,sonar_token:sTok.value,aikido_key:sAik.value,aikido:sAikP.value,update_url:sUpd.value,update_auto:sUpdAuto.checked?'1':'0',auto_clean:sClean.checked?'1':'0',...(sLan.disabled?{}:{lan:sLan.checked?'1':'0'})});updPoll();dSet.close();chips()}
document.querySelector('aside').addEventListener('scroll',()=>svScroll());$('#main').addEventListener('scroll',()=>svScroll());addEventListener('pagehide',()=>svScroll(true));
chips().then(c=>{if(!c.setup_done)openSetup()});load();setInterval(()=>load(1),5000);setInterval(chips,15000);setTimeout(updPoll,12000);setInterval(updPoll,60000);
</script></body></html>"""


def _req_name(line):
    line = line.split("#", 1)[0].strip()
    return re.split(r"[<>=!~\[; ]", line, 1)[0].strip() if line else ""


def _req_present(name):
    try:
        from importlib import metadata
        metadata.version(name)
        return True
    except Exception:
        pass
    if shutil.which(name):
        return True
    ub = Path.home() / ".local" / "bin" / name
    if ub.exists():
        return True
    vi = f"{sys.version_info[0]}.{sys.version_info[1]}"
    return (Path.home() / "Library" / "Python" / vi / "bin" / name).exists()


def ensure_requirements():
    """First run: pip-install anything in requirements.txt that is missing, then carry on.
    Never stops ScanHub from starting; the result is remembered until requirements.txt changes."""
    req = HERE / "requirements.txt"
    if "--no-install" in sys.argv[1:] or os.environ.get("SCANHUB_NO_INSTALL") or not req.exists():
        return
    try:
        text = req.read_text("utf-8")
        names = [n for n in (_req_name(l) for l in text.splitlines()) if n]
        stamp = HOME / "requirements.done"
        digest = hashlib.sha256(text.encode()).hexdigest()
        if stamp.exists() and stamp.read_text().strip() == digest:
            return
        missing = [n for n in names if not _req_present(n)]
        if missing:
            print(f"First run: installing missing packages from requirements.txt: {', '.join(missing)} ...")
            cmd = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check"]
            if sys.prefix == getattr(sys, "base_prefix", sys.prefix):
                cmd.append("--user")
            r = subprocess.run(cmd + missing)
            if r.returncode:
                print(f"  pip could not install everything (exit {r.returncode}). ScanHub still starts; "
                      "install them yourself with:  python3 -m pip install -r requirements.txt")
            else:
                print("  Done.")
        stamp.write_text(digest)
    except Exception as e:
        print(f"  Could not check requirements.txt ({e}); continuing.")


# ───────────────────────── terminal keys ─────────────────────────
CONSOLE = {"old": None, "confirm": ("", 0)}
CONSOLE_HELP = """  Keys in this terminal (no Enter needed):
    s  stop running scans (graceful)        k  KILL running scans forcefully
    l  list projects and scan status        o  open ScanHub in the browser
    r  restart ScanHub                      u  check for an update now
    p  show the address and port            v  show the version
    c  clear the screen                     q  quit ScanHub
    ?  this help                            Ctrl+C  quit"""


def _running_jobs():
    return [(pid, j) for pid, j in list(JOBS.items()) if j.running]


def _console_restore():
    if CONSOLE["old"] is not None:
        try:
            import termios
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, CONSOLE["old"])
        except Exception:
            pass
        CONSOLE["old"] = None


def _confirm_twice(key, what):
    """Risky keys need a second press within 4 seconds."""
    k, t = CONSOLE["confirm"]
    if k == key and time.time() - t < 4:
        CONSOLE["confirm"] = ("", 0)
        return True
    CONSOLE["confirm"] = (key, time.time())
    print(f"  {what} - press {key} again within 4 seconds to confirm.")
    return False


def console_key(ch):
    ch = ch.lower() if ch not in ("?",) else ch
    run = _running_jobs()
    if ch in ("?", "h"):
        print(CONSOLE_HELP)
    elif ch == "s":
        if not run:
            print("  No scan is running.")
        for pid, j in run:
            j.cancel = True
            if j.proc:
                kill_tree(j.proc)
            j.log("Cancel requested from the terminal ...", "warn")
            print(f"  Stop requested: {PROJECTS.get(pid, {}).get('name', pid)}")
    elif ch == "k":
        if not run:
            print("  No scan is running.")
        for pid, j in run:
            j.cancel = True
            if j.proc:
                kill_tree(j.proc, force=True)
            j.log("KILLED from the terminal: the running tool was stopped forcefully.", "err")
            print(f"  KILLED: {PROJECTS.get(pid, {}).get('name', pid)}")
    elif ch == "l":
        if not PROJECTS:
            print("  No projects yet.")
        for pid, p in PROJECTS.items():
            j = JOBS.get(pid)
            st = f"RUNNING ({j.cur or 'starting'})" if j and j.running else (p.get("last", {}).get("time") and "last run " + p["last"]["time"]) or "not run yet"
            print(f"  {p['name']:<28} {st}")
    elif ch == "o":
        webbrowser.open(f"http://127.0.0.1:{CUR_PORT[0]}")
        print("  Opened the browser.")
    elif ch == "p":
        print(f"  http://127.0.0.1:{CUR_PORT[0]}   (this computer)")
        for u in lan_urls():
            print(f"  {u}   (Wi-Fi / LAN, access key: {lan_key()})")
    elif ch == "v":
        print("  " + version_line())
    elif ch == "u":
        r = check_update()
        print("  " + (f"Update available: v{r.get('latest')} (open ScanHub and press Update)" if r.get("found") else (r.get("error") or "You are up to date.")))
    elif ch == "c":
        print("\033[2J\033[H" + version_line() + f" running at http://127.0.0.1:{CUR_PORT[0]}   (press ? for keys)")
    elif ch == "r":
        if run and not _confirm_twice("r", f"{len(run)} scan(s) are running and will be stopped"):
            return
        print("  Restarting ScanHub ...")
        _console_restore()
        restart_self()
    elif ch == "q":
        if run and not _confirm_twice("q", f"{len(run)} scan(s) are running and will be stopped"):
            return
        print("  Bye.")
        for pid, j in run:
            if j.proc:
                kill_tree(j.proc, force=True)
        _console_restore()
        os._exit(0)


def console_hint():
    """Keep the key list in view: printed when a scan starts and when it ends."""
    try:
        if sys.stdin and sys.stdin.isatty() and not os.environ.get("SCANHUB_NO_KEYS"):
            print("  Keys here: s stop - k kill - l list - r restart - o open browser - u update - q quit - ? help   (no Enter needed)")
    except Exception:
        pass


def console_keys():
    """Read single key presses from the terminal ScanHub was started in (Mac / Linux / Windows)."""
    try:
        if not sys.stdin or not sys.stdin.isatty():
            return
        if IS_WIN:
            import msvcrt
            while True:
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    msvcrt.getwch()
                    continue
                console_key(ch)
        import termios, tty, select
        fd = sys.stdin.fileno()
        CONSOLE["old"] = termios.tcgetattr(fd)
        tty.setcbreak(fd)  # keys arrive at once; output and Ctrl+C keep working
        import atexit
        atexit.register(_console_restore)
        while True:
            if select.select([fd], [], [], 0.5)[0]:
                b = os.read(fd, 1)
                if not b:
                    return
                if b == b"\x1b":  # swallow arrow / function key sequences
                    while select.select([fd], [], [], 0.02)[0]:
                        os.read(fd, 1)
                    continue
                try:
                    console_key(b.decode("utf-8", "ignore"))
                except Exception as e:
                    print(f"  key failed: {e}")
    except Exception:
        _console_restore()


def main():
    if any(a in ("--version", "-v", "version") for a in sys.argv[1:]):
        print(version_line())
        return
    HOME.mkdir(parents=True, exist_ok=True)
    ensure_requirements()
    srv, port = None, PORT
    host = listen_host()
    for port in range(PORT, PORT + 20):  # first free port from PORT upward
        try:
            with socket.socket() as t:  # 0.0.0.0 can bind next to a server on 127.0.0.1:port; do not start a second ScanHub there
                t.settimeout(0.3)
                if t.connect_ex(("127.0.0.1", port)) == 0:
                    raise OSError("in use")
            srv = Server((host, port), H)
            break
        except OSError:
            print(f"Port {port} is in use, trying {port + 1} ...")
    if not srv:
        sys.exit(f"No free port in {PORT}-{PORT + 19}. Set SCANHUB_PORT to another number.")
    CUR_PORT[0], LISTEN[0] = port, host
    threading.Thread(target=update_loop, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    print(f"{version_line()} running at {url}  (Ctrl+C to stop)")
    if host != "127.0.0.1":
        lan_key()
        for u in lan_urls():
            print(f"  Wi-Fi / LAN: {u}   access key: {CFG['lan_key']}")
        if not lan_urls():
            print("  Wi-Fi / LAN: listening on all networks, but no network address was found yet")
    else:
        print("  This computer only (Settings > Network access, or start without --local, to allow other devices)")
    if sys.stdin and sys.stdin.isatty() and not os.environ.get("SCANHUB_NO_KEYS"):
        print("  Keys here: s stop - k kill - l list - r restart - o open browser - u update - q quit - ? help   (no Enter needed)")
        threading.Thread(target=console_keys, daemon=True).start()
    if not os.environ.get("SCANHUB_NO_BROWSER"):
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _console_restore()


if __name__ == "__main__":
    main()
