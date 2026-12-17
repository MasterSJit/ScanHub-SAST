#!/usr/bin/env bash
# Usage: scripts/make-release.sh [output-folder]      (default: dist/)
# Builds latest.zip (the files ScanHub may update, plus BUILD with the commit) and version.json
# (version, commit, notes, checksums of the zip and of every file inside it).
# GitHub Actions runs this on every push to main and uploads both files to the "latest" release;
# ScanHub's Update button reads version.json from there. You can also host the folder yourself and
# put the URL of version.json (or the folder path) into ScanHub > Settings > Update source.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-dist}"
mkdir -p "$OUT"
COMMIT="${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
python3 - "$OUT" "${COMMIT:0:12}" <<'PY'
import hashlib, json, re, sys, time, zipfile
from pathlib import Path
out, commit = Path(sys.argv[1]), sys.argv[2]
ver = Path("VERSION").read_text().strip()
cl = Path("CHANGELOG.md").read_text(encoding="utf-8")
m = re.search(r"^## \[%s\][^\n]*\n(.*?)(?=^## \[)" % re.escape(ver), cl, re.S | re.M)
notes = (m.group(1).strip() if m else "")
files = ["scanhub.py", "VERSION", "CHANGELOG.md", "README.md", "requirements.txt", "FEATURES.md",
         "scripts/bump-version.sh", "scripts/make-release.sh"]
files += sorted(str(p) for p in Path("tests").glob("test_*.py"))
files += sorted(str(p) for p in Path("docs/changes").glob("*.md"))
blobs = {f: Path(f).read_bytes() for f in files if Path(f).is_file()}
blobs["BUILD"] = (commit + "\n").encode()
zp = out / "latest.zip"
with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
    for f, b in blobs.items():
        z.writestr(zipfile.ZipInfo(f, time.localtime()[:6]), b, zipfile.ZIP_DEFLATED)
entries = [{"path": f, "sha256": hashlib.sha256(b).hexdigest()} for f, b in blobs.items()]
man = {"version": ver, "commit": commit, "built": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "notes": notes,
       "zip": "latest.zip", "zip_sha256": hashlib.sha256(zp.read_bytes()).hexdigest(), "files": entries}
(out / "version.json").write_text(json.dumps(man, indent=1), encoding="utf-8")
print(f"Release {ver} ({commit}): {zp} with {len(entries)} files, {out}/version.json")
PY
