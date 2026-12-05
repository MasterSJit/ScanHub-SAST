#!/usr/bin/env bash
# Usage: scripts/make-release.sh [output-folder]      (default: dist/)
# Builds the update manifest (version.json) plus copies of the files ScanHub may update.
# Host the output folder anywhere (web server, shared folder, release page) and put the URL of
# version.json (or the folder path) into ScanHub > Settings > Update source.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-dist}"
mkdir -p "$OUT"
python3 - "$OUT" <<'PY'
import hashlib, json, re, shutil, sys
from pathlib import Path
out = Path(sys.argv[1])
ver = Path("VERSION").read_text().strip()
cl = Path("CHANGELOG.md").read_text(encoding="utf-8")
m = re.search(r"^## \[%s\][^\n]*\n(.*?)(?=^## \[)" % re.escape(ver), cl, re.S | re.M)
notes = (m.group(1).strip() if m else "")
files = ["scanhub.py", "VERSION", "CHANGELOG.md", "README.md", "requirements.txt", "FEATURES.md", "scripts/bump-version.sh", "scripts/make-release.sh"]
files += sorted(str(p) for p in Path("tests").glob("test_*.py"))
entries = []
for f in files:
    dst = out / f
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(f, dst)
    entries.append({"path": f, "url": f, "sha256": hashlib.sha256(Path(f).read_bytes()).hexdigest()})
(out / "version.json").write_text(json.dumps({"version": ver, "notes": notes, "files": entries}, indent=1), encoding="utf-8")
print(f"Release {ver}: {out}/version.json with {len(entries)} files")
PY
