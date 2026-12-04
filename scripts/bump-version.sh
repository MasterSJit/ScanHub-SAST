#!/usr/bin/env bash
# Usage: scripts/bump-version.sh major|minor|patch
# Bumps VERSION and adds an empty CHANGELOG entry to fill in.
set -euo pipefail
cd "$(dirname "$0")/.."
IFS=. read -r MA MI PA < VERSION
case "${1:-}" in
  major) MA=$((MA+1)); MI=0; PA=0 ;;
  minor) MI=$((MI+1)); PA=0 ;;
  patch) PA=$((PA+1)) ;;
  *) echo "usage: $0 major|minor|patch" >&2; exit 1 ;;
esac
NEW="$MA.$MI.$PA"
echo "$NEW" > VERSION
python3 - "$NEW" <<'PY'
import sys, time, re
v = sys.argv[1]
t = open("CHANGELOG.md", encoding="utf-8").read()
entry = f"## [{v}] - {time.strftime('%Y-%m-%d')}\nTODO: one line about this version.\n### Changed\n- TODO\n### Deploy notes\nNone\n\n"
i = re.search(r"^## \[\d", t, re.M).start()
open("CHANGELOG.md", "w", encoding="utf-8").write(t[:i] + entry + t[i:])
PY
echo "Version is now $NEW - edit the CHANGELOG entry."
