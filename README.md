# ScanHub

One Python file, no packages to install (Python 3.8+). Works on Windows and Mac.

## Start

```
python scanhub.py          (Mac: python3 scanhub.py)
python scanhub.py --version
python scanhub.py --no-install   (skip the first-run install below)
python scanhub.py --local        (this computer only, not on Wi-Fi / LAN)
```

Opens http://127.0.0.1:8765. ScanHub listens on 0.0.0.0, so phones and other computers on the same Wi-Fi / LAN can open it too:
the terminal prints the network address (for example `http://192.168.1.44:8765`) and an **access key**. Other devices get a
login page and need that key (kept 30 days in a cookie); this computer needs none. The key and network addresses are also in
Settings > Network access (only on this computer), where network access can be switched off (restart to apply).
`SCANHUB_HOST=127.0.0.1` does the same as `--local`. macOS may ask once whether Python may accept incoming connections: allow it for
other devices to connect. Anyone with the key can run scans and commands on this computer, so share it only with people you trust.

Behind **Cloudflare Tunnel** (`cloudflared`), nginx or another reverse proxy, point it at `http://127.0.0.1:8765` (`--local` is
enough). Visitors through the domain get the same login page and need the access key, even though the tunnel connects from this
computer: only a direct `127.0.0.1` / `localhost` request with no proxy headers skips the key. On a server without a screen, the key
is printed at start and kept as `lan_key` in `~/.scanhub/config.json`.

Keys in that terminal (no Enter needed): `s` stop scans, `k` kill them forcefully, `l` list projects, `r` restart ScanHub, `o` open the browser, `u` check for update, `q` quit, `?` help.

Full feature list: [FEATURES.md](FEATURES.md).

## Requirements
ScanHub itself needs only Python 3. `requirements.txt` lists optional scanner packages (semgrep, bandit). On the first run ScanHub checks them and runs `pip install` for any that are missing before it starts; if pip fails it still starts and tells you the command to run. The result is remembered until `requirements.txt` changes. Skip it with `--no-install` or `SCANHUB_NO_INSTALL=1`.

## First time

0. A Setup dialog opens on first run (also the Setup button). Pick a mode card: **Direct install** downloads every tool into the `Tools/` folder next to `scanhub.py` (Java 21 and the .NET SDK too when a tool needs them, checksums checked where the tool publishes one), **Docker** pulls the official image for the tools that have one and puts the rest in `Tools/`, or **I run SonarQube myself**. All missing tools are ticked; untick what you do not want. Open "Languages" under CodeQL query packs to pick which of the 10 packs to download. `Tools/tools.json` records where each tool is, so nothing has to be on PATH; the "Tool paths" window (opens after a run) lists them and can copy a PATH line. A tool missing at scan time is installed then. A tool can have both a Docker image and a Tools/ copy: each scan uses the Docker image whenever Docker is actually running, otherwise the Tools/ or system copy, and the log says which one ran. Still needed by hand: Docker Desktop (admin rights) and a SonarQube token (SonarQube: avatar > My Account > Security > Generate token, then Settings in ScanHub).

1. Settings: set the SonarQube URL and token. Tool paths are found automatically; set them only if a chip at the top shows red.
2. New project: name, reports folder, then drop a WAR / JAR / EAR / APK / ZIP (or type a file/folder path).
3. Tick Semgrep / CodeQL / SonarQube, edit the commands if you want, press Run scan.

## Optional: Snyk Code (fourth scanner)

Tick "snyk (cloud)" next to the other scanners. It needs the Snyk CLI (`brew install snyk-cli` or `npm install -g snyk`) and a free Snyk account (`snyk auth` once). **Snyk Code uploads the source code to Snyk's cloud**, so ScanHub asks you to confirm every time. Do not use it on client code you are not allowed to upload.

## Optional: Bearer and Aikido

Bearer runs locally (`brew install bearer/tap/bearer`); tick "bearer" next to the other scanners. Aikido Security is a cloud service: export its findings as SARIF, save them as `<name>_aikido.sarif` in the reports folder, then use Export report.

## Export report

Press Export report: pick which tool result files to compare, how many code lines to show around each finding, then open the HTML. Inside the report you can still change the tools, expand rows, press How to fix, and mark findings (Open / False positive / Fixed ...).

## Updates

Self-update: the **Update** button (next to Setup) checks the `latest` release on GitHub. GitHub Actions (`.github/workflows/release.yml`) runs the tests on every push to main, builds `latest.zip` + `version.json` with `scripts/make-release.sh`, and puts them on that release. Press Update now: ScanHub downloads the zip, checks the zip and every file against SHA-256, keeps the old files in `.scanhub-backup/`, replaces its files and restarts. A newer version is offered; the same version from a newer push is offered too, but only to installs from the zip (not to a git checkout). ScanHub also checks by itself at start and every 6 hours and only asks. Settings > Update source can point to another `version.json` (URL or folder).

## What you get in the reports folder

```
<name>_semgrep.json   <name>_codeql.sarif   <name>_sonarqube.json
<name>_combined_report.html  (interactive: code snippets, how-to-fix popups, live tool compare)
<name>_bearer.sarif   <name>_aikido.sarif (Aikido: save its SARIF export here)
<name>_comparison.csv        <name>_scan.log
<name>_work\  (extracted files, decompiled code, CodeQL database)
```

## Extra tools needed

- jadx (decompiles APK / JAR / WAR classes): `brew install jadx`, or download from GitHub releases.
- sonar-scanner, semgrep, codeql, and a running SonarQube server (Docker).

## Commands box

Each scanner has an editable command. Drag a `{placeholder}` chip into it, or click the chip. Click "Reset to default" to go back. Your edits are saved per project.

## Versioning

Version lives in `VERSION`; history in `CHANGELOG.md`. Bump with `scripts/bump-version.sh major|minor|patch`. Run `python3 -m unittest discover tests` to check they match.
