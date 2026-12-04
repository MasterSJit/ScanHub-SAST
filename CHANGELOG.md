# Changelog

Version rules (MAJOR.MINOR.PATCH, kept in `VERSION`):
- **major**: breaks something that exists (renamed/removed CLI flag or setting, changed meaning, manual migration).
- **minor**: new capability that leaves existing behaviour alone.
- **patch**: a fix or small improvement, no new feature.

Entry template (newest on top, written in the same change as the code):

```
## [x.y.z] - YYYY-MM-DD
One line: what this version is about.
### Added | Changed | Fixed | Security
### Deploy notes
```

## [0.6.0] - 2026-12-04
Collapsible sidebar and in-app updates.
### Added
- Collapsible sidebar: button in the header (or the [ key); collapsed it shows project initials with a status dot; remembered between visits.
- Updates: ScanHub checks an update source you set in Settings (a URL of version.json or a folder), at start and every 6 hours, and shows a popup when a newer version exists, with the release notes, a live log, an optional access token (private sources, not saved) and restart / backup options. Nothing installs until you press "Update now"; every file's SHA-256 is checked, the new program is compile-checked, old files are backed up to `.scanhub-backup/<version>/`, and ScanHub restarts itself and reloads the page.
- `scripts/make-release.sh` builds the update manifest and files to host.
### Changed
- Project list items show an initial badge with the status dot.
- New settings keys: update_url, update_auto.
### Deploy notes
None

## [0.5.1] - 2026-12-04
No more scary tracebacks in the terminal when a browser tab closes.
### Fixed
- Closing or refreshing the browser tab (which drops its live-log connection) no longer prints "Connection reset by peer" / "Broken pipe" tracebacks in the terminal.
### Deploy notes
None

## [0.5.0] - 2026-12-04
Light and dark themes and a redesigned, animated interface.
### Added
- Light / dark mode with a toggle in the header; follows the system setting on first visit and remembers your choice.
- Animations: cards rise in, dialogs pop with a blurred backdrop, a moving bar under the header while a scan runs, spinning "running" step pills, floating drop zone, fading log lines, hover lifts. All switched off automatically for people who prefer reduced motion.
- Empty-state screen with a New project button.
### Changed
- Redesigned layout: glass header with logo, project cards with status dots, the project page split into Sources / Scan / Live log cards, softer status chips and pills, restyled terminal-like log, dialogs, buttons and inputs. Works on narrow screens too.
### Deploy notes
None

## [0.4.0] - 2026-12-04
Optional Snyk Code as a fourth scanner.
### Added
- Snyk Code scanner (off by default, marked "cloud"): runs `snyk code test` and writes `<name>_snyk.sarif`. Its findings join the Common / Unique comparison; the report gets a Snyk column only when Snyk was run, and "Found by" shows N/4.
- Snyk uploads source code to Snyk's cloud, so ScanHub asks for confirmation each time and the server refuses a Snyk run without it.
- Setup dialog has an optional Snyk CLI step (brew install snyk-cli, or npm install -g snyk). `snyk auth` must be run once by you.
- Clear messages when Snyk is not logged in, Snyk Code is not enabled, or no supported files were found.
### Changed
- New settings key: snyk (path to the CLI, auto-found when on PATH).
### Deploy notes
None

## [0.3.0] - 2026-12-04
First-run Setup wizard and a SonarQube start command, for Mac, Windows and Linux.
### Added
- Setup dialog (opens on first run, and from the Setup button): detects the OS, Java, Docker, free disk; asks how SonarQube should run (Docker / direct install / I run it myself); installs the scanners (Homebrew on Mac, pip for Semgrep elsewhere, links for the rest), downloads CodeQL query packs, installs SonarQube Community Build directly (checksum verified) and starts it. Live log inside the dialog.
- Start SonarQube: "Start SonarQube now" button, a clickable "sonarqube server" status chip in the header, and automatic start before the SonarQube step of a scan when the server is down (Docker or direct mode).
- Direct start survives closing ScanHub; if SonarQube's search index was left damaged by an earlier failed start it is moved aside and rebuilt once; on a disk more than 85% full the search engine's disk check is switched off (it would otherwise refuse to start).
### Changed
- Tool lookup also checks Homebrew, ~/.local/bin and the Python Scripts folder, so fresh installs are found without a restart.
- New settings keys: sonar_mode, sonar_home, setup_done.
### Deploy notes
None

## [0.2.0] - 2026-12-04
Scan several inputs together, and commands adapt to what is detected.
### Added
- Several files/folders per project (drop many files at once, or one path per line); they are scanned together into one set of reports, each under its own sub-folder.
- Project detection (Java WAR/JAR, Android, JSP, PHP, Node, Python, .NET, Go, Ruby ...) from the file list, no extraction needed. Shown above the commands.
### Changed
- Commands are generated from the detection: extra Semgrep packs per language, concrete CodeQL language/queries, SonarQube Java options only for Java. Changing the sources regenerates them (hand edits to commands are reset).
- CodeQL on a project with no supported language (e.g. PHP only) is skipped with an explanation.
### Fixed
- The CodeQL query-pack check added in 0.1.2 wrongly reported an installed Java pack as missing; it now uses `codeql resolve packs`.
### Deploy notes
None

## [0.1.3] - 2026-12-04
Large WARs no longer look stuck on Semgrep.
### Added
- The live log prints "still running (Ns)" every 30s while a tool is silent.
### Changed
- Default Semgrep command adds --timeout 20, --timeout-threshold 3, --max-target-bytes 1000000 and skips *.min.js and node_modules, so huge libraries and giant decompiled files cannot stall a scan. Per-project edited commands are not changed (use Reset to default).
### Deploy notes
None

## [0.1.2] - 2026-12-04
CodeQL now explains a missing query pack instead of failing.
### Changed
- Before running CodeQL, ScanHub checks the language's query pack; if it is missing the step is skipped with the exact `codeql pack download` command to run.
### Deploy notes
None

## [0.1.1] - 2026-12-04
Start-up no longer crashes when the port is busy.
### Fixed
- ScanHub tries the next free port (up to 20) and prints the URL it picked.
### Deploy notes
None

## [0.1.0] - 2026-12-04
First version: local web app that runs Semgrep, CodeQL and SonarQube on a WAR/JAR/EAR/APK/ZIP or folder and compares the results.
### Added
- Drag and drop upload, new project with reports folder, per-scanner editable commands with placeholder chips.
- Live log (server-sent events), status pills per step, Stop button.
- Combined HTML report with Common and Unique finding tables, plus CSV.
- `python scanhub.py --version` (also `-v`, `version`), version tag in the header, "About this build" in Settings, local `/version` endpoint.
### Deploy notes
None. Needs python 3.8+, semgrep, codeql, sonar-scanner, a running SonarQube server, and jadx for APK/JAR/WAR.
