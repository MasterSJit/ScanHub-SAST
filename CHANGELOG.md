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
