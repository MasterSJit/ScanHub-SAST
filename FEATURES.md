# ScanHub features

## Inputs
- WAR, JAR, EAR, APK, ZIP, a folder (native "Pick folder..." button) or any single source file; several inputs at once.
- Language detection (Java, Kotlin, JS/TS, Python, Go, PHP, Ruby, Rust, C/C++, C#, Swift and more); commands adapt to what is found.
- Aikido results can be imported as SARIF or JSON.

## Scanners
- Semgrep, CodeQL (one database and analysis per language, merged), SonarQube, Snyk Code, Bearer.
- Aikido Local Scanner (optional; uploads code to Aikido; needs the binary from your Aikido account and an API key in Settings).
- Extra: Bandit, gosec, Brakeman, SpotBugs, Psalm, PHPStan, PHP_CodeSniffer. MobSF install only.
- Tools are picked with click-to-toggle cards (installed / installs on run / cloud tag), nothing selected by default, quick buttons All / Installed / Recommended / None, a live "N of 13 selected" counter, and the selection is remembered per project. Missing tools install before they run.
- Editable command per tool with placeholders and "Reset to default".

## Setup and updates
- First-run Setup widget with install buttons for every tool, for Mac, Windows and Linux.
- `requirements.txt` packages are pip-installed on the first run if missing (`--no-install` to skip).
- SonarQube start command, in-app self-update, versioned CHANGELOG, `--version`.

## Terminal keys (the terminal where ScanHub runs, no Enter needed)
- `s` stop running scans, `k` kill them forcefully, `l` list projects and status, `r` restart ScanHub, `o` open the browser, `u` check for update, `p` address, `v` version, `c` clear, `q` quit, `?` help. `r` and `q` ask for a second press when a scan is running. Turn off with `SCANHUB_NO_KEYS=1`.

## Live log
- Keyboard shortcuts inside the log (click it, press ? for the list): s stop, Shift+K force kill, r run, g regenerate report, Shift+R restart ScanHub, f follow, c clear, w wrap, y copy, v save, m/n/h size, 0-9 tabs.
- Bottom dock terminal: resize, collapse, maximize, hide; per-tool tabs and colours, search, follow, wrap, font size, copy, save, clear.

## Report
- Combined report: common versus unique findings across tools, tolerance in lines, CWE matching, tick tools to compare live.
- Expandable rows with the full message, the vulnerable line, code snippet with N lines above and below, tool table, "How to fix" popup and inline fix steps.
- Triage status per finding (saved in the browser), search, sort, group by file, severity and category filters, charts, risk score, top CWE.
- Fixed header and filter bar, dark and light themes, responsive layout, keyboard keys (`/` search, `j`/`k` move, `Enter` open, `f` fix).
- Secrets in snippets are masked by default (one button to show them).
- Export: HTML (choose tool files and context lines), CSV (with code and fix), SARIF, JSON, triage JSON, print / PDF with every finding expanded.
- "Regenerate report" rebuilds it from saved results without scanning again.

- .NET support: DevSkim and Security Code Scan scanners for C#, VB and ASP.NET (.aspx, .cshtml, .razor), installed from Setup.

- Project folders: tree view in the sidebar, drag and drop, Copy / Cut / Paste, rename and delete folders.
