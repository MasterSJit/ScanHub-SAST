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

## [0.26.1] - 2026-12-21
ScanHub works behind Cloudflare Tunnel (cloudflared) and reverse proxies instead of answering "bad host". Details: [docs/changes/0.26.1.md](docs/changes/0.26.1.md)
### Fixed
- Opening ScanHub through a domain (cloudflared, nginx, Caddy) gave `{"error": "bad host"}`; any host name now gets the login page and works with the access key.
### Security
- Visitors through a tunnel or proxy always need the access key, even though the tunnel connects from 127.0.0.1: "this computer" now means a loopback connection with a localhost Host and no proxy headers. The key cookie is marked Secure over HTTPS.
### Deploy notes
None. The access key is printed in the terminal at start and kept as `lan_key` in `~/.scanhub/config.json`.

## [0.26.0] - 2026-12-19
ScanHub can be opened from phones and other computers on the same Wi-Fi / LAN, protected by an access key. Details: [docs/changes/0.26.0.md](docs/changes/0.26.0.md)
### Added
- Listens on 0.0.0.0 by default; the terminal prints the Wi-Fi / LAN address and an access key. Other devices see a login page and need the key; this computer needs none.
- Settings > Network access: shows the network addresses and key (only on this computer) and can switch network access off. `--local` or `SCANHUB_HOST` also choose the address.
### Security
- Other devices must send the access key (HttpOnly, SameSite=Strict cookie); the key cannot be read or changed by them; `/version` answers only this computer; the Host check still blocks DNS-rebinding pages.
### Deploy notes
macOS may ask once to allow incoming connections for Python. Start with `--local` (or untick Settings > Network access) to keep the old local-only behaviour.

## [0.25.1] - 2026-12-17
The web UI stays responsive during long scans and with big logs. Details: [docs/changes/0.25.1.md](docs/changes/0.25.1.md)
### Changed
- The log shows the last 1500 lines (the rest stays for search, filters, Copy and Save); new lines are added once per frame and not at all while the tab is hidden.
- Error / warning counters under the log are counted as lines arrive instead of rescanning the whole log each time.
- The project list is only rebuilt when something changed, and its rows animate only on first load.
- Removed the live blur behind the header and dialogs; the Update button and red chips pulse a few times instead of forever; log lines no longer keep finished animations.
### Deploy notes
None. Restart ScanHub (after running scans finish) to load the new page.

## [0.25.0] - 2026-12-17
A tool can have both a Docker image and a Tools/ copy; each scan uses the one that can run now. Details: [docs/changes/0.25.0.md](docs/changes/0.25.0.md)
### Added
- `Tools/tools.json` keeps a tool's Docker entry and its Tools/ entry side by side, instead of the last install replacing the other.
- The scan log says which copy of each tool runs (Docker image or path), and warns when a Docker image is skipped because Docker is not running.
### Changed
- When a tool has a Docker image and Docker is actually running (the engine answers, not just the `docker` command exists), the image is used, whatever the setup mode; otherwise the Tools/ copy, then the system copy.
### Deploy notes
None. Existing tools.json files keep working; the side-by-side entries appear the next time a tool is installed.

## [0.24.1] - 2026-12-17
The GitHub build now runs: its test step no longer sets a flag that one test does not expect.
### Fixed
- The "latest build" workflow set SCANHUB_NO_INSTALL, which made the first-run install test fail, so no release was built.
### Deploy notes
None

## [0.24.0] - 2026-12-17
Self-update from GitHub: every push builds latest.zip, and the Update button installs it and restarts. Details: [docs/changes/0.24.0.md](docs/changes/0.24.0.md)
### Added
- GitHub Actions workflow: on every push to main it runs the tests, builds `latest.zip` and `version.json`, and uploads them to the `latest` release.
- Update button next to Setup, always shown: checks GitHub, shows version and commit, downloads the zip, verifies checksums, replaces the files and restarts.
- Installs from the zip know their commit (BUILD file), shown in the version line; a newer push with the same version is offered to them.
### Changed
- The update source defaults to the GitHub `latest` release; Settings > Update source is only needed for another source.
### Fixed
- Updates failed for releases that contained requirements.txt or FEATURES.md (not on the allowed list).
- Checking for updates showed errors as a browser alert instead of in the update window; a missing GitHub release now says so plainly.
### Deploy notes
The first push creates the `latest` release and a `latest` tag. Installs older than 0.24.0 cannot read the new zip release: replace their files with 0.24.0 once by hand (download latest.zip from the release, or git pull). After that the Update button works.

## [0.23.0] - 2026-12-17
Portable tool installer into the Tools folder, Docker mode for the tools, and a new Setup dialog. Details: [docs/changes/0.23.0.md](docs/changes/0.23.0.md)
### Added
- Every tool can be downloaded into `Tools/<tool>/` next to ScanHub on macOS, Linux and Windows (GitHub releases, Sonar, Snyk, Adoptium Java 21, Microsoft .NET SDK 8, Python venvs, dotnet tools), with checksums where the tool publishes one.
- Docker mode: tools with an official image (Semgrep, sonar-scanner, Snyk, Bearer, gosec, Brakeman, PHPStan, Aikido) are pulled and run with `docker run`.
- `Tools/tools.json` records each tool's path; ScanHub runs tools from there, so PATH is not needed. A tool missing at scan time is installed then.
- Setup dialog: mode cards, all missing tools ticked, a "Languages" list with the 10 CodeQL query packs (language, files, what each finds), and a "Tool paths" window that opens after a run.
### Changed
- Emoji replaced by SVG icons in the sidebar, folders, buttons, chips, log and report link.
### Fixed
- Every Setup step showed "runs the SonarQube start script in the background"; each now shows how it really installs.
- PHP_CodeSniffer showed "download from  into" with no source.
### Deploy notes
None. Downloaded tools go to `Tools/` (ignored by git); set `SCANHUB_TOOLS` to put them elsewhere.

## [0.22.3] - 2026-12-15
SpotBugs works when the project or folder name has a space.
### Changed
- SpotBugs failed with "No files to analyze could be opened" for a project such as "ippbwar12122026 v3": its launcher script does not quote paths with spaces. ScanHub now gives it space-free links and a temp report, then copies the report back.
### Deploy notes
None

## [0.22.2] - 2026-12-11
Tooltip, i button and language labels now follow the light and dark theme.
### Changed
- The tool tooltip, the i button, the language label and the opened language box used colour names that do not exist in the app theme, so they were hard to read in light mode. They now use the theme colours.
### Deploy notes
None

## [0.22.1] - 2026-12-11
The i button of each tool shows a floating tooltip on hover.
### Changed
- Hovering (or focusing) the i button next to a tool shows a floating tooltip with the languages, above or below the button, with a small arrow.
### Deploy notes
None

## [0.22.0] - 2026-12-09
Each scan tool shows the languages it supports.
### Changed
- Next to every tool name: a single language is written directly (Bandit: Python); tools with several languages get an i button that lists them.
### Deploy notes
None

## [0.21.2] - 2026-12-09
Folders: easier drag and drop on long lists, new projects land in the selected folder, missing folders.json is safe.
### Changed
- Dragging a project to the top or bottom edge of the sidebar scrolls the list, so a far-away folder can be reached.
- A new project is created inside the selected folder (it was created at the top level).
- If folders.json is deleted, projects whose folder is gone show at the top level instead of disappearing.
### Deploy notes
None

## [0.21.1] - 2026-12-08
The HTML report lists every finding at once.
### Changed
- Removed the "Show more" button: all findings are shown on the page (the list used to stop at 150 and load 200 more per click).
### Deploy notes
None

## [0.21.0] - 2026-12-08
Folders: organise projects in a tree, with drag and drop and Copy / Cut / Paste buttons.
### Added
- Project folders shown as a collapsible tree in the sidebar (folders inside folders, project counts, open/closed state remembered).
- Drag a project onto a folder to move it (hold Alt to copy); drag folders onto folders; drop on the list background to move to the top level.
- Sidebar buttons: New folder, Copy, Cut, Paste (into the selected folder), Rename and Delete folder.
- Copy makes an independent project: "name copy", own output folder, same sources and commands (results are not copied).
- Deleting a folder moves its projects and sub-folders up one level; nothing is deleted from disk. Folders only group projects, no files move.
### Deploy notes
Folders are saved in `~/.scanhub/folders.json` and each project gets a `folder` field; older projects stay at the top level.
### Deploy notes
None

## [0.20.4] - 2026-12-08
DevSkim now completes on big .NET projects.
### Fixed
- DevSkim crashed on large source trees (logger error with the preview .NET 11 runtime). It now skips vendor/build folders (bin, obj, packages, node_modules, dist, .vs, *.min.js) and runs quietly; on the real Scholrship project it finishes and reports 1530 findings.
### Deploy notes
None

## [0.20.3] - 2026-12-08
A DevSkim crash on preview .NET runtimes is explained instead of reported as a failure.
### Fixed
- DevSkim that cannot start because only .NET 6/8 and a preview 11 runtime exist now shows a clear message (install the stable .NET 10 runtime) and the step is skipped.
### Deploy notes
None

## [0.20.2] - 2026-12-08
Security Code Scan now runs with the matching .NET SDK and runtime.
### Fixed
- "Could not load file or assembly System.Runtime" from Security Code Scan: ScanHub picks the newest stable SDK (6-9, never a preview) and starts the tool with `dotnet exec --fx-version` on the runtime of the same major version. Tested end to end on a .NET 8 project.
### Deploy notes
None

## [0.20.1] - 2026-12-08
DevSkim now starts on newer .NET runtimes; Security Code Scan build failures are explained instead of failing the run.
### Fixed
- DevSkim "Command exited with code 150" (installed .NET tool wanted runtime 10 but only 6 and 11 exist): ScanHub now runs tools with `DOTNET_ROLL_FORWARD=Major` (your own value wins).
- Security Code Scan that cannot build the solution (preview SDK, old .NET Framework project) is skipped with a clear reason rather than reported as a failure.
### Deploy notes
None

## [0.20.0] - 2026-12-08
Clean-up of scan leftovers, a Clean button, and a Delete that removes the project's files (never the sources).
### Added
- Automatic clean-up after every scan: the extracted copy, CodeQL database, caches and temp files are deleted; reports, results and logs stay (Settings: "Clean up work files after every scan").
- "Clean" button on the project page, shows how much space was freed.
### Changed
- "Remove" is now "Delete": it deletes the project's results, reports, logs and work files from disk and keeps the source files (uploaded sources and anything outside the project's own files); the folder is removed if it ends up empty.
- Regenerating a report rebuilds the source copy for the code snippets and cleans it again afterwards.
### Fixed
- Security Code Scan "Failed to find MSBuild path": ScanHub now finds the newest installed .NET SDK and passes it as `--sdk-path`; if no SDK is found the step is skipped with install instructions.
### Deploy notes
None

## [0.19.0] - 2026-12-08
Scanner support for .NET: C#, VB, ASP.NET (.aspx .ascx .ashx .asmx .cshtml .razor).
### Added
- DevSkim (Microsoft) scanner - no build needed, reads .cs/.vb/.aspx/.cshtml/.razor and more; installed from Setup with `dotnet tool install`.
- .NET Security Code Scan - taint analysis, runs when a buildable .sln/.csproj exists, otherwise skipped with a clear message.
- Both appear in the Setup widget and the tool picker (suggested when C# is detected); `~/.dotnet/tools` is searched for them.
- ASP.NET page types now count as C# for language detection (Semgrep and CodeQL packs).
### Deploy notes
Install the .NET SDK, then use Setup to install DevSkim / Security Code Scan.

## [0.18.2] - 2026-12-07
The report's How-to-fix popup is no longer hidden behind the header.
### Fixed
- The popup sat under the sticky header and filter bar, so its top was cut off; it now shows above everything and opens scrolled to the top.
### Deploy notes
None

## [0.18.1] - 2026-12-07
The sidebar and main panel always fill exactly the space above the log panel.
### Fixed
- Sidebar and main panel height now follows the log panel live (drag, minimize, maximize, window resize), so each scrolls fully inside its own area.
### Deploy notes
None

## [0.18.0] - 2026-12-06
Scroll positions survive a refresh, and Aikido findings get proper severity, fix and CWE.
### Added
- Scroll memory: the sidebar, the main panel and the log scroll position (plus follow/stay state) are saved per project in browser storage and restored after a refresh; the same project reopens.
### Fixed
- Sidebar scroll is saved on its own key and restored until you scroll, so it no longer snaps back to the top.
- Aikido JSON: numeric `aikido_severity` maps to Critical/High/Medium/Low (was all Medium), leaked secrets get CWE-798, remediation shows as the fix.
### Deploy notes
None

## [0.17.0] - 2026-12-06
Terminal keys now really work, the project panel starts empty, and the sidebar scrolls on its own.
### Fixed
- Terminal keys: the 0.16.0 entry described single-key controls but the code was missing from that build, so pressing `r` did nothing. They are in now and were tested in a real terminal: `s` stop, `k` kill, `l` list, `r` restart, `o` open browser, `u` update, `p` address, `v` version, `c` clear, `q` quit, `?` help. The key list is printed at start-up and again when a scan starts and when it ends, so it stays visible in the terminal log.
- Sidebar and main area now scroll independently (the page itself no longer scrolls on desktop widths); the sidebar scrolls even when the main content is long. On phones the layout still stacks and the page scrolls.
### Changed
- Opening ScanHub no longer opens the first project; the main panel shows "Select a project" until you pick one.
- The log dock has a small ? badge that lists its keyboard shortcuts on hover.
### Deploy notes
None

## [0.16.0] - 2026-12-06
Single-key controls in the terminal where ScanHub runs.
### Added
- Terminal keys, no Enter needed, in the terminal where `python3 scanhub.py` runs (Mac, Linux and Windows): `s` stop running scans, `k` kill them forcefully, `l` list projects and status, `r` restart ScanHub, `o` open the browser, `u` check for an update, `p` show the address, `v` version, `c` clear, `q` quit, `?` help. `r` and `q` need a second press within 4 seconds when a scan is running.
- Printed once at start-up. Turn off with `SCANHUB_NO_KEYS=1`; it only starts when the program really runs in a terminal.
### Deploy notes
None

## [0.15.0] - 2026-12-06
Picking scan tools is now click-to-toggle cards with quick selection and a remembered choice.
### Changed
- Scan row: tools are cards you click to select or unselect (instead of small checkboxes), showing installed / installs on run and a cloud tag for Snyk and Aikido.
- Nothing is selected by default.
- Quick buttons: All, Installed, Recommended (the main scanners plus tools that match the detected languages) and None, with a live "N of 13 selected" counter; the Run button shows the count and asks you to pick a tool if none is selected.
- The selection is saved per project and restored the next time you open it.
### Deploy notes
None

## [0.14.0] - 2026-12-06
Keyboard shortcuts in the log dock for stop, force kill, run, regenerate, restart and more.
### Added
- Log dock keyboard shortcuts (they work only while the log has focus, so typing elsewhere is never affected; click the log, press ? for the list): `s` stop, `Shift+K` kill the running tool forcefully, `r` run scan, `g` regenerate report, `Shift+R` restart ScanHub, `f` follow, `End`/`Home` jump, `/` search, `c` clear, `w` wrap, `+`/`-` text size, `y` copy, `v` save, `m`/`n`/`h` maximize/minimize/hide, `0`-`9` switch tool tab.
- New server calls: /api/kill (SIGKILL / taskkill /F for the running tool) and /api/restart.
### Deploy notes
None

## [0.13.3] - 2026-12-06
Aikido scan no longer fails with "Not a JSON file".
### Fixed
- Aikido: the local scanner only accepts a .json result file, so ScanHub now writes `<name>_aikido.json` (it used `.sarif`). An exported `<name>_aikido.sarif` saved in the folder is still read when no .json exists.
### Deploy notes
None

## [0.13.2] - 2026-12-06
The live log no longer jumps to the bottom while you read older lines.
### Fixed
- Log: scrolling up now stops auto-follow, so new lines no longer pull you back down; scrolling back to the bottom turns follow on again.
### Added
- Log: a "Latest" button appears while you are scrolled up and jumps straight to the newest line.
### Deploy notes
None

## [0.13.1] - 2026-12-06
The Aikido API key can be entered right in the Setup widget.
### Changed
- Setup widget: the Aikido step now has an "Aikido API key" box and a Save key button (same key as in Settings; stored only on this computer).
### Deploy notes
None

## [0.13.0] - 2026-12-06
Aikido is now in the Setup widget and in the Scan row, not only an import.
### Added
- Aikido Local Scanner as a scanner: tick it in the Scan row; it runs `aikido-local-scanner ephemeral-scan` and its result goes into the combined report. A confirmation warns that it uploads code to Aikido.
- Setup widget step for Aikido (the binary must be downloaded from your Aikido account, so it shows the link instead of an install button).
- Settings: Aikido API key (stored only on this computer, passed to the scanner through the AIKIDO_API_KEY environment variable so it never appears in the log) and an optional scanner path.
- The Aikido result reader accepts SARIF or the local scanner's JSON (its layout is not documented, so it is read by looking for issue-like entries).
### Deploy notes
Download the Aikido local scanner and add the API key in Settings before using it. The JSON reader is written from the docs without a real Aikido result to test against; tell me if findings come out wrong.

## [0.12.3] - 2026-12-06
The report's finding rows fit the width of any device.
### Changed
- Report: on wide screens the trimmed message fills the rest of the row and is cut at the edge; on narrow screens (phones) the tags wrap and the message gets its own full-width line. Opened rows show the whole message.
### Deploy notes
None

## [0.12.2] - 2026-12-06
Report rows show the message on one trimmed line; the full text shows when a row is opened.
### Changed
- Report: a collapsed row trims its message to one line (with ...); opening the row (and print / PDF) shows the whole message.
### Deploy notes
None

## [0.12.1] - 2026-12-06
Regenerate report keeps the code snippets even when the extracted source copy is gone.
### Fixed
- Regenerate / Export report said "Source file not found" for every finding when the extracted source copy (`<name>_work/src`) no longer existed. It now extracts the source again first, and for a folder source it reads the folder directly.
### Deploy notes
None

## [0.12.0] - 2026-12-06
The report gains SARIF/JSON export, secret masking, a risk score, a CWE chart and keyboard keys.
### Added
- Report: Download SARIF and Download JSON (combined findings with vulnerable code and fix steps) for CI or other tools.
- Report: secrets in code snippets, CSV and JSON are masked by default; a button shows them.
- Report: Risk score card and a "Top weaknesses (CWE)" chart.
- Report: keyboard keys j / k to move, Enter to open, f for How to fix.
- FEATURES.md lists every feature.
### Deploy notes
None

## [0.11.0] - 2026-12-06
ScanHub installs its missing Python packages on the first run.
### Added
- requirements.txt (semgrep, bandit). On the first run ScanHub pip-installs whatever is missing, then starts; if pip fails it still starts and prints the manual command.
- `--no-install` flag and `SCANHUB_NO_INSTALL=1` to skip it.
- Release zip now includes requirements.txt.
### Deploy notes
None

## [0.10.4] - 2026-12-05
A "Regenerate report" button rebuilds the combined report without scanning again.
### Added
- Scan row: "Regenerate report" rebuilds the combined report from the tool results already saved (use it after adding an Aikido import, fixing a file or updating ScanHub). Disabled while a scan runs.
### Deploy notes
None

## [0.10.3] - 2026-12-05
CSV and PDF/print exports now carry the full details of every finding.
### Fixed
- Print / PDF: every finding is printed expanded with the vulnerable line, the code lines around it and the How to fix steps (before, collapsed rows printed only a title).
- CSV: added CWE, all tool messages, the vulnerable code line and How to fix columns; opens correctly in Excel (UTF-8).
- Expanded rows on screen now show the line number, CWE and the exact vulnerable line on top, plus the fix steps below.
### Deploy notes
None

## [0.10.2] - 2026-12-05
The report shows each finding's full message and keeps its top bars fixed while you scroll.
### Changed
- Report: the message on each finding row now wraps and shows in full instead of being cut with "...".
- Report: the title/buttons header and the search/filter bar stay fixed at the top; only the findings list scrolls.
### Deploy notes
None

## [0.10.1] - 2026-12-05
The log is now a docked panel fixed to the bottom of the window.
### Changed
- The terminal log sits in a fixed bar along the bottom of every screen (it stays while you scroll or switch projects), instead of inside the page. Drag its top edge to resize (mouse or touch; the height is remembered), yellow dot collapses it to the title bar, green dot maximizes it, red dot hides it. The page leaves room above it so nothing is covered.
### Deploy notes
None

## [0.10.0] - 2026-12-05
Live log is now a terminal window showing every tool's real output.
### Added
- Terminal-style log window: red dot hides it (a "Show log" button brings it back), yellow minimizes to the title bar, green maximizes to full screen (Esc restores); the state is remembered.
- Every line is tagged with the tool that printed it (prepare, semgrep, codeql, gosec ...), with its own colour; tabs filter the log per tool. Errors are red, warnings amber, findings purple, success green, commands and step headers highlighted.
- Search box, follow / wrap toggles, text size A- / A+, Copy, Save as a file, Clear, and a status line with line / error / warning counts.
### Changed
- Semgrep runs with --verbose so its progress and summary appear instead of silence; tools run unbuffered and without colour codes so lines appear as they are produced; the "still working" note appears after 20 s of silence and names the tool.
### Deploy notes
None. A hand-edited Semgrep command is not changed (use Reset to default to get --verbose).

## [0.9.0] - 2026-12-05
Seven more scanners in the Scan row, install-on-run, and a header that fits every screen.
### Added
- Scan row now lists every tool, installed or not: Bandit, gosec, Brakeman, SpotBugs, Psalm, PHPStan and PHPCS next to Semgrep, CodeQL, SonarQube, Snyk and Bearer. A tick shows "installed"; a missing tool says "(installs on run)". Tools that match the detected languages (Python, Go, PHP) are pre-ticked when installed.
- Press Run scan with a missing tool ticked and ScanHub installs it first (same command as the Setup widget), then runs it; if that cannot be done the step is skipped with the reason. Applies to Semgrep, CodeQL, sonar-scanner, Snyk and Bearer too.
- Their results join the report and Export dialog (files `<name>_bandit.sarif`, `_gosec.sarif`, `_brakeman.sarif`, `_spotbugs.sarif`, `_psalm.sarif`, `_phpstan.json`, `_phpcs.json`). A tool is skipped with a note when the project has nothing it can scan (e.g. Brakeman without Rails).
### Changed
- Header: the many tool chips are one "tools 7/13" chip that opens a list; header, cards, buttons, dialogs and the report page adapt to tablets and phones.
- MobSF stays install-only (it needs its own server and API key).
### Deploy notes
None. Installing on run uses brew / pip / gem / composer / go as shown in Setup.

## [0.8.1] - 2026-12-05
Setup widget: Bearer install fixed, eight more tools added.
### Added
- Setup now lists, with install commands: Bandit (pip), gosec (brew / go install), Brakeman (gem), SpotBugs (brew), MobSF (docker pull), Psalm, PHPStan and PHP_CodeSniffer (brew / composer). They are optional, unticked by default, and install only for now; ScanHub does not run them in scans yet.
### Fixed
- Bearer's install failed because current Homebrew needs `brew tap bearer/tap` first; the step now runs the tap and then the install. Setup steps can run several commands in a row.
- Tools installed with pip/go/gem/composer are found even when their folder is not on PATH.
### Deploy notes
None

## [0.8.0] - 2026-12-05
Scan every language in a project, not just the main one.
### Added
- CodeQL now runs once for EVERY supported language found (Go, Java/Kotlin, JS/TS, Python, C#, C/C++, Ruby, Swift, Rust), downloads any missing official query pack itself, and merges the results into one SARIF. A language that fails is reported and the others continue.
- More languages detected and given Semgrep rule packs: PHP, HTML/templates (XSS pack), Terraform, Dockerfile, Kubernetes YAML, Rust, plus secrets scanning (p/secrets) on every file type. Detected-only: CSS, shell, SQL, Scala, Dart, Elixir, Lua, Perl, R, Solidity and others (Semgrep, SonarQube and Bearer still read them).
- A single file of any type (not just WAR/JAR/ZIP) can be a source; it is scanned as source code.
### Changed
- The default CodeQL command shown in the box is a note plus the per-language template; a hand-edited CodeQL command still runs exactly as written (single language).
### Deploy notes
None. First run may download CodeQL query packs for each language found.

## [0.7.1] - 2026-12-05
Folders can now be added (a dropped folder used to become an empty file and fail).
### Added
- "Pick folder..." button (Sources box and New project): opens the system folder chooser and adds the real path.
### Fixed
- Dropping a folder on the page no longer uploads an empty file; ScanHub explains that browsers hide a folder's path and points to Pick folder / typing the path. Empty uploads are refused, and a scan of an empty extension-less file explains the cause instead of "Unsupported file type".
- Run scan automatically removes an empty dropped-folder file from the sources and tells you to pick the real folder.
### Deploy notes
None. Windows (PowerShell) and Linux (zenity) pickers are untested.

## [0.7.0] - 2026-12-04
Interactive report with code snippets and fixes, an Export dialog, and Bearer / Aikido support.
### Added
- New HTML report: each finding is an expandable row with the code around the flagged line (default 5 lines above and below, 0-30 in the Export dialog, the flagged line highlighted), every tool's rule (linked to its rule page) and message, and a "How to fix" popup (what is wrong, steps, avoid / prefer code, CWE and OWASP links, plus any fix the tool suggested). Built-in advice covers about 30 weakness types; SonarQube findings are matched by keyword.
- In the report: tick or untick tools and change the line tolerance and the results re-compare live; severity / common / unique / status filters, search ( / ), sort, group by file, expand all, charts (severity, per tool, most affected files, tool overlap), triage status per finding (saved in the browser, downloadable), CSV of the current view, dark / light, print.
- Export report dialog (replaces "Report only"): lists the tool result files with finding counts and dates, a checkbox for each one that exists, context lines and tolerance, Open folder, and a link to the finished report.
- Bearer CLI (local, nothing uploaded) as another scanner: runs `bearer scan` to `<name>_bearer.sarif`; Setup can install it.
- Aikido Security results: save an Aikido SARIF export as `<name>_aikido.sarif` in the reports folder and it joins the comparison (Aikido is a cloud service with no local scanner to run).
### Changed
- `build_report` takes options (tools, context, tolerance); new local endpoints /api/toolfiles and /api/reveal; new setting key: bearer (CLI path).
- The comparison CSV follows the tools ticked in the Export dialog.
### Deploy notes
Optional: `brew install bearer/tap/bearer`. Reports are now a single larger HTML file (findings and snippets are embedded).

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
