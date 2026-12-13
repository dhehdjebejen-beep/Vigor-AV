# Iteration 110: desktop polish and system diagnostics

The Windows 11 dark palette now covers dropdowns, scrollbars, progress bars,
tooltips and inspector tabs. The main window uses a vector V emblem and switches
to compact geometry below 820 pixels high. At the supported 1080 × 760 minimum,
scan controls and a complete result row remain reachable. Result inspection
distinguishes clicks from selection drags, column resizing and action buttons.

The new RU/EN Diagnostics view audits hosts, Task Manager, Registry Editor,
Command Prompt and the current Windows PowerShell environment. Hosts reads are
capped at 64 KiB; user/machine policies are opened read-only in both registry
views. The PowerShell probe uses an explicit system executable without profiles,
a six-second deadline and a 16 KiB cap per output pipe. Version, language mode
and execution policies are displayed as observations. Organizational restrictions
and custom mappings require review; their presence alone is not a threat verdict.
Recovery guidance preserves system files and policies unchanged.

Audits run off the dispatcher, serialize with scans and vault operations, retain
the last completed snapshot on cancellation/failure, and support live language
changes. Closing cancels the active audit and waits for cleanup. Cancellation
that races with successful completion cannot publish stale results or leave a
running status behind. Malformed or inconsistent PowerShell output is unavailable
evidence, rather than a successful audit.

Reproduce the complete release gate from the workspace root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_release.ps1
```

The focused check is `dotnet test VigorGui/VigorGui.sln -c Release -m:1
--disable-build-servers --filter FullyQualifiedName~WindowTests` with the workspace
cache/temporary environment configured as in `build_release.ps1`.
The real WPF click-through audits this host, checks cancellation, retry and close,
and captures both languages at 1080 × 760 and 1240 × 880. It measures diagnostic
labels for vertical clipping and exercises result/inspector controls and scrolling.
Screenshots and the click-through log are under `target/ui-checks/`; complete
release output is in `target/sprint110-release.log`.

Verified on December 6, 2026: `build_release.ps1` exited with code 0.
All 1,025 Rust tests, 237 desktop tests, seven indicator-reference examples and
the repeated published-package UI Automation workflow passed with no failures or
skips. Formatting, Clippy, signature hygiene and all five report suites passed.
The Release desktop build reported zero warnings and errors. Both the WPF window
and the actual executable closed cleanly. Sixteen screenshots cover diagnostics,
results and inspectors; the reviewed RU/EN layouts use scrolling or explicit
ellipsis for bounded evidence and paths. The verified framework-dependent
portable package is available at `dist/VigorScanner.exe`.
