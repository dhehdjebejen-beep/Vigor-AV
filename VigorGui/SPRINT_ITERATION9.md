# Iteration 9: bounded desktop evidence and report search memory

Desktop result cells format at most eight findings into a 2,048-character
preview body, with 512-character field limits and safe UTF-16 boundaries. The cell
caches its formatted text and rebuilds it only when the language changes.
Virtualized rows format on demand. Truncation is visible in Russian and English;
the source findings stay intact and inspector/export retain their larger budgets.

Scan and export controls now track pending vault inspection and cancellation.
Previously an enabled Export button could silently ignore a click while a
cancelled inspector worker was finishing. Returning to the scan view now shows
the actions disabled until that work completes. WPF regressions assert both
disabled and restored states. UIA waits for actual drawer closure before
reopening and for export availability before driving the native Save dialog.

Both self-contained HTML reports initially retain row metadata without copying
all evidence into lowercase search strings. A nonempty query indexes eligible
rows lazily and reuses those copies for subsequent queries. Empty queries and
reset release every cached search string. Status, score, format and indicator
filters run before text indexing. Existing debounce, stable sorting, inert
evidence, no-JavaScript readability and independent panel behavior are preserved.

The desktop engine diagnostic reader uses a 4,096-character buffer, a
16,384-character maximum record and an 8,192-character aggregate warning budget.
It discards oversized records whole and keeps draining the pipe, including after warning storage fills.
Subsequent progress records still arrive. CR, LF, fragmented reads, final
records without a newline and UTF-16 warning boundaries are covered.

Regression tests include 10,000 report rows, 10,000 findings with a shared
100 KiB field, fragmented telemetry and an unterminated 8 MiB diagnostic.
Allocation checks cap the cell formatting at 64 KiB and diagnostic draining at
256 KiB. These check resource use without timing-dependent pass thresholds.
The measured allocations were 22,160 bytes for the large cell fixture and
96,696 bytes for draining the 8 MiB diagnostic; repeat cell reads reuse the
formatted string. These are managed allocation measurements for synthetic
fixtures, separate from the whole application's memory usage.
The actual-executable UIA workflow now also verifies bounded result previews
through RU -> EN -> RU changes and exports evidence beyond the cell preview.
All fixtures remain inert and workspace-local.

Full verification command:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_release.ps1 -IncludeForge
```

Validation logs and UIA evidence are under `target/iteration9-*.log` and
`target/ui-checks/live-*/`.

Verification on December 4, 2026:

- 527 Rust tests passed, zero failures or ignored tests. Debug/Release builds,
  formatting, the source/compiled indicator audits and both HTML JavaScript
  behavior suites passed (`target/iteration9-validation.log`).
- All 82 Release .NET tests passed against the exact published portable package,
  including the WPF window and separate-process UIA workflow. Both executable
  launches closed normally without stdout/stderr errors. The final log is
  `target/iteration9-published-validation.log`; live evidence is in
  `target/ui-checks/live-2e4d462cad094cdfb9f1121257f8b819/` and
  `target/ui-checks/live-ffe715c0610b40a999f6852869041d13/`.
- Release WPF build/publish completed with zero warnings or errors.
  `build_release.ps1 -SkipTests -IncludeForge` rebuilt and verified `dist/`,
  followed by the complete published-package desktop suite above. Package build
  output is `target/iteration9-package-build.log`.

The strict `build_release.ps1 -IncludeForge` invocation still stops at five
pre-existing Clippy errors: one `needless_question_mark` in
`src/parsers/office.rs` and four `needless_borrow` warnings in the PDF/Office
tests. CURRENT_SPRINT.md excludes those parser paths, so none were modified and
no lints were suppressed. The five mechanical fixes are prepared, but not
applied, in `target/iteration9-proposed-clippy-fixes.patch`; `git apply --check`
passes. The complete strict script is not claimed to pass.
