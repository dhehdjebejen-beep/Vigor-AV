# Iteration 7: responsive desktop and bounded report export

Desktop telemetry retains one snapshot and one background dispatcher operation.
Bursts replace pending data while input gets priority; disposal prevents a late
callback from replacing the final scan totals. Multi-target scans accumulate
skips, errors, bytes and elapsed time, and emit final totals even after a target
startup failure. Ignore states survive filtering and live language changes.

HTML export captures its report/language and runs off the UI thread. It streams
to an exclusively created random staging file in the destination directory,
closes it, then moves it without overwriting an existing destination. Failed
exports clean up their owned staging file. Scan/vault actions wait during export;
closing the window waits for completion. Report content and escaping share the
same writer implementation as the in-memory rendering API.

Desktop report sorting moves only misplaced DOM nodes. Search/filter operations
reuse the order and avoid unchanged visibility writes. Scored/critical filters
require a completed file scan. Rust HTML dashboard charts count severity, score
bands and engines in one inventory pass; repeated findings from one engine count
as one file. Chart nodes are resolved once.

The release script runs both shipped JavaScript behavior suites using Node.js
from PATH or the workspace runtime cache, in addition to its existing Rust,
.NET, integrity and real executable UI Automation checks.

Regression checks cover a 100,000-update telemetry burst, input priority, disposal,
monotonic real-engine telemetry across excluded/locked/multiple targets, filter
state preservation, incomplete export cleanup, equivalent streamed HTML and
managed allocation for an approximately 4 MiB synthetic report. JavaScript checks
cover unchanged DOM ordering, status-aware filters, duplicate engine findings,
empty chart scales and reset totals. All fixtures remain inert and local.

Reproduce full validation and package verification with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_release.ps1 -IncludeForge
```

The live executable test stages isolated copies inside `target/test-fixtures/`.
UIA step logs, reports and pass/fail evidence are under `target/ui-checks/live-*/`;
the WPF render is `target/ui-checks/desktop.png`. Package checks run before `dist/`
is updated, preserving existing operator settings, reports and quarantine data.

Final verification on December 4, 2026: the full `-IncludeForge` command exited
successfully. All 476 Rust tests and 58 .NET tests passed with no failures,
ignored or skipped tests. Both report JavaScript suites, signature hygiene,
formatting, Clippy, debug/release Rust builds and the .NET Release build passed;
the .NET build reported zero warnings and errors. The published package's
additional UIA workflow also passed, including a second launch and normal exit.
The streamed allocation regression passed with identical output and lower
managed allocation than in-memory rendering. Final package hashes and UIA
evidence paths are recorded in `target/iteration7-validation.json`.

## Result-list and HTML responsiveness follow-up

Result preparation now uses two passes over the 0..100 score range on a
background worker. It retains two views with at most 10,000 rows each, sharing
row objects where the views overlap. Stable ties match the original report
order. Toggling clean/skipped files reuses the views, preserves a selected
finding when it remains visible, and retains Ignore/Quarantined states without
a path-keyed cache. Duplicate paths therefore keep independent review states.
Language changes retain the grid source and selection. Errors beyond the
all-files cap remain in the review view; truncation notices describe the
selected view. Full exports retain every result.

Both HTML scripts keep one 120 ms search timer per independent panel. Selects,
sort controls and reset cancel pending work and apply current values promptly;
native form reset waits for restored defaults. Verdict navigation cancels a
pending inventory search. Rust inventory sorting checks adjacent DOM nodes in
one pass and moves only misplaced rows; unchanged intelligence visibility is
not rewritten.

New regressions compare bounded results with an independent stable sort across
all scores and statuses, cover late errors, duplicate paths and invalid scores,
and measure allocation on 150,000 synthetic results. JavaScript tests drive
10,000-input bursts, independent timers, reset/navigation cancellation and
minimal DOM moves. WPF and executable UIA workflows verify selection through
filter/language changes. Live evidence also records desktop memory and CPU
checkpoints. All fixtures remain inert and workspace-local.

Follow-up verification on December 4, 2026:

- All 523 Rust tests and 65 .NET tests passed; both HTML behavior suites passed.
- Debug/release Rust builds, formatting, source/compiled signature hygiene and
  the .NET Release build passed. The .NET build had zero warnings and errors.
- `build_release.ps1 -SkipTests -IncludeForge` produced the verified portable
  package. A separate executable UIA run against that exact package passed,
  including its second launch and normal exits. Tests were run separately
  because the full release command stops at the Clippy issue below.
- The 150,000-result profile allocated 561,880 B in 12.99 ms for bounded views,
  versus 2,880,584 B in 13.38 ms for one full-sort/view construction. This is
  approximately 80% lower allocation; timing is diagnostic, not a pass threshold.

The full `build_release.ps1 -IncludeForge` gate remains blocked by five existing
Clippy errors in the excluded PDF/Office parser area: an unnecessary
`Some(...?)` at `src/parsers/office.rs:848` and four redundant borrows in parser
tests. `CURRENT_SPRINT.md` explicitly prohibits editing this area. The exact
five-line fix is prepared at `target/iteration7-parser-lints.patch`, validated
with `git apply --check --unidiff-zero`, and awaits authorization. No lint was
disabled. Logs, hashes and UIA evidence are recorded in
`target/iteration7-followup-validation.json`.
