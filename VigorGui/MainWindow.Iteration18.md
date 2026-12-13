# Iteration 18: release polish, live telemetry and vault navigation

Production changes stay within MainWindow, VaultInspector, triage and the scan
engine. Fixtures, build caches, logs and release staging stay in this workspace.
Scanned inputs remain read-only and are never executed.

Primary-read byte counters now advance while a large file is being read, rather
than waiting for its verdict. Each worker batches byte updates at a 256 KiB threshold
and flushes its final remainder before recording completion. Limit probes,
cancelled reads and I/O failures retain their actual byte counts. Parser seeks
are excluded, completed verdicts never add the same bytes twice, and partial
hashes are never presented as complete. Discovery-limit errors now enter the
same cumulative telemetry as root and worker failures.

The window retains the latest pipe snapshot and renders counters on its existing
500 ms timer, with immediate first and final updates. Repeated status messages
do not replace the same text. Live language changes still refresh immediately;
cancellation and final report totals retain their existing behavior.

A vault navigation request made during initialization or another operation is
remembered and serviced once the window becomes idle. Repeated visits reuse an
unchanged inventory, including when the inspector is closed, preserving selection
and avoiding another inventory query. Explicit Refresh and vault mutations still
reload entries. A retained selected item reopens verified details when returning
after closing its inspector; this does not depend on a new selection event.
Failed refreshes do not start an automatic retry loop.

The inspector displays search activity, stops obsolete activity on cancellation,
and defers evidence workers while another view is visible. Returning renders the
current query in the selected language. Equivalent cached queries preserve text
selection and scrolling. Section shortcuts focus selectable evidence for copying;
Enter commits a query without swallowing other controls' activation, and input
composition retains its keyboard handling. Evidence and hex previews remain
bounded inert text inside the verified vault inspection.

Six new Rust regressions cover in-flight bytes, final accounting, interrupted and
failed reads, size probes, cancellation, parallel readers, all scan profiles,
scanner reuse and discovery issues. The focused real-window runner additionally
checks deferred startup navigation, unchanged inventory reuse, actual streaming
bytes, live translation/cancellation, search activity, keyboard focus, selected
text, hidden-worker deferral, cache reuse and stale item/language invalidation.

Reproduce the checks with one build worker:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_release.ps1 -IncludeForge
powershell -NoProfile -ExecutionPolicy Bypass -File VigorGui/MainWindow.SprintChecks.ps1
python scripts/benchmark_fast_scan.py --output target/iteration18-performance.json
```

The release script runs the full Rust and desktop suites, formatting, signature
hygiene, the three HTML behavior suites and its configured Clippy gate. Its
existing exceptions for parser style lints remain unchanged. It builds both
Release executables and tests an isolated copy of the exact published package
with native Windows UI Automation before updating `dist/`. Operator settings,
vaults and reports are preserved.

Validation logs: `target/iteration18-release.log` and
`target/iteration18-focused-gui.log`. Baseline process measurements are in
`target/iteration18-baseline-performance.json`; the final measurements include
startup, scanning and JSON output. Measurements use inert local fixtures and
are observations, not portable throughput guarantees.

Final verification on December 5, 2026: the complete release gate passed with
571 Rust tests, 97 desktop tests, three report behavior suites, formatting,
source signature hygiene and the configured Clippy check. Debug/Release engine
builds and the Release desktop build/publish passed; the desktop build reported
zero warnings/errors. The exact-package native UI Automation workflow passed
again, including first-launch acceptance, both languages, scans/cancellation,
vault inspection, native report exports, restore, persisted settings and clean
exits. The focused real-window checks and two fresh Release artifact signature
tests passed. All 11 packaged asset hashes were independently verified after
publication. No tests failed or were skipped in the final runs.

Final small-file medians were 2,802.75 files/s for Quick and 2,200.44 files/s for
Smart, including startup and JSON output. Alternating six baseline/final runs
kept primary scan durations comparable (large-file Quick medians 111.07/113.22
ms; small-file Smart 35.30/36.06 ms), while total process startup times varied
and were higher for the new executable in those samples. This sprint does not
claim an end-to-end startup speedup from those measurements. The complete
samples are retained in `target/iteration18-performance-comparison.json`.

The first full GUI run caught a retained-selection reopening regression, fixed
and covered in the focused runner before the passing full rerun. Its log remains
at `target/iteration18-release-initial.log`. The final machine-readable rollup
is `target/iteration18-results.json`.
