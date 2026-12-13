# Iteration 16: startup, telemetry and in-vault inspection

Production changes stay within the sprint's MainWindow/VaultInspector, triage
and engine paths. One existing live-test assertion was also repaired: its Quick
Triage completion text was garbled and did not accept completion with normal
host file-access errors. Cancelled/failed scans still fail that assertion.
Generated runners, fixtures, caches, logs and packages stay inside this workspace.
Scanned files are never executed.

Quick Triage's overlap-removal step validates each candidate once, then uses
directory ancestors. It no longer probes every previously selected file
for each new candidate. Downloads discovery retains a depth-bounded stack of
directory iterators, enforcing its entry budget without first collecting an
entire directory. Cache pruning, extension filtering and reparse-point guards
remain in place. Discovery, platform queries and root preparation observe
cancellation; discovery time is included in the triage report. Missing roots
also contribute to live error counters when no scan workers start.

The desktop loads settings and persists first-launch acceptance off the
dispatcher. Startup initialization runs once. A single wall clock now includes
target preparation, engine startup, scanning and result preparation. The scan
card displays elapsed time during preparation and scanning; throughput uses
that same clock during and after the scan, including HTML export. Receiving
engine telemetry switches the status from preparation to active scanning even
before the first large file completes. RU/EN switching immediately translates
the current counters and preserves active, cancelling, partial and failed states.

The vault inspector reuses equivalent case/whitespace queries while queued,
running or cached. Item/language changes and closure still cancel obsolete work;
only one bounded rendering is cached. Read-only metadata/evidence/hex controls
disable undo history so changing queries/items does not retain old text versions.
Closing the inspector returns keyboard focus to the vault inventory when visible.

The traversal's immutable configuration/database/rule references share a worker
context, resolving the two engine argument-list lint diagnostics without
suppressing lints or changing queue/buffer ownership.

## Focused checks and measurement

Seven added Rust tests cover root selection, one metadata query per candidate,
component boundaries, cancellation, zero/exact download budgets and progress
parity for missing roots. The existing mixed-root test now checks every progress
counter against the completed report. The differential 256-file selection
profile measured 1,992.93 ms for the previous overlap loop and 66.34 ms for the
new path, reducing metadata probes from 32,640 to 256. This is a local synthetic
measurement, not an end-to-end throughput guarantee; no timing threshold is used.

Run the additional real-window regression runner after building the debug engine:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File VigorGui/MainWindow.SprintChecks.ps1
```

It generates a dependency-free .NET runner under `target/iteration16-gui-checks`.
The runner clicks a real WPF window through an inert scan, observes preparation
and active telemetry, checks elapsed time and live translation, cancels the scan,
and verifies retained partial results. It also checks equivalent pending/cached
inspector searches, disabled text history, and stale language/item invalidation,
then closes the window cleanly. The standard full desktop suite and exact-package
UI Automation workflow provide the broader EULA, navigation, report, quarantine,
inspection and restore coverage.

Full validation evidence is recorded in `target/iteration16-validation.log` and
`target/iteration16-validation.json`. Clippy diagnostics are recorded separately
because excluded parser files have existing warnings denied by the strict gate.

## Final validation — 2026-12-05

- `cargo build -j 1`, `cargo build --release -j 1` and the Release WPF
  build/publish passed; WPF reported zero warnings and errors.
- The complete Rust suite passed **554 tests**, with zero failures/ignored
  tests. All three report JavaScript behavior suites passed.
- The complete Release desktop suite passed **96/96 tests**, with zero skips,
  using `VIGOR_UI_PACKAGE_PATH=<workspace>/dist`. This exercised the exact
  published GUI, release engine, resources and integrity manifest through EULA,
  Quick/Custom/Deep scans, cancellation, RU/EN switching, quarantine inspection,
  report exports, restore, persisted settings and clean process exits.
- `MainWindow.SprintChecks.ps1` passed all focused real-window checks. Fresh
  debug/release executable/library signature probes passed **2/2 tests**.
  Formatting, source signature hygiene and whitespace checks passed.
- `build_release.ps1 -SkipTests -IncludeForge` rebuilt and verified `dist/`.
  Tests ran separately as recorded above. The strict Clippy gate still stops
  at the pre-existing `needless_question_mark` in `src/parsers/office.rs:848`;
  no excluded production file was changed and no lint was suppressed.

The final desktop/probe evidence is in `target/iteration16-final-validation.log`
and `target/iteration16-final-validation.json`; packaging evidence is in
`target/iteration16-package.log`. The final results rollup, including the corrected
Smart CLI probe and all 11 package hash checks, is `target/iteration16-results.json`.
The initial default desktop run exposed the
garbled Quick assertion and exceeded its 20-second deadline with the debug
engine. The repaired assertion passed against the release package. Existing
test results and failure evidence are retained rather than overwritten.

The repeatable, fixture-only CLI profile uses **Smart Scan**: CLI Quick Scan
also collects system targets, so it cannot serve as a 512-file-only probe.
All 512 inert 4-KiB files had complete hashes, zero scores/errors/skips, and final
telemetry matching the report. Three process wall times were **5,565.76 ms**,
**136.16 ms** and **308.06 ms**, for a median **1,662 files/s** including startup
and JSON output. The first-run variation is retained; these local synthetic
measurements do not guarantee throughput on other corpora or host states.
Full samples are in `target/iteration16-cli-profile.json`.
