# Iteration 11: responsive desktop operations and bounded offline reports

December 4, 2026. The changes stay in the desktop/report/build-test scope.
No disassembler or excluded PDF, Java, Office or DEX parser files were modified.

Both Rust and desktop HTML reports embed the same dependency-free interaction
module. Filtering runs in batches of at most 128 rows, checking an eight-millisecond
work budget every eight rows. Each view retains one timer; a new query, selection,
reset or verdict jump cancels obsolete batches. Counts and charts publish only
when the current job finishes. An `aria-busy` state exposes pending work without
disabling the controls needed to replace it. Small views still finish immediately.
Evidence remains inert and readable without JavaScript.

Each panel caches at most 1,048,576 lowercase characters and 4,096 entries, with
at most 32,768 characters per entry. Larger rows remain fully searchable using
transient storage. An empty query releases the cache. Sorting retains the longest
subsequence already in the requested order and moves only the remaining nodes;
a one-row rotation takes one move in either direction. Scratch arrays use nine
bytes per row, plus a temporary node-position map, only while sorting changes.

The GUI centralizes control availability during scans, exports, vault refreshes,
quarantine, restore, deletion and inspection. Vault selection can supersede an
inspection; conflicting actions are disabled until it completes or cancels.
Drive discovery, target normalization and vault ordering run off the dispatcher.
Cancellation retains its localized status during language changes and clears a
previous scan's progress value. Closing during initial integrity verification
cannot reopen a late EULA dialog.

Regressions cover 10,000 inventory rows, 2,048 intelligence rows, replacement of
in-flight jobs, native reset ordering, independent panels, Unicode and oversized
evidence, both cache budgets and minimum DOM moves against an independent
quadratic reference. Real WPF button handlers verify busy-state transitions for
quarantine, refresh, inspection, restore and deletion. The separate-process UIA
workflow also cancels a streaming scan, checks control recovery and verifies the
input SHA-256. Its 128 hard links share one inert 128 MiB payload inside the test
fixture, providing enough work for remote UIA without storing extra payloads or
allocating matching input buffers.

## Measured search-cache profile

Two isolated, single-threaded Node processes searched 10,000 rows of 3,840 inert
uppercase characters twice, collecting garbage before and after the measurement.
The baseline uses the previous unbounded lowercase-cache expression; the new
case uses the shipped shared cache. Retained JavaScript heap was 38,674,720 bytes
before and 1,183,952 bytes after, about 97% less. Elapsed times were 90.698 ms and
23.059 ms. These synthetic cache measurements are not whole-application memory
or real-world scan-throughput claims; there is no timing-dependent pass threshold.
The profile source and JSON results are under `target/iteration11-report-*`.

## Release gate boundary

The strict `build_release.ps1 -IncludeForge` run still encounters five existing
Clippy errors: `needless_question_mark` at `src/parsers/office.rs:848`, two
`needless_borrow` errors in `src/parsers/office/intelligence_tests.rs`, and two
in `src/parsers/pdf/tests.rs`. Those files are excluded from this sprint. No
lint was suppressed and the gate was not weakened. The full strict script must
not be described as passing. Its complete output is
`target/iteration11-validation.log`.

The package build uses the existing explicit `-SkipTests -IncludeForge` option;
the complete desktop suite then tests the exact verified `dist/` package using
`VIGOR_UI_PACKAGE_PATH`. Package output is in
`target/iteration11-package-build.log`. Final desktop results are in
`target/iteration11-desktop-final.log` and
`target/iteration11-test-results/iteration11-final.trx`. Live step logs, hashes,
RU/EN exports and process-exit evidence are under `target/ui-checks/live-*/`.

## Verified results

- Rust debug and Release builds passed. All 528 Rust tests passed with zero
  failures or ignored tests. The additional Release artifact audit passed both
  tests against the rebuilt executable and library.
- The Release .NET build reported zero warnings and errors. All 82 desktop tests
  passed with zero failures or skipped tests against the published package.
- All three JavaScript suites passed. Formatting, source indicator audit and
  whitespace checks passed. The package was built and verified with Forge.
- The actual executable workflow passed in
  `target/ui-checks/live-7ad8ed996143452c9a8c759c341d8e1b/`; its second launch passed
  in `target/ui-checks/live-7a71071192314a9db79651985b88fbb8/`. Both processes closed
  normally with exit code zero and empty stdout/stderr. The live cancellation
  fixture retained all hard links and the shared payload SHA-256. GUI private
  memory checkpoints were 52,379,648 bytes after initialization and 79,241,216
  bytes after inspection/report exports; these are observed checkpoints, not a
  whole-session memory ceiling.

An additional real-browser rendering check could not run: launching Edge was
denied with `EPERM`, and the available Chrome tool could not connect to its CDP
endpoint on port 9222. The generated stress fixture and driver remain under
`target/iteration11-browser*` for reproduction. Browser rendering is not claimed
as verified; the shipped JavaScript behavior, actual WPF rendering and separate
process UIA workflow were verified independently. The strict Clippy boundary
above also remains unresolved.
