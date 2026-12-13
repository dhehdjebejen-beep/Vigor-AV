# Iteration 8: traversal, feed lookups and quarantine inspection

Single-worker scans traverse child entries directly on their bounded DFS stack,
avoiding queue locking, wakeups and job accounting for work owned by that same
worker. Two-worker scans retain the bounded shared queue and backpressure. Both
paths retain cancellation, depth/size limits, exclusions and reparse checks.

Large feed indexes derive two-byte prefix ranges from verified sorted digests.
Small feeds retain compact one-byte ranges. The additional large-index storage
is 256 KiB per namespace; the maximum feed remains below 64 MiB. Bloom checks
still require an exact match. Binary feed reads/writes batch 256 digests in an
8 KiB buffer. The wire format, strict ordering and Bloom-byte validation remain
compatible. Scanner SHA-256 and imphash lookups borrow labels and avoid copying
whole records or collecting unused imphash matches; SHA-256 is decoded once
across the attached feed and labeled index.

Inspector search coalesces typing for 120 ms and formats bounded evidence on one
background worker. Changing query, item or language cancels obsolete work; closing
or unloading the drawer cancels it too. Returning to the view resumes the current
search. A localized status indicates pending work. All evidence remains inert,
selectable text and no payload is restored. Search avoids temporary field arrays
and observes cancellation even while looking for a query with no matches.

Windows protection setup attempts each policy independently when an API is
unavailable. Regressions check every partial-failure position, verify actual
process policies in the executable workflow, reject junction ancestors for vault
reads/mutations/restores, and verify that analysis handles cannot write or truncate.

Regression coverage includes a 10,000-edit burst across 100,000 findings, input
priority, replacement/reset cancellation, RU/EN view changes, binary batch and
prefix boundaries, exact feed precedence and the million-record memory check.
All fixtures are inert and generated inside the workspace.

Release benchmark logs are `target/iteration8-baseline-perf.log` and
`target/iteration8-after-perf.log`. The existing 65,536-hit/miss feed benchmark
measured 7.729 ms before and 0.970 ms after. After-change traversal medians for
512 small files were 65.195 ms with one worker and 31.742 ms with two. File I/O
timings depend on caches and host load and are not enforced as test thresholds.

Run the complete build, tests and published-executable UI Automation workflow:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_release.ps1 -IncludeForge
```

Validation output is saved to `target/iteration8-validation.log`. The live test
stages an isolated package inside `target/test-fixtures/`, exercises the EULA,
navigation, live language changes, scan, vault inspection, HTML exports and
confirmed restore, then closes normally. Its evidence is under
`target/ui-checks/live-*/`; the rendered inspector is `target/ui-checks/vault-inspector.png`.

Verification on December 4, 2026: 527 Rust tests and 75 .NET tests passed,
with zero failures or skipped/ignored tests. Debug/Release Rust builds, the
.NET Release build (zero warnings/errors), both JavaScript suites and signature
hygiene passed. `dist/` was rebuilt and its additional published-package UIA
workflow passed, including live inspector search across RU/EN view changes,
confirmed restore, persisted settings and normal exits.

The strict release script currently stops at five pre-existing Clippy lints in
`src/parsers/office.rs`, `src/parsers/office/intelligence_tests.rs` and
`src/parsers/pdf/tests.rs`. These files are outside CURRENT_SPRINT.md's permitted
edit paths; permission for mechanical cleanup is pending. The final lint output
is `target/iteration8-clippy.log`. Builds and tests were run independently of
that lint gate; this does not claim that the complete strict script passed.
The GUI/test and published-package logs are `target/iteration8-dotnet-validation.log`
and `target/iteration8-published-ui.log`; the package build log is
`target/iteration8-release-build.log`.
