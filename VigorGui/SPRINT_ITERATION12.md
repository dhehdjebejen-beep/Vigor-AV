# Iteration 12: traversal, feed lookups and vault inspection

Source changes stay in `VigorGui/`, `src/engine/`, `src/db/` and
`src/hardening.rs`. Fixtures, logs and profiling artifacts stay under `target/`.

Directory workers claim up to four paths at once into reusable, bounded local
queues. One active-work guard covers the entire batch, including nested traversal
and unwinding. Producers notify on an empty-to-nonempty transition; consumers
wake another worker when work remains. Finishing a batch wakes all waiters only
when no active or pending work remains. Overflow still runs locally, and workers
check cancellation between every claimed path. Tests cover FIFO order, capacity,
completion while a batch remains active, cancellation, panic recovery and the
existing complete directory, exclusion, depth, size and junction workflows.

Hash feeds derive prefix buckets after the common leading bytes of their sorted
endpoints. This keeps clustered feeds from collapsing into one large bucket.
Queries first check any skipped common prefix, then compare full digests within
the selected range. Ranges of at most four records use direct equality checks.
Bloom positives still require exact matches. The `.vdb` format and canonical
Bloom validation are unchanged. Regressions compare against an independent full
binary search across shared-prefix lengths, empty/singleton indexes, bucket
boundaries and round trips; the million-record memory test remains enabled.

The inspector adds localized Clear search, Enter to search immediately and Escape
to clear the query or close the drawer. Search results clear while a replacement
query runs, preventing stale evidence from appearing under the new query. Reset
clears the query, and showing a new inspection reopens a previously closed drawer.
Unverified inspections cannot display payload evidence or previews; their notice
supports live language switching. Parser findings retain exact byte offsets in
both the inspector and exported HTML. Existing bounded, cancellable formatting
and selectable inert text remain in use.

Database manifest reads now enforce the 128-byte cap on actual reads, using one
sentinel byte to detect growth after metadata discovery. Invalid pins fail before
opening or hashing the database. Regressions cover malformed and growing inputs,
CRLF and uppercase digests, Windows exclusive locks and unchanged inputs.
Desktop hardening tests cover multiple missing/failed policies and verify that
native imports resolve from System32 with exact entry names and preserved Windows
errors. The real executable workflow queries the actual enabled mitigation flags.

## Measurements

Optimized builds, synthetic inert inputs, no timing-dependent pass thresholds:

| Measurement | Before / reference | After |
| --- | ---: | ---: |
| 512-file scan, two workers, median of five | 84.375 ms | 62.620 ms |
| 512-file scan, one worker, median of five | 55.080 ms | 59.076 ms |
| 65,536 feed hits plus 65,536 misses, median of three | 1.221 ms | 0.713 ms |
| 65,536 clustered hits: full binary search vs adaptive, median of five | 5.793 ms | 0.464 ms |
| 262,144 queue jobs, producer/consumer threads, median of seven | 614.261 ms | 493.945 ms |
| 262,144 queue jobs without contention, median of seven | 18.540 ms | 25.002 ms |

The directory comparison uses the existing complete-verdict benchmark before and
after the changes. Two-worker traversal was about 26% faster; no single-worker
improvement was observed. A single traversal worker already keeps discovered
paths local, so the slower uncontended queue microbenchmark does not represent
its per-file path. The queue profile alternates the original HEAD implementation
and current implementation in one process, checking all dispatched job counts.
The contended case uses one producer and one consumer with eight queued paths;
its producer retries full-queue work, unlike the scanner's local overflow path.
These are local synthetic measurements, not general disk or application speed
guarantees. Profiles and results are under `target/iteration12-queue-*` and
`target/iteration12-performance.log`.

## Strict lint boundary

`cargo clippy -j 2 --all-targets -- -D warnings` still fails with the five errors
already recorded in iteration 11: `needless_question_mark` in
`src/parsers/office.rs:848`, `needless_borrow` in
`src/parsers/office/intelligence_tests.rs:35` and `:46`, and `needless_borrow` in
`src/parsers/pdf/tests.rs:10` and `:15`. Those files are outside the sprint's
permitted source scope. No lint was suppressed and the release gate was not
weakened; the complete output is `target/iteration12-clippy.log`.

Packaging uses the existing explicit `build_release.ps1 -SkipTests -IncludeForge`
option, with build/test checks run independently and published-package verification
recorded below. This does not constitute a pass of the strict default release gate.

## Verified results

- All 534 Rust tests passed with zero failures or ignored tests:
  `target/iteration12-rust-tests.log`.
- The three optimized performance regressions and both Release artifact signature
  audits passed: `target/iteration12-performance.log` and
  `target/iteration12-release-audit.log`.
- Debug and Release Rust builds and the Release .NET solution build passed.
  The .NET build reported zero warnings and errors. The verified portable package
  was rebuilt at `dist/VigorScanner.exe`, alongside its updated engine and
  resources: `target/iteration12-package-build.log`.
- All 85 desktop tests passed against the exact published package, including the
  final keyboard regression, with zero failures, errors, skipped tests or timeouts:
  `target/iteration12-desktop-package.log` and
  `target/iteration12-test-results/iteration12-package.trx`.
- The actual published executable completed first-launch EULA acceptance, all
  navigation views, RU/EN switching, real scans and cancellation, declined and
  confirmed quarantine, in-vault evidence searching and Clear search, inspector
  reopening, native RU/EN HTML exports and confirmed restore. Package integrity
  and actual Windows mitigation flags were verified. Both launches closed with
  exit code zero and empty stdout/stderr; the second retained EULA acceptance
  and language. Evidence is under
  `target/ui-checks/live-c38537c2b8b44bec8d3f026b0852242f/` and
  `target/ui-checks/live-6f3e6a81a7df4019b315ba1cdc65b692/`.
- All three JavaScript report suites, formatting, the source indicator audit and
  whitespace checks passed. The rendered inspector was reviewed at the minimum
  window size using `target/ui-checks/vault-inspector.png`.

Only the pre-existing strict Clippy failures described above remain outside the
verified build/test result. No excluded parser source was changed.
