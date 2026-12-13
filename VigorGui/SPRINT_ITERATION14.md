# Iteration 14: traversal, feed lookup, vault navigation and Windows guards

Implementation stays in `VigorGui/`, `src/engine/`, `src/db/` and
`src/hardening.rs`. Generated fixtures, measurements and packages stay in this
workspace. No scanned input is executed.

The bounded traversal queue now publishes a conservative saturation hint. A
worker that observes a full queue keeps its entry in the existing local DFS
instead of taking the queue mutex. Consumers reset the hint under the queue
lock after claiming a batch; the lock remains authoritative when publishing.
A stale hint can only return ownership to the caller. Pending-path capacity,
cancellation, worker termination, traversal depth and metadata guards remain.
Tests cover saturation and reopening, stale hints, stop behavior and exact-once
file inventory in a mixed forest with one and two workers.

SHA-256 feed input and lookup use a 256-byte nibble table and one fixed-size
validation pass. File/certificate namespaces and scanner label lookup share the
decoder without allocating or changing persisted `.vdb` bytes. The existing
sorted exact index and validated Bloom data remain authoritative. Differential
tests compare the independent decoder at every character position and every
ASCII value, plus mixed-case, Unicode and length controls. Existing feed
round-trip, corrupt-data, collision and million-record memory tests remain.

The vault inspector has persistent YARA, analysis, IOC and HEX navigation
shortcuts above its scrollable evidence. Ctrl+F focuses and selects the evidence
query, with a localized tooltip. Selecting a new item returns to the top.
Preview-only verified containers enable HEX; unverified, loading and failed
inspections disable unavailable navigation and clear payload evidence. Search
continues to use the bounded cached rendering and a single cancellable worker.
WPF and separate-process UIA checks exercise real scrolling, all four shortcuts,
translation, filtering and unchanged container bytes.

Windows read-only analysis handles now share read access only. Existing writers
cause a sharing error; new writers and rename/delete operations are blocked
while analysis holds its handle. Quarantine releases the source handle after
container/source verification and before explicitly removing the source. Tests
exercise concurrent readers, writer exclusion in both opening orders, rename
and delete protection, and successful access after close. The native mitigation
fallback also handles an unavailable DLL, still attempts each independent
protection, and propagates unexpected programming exceptions. Live UIA queries
the actual child process mitigation flags.

## Measurements

The final Release profile (`target/iteration14-final-perf.log`) compares both
paths in the same process, using five samples and reporting the median:

| Synthetic workload | Previous reference | Current implementation |
| --- | ---: | ---: |
| 100,000 saturated queue publications | 1.556 ms | 0.868 ms |
| 65,536 mixed-case hexadecimal feed lookups | 11.798 ms | 9.412 ms |

These are approximately 44% and 20% less time in the measured paths. They are
local synthetic measurements, without timing-dependent pass thresholds. The
initial queue implementation was revised after its benchmark showed overhead.

The 512-file warm traversal profile measured 53.972 ms with one worker and
24.807 ms with two. Its initial baseline measured 277.063 ms and 102.410 ms,
respectively; filesystem/host state differs across runs, so this does not isolate
the queue change or establish a general speedup. Process startup, rules and
serialization are measured separately by `target/iteration14-cli-bench.ps1`.

## Validation

The initial complete run passed 541 Rust tests and 93 .NET tests, without
failures, ignored or skipped tests. Debug/Release Rust builds, the Release WPF
build (zero warnings/errors), all three JavaScript report suites, formatting,
source indicator hygiene and whitespace checks passed. The final source and
published package verification results are recorded below after completion.

The strict Clippy command remains blocked by five previously recorded errors
in excluded parser sources: `needless_question_mark` at
`src/parsers/office.rs:848`, and `needless_borrow` at
`src/parsers/office/intelligence_tests.rs:35`, `:46` and
`src/parsers/pdf/tests.rs:10`, `:15`. No parser changes or lint suppressions are
included. The package is built using the existing explicit `-SkipTests` option;
the complete test suites and exact-package UIA workflow run separately. This
does not represent a passing strict release gate.

### Final workspace validation — 2026-12-04

The final source passed `cargo test -j 1` (541 tests, 0 failures), `cargo
build -j 1`, `cargo build --release -j 1`, formatting, signature hygiene, and
`git diff --check`. The Release WPF solution build completed with 0 warnings
and 0 errors; the full .NET suite passed 93/93 tests. All three report JavaScript
checks passed using the workspace-cached Node runtime.

The refreshed `dist/` package was published from those builds and its new
integrity manifest verified all 11 packaged files after copying. The exact
`dist/` package then passed `LiveExecutableTests` (1/1), which launched the real
GUI and recorded clean exits, scans, cancellation, live RU/EN navigation,
in-vault evidence navigation/search, report export, quarantine and restore in
`target/ui-checks/`. Rust and .NET build/test artifacts, UI evidence, and the
previous generated `dist/rules` and `dist/data` package trees remain inside
`target/`.
