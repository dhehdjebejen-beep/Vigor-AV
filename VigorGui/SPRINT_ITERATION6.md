# Iteration 6: traversal, feed lookup, vault inspection and Windows hardening

Windows traversal reuses metadata already returned by directory enumeration for
leaf entries, eliminating both the visit-time and pre-open path queries. Opening
the file without following its final reparse point validates the handle against
that discovery snapshot. Directories and portable file opens retain fresh path
checks. The bounded queue,
cancellation, exclusions and size/depth limits remain covered by regression tests.

Feed indexes derive a 257-boundary table from their validated sorted SHA-256s.
Queries search only the matching first-byte range; tiny ranges bypass the Bloom
filter. This adds about 4 KiB across the separate file/certificate namespaces.
The `.vdb` wire layout and validation of every persisted Bloom byte are preserved.
Tests compare queries with an independent exact set, force Bloom collisions,
exercise prefix/range boundaries and retain the million-record memory check.

The vault drawer supports case-insensitive search across findings, rule IDs,
parser evidence and IOCs. Filtering preserves evidence context and the original
analysis. Each evidence section displays at most 256 entries and approximately
64 Ki characters, with an 8 Ki-character field limit, Unicode-safe cuts and an
explicit localized limit notice. HTML exports share the bounds. Tests cover
late-entry searches, long fields, Unicode, enumeration bounds and inert HTML.
Closing an inspector invalidates its pending completion. The Windows hardening
status now follows live language changes through a binding.

Windows file opens use `FILE_FLAG_OPEN_REPARSE_POINT` and reject reparse attributes
on the opened handle. Protection checks account for device-prefix aliases and
trailing dots/spaces in restore paths. Tests use only workspace fixtures for
exclusive locks, junction loops, replaced entries and vault ancestor checks.
The executable UI test queries the running desktop's strict-handle,
extension-point and image-loading mitigation flags directly.

## Focused measurements

Release tests, warm filesystem cache, synthetic ordinary text, at most two workers.
Values are medians, not pass thresholds or estimates for all scan workloads.

| Workload | Baseline | Initial optimization |
| --- | ---: | ---: |
| 512 tiny files, one worker | 52.586 ms | 41.012 ms |
| 512 tiny files, two workers | 29.192 ms | 23.047 ms |
| 65,536 feed hits plus 65,536 misses | 8.717 ms | 4.357 ms |

Later traversal samples varied substantially, including slower runs; these
initial measurements do not establish a stable overall traversal speedup.
The final fast path also removes the pre-open query while retaining the handle
and timestamp checks. Feed measurements remained close to 4 ms. Final repeat
measurements and an alternating comparison with the previous published scanner
are retained in `target/iteration6-performance.log` and
`target/iteration6-traversal-ab.json`.

Reproduce the focused measurements with:

```powershell
cargo test --release -j 2 --lib sprint_perf -- --test-threads=1 --nocapture
```

## Verification

The full build/package run is recorded in `target/iteration6-build.log`.
Live executable evidence and WPF screenshots are retained in `target/ui-checks/`.
The real desktop workflow covers first-launch acceptance, every navigation view,
live RU/EN switching, actual Custom/Deep scans, vault filtering and inspection,
confirmed quarantine/restore, RU/EN report export and normal process exit.
