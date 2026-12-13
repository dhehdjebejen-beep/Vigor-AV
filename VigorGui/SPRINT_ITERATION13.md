# Iteration 13: target selection, evidence reuse and offline report controls

Changes stay in `VigorGui/`, `src/report*`, report behavior scripts and documentation.
The excluded disassembler and PDF, Java, Office and DEX parser sources are unchanged.
Fixtures, caches, measurements and live desktop evidence stay under `target/`.

Target normalization classifies each distinct selected path once and checks its
lexical ancestors against a case-insensitive directory set. It no longer probes
every previously accepted file to find out whether that file is a directory.
Stable target order, case/verbatim normalization, trailing directory separators,
drive roots, whole-component overlap checks and missing-target errors are covered.
The scanner still validates actual targets, and selected files remain unchanged.

Error tooltips retain at most 32 entries, 8,192 characters of formatted evidence
and a localized limit notice, with fields capped at 1,024 characters. Enumeration
stops after one extra entry establishes truncation. Unicode surrogate pairs stay
intact. Every original error remains in the report model and HTML export. The
tooltip refreshes in the current RU/EN language without constructing the full list.

The vault drawer retains one bounded rendered search result keyed by the verified
file instance, trimmed query and language. Revisiting the same view or returning
to the last completed query reuses that rendering and cancels obsolete work.
Changing the item, verification state or language invalidates the result. Existing
single-worker cancellation, inert text, display caps and original evidence remain.

Both offline HTML report renderers share Enter-to-search and Escape-to-clear
keyboard handling. Escape preserves the selected filters and sort; empty Escape,
IME composition and already-handled keys retain their normal behavior. Explicit
searches cancel pending debounces and obsolete batches. Native form submission
also commits immediately without navigation. Regression checks exercise the shared
controller and both shipped report scripts, including independent report panels.

Initial Rust HTML engine charts now count files once per engine, matching the
interactive filters. The previous initial rendering counted every rule finding,
causing totals to change when JavaScript initialized. The server renderer records
the last file index per engine instead of allocating a temporary set per file.
Tests cover repeated findings, multiple engines, escaping and an empty result.

The WPF regression checks reuse against 100,000 inert findings, replacement queries,
live translation and reset/verification invalidation. The separate-process UIA
workflow revisits Help and the vault with the exact same query and evidence and
verifies that the container digest remains unchanged.

## Validation and measurements

`dotnet test VigorGui/VigorGui.sln -c Release -m:2` passed all 88 tests, with
zero failures, errors, skipped tests or timeouts. Results are in
`target/iteration13-desktop-full.log` and
`target/iteration13-test-results/iteration13-full.trx`.

The synthetic 512-sibling selection profile measured 43.278 ms for the current
normalizer and 3,136.592 ms for the previous repeated-directory-probe reference.
Both returned the identical stable selection and left every fixture unchanged.
The reference excludes shared normalization/validation overhead. This is one
local measurement with warm filesystem state, not a general scan-throughput
claim or a timing-dependent test threshold.

The real executable completed first-launch EULA acceptance, all four views in
RU/EN, live language switching, actual Custom/Deep scans, streaming cancellation,
declined/confirmed quarantine, verified in-vault inspection and search, unchanged
query/evidence on returning from Help, native RU/EN HTML exports, confirmed restore
and normal shutdown. Its second process retained acceptance and English. Both
exited with code zero and empty stdout/stderr. Evidence is under
`target/ui-checks/live-f0d4261d41894969b82f9a89da1df19b/` and
`target/ui-checks/live-59fa9b12aae846359497992e1e771924/`.
Observed private-memory checkpoints were 47,861,760 bytes after initialization
and 80,244,736 bytes after inspection and exports; these are checkpoints rather
than a whole-session memory ceiling. The rendered minimum-size inspector was
reviewed in `target/ui-checks/vault-inspector.png`.

## Strict release gate boundary

`build_release.ps1 -IncludeForge` passed the source indicator audit, formatting,
debug Rust build, all three JavaScript report suites and all 535 Rust tests with
zero failures or ignored tests. It then stopped at five pre-existing Clippy
errors: `needless_question_mark` in `src/parsers/office.rs:848` and
`needless_borrow` in `src/parsers/office/intelligence_tests.rs:35` and `:46`,
and `src/parsers/pdf/tests.rs:10` and `:15`. These match the previous iteration's
recorded failures. No excluded parser was changed and no lint was suppressed.
The complete strict command does **not** pass; its log is
`target/iteration13-strict-release.log`.

The portable package was rebuilt successfully with the existing explicit
`build_release.ps1 -SkipTests -IncludeForge` option. Debug and Release Rust
builds, Release WPF build/publish (zero warnings/errors) and distribution manifest
verification passed. The complete suites ran independently as recorded above;
this is not a pass of the strict release gate. Build output is in
`target/iteration13-package-build.log`.

The separate-process workflow also passed against an isolated copy of the exact
published `dist/` package, its Release engine, Forge resources and integrity
manifest. It verified the real Windows mitigation flags and all scan/vault/report
actions listed above, including unchanged evidence after revisiting Help. Both
launches exited normally with zero stdout/stderr output. Results are in
`target/iteration13-desktop-package.log` and
`target/iteration13-test-results/iteration13-package.trx`; step logs, hashes,
exported reports and pass JSON are under
`target/ui-checks/live-6c06526361434c72a2ea45d6797453c9/` and
`target/ui-checks/live-ba0e9614ea5e4a40a11aa0a39c44c94b/`.
Package GUI private-memory checkpoints were 53,481,472 bytes at initialization
and 79,699,968 bytes after inspection/exports, not a whole-session ceiling.

Both Release artifact signature audits passed, including the executable,
libraries and test artifact (`target/iteration13-release-audit.log`). Formatting,
source hygiene and whitespace checks passed. Additional browser rendering could
not be exercised because the Chrome tool's local debugging endpoint refused the
connection; the actual WPF rendering, native executable and shipped JavaScript
behavior suites were verified independently.

The portable entry point is `dist/VigorScanner.exe`; its manifest also covers
the updated engine and package resources. Its engine SHA-256 is
`63910609b87d4da340f96dee412c177b3b71e46d889bc2aa17b086e3208ff1c2`.
