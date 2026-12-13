# Iteration 130 — visual QA and prototype polish

Reviewed all 15 native screens against the saved Web Interface Guidelines.
The updated screen audit is in `docs/design/VIGOR_V51_VISUAL_QA.md`.

Russian VaultInspector starts each newly opened item with localized evidence
explanations. Original engine prose remains an explicit per-item option and
stays searchable. Loading/reset clears that option; refreshing the same verified
item retains it. Evidence selection has a boolean visual state and localized
automation status, so RU/EN switching preserves the selected styling.
The live window tests verify all shortcut backgrounds and accessible statuses,
source evidence preservation, asynchronous searches and item transitions.

Verified the Network view's active-peer-first ordering, exact remote endpoints,
filters, process counts, selection and refresh. “Записать логи IP” exports the
retained snapshot independently of search. Native UI Automation uses the actual
Save dialog; the window suite covers cancelled and failed exports.

Polished both offline prototypes: labeled keyboard-scrollable tables, wrapped
headings, named form controls, locked scan modes, focus return on cancellation,
focus preservation during background completion, correct browser Back/Forward,
explicit persistence of unchecked settings and an allowlist excluding API keys.
The last-scan report stays available on mobile. Updated desktop results/network
and mobile PNGs, and the gallery's study links now follow its selected language.
Refreshed 48 actual WPF captures, their hashes and both contact sheets; settings
now include both supported window widths in Russian and English.

Validation uses one Cargo/MSBuild job, disabled build servers, two .NET processors
and one test thread. The Release WPF build has zero warnings/errors; the full
.NET suite passes 406/406 with no failures or skips. Actual MainWindow clicks
and the real executable workflow passed and closed normally. Both Chromium
prototypes pass their interaction checks with no external requests or runtime
exceptions. Gallery, desktop report, shared report behavior/schema/interaction,
source/release-binary signature hygiene, formatting and whitespace checks pass.
The gallery also passes real Chromium checks for all 48 decoded images,
RU/EN and width controls, browser Back, keyboard focus and 320/390-pixel reflow.
The browser runner reports missing runtimes as a clear setup failure.

Evidence:

- `target/sprint130-finalcheck-dotnet-build.log`
- `target/sprint130-finalcheck-dotnet-test.log`
- `target/test-results/sprint130-finalcheck.trx`
- `target/ui-checks/window-click-through.log`
- `target/ui-checks/presentation-verification.json`
- `target/sprint130-finalcheck-prototypes.log`
- `target/sprint130-prototypes-Jd9coi/verification.json`

The Rust debug/Release builds pass in `target/sprint130-finalcheck/`. The complete
Rust suite cannot be certified green: Windows denies launching both
`deepening_scanning` and `system_health` even in that fresh output directory,
and the binary-hygiene test cannot read the latter artifact. The complete run
records 1,157 passes, 1 failed artifact-read check and 2 unlaunched targets.
Full failure details remain in
`target/sprint130-finalcheck-cargo-all.log`; no tests or antivirus protections
were disabled.
