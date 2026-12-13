# Iteration 122: desktop visual QA and refresh polish

Implementation and regression coverage are confined to `VigorGui/`.

- The native dark caption reapplies after Windows theme/settings messages,
  honors high contrast, and detaches its window hook when disabled or closed.
  The WPF workflow verifies the actual DWM setting, `Vigor Scanner` title and
  all seven sizes in the embedded `Assets/vigor.ico` through live RU/EN changes.
- Quarantine and Network Connections retain column sorting and sort arrows
  when refreshing snapshots. Column order and widths remain user controlled.
  Replacement views start without a selected row, so refreshing quarantine
  does not open its inspector automatically. Counts and byte totals enumerate
  the collection view correctly in both languages.
- Quarantine dates sort by recorded Unix milliseconds. Network state/process
  sorting refreshes when the live language changes; searches and displayed
  rows use a separate view and leave the captured evidence intact.
- The real executable workflow now visits System in both languages and
  exercises the read-only Network Connections refresh, search and clear flow.
  It also verifies native Explorer file/folder exclusion selection, cancellation,
  persistence, EULA, scanning, quarantine inspection/actions and HTML export.
- Rendered quarantine, settings and network screens were visually reviewed.
  The WPF workflow checks layouts at 1080 × 760 and 1240 × 880 and captures the
  presentation set under `target/ui-checks/`.

Validation uses one build worker and disabled .NET build servers:

```powershell
dotnet build VigorGui -c Release --disable-build-servers -m:1
dotnet test VigorGui -c Release --no-build --disable-build-servers -m:1 --logger "trx;LogFileName=sprint122-full.trx"
cargo build --release -j 1
cargo test -j 1 -- --test-threads=2
```

Desktop test evidence: `VigorGui/Tests/TestResults/sprint122-full.trx`.
Native executable click-through logs: `target/ui-checks/live-*/steps.txt`.

Verified desktop result: **275 passed, 0 failed, 0 skipped**, including the real
executable's complete workflow and both clean process exits. The Release
desktop build reported **0 warnings and 0 errors**.

The Rust Release build and complete test suite also passed: **1,047 tests across
41 groups, 0 failed and 0 ignored**, including doctests. Test output is retained
in `VigorGui/Tests/TestResults/sprint122-cargo-tests.log`. Source/compiled
signature audits and the final whitespace check passed.
