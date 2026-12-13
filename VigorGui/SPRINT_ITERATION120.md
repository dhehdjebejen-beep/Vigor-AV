# Iteration 120: desktop visual QA and polish

Implementation is confined to `VigorGui/`.

- The network table now shows the full local IPv4/IPv6 endpoint, including
  interface scope and port. Listening TCP sockets show an em dash for the absent
  peer. Established connections retain their actual remote endpoint.
- Equivalent network searches (case or surrounding whitespace changes) preserve
  the view and selected row without a collection reset. Filtering short-circuits
  without allocating a temporary array of fields for every row. Localized state
  searches refresh when the language changes; snapshots remain unchanged.
- The real executable workflow reads back the native `Vigor Scanner` caption,
  DWM dark-caption setting and both small/large window icons before and after
  live RU/EN switching and again after reopening with persisted English
  settings. WPF checks also verify all seven embedded icon sizes.
- Quarantine presentation checks now cover RU/EN at the supported 1080 × 760
  minimum, horizontal access to both end columns and all action buttons, as well
  as the existing filename/path, exact timestamp, score, hash, size and status
  checks at 1240 × 880. Inspection stays read-only; restore and delete require
  confirmation.
- Exclusion picker checks verify that an oversized multi-selection leaves the
  current text intact and displays the translated limit. The real Explorer file
  and folder dialogs are exercised for selection and persistence. Cancelling
  either dialog also verifies that the existing selections remain intact.

Validation uses one build worker and disabled .NET build servers:

```powershell
dotnet build VigorGui -c Release --disable-build-servers -m:1
dotnet test VigorGui -c Release --no-build --disable-build-servers -m:1
cargo build --release -j 1
cargo test -j 1 -- --test-threads=2
```

Desktop results are retained in `VigorGui/Tests/TestResults/sprint120-full.trx`.
The real window click-through and presentation screenshots are under
`target/ui-checks/`, including `quarantine-ru-1080.png`,
`quarantine-en-1080.png` and `diagnostics-network-detail-ru.png`.

Verified desktop result: **274 passed, 0 failed, 0 skipped**, including the real
executable workflow and clean exits of both application launches. The Release
desktop build reported **0 warnings and 0 errors**. The Rust Release build,
formatting check and source/compiled indicator audits also passed.

The complete Rust suite passed **1,047 tests across 41 groups, 0 failures and
0 ignored tests**, including doctests. Its full output is retained in
`target/sprint120-cargo-tests.log`. Final whitespace validation passed, and all
eight changed or added source/documentation files are inside `VigorGui/`.
