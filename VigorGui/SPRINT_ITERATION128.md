# Iteration 128 — Vigor v5.1 visual QA and preview polish

Audited all 15 desktop views against the saved Web Interface Guidelines in
`docs/design/web-design-guidelines/references/command.md`. The screen matrix,
native equivalents and review notes are in `docs/design/VIGOR_V51_VISUAL_QA.md`.

Russian VaultInspector now localizes analysis units, certificate labels,
decoded-block context, detector explanations and failure messages. A labeled
option exposes original engine descriptions; original text remains searchable
in either mode. Rule IDs, offsets, hashes, format keys and extracted content
remain exact, and the retained report/container are unchanged. Live RU → EN
→ RU checks cover this behavior, evidence cancellation and cached searches.
Desktop HTML exports share the localized analysis and IOC labels.

Network Connections puts actual established peers first, before the display
budget, and shows remote IP endpoints in the first column. Listeners and UDP
bindings retain their honest no-peer display. User sorting, column layout,
filters and socket selection survive refresh. “Записать логи IP” opens the
native Save dialog and atomically exports the retained snapshot as JSON with
capture time and completeness, independently of UI filters. Tests cover
Unicode/IPv6, partial/unavailable/empty snapshots, cancellation, failures and
staging cleanup. No DNS requests or probes are added.

`_ui_prototypes/vigor_redesign/index.html` is a local gallery of 46 real WPF
captures across 15 screens in Russian and English, with both supported window
widths where applicable, original PNG links, complete contact sheets and a
SHA-256 manifest. Its labeled controls, native navigation, focus states, URL
history and responsive layout follow the web reference. The refresh script
rejects stale captures and requires verified presentation hashes and clean
WPF shutdown. The capture helper includes root margins so agreement buttons
and text remain fully visible.

Validation uses one Cargo/MSBuild worker, disabled .NET build servers, two
runtime processors and one test thread. Commands:

```powershell
cargo build -j 1
cargo build --release -j 1
cargo test -j 1 -- --test-threads=1
cargo fmt --all -- --check
python scripts/signature_hygiene.py --binary target/release/vigor_scanner.exe
dotnet build VigorGui/VigorGui.sln -c Release --disable-build-servers -m:1
dotnet test VigorGui/VigorGui.sln -c Release --no-build --disable-build-servers -m:1 --logger "trx;LogFileName=sprint128-full.trx" --results-directory target/test-results
python scripts/refresh_ui_preview.py
target/test-runtimes/v22.14.0/node.exe --max-old-space-size=128 scripts/test_ui_preview.cjs
target/test-runtimes/v22.14.0/node.exe --max-old-space-size=128 scripts/test_desktop_report.cjs
```

The focused eight-test run passed, including the actual executable workflow
and WPF window click-through. These exercise EULA acceptance, all views,
locale changes, Quick/Custom/Deep scans, findings, quarantine inspection and
confirmed actions, both HTML exports, IP export through the native Windows
Save dialog, persisted settings and clean process shutdown.

The complete Release .NET run passed **403/403 tests**, with zero failures,
skips or warnings; the Release build passed with zero warnings and errors.
Results: `target/test-results/sprint128-full.trx`. Desktop report interaction
checks and the source/release-binary indicator audits passed. Preview checks
passed for all 46 captures and 15 bilingual screens.

Both Rust builds passed. The complete Cargo run passed **1,177 tests across
52 suites**, including the documentation test, with zero failures or ignored
tests (`target/test-results/sprint128-cargo.log`). The final focused rendering
and regression run passed all seven checks after correcting capture margins
and adding the bilingual hosts editor. Network preview captures use inert
documentation-only peers and synthetic owners.
