# Vigor v5.1 visual QA — iterations 128–130

Review basis: `web-design-guidelines/references/command.md`, a pinned copy of
[Vercel Web Interface Guidelines](https://github.com/vercel-labs/web-interface-guidelines/blob/main/command.md)
retrieved on 2026-12-09. Web-only requirements such as hydration and HTML media
APIs do not apply to native WPF. Equivalent native accessibility, keyboard,
layout and content requirements apply to every desktop screen.

| Screen | Checks and retained behavior |
| --- | --- |
| Overview | Four ordered scan modes; vector icons; keyboard focus; RU/EN; 1080/1240 layouts |
| Scan setup | Labeled targets; keyboard/file picker alternatives to drag-and-drop; empty target focus; mode-aware scope |
| Active scan/results | Locked mode during scan; cancel; live progress; bounded and virtualized rows; numeric sorting; long names and errors |
| File inspector | Selectable bounded evidence; conditional MITRE section; real signature/startup facts; keyboard evidence navigation |
| Quarantine | Read-only virtualized inventory; exact timestamps; explicit confirmation for restore/delete; no selection invented on refresh |
| Vault inspector | RU/EN generated copy and units; Russian explanations; optional original engine descriptions; searchable original evidence; retained digest/offsets/IOCs |
| Settings | Labeled fields; local credential storage; live language switching; native Explorer exclusions; readable dark controls |
| System overview | Keyboard-accessible vector tiles; actual audit state; no color-only status |
| Hosts detail | Bounded selectable evidence; reviewed repair/restore; cancellation and backup checks |
| System tools detail | Per-tool explanations; real policy values; reviewed actions; long-content scrolling |
| Processes/PowerShell detail | Read-only observations and bounded text; scan-on-disk action; no execution of targets |
| Network detail | Active peers before listeners/UDP; remote IP in first column; localized states; numeric ports; search; snapshot refresh and IP export |
| Hosts editor | Review before changes; reversible backups; meaningful errors and next steps; complete modal capture |
| Help | Localized mode/settings guidance; scrolling at minimum window size |
| First-launch agreement | Modal keyboard-accessible accept/decline; persisted acceptance; RU/EN rendering |

The `ActualWpfWindow...` test renders and clicks the real MainWindow using WPF
and HWND input, checks supported layouts, focus, readable labels, live locale
changes and clean shutdown, and writes `target/ui-checks/`. The independent
`RealExecutableCompletesFirstLaunchScanVaultAndReportWorkflow` test launches
the built executable and drives native UI Automation, including the Windows
Save dialog for the new IP log action.

The Network display prioritizes established TCP sockets with an actual peer
before applying its display budget. Listeners and UDP bindings remain visible
without invented peers. Refresh retains selection by socket identity and
preserves explicit sorting and column layout. IP export saves the retained
snapshot, including completeness and capture time, independently of search;
it performs no DNS lookup or network probe. Writes use a unique staging file
and atomic publication, with cleanup on failure and localized feedback.

Russian VaultInspector defaults to localized detector explanations and units.
The clearly labeled “Исходные описания движка” option exposes original engine
descriptions when needed. Search always includes those originals. Rule IDs,
format keys, filenames, hashes, API/instruction names, URLs and decoded file
content retain their exact source values; they are evidence, not translated
UI prose. The retained report and quarantine payload are never rewritten.

The preview uses the actual capture set instead of independent mockups.
Its native links, labeled selects, visible focus, skip link, live caption,
explicit image dimensions, dark native controls, responsive layout, localized
number formatting and URL state follow the web reference. It loads no remote
assets and has no animation. All exported screenshots are of synthetic tests;
machine IP logs are excluded from preview publication.

The capture helper now renders root margins explicitly: direct rendering of
the agreement's content retained its margin offset and clipped the bottom
buttons. The preview refresh rejects stale captures and verifies their hashes.
`scripts/test_ui_preview.cjs` executes the gallery's shipped JavaScript and
checks all capture hashes/dimensions, both locales, size changes, URL history,
navigation focus and modified clicks. Chrome's headless process could not
start in this restricted Windows session (its IPC channel returned access
denied), so the gallery was verified through this interaction harness and
visual inspection of actual WPF captures. No browser permissions were changed.

## Iteration 130 review

Repeated the screen matrix above against the pinned guidelines and the real
Release WPF window in Russian and English at 1080 × 760 and 1240 × 880.
Reviewed the refreshed contact sheets, Russian vault evidence and desktop/mobile
prototype captures. The original gallery now contains 48 captures, including
both supported settings widths. The separate offline prototypes run in the
workspace's existing Chromium Headless Shell; the earlier browser limitation
above describes the iteration 128 environment.

Resolved findings, grouped by source:

- `VigorGui/VaultInspector.xaml.cs`: original engine descriptions could carry
  over to the next item. New/loading/reset items start with localized prose;
  an explicit opt-in survives refresh of the same verified item. Source evidence
  remains searchable and unchanged.
- `VigorGui/VaultInspector.xaml`: the evidence shortcut's visual selection
  depended on English automation text. Selection now uses a boolean attached
  property; the accessible status uses “Выбрано”/“Selected”. Real-window tests
  verify both the selected and unselected brushes in each language.
- `_ui_prototypes/vigor_redesign/build_prototypes.py`: kept the last-scan report
  export available on mobile, made scrollable tables keyboard focusable, added
  form names/autocomplete and theme-appropriate native controls, and wrapped long
  headings. Scan modes lock during the simulation. Cancel returns focus, while
  background completion preserves focus in another view. Browser Back/Forward
  restores the default mode when the old URL omits it. Unchecked settings persist
  explicitly; restoring settings uses a credential-free allowlist.
- `_ui_prototypes/vigor_redesign/preview.js`: design-study navigation labels
  now follow the gallery locale and identify the Russian prototype content.
- `scripts/refresh_ui_preview.py`: publishes both settings widths from the
  current successful WPF test; the gallery check verifies all 48 hashes/sizes.

Retained and verified: active TCP peers precede listeners and UDP before the
display cap, actual remote endpoints occupy the first column, and “Записать
логи IP” saves the complete retained snapshot only after a user request. The
native executable workflow exercises the Windows Save dialog; WPF checks cover
cancelled/failed exports, filters, sorting, owner counts, selection and refresh.

The full .NET suite passes 406/406 with no skips. The browser checks exercise
both designs, downloads, modal Escape/focus return, URL history, settings,
mobile reflow, mobile report export and background-completion focus, with zero
external requests or runtime exceptions. Captures use synthetic data only.

Final verification also opens the gallery in Chromium and decodes each of its
48 images at its recorded dimensions. The real locale and width controls,
navigation focus, browser Back and 320/390-pixel layouts pass without external
requests or JavaScript exceptions. The full .NET rerun passes 406/406; both
the actual MainWindow and separately launched executable close normally.

Rust debug and Release builds pass. The complete Rust regression run cannot be
certified green: Windows denies launching `deepening_scanning` and `system_health`
even in a fresh workspace-local output directory, and the signature-hygiene test
cannot read the latter artifact. The complete run records 1,157 passes, 1 failed
artifact-read check and 2 unlaunched targets; no test or host protection was
disabled. Final logs
are `target/sprint130-finalcheck-*` and the .NET result is
`target/test-results/sprint130-finalcheck.trx`.
