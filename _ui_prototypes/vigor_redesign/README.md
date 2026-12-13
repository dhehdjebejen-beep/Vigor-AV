# Vigor v5.1 previews and redesign studies

Iteration 129 adds two independent, interactive, standalone HTML prototypes:

| Variant | Open | Rendered preview |
| --- | --- | --- |
| Blue workspace: light canvas, left navigation, compact review sidebar | [blue-workspace.html](blue-workspace.html) | [PNG](blue-workspace.png) |
| Violet desk: dark canvas, horizontal navigation, stacked scan choices | [violet-desk.html](violet-desk.html) | [PNG](violet-desk.png) |

Each HTML file contains its own CSS and JavaScript. Open it directly; no server,
packages or network connection is needed. Scan/cancel, results, network search
and active filtering, explicit IP-log download, vault inspection, and settings
work with synthetic data. API keys are never saved. The PNGs are real Chromium
renders; additional vault/settings and mobile PNGs sit alongside them.

Iteration 130 polishes keyboard focus, browser history, scan-mode locking,
settings persistence and mobile report export. Desktop network and completed-scan
PNGs now accompany both designs. Background completion preserves focus when you
have moved to another view; unchecked settings and credential isolation are
covered by the real browser checks.

See [design rationale](DESIGN.md). Rebuild and verify:

```powershell
python _ui_prototypes/vigor_redesign/build_prototypes.py
target/test-runtimes/v22.14.0/node.exe --max-old-space-size=128 _ui_prototypes/vigor_redesign/test_prototypes.cjs
```

The browser test uses Node 22 built-ins and Chrome Headless Shell 120.0.6099.109
under `target/prototype-browser120/chrome-headless-shell-win64/`. Alternatively,
set `VIGOR_PROTOTYPE_BROWSER` to a local Chromium executable. Browser profiles,
downloads and verification logs remain under `target/sprint130-prototypes-*/`.
It checks scan completion/cancellation, dialogs and Escape, network filters and
reload, explicit downloads, settings persistence without API keys, all four
views at mobile width, absence of external requests/runtime errors, and shutdown.
The same browser run opens the WPF gallery, decodes all 48 captures, switches
RU/EN, checks navigation focus and Back, and verifies reflow at 320/390 pixels.
Missing browser runtimes produce a setup error with the required override.

The production WPF layout includes the four iteration 129 review fixes. Its
latest RU/EN screenshots are in `target/ui-checks/`, including
`vault-inspector-ru-1240.png`, `diagnostics-tools-detail-ru.png`,
`diagnostics-network-detail-ru.png` and `settings-ru-1240.png`.

The WPF screenshot gallery below remains a separate tour of the current app.

Open `index.html` directly. The preview needs no server, npm packages or network
requests. Its 15 screens use real WPF captures in Russian and English. Main
screens include the supported 1080 and 1240 window widths. Language, screen and
width are retained in the URL; links support keyboard navigation and browser
Back/Forward. Open PNG shows each capture at its original resolution.

The 48 captures include both supported settings widths.
`screenshots/contact-sheet-ru.jpg` and `contact-sheet-en.jpg` provide complete
visual tours. `screens.json` records dimensions and SHA-256 for every capture.
These are presentation assets, not a replacement for the application workflow.
Targets, findings and quarantine entries come from safe synthetic fixtures.

Regenerate after the WPF visual test succeeds:

```powershell
dotnet test VigorGui/VigorGui.sln -c Release --disable-build-servers -m:1 --filter FullyQualifiedName~ActualWpfWindow
python scripts/refresh_ui_preview.py
target/test-runtimes/v22.14.0/node.exe --max-old-space-size=128 scripts/test_ui_preview.cjs
```

The refresh script requires Pillow and validates the presentation hashes and
clean window shutdown and current-run timestamps before copying captures. It excludes live IP logs,
reports and other machine inventory. The audit is recorded in
`docs/design/VIGOR_V51_VISUAL_QA.md`.
