# Windows 11 enterprise scanner UI blueprint

Iteration **109** · Researched **2026-12-06** · Status: **actionable design,
not implemented**.

Design Vigor as a calm, local, second-opinion static scanner: select scope,
scan, review evidence, then explicitly choose a file action. Combine the
mission's compact HitmanPro-inspired workflow with evidence-first ANY.RUN
reporting and Windows Fluent guidance. Keep the existing WPF/.NET 8 application
and safe Rust CLI boundary. A design reference is not permission to add a
browser shell, a daemon, cloud submissions or automatic remediation.

Only Markdown dossiers are changed by this sprint. This specification does not
claim that the proposed trust badges, responsive layouts or measurements already
exist. Companion: [ClamAV and false-positive blueprint](CLAMAV_ZERO_FP_BLUEPRINT.md)
and [RU/EN indicator wording](INDICATOR_EXPLANATIONS.md).

## 1. Reference study and its limits

Sources U1–U9 were checked over HTTPS on 2026-12-06; the table separates observed
vendor documentation from Vigor design choices. No reference executable was
downloaded or run, no file was submitted to ANY.RUN, and no copyrighted screenshot
or logo is added to this repository.

| Reference | Research finding | Transfer to Vigor | Boundary |
| --- | --- | --- | --- |
| Norton Power Eraser | Current support confirms discontinuation **April 30, 2026**. Archived vendor instructions from December 19, 2024 describe persisted EULA acceptance, selecting **Full System Scan**, and **Run Now**. [U1, U1a] | Reuse the historical flow's explicit scope/action and first-launch consent. Vigor separately adds review before any file mutation. | The old URL now redirects to retirement information. Historical documentation was checked, not an installed UI or screenshot. Do not recommend running NPE or imply it remains supported. |
| HitmanPro | The live vendor product endpoint timed out. An archived **vendor-authored** product page, captured January 3, 2025, describes portable operation without installation and use alongside another security product. [U2, U2a] | Preserve a compact second-opinion workflow: concise scope chooser, one primary scan action, visible progress and reviewable findings. Portable/coexistence goals are supported by the historical source; exact layout is Vigor's design choice. | The archived marketing page is not a current build test or a measurement. Exact current controls, engine count, cloud behavior and licensing remain unverified. Do not copy product assets. |
| ANY.RUN | The vendor's SOC-ready reporting guide presents an executive summary, verdict, indicators and investigation context for triage/escalation. Its sandbox performs dynamic analysis. [U3, U4] | Summary → evidence → limits → next step; make the selected file's provenance easy to inspect. | Vigor finds static capabilities and strings. Do not imitate a process-execution timeline, live network graph or sandbox verdict with data Vigor never observed. |
| Windows Fluent | Microsoft organizes guidance around layout/navigation, typography, materials and accessibility. [U5] | Stable navigation, restrained hierarchy, native keyboard behavior, readable density and explicit state. | Guidance for WinUI controls is conceptual input; it is not a WPF API implementation. |
| Mica | Microsoft describes Mica as a backdrop with solid fallbacks for accessibility and resource conditions. [U6] | Solid, semantic surfaces first; optional supported backdrop only if it meets resource/fallback tests. | Do not simulate blur with costly per-frame effects or require migration to WinUI merely for a material. |
| Accessibility | Microsoft documents UI Automation, accessible names, keyboard access, high contrast and scaling support. [U7] | Use WPF's native controls/automation peers and test actual behavior. | A styled control is not automatically accessible after replacing its template. |

The inaccessible live HitmanPro product endpoint is a research limitation, not evidence
of product discontinuation or lack of features. The dated archived vendor text
supports historical product positioning only. A later visual-reference pass can
verify exact screens if access returns. The implementation plan below is
independently actionable without claiming that pass happened.

## 2. Current application baseline

The checkout already contains most of the required workflow. Future UI work
should refine these components, preserving their contracts:

| Existing component | Observed behavior / structure | Proposed change |
| --- | --- | --- |
| [Main window](../../VigorGui/MainWindow.xaml) | Four navigation buttons, four scan cards, progress, virtualized results/vault grids, settings/help; default 1240×880 DIP, minimum 1080×760. | Responsive composition and clearer state hierarchy; no wholesale framework rewrite. |
| [Application resources](../../VigorGui/App.xaml) | Segoe UI, dark surfaces, teal accent, native control templates, reduced-animation gating. | Semantic light/dark/high-contrast resources; consolidate literal colors in a later scoped UI sprint. |
| [Progress delivery](../../VigorGui/DesktopProgress.cs), [result preparation](../../VigorGui/DesktopResults.cs) | Coalesced progress updates and prepared result views. | Preserve bounded dispatcher work and stable row identities. |
| [Localized text](../../VigorGui/UiText.cs), [settings](../../VigorGui/Core/Settings.cs) | Russian default and live English switching. | Extend the same resource mechanism to accessible names, trust/coverage copy and new states. |
| [Vault inspector](../../VigorGui/VaultInspector.xaml), [evidence formatting](../../VigorGui/Core/EvidenceText.cs) | Findings, YARA, analysis, IOC and bounded hex preview; row previews capped at eight findings / 2048 characters. | Reuse the evidence model for result inspection; disclose truncation without duplicating full evidence per row. |
| [Action policy](../../VigorGui/Core/ActionPolicy.cs), [dialogs](../../VigorGui/DesktopDialogs.cs) | Separate file-action validation/confirmation. | Keep protection and confirmations independent of score, publisher policy or navigation. |
| [Export](../../VigorGui/Core/ReportExporter.cs), [HTML interaction](../../src/report/interaction.js) | Self-contained reports, inert/escaped evidence, bounded interactive work. | Preserve full export scope, language and explicit coverage/exception provenance. |
| [WPF/UIA tests](../../VigorGui/Tests/WindowTests.cs), [real executable workflow](../../VigorGui/Tests/LiveExecutableTests.cs) | Automated window and separate-process scan/vault/report workflows. | Extend existing real workflows rather than substituting an automation-only UI. |

The current certificate fingerprint display is not verified publisher trust.
The proposed trust states depend on the companion backend work. Until that
contract exists, show “not checked” or certificate-presence wording; never infer
a verified badge in the view model.

### Backend-to-UI handoff contract

Implement new states only when the report schema supplies their evidence. A
view must not reconstruct trust from a certificate fingerprint, publisher text,
path, score or file icon. Missing fields in older reports render as unknown.

| Backend concept from companion section 4 | Required presentation | Forbidden inference |
| --- | --- | --- |
| Coverage and per-component limits | Separate status, affected count and expandable reason; exported with the same meaning. | Score zero or an empty findings list means all requested analysis completed. |
| Signature verification and policy generation | Method, qualifying signer, check time, revocation freshness and policy, when supplied. | Embedded certificate or Windows chain trust alone means organization-approved publisher. |
| Exception decision and affected evidence IDs | Scoped adjustment, reason, expiry/conflict and retained original evidence. | Ignore or exclusion silently makes a file trusted. |
| Raw versus effective assessment | Explain grouped contributions and any policy adjustment without calling the score a probability. | Two engine labels necessarily represent independent evidence. |
| Action eligibility | Current permission/protection reason, revalidated against the immutable selected file identity. | A trust badge, low score or stale selection authorizes quarantine. |

The view model and exporter consume one versioned assessment snapshot. A policy
reload or late verification response cannot silently recolor a completed report;
explicit reassessment produces a new generation and records why it changed.
Confirmations capture path, raw SHA-256, size and requested operation before
opening the dialog. Selection/language changes cannot retarget an open
confirmation; cancel it or finish against its captured, revalidated identity.

## 3. Information architecture and layout specification

### Stable shell

Keep four top-level destinations in this order:
**Сканирование / Scan**, **Карантин / Quarantine**, **Настройки / Settings**,
**Справка и о программе / Help and about**. Scan history and exception governance
are future optional sections within these destinations; do not add empty tabs,
subscription upsells or fictitious real-time protection controls.

Place product identity and current page title above content. Keep a persistent,
quiet **Только отчёт / Report only** indicator and a concise static-analysis
limitation. Package integrity is a separate status, not a general “protected”
shield. Do not equate a local integrity manifest with a publisher signature.

Proposed responsive rules, in device-independent pixels:

| Available client width | Navigation | Scan cards | Inspector |
| --- | --- | --- | --- |
| 1200+ | 200-DIP labeled rail | Four equal columns | 420–520-DIP side pane only if list remains usable; otherwise overlay. |
| 900–1199 | 56-DIP compact rail with accessible labels/tooltips | Two columns, two rows | Overlay pane, with close action and focus return. |
| Below 900, including small high-DPI work areas | Menu/flyout containing the same destinations | One column | Full content-width detail view with Back. |

Implement against **actual client size**, not physical screen resolution. Replace
the present large minimum only after testing all pages and dialogs at 800×600
DIP; fit to available work area on launch. Preserve system title-bar controls,
Snap, Alt+F4, resizing, per-monitor DPI and maximization. A custom title bar
requires its own hit-testing/accessibility work and is not needed for this goal.
Microsoft's NavigationView modes inform this behavior [U8]; WPF should implement
equivalent composition using its existing controls, not paste WinUI markup.

### Scan page reading order

1. **Scope:** cards in exact order `01 Quick`, `02 Full`, `03 Custom`, `04 Deep`.
2. **Target summary/editor:** automatic summary for Quick/Full; unified add action,
   drop zone and removable targets for Custom/Deep.
3. **Primary action and progress:** Start before scanning, Cancel while active;
   phase, elapsed time, files/s, MiB/s, scanned/skipped/error counts.
4. **Review:** summary counts, filters, virtualized file list, selected evidence.
5. **Export and scope notice:** state whether filtering/display limits affect
   the view; exports retain the complete report unless explicitly labeled.

Keep Full and Deep distinct: Full selects system scope with its configured
analysis profile; Deep requests the expensive analysis profile on selected
targets. Do not relabel a wide Smart scan as exhaustive forensics. Quick's
summary should name actual discovery scope and exclusions rather than claim
the whole system was scanned.

Custom/Deep use one **Добавить папку или файлы / Add a folder or files** entry
point with an accessible choice between the native folder and file dialogs.
Show full paths on demand and allow individual removal; normalize/deduplicate
through existing path logic. Drag and drop adds inert paths, never opens files.
Empty or invalid selections receive inline, localized feedback and focus.

## 4. Visual system and accessibility

These are proposed Vigor tokens, not copied vendor specifications:

| Token | Proposed default |
| --- | --- |
| Spacing | 4-DIP base; 8/12 for related items, 16 within sections, 24 between sections, 24–32 outer inset. |
| Type | Segoe UI Variable where supported and tested in WPF; Segoe UI fallback. Body 14 DIP; supporting text 12; section 20; page title 28. Regular and semibold. Technical values use Consolas. |
| Surfaces | Semantic `Window`, `Surface`, `SurfaceRaised`, `Border`, `TextPrimary`, `TextSecondary`, `Accent`, `Focus`, `Warning`, `Danger`, `Success`. Light, dark and Windows high-contrast mappings. |
| Shape | 6–8-DIP card/control radius; simple one-pixel borders; no neon glow, oversized decorative radar or mandatory backdrop effects. |
| Interaction | At least 32-DIP desktop command height and 40–44-DIP touch-friendly actions; visible focus and generous separation of destructive actions. |
| Motion | Short 120–180 ms transitions where useful; honor system reduced animation; stop hidden/minimized animations. No scan completion inference from an animation. |

Microsoft's typography guidance favors a consistent readable hierarchy and
Segoe UI Variable [U9]. WPF font availability/variable-font behavior must be
verified; changing the font name alone does not establish full WinUI typography.
Use sentence case and remove 9–11-DIP labels from essential operational content.

Require text contrast at least 4.5:1 for ordinary text, 3:1 for large text, and
3:1 for essential non-text boundaries/focus indicators. Treat these as acceptance
targets to measure, including selected/disabled states; do not infer compliance
from a named palette. High contrast uses system brushes and meaningful borders,
not fixed dark colors. Severity always has text plus an icon/shape as well as
color; success green must never be the only indication of scan coverage.

Keyboard order follows the reading order. Tab moves between groups, arrow keys
operate native radio/list selection, Enter activates the focused command, and
Escape closes the innermost drawer/dialog without deleting data. Restore focus
to the invoking row/button. Destructive confirmation defaults to Cancel; Enter
must not accidentally confirm deletion when a dialog appears. Stable automation
IDs survive localization; accessible names and help text switch RU/EN live.
Progress announcements are polite and phase-based, not a screen-reader event
for every file. Test Narrator, high contrast, keyboard-only use, long Russian
labels and 100/150/200% display scaling on an actual window.

## 5. Scan state machine and command rules

Model operational state separately from assessment and file disposition.
Navigation and language changes do not cancel a scan or discard its selection.
Associate telemetry with a scan ID/generation so stale updates cannot repaint a
new scan. Reuse existing coalescing/cancellation mechanisms.

| State | Main content | Commands and required behavior |
| --- | --- | --- |
| Initializing | Package/rule checks with named phase | No duplicate Start. Show a recoverable failure if preparation fails. EULA precedes scanning and persists only on acceptance. |
| Ready, no targets | Scope prompt | Start disabled with accessible explanation for Custom/Deep; target picker enabled. |
| Ready | Scope, targets, last report if present | Start enabled; starting a new scan does not silently replace an unsaved report without clear scope/state. |
| Preparing / discovering | Indeterminate progress, elapsed time, phase | Cancel available from preparation onward. Do not invent a percentage while total work is unknown. |
| Scanning | Live cumulative counts and measured throughput | Cancel enabled, Start disabled; file actions disabled for the active report; navigation/help remain responsive. |
| Cancelling | “Отмена… / Cancelling…” with retained counts | Cancel disabled after request; wait for engine shutdown and report final partial coverage. Do not show 100% complete. |
| Completed | Stable report and explicit coverage summary | Review, export and separately validated actions enabled. “No detections” never becomes “system safe.” |
| Completed with errors / limited | Report plus affected counts and reasons | Review/export partial report; actionable Retry for selected failed scope. Locked files do not disappear into a zero score. |
| Cancelled | Partial result with cancellation boundary | Export labeled partial; rescan enabled once process cleanup completes. |
| Failed | Specific phase, bounded diagnostic and recovery | No fabricated empty clean report; expose log location/copy action. Start enabled after cleanup. |

Use determinate progress only with a stable denominator and documented unit.
Files discovered, completed, skipped and failed must not share an ambiguous
counter. Show both wall time and scanning throughput; zero work has no measured
rate. Do not provide a precise ETA without a stable estimate. Avoid full paths
that resize the page at every update; keep a stable width and a copyable detail.

Exporting, vault inspection and remediation are independent sub-operations with
their own pending states. Closing during a scan requests cancellation; closing
during an export follows the existing safe completion policy. Never terminate a
writer halfway through publishing a report or vault container.

## 6. Findings and investigation workflow

Results list columns: **file/path**, **assessment**, **coverage**, **key evidence**,
and **disposition**. Publisher context is an independent optional column once
backend verification exists. Use a selection toolbar/drawer for destructive
actions rather than dense repeating buttons in every row. Preserve sorting,
filter, selected file and its disposition during live language changes.

Default filter shows review candidates and errors; provide All, detections,
limited/skipped and errors with counts computed from the same report snapshot.
Zero-score files with errors remain discoverable. Current engine severity enum
values remain compatible in JSON, while user-facing copy explains their limits.

Selected-file detail order:

1. **Assessment:** rule score/band, coverage, and review recommendation.
2. **Identity:** inert path, SHA-256, size, format, report/profile generation.
3. **Publisher context:** not checked/present/verified/invalid/unknown with
   policy and revocation freshness; never a certificate-presence “trusted” badge.
4. **Evidence:** engine/rule ID, observed structure, offset/RVA meaning,
   contribution group and benign alternatives from the indicator reference.
5. **Rule matches and IOCs:** source/decoding provenance, limits and exact values.
6. **Preview:** bounded hex/ASCII as text; no embedded-document rendering.
7. **Review actions:** report only, ignore this result, or explicitly confirmed
   quarantine where allowed; explain unavailable actions.

Borrow ANY.RUN's summary/evidence/next-step hierarchy [U3], while labeling
imports as capabilities and IOC strings as extracted candidates. Never present
“contacted server,” “executed process,” “credential theft observed” or an attack
timeline from static strings. Defang display when appropriate and offer explicit
copy; do not auto-resolve URLs, fetch favicons, preview remote resources or use
browser navigation on a finding. Escape untrusted names and display control/RLO
characters visibly so a spoofed filename cannot reorder trusted UI text.

## 7. Quarantine, exceptions and enterprise operations

The vault view retains exact stored date/time with timezone, original path,
reviewed score, SHA-256, size and container status. Missing legacy metadata is
unknown, never inferred from filesystem timestamps. Selection opens the
existing in-vault inspector without restoring content. Explain the preview and
analysis caps, hash-verification failures and unavailable evidence.

Quarantine confirmation shows one exact file path, identity, reason and effect.
Revalidate identity and protected paths at action time. Never allow a trust
badge or a changed selection to bypass System32/WinSxS/critical-file protection.
Restore and permanent deletion require distinct confirmations; no overwrite of
an existing restore target. Keep the container when restoration fails. State
honestly that VIGQ1's current reversible XOR containment is **not cryptographic
secrecy**. Do not call it an encrypted enterprise vault without changing and
auditing the storage design in another sprint.

Future exceptions live in a review section under Settings: exact file hash or
rule revision, scope, reason, creator, creation/expiry times and policy version.
Keep **Ignore result**, **Exclude from scanning**, **Reviewed exception** and
**Verified publisher** visibly distinct. Expired/conflicting exceptions warn
and retain evidence; an exclusion labels the file not scanned. Do not add a
“trust all Microsoft files” or “disable this rule everywhere” convenience toggle.

Enterprise operation remains local and portable. Surface engine/rule/database
versions, integrity status, last successful preparation, applied policy and
offline limitations. A future read-only centrally supplied policy can lock a
setting with its reason; do not label settings managed or authenticated without
an implemented policy source. No automatic cloud uploads, telemetry or IOC
lookups are implied by an enterprise visual style.

## 8. RU/EN operational copy

Use the existing live resource system, not literal translated strings in click
handlers. Keep technical IDs and hashes stable. Preserve state and focus while
switching language, including open drawers and disabled-command explanations.

| Meaning | Russian default | English |
| --- | --- | --- |
| Ready | Готово к сканированию | Ready to scan |
| Prepare | Подготовка правил… | Preparing rules… |
| Discover | Поиск файлов… | Discovering files… |
| Partial | Анализ неполный: проверьте пропуски и ошибки. | Analysis is incomplete: review skips and errors. |
| No detections | Угрозы не обнаружены в проверенных данных. Это не гарантирует безопасность. | No threats found in the inspected data. This does not guarantee safety. |
| Score | Оценка по правилам: {score}/100. Это не вероятность заражения. | Rule score: {score}/100. This is not an infection probability. |
| Certificate only | Сертификат присутствует; подпись не проверена. | Certificate present; signature not verified. |
| Verified identity | Подпись проверена по указанной политике. Это не гарантия безопасности файла. | Signature verified under the stated policy. This does not guarantee file safety. |
| Offline revocation | Статус отзыва неизвестен: проверка выполнена без сети. | Revocation status unknown: verification ran offline. |
| Exception | Исключение применено к указанным доказательствам; исходные находки сохранены. | Exception applied to the specified evidence; original findings retained. |
| Protected target | Действие недоступно: защищённый системный файл. | Action unavailable: protected system file. |
| Limited preview | Просмотр ограничен. Полные доступные доказательства сохранены в отчёте. | Preview limited. The report retains the available full evidence. |
| Report only | Только отчёт — файлы не изменяются. | Report only — files are unchanged. |

These are new proposed messages. They do not replace established IDs, enum
values or the existing reference's translations as part of this sprint.

## 9. Performance budgets and implementation sequence

Budgets below are **future acceptance targets**, not measured product claims.
Record baseline and candidate on the same Windows VM, with an 8 GiB limit and
at most two engine workers. Count GUI and engine memory separately.

| Workload / measurement | Proposed gate |
| --- | --- |
| Launch to usable first window/EULA, 5 cold + 5 warm runs | Warm median ≤1.5 s; cold p95 ≤3 s; report initialization/preparation separately. No rule compilation on the UI thread. |
| Keyboard/navigation under active scan | p95 input-to-visible response ≤100 ms over at least 100 actions; no dispatcher stall >250 ms. |
| Progress delivery | At most 10 displayed updates/s and one pending dispatcher delivery; completion/errors delivered reliably. Do not enqueue one callback per file. |
| Results | Keep current 10,000-row view cap and virtualization; full report remains exportable. Do not expand all findings or rerender the entire inventory on language/filter changes. |
| Idle CPU / memory | After 30 s idle, GUI median CPU <1% normalized to whole-machine capacity; GUI private bytes ≤200 MiB or explain measured baseline gap. Hidden/minimized views stop ornamental animation. |
| Evidence search/export | Bounded work off dispatcher; old selections/searches cancelled or generation-checked. No report-sized duplicated strings on the UI thread. |
| Backend resources | Threads ≤2, hash indexes ≤128 MiB; build one Cargo/MSBuild job at a time. UI refinements cannot silently deepen Quick scope. |

Implement in separately reviewable future stages:

1. **P0: state and copy:** explicit scan/coverage states, localized automation
   names, independent identity/trust/status, report-only action defaults.
2. **P0: accessibility:** semantic resources, contrast/focus, reduced animation,
   keyboard/Narrator, high-DPI work-area fit; preserve existing visual identity.
3. **P1: adaptive layout:** rail/card breakpoints and inspector composition,
   retaining virtualized native grids and stable automation IDs.
4. **P1: investigation detail:** reuse bounded evidence formatting and new backend
   trust fields only when schema support exists; exports match displayed meaning.
5. **P1: governance:** reviewed exception workflow from the companion blueprint,
   with expiry/conflict/audit state; do not ship a placeholder security toggle.
6. **P2: optional materials:** supported Mica only after all fallback/resource
   gates pass. A solid lightweight WPF implementation is a complete design.

Map changes to `MainWindow.xaml`/code-behind, `App.xaml`, `UiText.cs`,
`DesktopProgress.cs`, `DesktopResults.cs`, `VaultInspector`, Core models/action
policy/exporter and their existing tests. These are implementation targets for
later sprints; none is edited in iteration 109.

## 10. Future live acceptance matrix

Extend the current real WPF and separate-process UIA tests. Use only inert
workspace fixtures; click actual controls and native dialogs, then close cleanly.

| Scenario | Evidence required |
| --- | --- |
| First launch / decline / accept / relaunch | No scan before consent; only acceptance persisted; expected language and settings on relaunch. |
| Every view and scan card in RU and EN | Stable selection/state; correct automatic/custom target visibility; live accessible names; no clipped essential text. |
| Folder, multiple files, drop, overlap, invalid/locked path | Correct target identity/deduplication, removable items, understandable errors; target never executed. |
| Prepare, discover, scan, cancel and engine failure | Correct commands in each state, no stale callbacks, explicit partial coverage, responsive navigation. |
| Zero score plus skip/error; strong rule on a verified-signer fixture | No green-safe false reassurance; detection and trust remain independent. |
| Filtering, sorting, 10,000-row cap and long evidence | Stable selected row, correct counts, responsive scroll, explicit display-limit notice. |
| Quarantine decline/confirm, protected target, inspect, restore conflict, delete | No mutation on decline; system guard enforced; inspector creates no extracted file; confirmations scoped to exact identity. |
| RU/EN HTML exports and large export during Close | Safe escaping, inert IOC URLs, correct scope/coverage, no overwrite, valid completed output and graceful shutdown. |
| Keyboard, Narrator, contrast, reduced motion, 100/150/200% DPI | No focus traps/invisible commands; correct roles/names; no motion when disabled; usable 800×600-DIP client area. |
| Performance runs | Timestamped action traces, per-process CPU/private bytes, cold/warm startup and percentile results with machine details. |

A screenshot alone cannot establish that an action works. A passing synthetic
UI flow cannot establish detection accuracy or trust-verifier correctness.
Keep those evidence types separate.

## 11. Sprint 109 validation record

Executed **2026-12-06** on the Windows workspace using Cargo 1.93.0 and .NET SDK
8.0.417. Build commands used one worker, Rust tests ran serially, and
`DOTNET_PROCESSOR_COUNT=2` bounded the desktop runtime. Each Node report suite
used `--max-old-space-size=128`; `node` below denotes the cached executable at
`target/test-runtimes/v22.16.0/node.exe`, since Node was not on `PATH`.

| Check / command | Final observed result |
| --- | --- |
| `cargo build -j 1` | PASS, debug build. |
| `cargo build --release -j 1` | PASS, optimized engine available for the live desktop workflow. |
| `cargo test -j 1 -- --test-threads=1` | **978 passed, 0 failed, 0 ignored**, across 39 test-suite summaries, including one doctest. |
| `cargo fmt --all -- --check` | PASS. |
| `cargo clippy -j 1 --all-targets -- -D warnings -A clippy::needless_question_mark -A clippy::needless_borrow` | PASS with the repository's two existing parser-style allowances; other warnings remain fatal. |
| `python scripts/signature_hygiene.py` | PASS; the Cargo suite also passed its compiled-artifact signature audit. |
| `dotnet build VigorGui/VigorGui.sln -c Release -m:1 --disable-build-servers --no-restore --nologo` | PASS, **0 warnings, 0 errors**. |
| `dotnet test VigorGui/VigorGui.sln -c Release -m:1 --disable-build-servers --no-restore --nologo` | **213 passed, 0 failed, 0 skipped**. |
| `node --max-old-space-size=128 scripts/test_report.cjs` | PASS, report formatting/search/filter behavior. |
| `node --max-old-space-size=128 scripts/test_report_interaction.cjs` | PASS, shared bounded search, Unicode, cancellation and DOM interaction. |
| `node --max-old-space-size=128 scripts/test_desktop_report.cjs` | PASS, desktop report behavior. |
| `node --max-old-space-size=128 scripts/test_report_schema.cjs` | PASS, **765 checks**, including 512 fuzz cases. |
| `node --max-old-space-size=128 scripts/test_report_http.cjs` | PASS, **391 checks**, including 128 names across JSON/HTML/CSV. |
| Documentation checks | PASS: local links, declared source references, Markdown table widths, UTF-8 text integrity, conflict-marker and whitespace checks. |

The existing desktop suite launched the actual application, exercised all four
views and live RU → EN → RU switching, performed scans and quarantine/inspector
actions, exported RU/EN reports through native Save dialogs, confirmed restore
with the original digest preserved, and exited with code 0 and empty stdout/
stderr. This verifies existing workflows; it does **not** claim that the proposed
trust verifier, responsive breakpoints or future accessibility/performance
acceptance matrix have been implemented or measured.

**Environment recovery:** the first desktop build failed because the workspace
NuGet cache contained three missing package archives and two incomplete
extractions. The affected entries were preserved under
`target/sprint109-validation/incomplete-nuget-*`. NuGet's HTTP client could not
reach its configured feeds. Three exact 4.3.0 dependency archives were therefore
fetched over verified HTTPS from Microsoft's public `dotnet-public` package
mirror and checked against the preserved SHA-512 values; two intact cached
archives were checksum/ZIP-validated and reused. No package versions, project
files, global settings or checked-in NuGet configuration were changed.

The final successful restore used the workspace-only local feed:

```powershell
dotnet restore VigorGui/VigorGui.sln --force --disable-parallel --disable-build-servers -m:1 --source target/sprint109-validation/nuget-source --nologo
```

Builds/tests then resumed from the failed desktop stage. Earlier failures remain
in the logs rather than being represented as successful attempts. Successful
Rust checks were not rerun. Commands, exit codes, durations, package provenance
and the final summary are under `target/sprint109-validation/`; real executable
step logs, result JSON and other UI evidence are under `target/ui-checks/`.
Only the two requested Markdown dossiers are deliverable changes. Generated
build/test/cache artifacts stay inside the workspace. No future design
acceptance test above is claimed as executed by this documentation sprint.

## 12. Sources and unresolved visual references

| ID | Source | Verification / use |
| --- | --- | --- |
| U1 | [Norton: Power Eraser end-of-life notice](https://support.norton.com/sp/en/us/home/current/solutions/v20251217064155639) | Retrieved 2026-12-06; discontinuation April 30, 2026. Legacy download/help URLs may redirect here. No publication/update timestamp is asserted. |
| U1a | [Archived Norton scan instructions](https://web.archive.org/web/20241219105820id_/https://support.norton.com/sp/en/us/home/current/solutions/kb20100824120155EN) | Retrieved 2026-12-06; capture December 19, 2024. Vendor article body recovered from embedded page data; EULA persistence, scan selection and Run Now are historical documented controls. Rootkit/reboot/update behaviors in that article are outside Vigor's scope. |
| U2 | [HitmanPro official product endpoint](https://www.hitmanpro.com/en-us/hmp) | Attempted 2026-12-06; timed out. **Unverified visual reference**, retained for a later check. No current-product claim is based on an unavailable page. |
| U2a | [Archived HitmanPro vendor product page](https://web.archive.org/web/20250103045835id_/https://www.hitmanpro.com/en-us/hmp) | Retrieved 2026-12-06; archive capture January 3, 2025. Primary vendor text preserved by the Internet Archive; supports historical portable/coexistence positioning, not current performance or a verified UI screenshot. |
| U3 | [ANY.RUN: SOC-ready reporting](https://any.run/cybersecurity-blog/soc-ready-reporting/) | Retrieved; guide dated May 13, 2026. Summary, evidence, indicators and handoff hierarchy; vendor descriptions are not independent performance measurements. |
| U4 | [ANY.RUN: Interactive Sandbox](https://any.run/features/) | Retrieved; establishes dynamic/interactive sandbox distinction from Vigor. No samples or reports opened. |
| U5 | [Microsoft: design Windows apps](https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/design-principles) | Retrieved; URL currently redirects to the design guidance landing page. Hierarchy, navigation and inclusion. |
| U6 | [Microsoft: Mica](https://learn.microsoft.com/en-us/windows/apps/design/style/mica) | Retrieved; backdrop and fallback behavior; platform support must be checked for WPF. |
| U7 | [Microsoft: accessibility overview](https://learn.microsoft.com/en-us/windows/apps/design/accessibility/accessibility-overview) | Retrieved; UIA, accessible names, keyboard, scaling and high contrast. |
| U8 | [Microsoft: NavigationView](https://learn.microsoft.com/en-us/windows/apps/develop/ui/controls/navigationview) | Retrieved via the old design URL's redirect; adaptive navigation concepts. API examples are WinUI, not WPF. |
| U9 | [Microsoft: typography](https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/typography) | Retrieved via the old style URL's redirect; type hierarchy, sentence case, readability and font guidance. |

The additionally retrieved ANY.RUN guide
[Malware Analysis Report in One Click](https://any.run/cybersecurity-blog/malware-analysis-report/)
(dated October 21, 2024) explicitly separates static information from behavior
and describes report/export surfaces. It supports the proposed evidence
hierarchy; its execution/network artifacts are not data Vigor currently gathers.

Reproduction notes: fetch text over HTTPS without downloading vendor binaries
or opening sandbox submissions. The HitmanPro archive response uses gzip;
decompress according to its encoding before extracting text. Norton's archived
instruction body is in embedded page data, so navigation-only HTML extraction
misses its scan/EULA steps. Record live fetch failures separately from dated
archive evidence; neither an HTTP 200 nor a cached screenshot verifies today's
running application. Current Microsoft redirects above were checked and the
destination URLs retained for the implementation handoff.

Vendor screenshots, colors, shields and logos are not licensed for reuse merely
because a public page contains them. Retain original Vigor vector/icon assets;
if reference images are later saved, keep source/date/rights notes and do not
ship them with the product. This sprint's references are text-only citations.
