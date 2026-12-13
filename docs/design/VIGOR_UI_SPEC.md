# Vigor Scanner UI Spec v3 (User-Approved Product Refinements)

## Mandatory Fixes From User Visual Review (DO NOT IGNORE!)
1. **REMOVE ALL AI CLICHÉS COMPLETELY:**
   - DELETE the "Режим отчёта" toggle switch on Overview.
   - DELETE all "Только отчёт" labels in result rows and status bars.
   - DELETE the footer disclaimer "Нулевая оценка не гарантирует безопасность. Проверяйте контекст и ограничения анализа." everywhere!
   - Keep a clean per-scan **HTML Report** export & scan history, because Vigor is a normal desktop scanner that already asks before applying actions.
2. **NUMERIC AUTO-INCREMENT BUILD NUMBER:**
   - Replace git-hash builds (`build ace3936`) with a clean integer build number stored in `BUILD_NUMBER` (starting at `1`, incremented `+1` on every release build in `build_release.ps1`). Display bottom-left under `Локальный анализ файлов` as `v0.1 · build <N>`.
3. **SYMMETRIC SETTINGS GEAR ICON:**
   - Replace the distorted gear `Path` in the left rail ("Настройки") with a mathematically symmetric, crisp 8-tooth Windows 11 Segoe Fluent gear icon (`24x24` viewbox).
4. **SEPARATE SCAN SETUP FROM ACTIVE SCAN / RESULTS:**
   - On the "Сканер" page: do NOT keep clickable mode switcher tabs (`Быстрое / Полное / Выборочное / Глубокий анализ`) active above a running scan!
   - When idle: show clean Scan Mode chooser + target picker + "Начать сканирование".
   - When scanning / viewing results: lock/hide the mode switcher into a clean **Active Scan & Results** view (showing the active mode as a quiet badge, e.g. `Глубокий анализ`, plus a "Новая проверка" button to go back cleanly without accidental resets!).
5. **REAL DIGITAL SIGNATURE (AUTHENTICODE) & AUTORUN CHECKS:**
   - Wire real Windows `AuthenticodeVerifier` / `CatalogTrust` and autorun checks into scan results & the File Inspector so files show their ACTUAL signer (`Microsoft Corporation`, `Без подписи`, `Невалидная подпись`) and ACTUAL autorun status (`Нет` / `HKCU\Run`), NEVER permanently showing "Не проверялась" / "Не проверено"!
6. **CONDITIONAL MITRE ATT&CK (NO EMPTY NOISE):**
   - In the embedded File Inspector, ONLY render the MITRE ATT&CK chips section when static indicators/YARA rules actually map to >= 1 real technique (`T1055`, `T1027`, `T1036`, etc.). If 0 techniques match, HIDE the MITRE section completely!
7. **VIRUSTOTAL SHA-256 HASH LOOKUP:**
   - In **Настройки**, add an optional `VirusTotal API Key (v3)` field (stored locally, never uploaded anywhere else).
   - In **Сведения о файле**, add a clean **"Проверить хэш в VirusTotal"** button: if an API key is configured, query `GET https://www.virustotal.com/api/v3/files/{sha256}` (hash ONLY, never upload files!) and display detection ratio (`X / 72`) + link; if no key is set, offer 1-click open `https://www.virustotal.com/gui/file/{sha256}` in browser or jump to Settings.
8. **ICONS ON «СИСТЕМА / ВОССТАНОВЛЕНИЕ» TILES + NETWORK CONNECTIONS TILE:**
   - Add crisp vector icons (XAML `Path`) to EVERY Kaspersky-style tile on «Система»:
     - `Проверка hosts` (document/globe icon)
     - `Системные инструменты` (wrench/shield icon)
     - `Процессы и PowerShell` (terminal `>_` icon)
     - `Сетевые подключения` (network nodes icon — active TCP/UDP connections of running processes & services!)
     - `Восстановление системы` (undo/shield icon)
   - Clicking any tile drills down (`< Система`) into its clean technical detail view + safe action button.
9. **FULL SCREENSHOT PRESENTATION SET (`target/ui-checks/`):**
   - Render and verify ALL key screens so the orchestrator can present a full visual tour to the user:
     `dashboard.png`, `scanner-setup-ru.png`, `results-ru-1240.png`, `file-inspector-ru.png`, `quarantine-ru.png`, `settings-ru.png`, `diagnostics-ru-1240-top.png`, `diagnostics-hosts-detail-ru.png`, `diagnostics-tools-detail-ru.png`, `diagnostics-network-detail-ru.png`!
