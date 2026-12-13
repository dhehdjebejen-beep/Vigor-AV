# Iteration 124: UI visual QA and polish

This sprint verified the desktop experience inside `VigorGui/`, from rendered
layout and real window properties through the native file pickers and live
application controls.

- The main window keeps its native dark caption, `Vigor Scanner` title and
  multiresolution application icon. Automated checks query Windows for the
  actual caption color and both window icons, including after theme messages
  and language changes.
- Quarantine presents recorded timestamps, original paths, review scores,
  SHA-256, sizes and containment status in a resizable, sortable table.
  Refresh preserves sorting, column layout and the user's selection. The
  vault inspector verifies files in place; restore and permanent deletion
  stay explicit, confirmed actions.
- Network Connections displays the bounded, read-only TCP and UDP owner
  snapshot in a searchable, sortable table. The live desktop workflow opens
  the detail view, refreshes it, checks filtering, and restores the full
  snapshot.
- Settings use the native Windows file and folder dialogs for exclusions.
  Automated desktop coverage selects multiple files and folders, cancels both
  dialogs, verifies normalized deduplication and saved settings, and confirms
  that the controls update with the live Russian/English language selection.
- Visual checks exercise the supported window sizes and both languages, and
  render the dashboard, scan setup, results, inspector, quarantine, settings
  and system diagnostics presentation set in `target/ui-checks/`. The real
  executable click-through accepts the EULA, navigates the application,
  completes synthetic scans, reviews and restores a quarantined file, exports
  both report languages and exits normally.

Validation, using one .NET build worker and disabled build servers:

```powershell
dotnet build VigorGui -c Release --disable-build-servers -m:1 --nologo
dotnet test VigorGui -c Release --no-build --disable-build-servers -m:1 --nologo --logger "trx;LogFileName=sprint124-full.trx"
```

Result: Release build successful, **0 warnings and 0 errors**; desktop suite
**277 passed, 0 failed, 0 skipped**. The full test result is
`VigorGui/Tests/TestResults/sprint124-full.trx`; the real executable's UI
Automation records and rendered screenshots are in `target/ui-checks/`.
