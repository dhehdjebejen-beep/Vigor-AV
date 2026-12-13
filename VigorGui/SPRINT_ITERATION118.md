# Iteration 118: desktop visual QA and polish

Implementation is confined to `VigorGui/`.

- All application windows inherit a native dark caption and the embedded
  `Assets/vigor.ico`. The main caption remains `Vigor Scanner` in Russian and
  English. Windows retains caption buttons, resizing and the system menu;
  high contrast and unsupported DWM attributes fall back to Windows defaults.
- Quarantine rows show a filename above the original path, exact timestamp,
  reviewed score, SHA-256, byte size and a status badge. Long values have full
  tooltips. Headers fit both languages at the default window size; native
  column resizing, reordering, scrolling and row virtualization remain active.
- The network view presents bounded, read-only TCP/UDP rows with IPv4/IPv6
  endpoints, connection state, owner PID and available process name. It makes
  no peer connections or DNS queries. Language changes update translated cells
  without resetting the collection or losing the selected row.
- Settings includes native Explorer file/folder exclusion pickers with multiple
  selection, cancellation, path normalization, deduplication and an atomic
  256-path limit. Existing manual editing and explicit saving remain available.

Automated coverage includes actual DWM caption readback, all seven icon sizes
(16–256 px), RU/EN layouts, full quarantine headers, native column interaction,
network translation without collection resets, endpoint decoding and limits,
and exclusion normalization/persistence. The separate executable workflow opens
the real Explorer pickers, cancels and selects paths, scans safe fixtures,
inspects quarantined evidence, exports reports and closes normally.

Validation commands (single build worker, build servers disabled):

```powershell
dotnet build VigorGui -c Release --disable-build-servers -m:1
dotnet test VigorGui -c Release --no-build --disable-build-servers -m:1
cargo build --release -j 1
cargo test -j 1 -- --test-threads=2
```

Results: both Release builds passed; the GUI build reported zero warnings and
zero errors. All 264 desktop tests and all 1,047 Rust tests passed, with zero
failures and zero skipped/ignored tests. The final Release desktop run includes
the real executable workflow and clean exit, plus the WPF visual checks for all
ten required presentation screens.

Presentation screenshots and the desktop click-through log are generated in
`target/ui-checks/`. Test results are recorded in `VigorGui/TestResults/`.
