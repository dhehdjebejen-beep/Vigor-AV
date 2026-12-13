# Iteration 126: desktop visual QA and refresh polish

All source changes are confined to `VigorGui/`.

Network Connections now retains the selected socket when the audit replaces
its snapshot. Matching uses the protocol, owner PID and both endpoints,
including IPv6 scope. Changing a TCP state or losing the process display name
keeps the selection on the fresh row. WPF's previous selection is explicitly
cleared before replacing the view so it cannot retain an obsolete row object.
When the socket disappears or is filtered out, selection clears. Sorting,
column layout and the immutable diagnostic snapshot are preserved.

Regression coverage checks TCP and UDP identity, IPv6 scope, changing owners
and endpoints, state/name changes, sorted snapshot replacement, filtering and
socket disappearance in the actual WPF window.

The desktop click-through also verifies the native DWM dark caption,
`Vigor Scanner` title, embedded small/large `vigor.ico` window icons,
Quarantine layout and in-vault inspection, the read-only network table, and
native Explorer file/folder exclusion selection and cancellation. It exercises
live Russian/English switching, supported window sizes, scans, confirmed vault
actions, HTML export and normal shutdown. The rendered presentation set is
saved by the existing test harness in `target/ui-checks/`.

Validation uses one build worker, disabled .NET build servers and the existing
single-threaded desktop test runner:

```powershell
cargo build --release -j 1
cargo build -j 1
cargo test -j 1
dotnet build VigorGui/VigorGui.sln -c Release --disable-build-servers -m:1
dotnet test VigorGui/VigorGui.sln -c Release --no-build --disable-build-servers -m:1 --logger "trx;LogFileName=sprint126-full.trx" --results-directory VigorGui/Tests/TestResults
```

Results: both Rust builds passed; **1,047 Rust tests passed** across 41 suites,
with zero failures or ignored tests. The .NET Release build passed with
**zero warnings and zero errors**; **286 desktop tests passed**, with zero
failures or skipped tests.

The full desktop result is `VigorGui/Tests/TestResults/sprint126-full.trx`;
the Rust log is alongside it as `sprint126-cargo-test.log`. Real executable
UI Automation evidence is in
`target/ui-checks/live-5133f541715b4f3aac87ab6f14381e76/`; its reopen check is
in `target/ui-checks/live-c266020e3af543dcb71a9b81178875ee/`. Both recorded a
normal exit with code 0 and no stdout/stderr errors.
