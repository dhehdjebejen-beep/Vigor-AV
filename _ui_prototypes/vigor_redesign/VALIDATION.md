# Iteration 130 verification

Verified December 9, 2026, in `wt-vigor-ui-inspector`.

| Check | Result |
| --- | --- |
| Rust debug build, `cargo build -j 1` | PASS |
| Rust release build, `cargo build --release -j 1` | PASS |
| `cargo test -j 1 --no-fail-fast -- --test-threads=1` | 1,157 passed; 3 targets affected by Windows access denied; see below |
| WPF Release solution build, `--disable-build-servers -m:1` | PASS; 0 warnings, 0 errors |
| Full .NET Release solution tests | 406 passed; 0 failed, 0 skipped |
| Live WPF window click-through | PASS; window, application and dispatcher closed cleanly |
| Two standalone HTML prototypes in Chromium | PASS; interactions, downloads, mobile reflow, no runtime errors or external requests |
| Existing gallery | PASS; 48 image hashes/dimensions and 15 bilingual screens; real Chromium image loading, locale/width controls, history, focus and 320/390-pixel reflow |
| Report behavior/schema/interaction and desktop HTML report | PASS |
| Rust format and signature literal hygiene | PASS |
| Changed-file allowlist and whitespace check | PASS |

The native click-through accepts the EULA, switches RU/EN, navigates views,
performs a synthetic scan, inspects results and verified vault evidence, exports
HTML, exercises blocked-only recovery against workspace policy fixtures, and
checks the network filter, process counts and row recycling with 256 sockets.
It checks settings at 1080 × 760 and 1240 × 880 in both languages.

The shared formatter tests retain source identifiers and offsets while replacing
English explanatory prose with Russian titles and explanations. Original engine
descriptions remain explicitly selectable and searchable. Default filtering and
network summaries use the retained snapshot; IP export occurs only on request.

Final logs and machine-readable results:

- `target/sprint130-finalcheck-dotnet-build.log`
- `target/sprint130-finalcheck-cargo-build.log`, `sprint130-finalcheck-cargo-release.log`, `sprint130-finalcheck-cargo-all.log`
- `target/sprint130-finalcheck-dotnet-test.log`
- `target/test-results/sprint130-finalcheck.trx`
- `target/ui-checks/window-click-through.log`, `presentation-verification.json`, and RU/EN PNGs
- `target/sprint130-prototypes-Jd9coi/verification.json`

Rust debug and Release builds pass in a freshly compiled, isolated output
directory. Windows denies launching `deepening_scanning` and `system_health`
before their tests execute. The signature-hygiene suite's artifact inspection
also receives access denied when reading `system_health`; its other 3 tests pass.
The complete run records 1,157 passing tests, 1 failed artifact-read check and
2 unlaunched targets. Source and Release engine signature-hygiene audits pass.
No tests were skipped and no host protections were changed. The full Rust suite
cannot be reported as 100% green in this environment.
