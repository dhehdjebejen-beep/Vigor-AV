# Wave 2 library security audit

Reviewed on December 28, 2026 for the Windows scanner, against baseline `ff73b05`.
The threat model is an untrusted file supplied to a read-only scanner. A file can lie about lengths, repeat work across nested containers, include ambiguous names or references, and exhaust memory or CPU before returning a token. Review covers parsing in memory, with no document execution, network resolution or unpacking to disk.

## Decisions

All four candidates were adopted. No candidate exceeded 25 transitive packages. Counts are unique package/version pairs excluding the root of each dependency tree, including normal and build dependencies, excluding development dependencies. The second count includes every Cargo target, including WebAssembly.

| Direct pin | SPDX license | Windows / all targets | Source review and decision |
|---|---|---:|---|
| html5gum 0.9.2 | MIT | 0 / 0 | Forbids unsafe code. Callback tokenizer with no default features, tree builder or optional accelerators. Used for HTML, HTA, SVG and mail anchors. |
| quick-xml 0.43.0 | MIT | 1 / 1 | Forbids unsafe code. Borrowing slice reader with default features disabled. No namespace expansion, Serde, asynchronous reader or custom entity resolver. |
| miniz_oxide 0.9.1 | MIT OR Zlib OR Apache-2.0 | 1 / 1 | Forbids unsafe code. Only the `block-boundary` feature is enabled. Its low-level decoder permits exact member boundaries and caller-managed output. |
| cfb 0.17.0 | MIT | 3 / 21 | No unsafe code found in the library source. No crate-level ban. Chose strict read-only parsing of an in-memory cursor. Rejected permissive repair of shared or truncated chains. |

### Supply chain and trust boundary

- Exact direct versions in `Cargo.toml` and source identities and SHA-256 checksums in `Cargo.lock`. Compared all 22 added archives with their lockfile and local crates.io sparse index checksums, checked the index for yanks, and compared each regular archive member with its extracted file. All matched and none were marked yanked. This verifies consistency with the registry, without independent publisher authentication.
- Reproduce each dependency count with `cargo tree --locked -e normal,build -p NAME --prefix none` and repeat with `--target all`. Deduplicate the package and version columns. None of the eight new Windows packages contains a build script, native library or procedural macro. The 14 additional target-specific lockfile packages are listed with versions and license texts in `THIRD_PARTY_NOTICES.txt`. They are outside the Windows execution path and would require a separate code review before shipping a WebAssembly build.
- Checked package names against the RustSec advisory database at commit `9cf119a0fb78a6366f6b65fe71e6a8bdee3d52e8` and compared affected ranges manually. No applicable advisory found for the additions. RUSTSEC-2026-0194 (duplicate attribute processing) and RUSTSEC-2026-0195 (namespace memory growth) both list quick-xml 0.41.0 or later as patched. Older advisories affecting bumpalo, futures-task, futures-util, slab and tokio are also outside the locked versions.
- The scanner retains `[lints.rust] unsafe_code = "forbid"`. This lint applies to Vigor. Inspect dependencies independently on every update. All eight new Windows packages offer MIT and the notices reproduce that option.

| Windows dependency | License | Review |
|---|---|---|
| adler2 2.0.1 | 0BSD OR MIT OR Apache-2.0 | Forbids unsafe code. Used via miniz_oxide for incremental Adler-32. |
| fnv 1.0.7 | Apache-2.0 OR MIT | No unsafe code found. Deterministic hashing inside cfb is susceptible to collision costs. Bound metadata and the number of names examined. |
| web-time 1.1.0 | MIT OR Apache-2.0 | Re-exports standard library time on Windows. No unsafe code found. |
| uuid 1.30.0 | Apache-2.0 OR MIT | Contains unsafe representation conversions, nonzero constructors and ASCII formatting. The CFB CLSID reader uses fixed fields and the safe `Uuid::from_fields` byte-array constructor. No optional generation or platform integration requested. |
| memchr 2.8.3 (already present) | Unlicense OR MIT | Uses unsafe pointers and CPU-specific vectorized search behind safe slice APIs. quick-xml uses bounded slice search. No new FFI or raw pointers in the scanner. |

## Enforced limits and residual risks

### Markup

`src/parsers/markup.rs` charges at most 131,072 events per pass and 128 attributes per start tag. Both readers maintain iterative stacks capped at 64 open elements. These are token and structure checks, not schema validation or browser rendering.

- HTML accepts at most 4 MiB of decoded input, with a 64 KiB limit per tag name, attribute name or value. The tokenizer may buffer one field or text run up to the bounded input before a callback. The callback emits a stop token on exhaustion and retains only anchor data and open names. HTML raw-text state switching, void elements and explicit self-closing syntax are supported. Optional end tags can cause conservative depth stops. Script reports become incomplete on a stop. Mail also caps input at 2 MiB and examines up to 128 anchors.
- XML accepts up to 16 MiB and 64 KiB per element tag. Qualified names drive nesting, local names drive existing evidence checks. Case-folded duplicate attribute keys are rejected. Predefined and numeric references are decoded once. DTD declarations are inert, with a separate bounded lexical check for external declarations. Unknown references stop analysis without expanding custom entities, including recursive billion-laughs definitions. No external URL or file is opened.
- OOXML parts that stop are marked incomplete and cleared before cross-part correlation. An independently complete simple Word field can still be reported from malformed XML. A DTD declaration can still be reported when a custom reference is rejected. The strict imported-content correlation retains its XML-shaped subset and 16,384 element and 4,096 selected-tag limits. XFA reports an issue on reader failure. Text Android manifests are limited to 2 MiB and checked before permission extraction. The binary Android manifest reader is unchanged.

### Compressed streams

`src/parsers/deflate.rs` uses a non-wrapping history buffer. Its length is capped by the caller, 32 MiB and 256 times the available input, whichever is smallest. It grows fallibly in bounded steps and never allocates the requested size up front. The decoder sees up to 16 KiB of additional output per call. Cancellation is polled between calls. An independent ratio check after each call charges bytes actually consumed, so padding or a subsequent gzip member cannot buy extra output. A transient step can exceed the consumed-byte ratio before rejection. No over-limit result is returned. A legitimate highly compressible prefix may be rejected. The 4,096 block ceiling includes empty blocks.

| Container | Additional checks |
|---|---|
| ZIP and JAR | Exact raw RFC 1951 input consumption, declared output size, CRC-32 and shared archive budgets. Defaults are 100x, 8 MiB per member, 32 MiB aggregate. A higher configured ratio cannot disable the 256x decoder ceiling. |
| OOXML and APK | 100x and 32 MiB aggregate, checked before expansion. Member limits of 16 MiB and 32 MiB respectively. Checked offsets and CRC-32. |
| PDF | RFC 1950 method, window header, header modulus, no preset dictionary, exact consumption and Adler-32. 8 MiB per stream and 16 MiB shared decoded allowance. |
| GZIP | Up to 16 members within the script decoder's 1 MiB shared allowance, exact prefix lengths, header checks, CRC-32 and ISIZE. |

### Compound files

`src/parsers/office/ole.rs` accepts aligned 512-byte or 4,096-byte sectors within 32 MiB, at most 65,536 sector-sized units including the header. Before opening, declared FAT storage is limited to 256 KiB, MiniFAT to 1 MiB, DIFAT to eight sectors and declared directory storage to 512 KiB. The strict library validates the sector geometry and checks chains and duplicate references. A 2 MiB cumulative read budget covers all metadata I/O during open, even after seeks. This bounds directory reads before enumeration, including v3 files with no declared directory size. It is an I/O ceiling, not a total process memory measurement.

Traversal permits 4,096 reachable entries including the root, 65 path components including the root, and 1,024 streams. Each stream is limited to 16 MiB and the aggregate to 32 MiB. Lengths are checked before narrowing and deducted with checked subtraction. Exact reads use 2 MiB windows with 128-byte overlap. The scanner checks names and logical stream data, ignoring unallocated slack. A short header retains limited legacy evidence recovery with an incomplete status. Failures and budget stops are reported separately with zero diagnostic score. Strict validation can decline nonconforming producer output. Office and MSI application-level record decoding is outside this container change.

## Verification

The baseline uses the existing Wave 1B test log and on-disk Windows release executable at the start of work. The size change covers all four integrations together.

| Measurement | Before | Wave 2 | Change |
|---|---:|---:|---:|
| Release executable, bytes | 4,687,872 | 5,469,184 | +781,312 (+16.67%) |
| Tests passed | 1,226 | RESULTS |

Release SHA-256 is `e8abc6c147357cc027f7b6080381b6bdb634c3d062ecf4c01d26b5ab170fd28b`.

The new tests exercise deep HTML and XML, token and attribute floods, raw HTML text, malformed tags, entity expansion attempts, padded and over-limit raw, ZIP and zlib streams, v3/v4 regular and mini streams, unallocated slack, cyclic FAT and MiniFAT chains, truncation, forged sizes and long storage paths. Two implementation-specific bit/Huffman tests were replaced by malformed-stream and exact-prefix tests. The ordinary OLE metadata test now uses an actual compound file. Tests check explicit limits and completion flags, with no claim of exhaustive fuzzing or measured peak RSS.

GATES
