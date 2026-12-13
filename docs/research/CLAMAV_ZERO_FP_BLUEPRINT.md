# ClamAV architecture and false-positive reduction blueprint

Iteration **109** · Researched **2026-12-06** · Status: **design proposal, not implemented**.

This dossier translates ClamAV's separation of matching, parsing, exceptions and
certificate trust into an actionable plan for Vigor. “Zero FP” names the goal of
zero alerts on a defined benign regression corpus, **not a promise of zero
false positives in the wild**. A signature, a valid publisher signature and a
zero threat score each answer different questions.

The sprint changes documentation only. It does not add ClamAV, a trust verifier,
exceptions, scoring changes, downloaded signatures or new binary artifacts to
the tracked project. Companion: [enterprise UI blueprint](WIN11_ENTERPRISE_UI_BLUEPRINT.md)
and [existing RU/EN indicator reference](INDICATOR_EXPLANATIONS.md).

## 1. Evidence and limits of the research

Primary documentation and upstream source were retrieved over HTTPS on
2026-12-06. Source observations below use ClamAV revision
`cad7b18a3e6505195fe08db1412449a18fc9f012`, whose committer timestamp is
2026-11-22 (the author timestamp is 2026-09-17). This is the **studied snapshot**,
not a claim that a particular shipping release contains every observed
implementation detail. The public manual includes historical/version-qualified
material; preserve those qualifiers
when implementing compatibility. References C1–C12 identify the source of each
external claim. Proposed Vigor behavior is explicitly a product decision.

No malware, executable reference products or test triggers were downloaded.
Research did not scan, upload or modify Microsoft application files. The
Microsoft/Edge/Teams/Visual Studio validation corpus below is **future work**;
no real-product false-positive rate was measured by this sprint.

## 2. What to learn from ClamAV

| Area | Verified observation | Vigor design implication |
| --- | --- | --- |
| Engine lifetime | `libclamav` exposes initialization, engine creation, database loading, compilation, scanning and freeing. Its API documents thread-safe scanning and configurable limits. [C1] | Keep one immutable, compiled rule/database generation per scan session, shared by bounded workers. Never compile a large rulepack per file. |
| Front ends | `clamscan` creates and loads an engine on each invocation; `clamdscan` submits work to a persistent `clamd`. The scanning guide warns that ClamAV is a toolkit rather than a complete endpoint suite. [C2] | Retain Vigor's portable CLI plus GUI architecture. Amortize preparation over all selected roots without introducing a Windows service or daemon. |
| Matching | The inspected matcher dispatches Boyer–Moore, Aho–Corasick and PCRE paths; AC source builds failure links and a trie. ClamAV is not “one regex per rule,” nor is AC its only matcher. [C6, C7] | Profile candidate extraction, full-condition evaluation and compilation separately. Extend the existing AC matcher instead of replacing it on architectural analogy alone. |
| Exceptions | `.fp` uses MD5 file signatures; `.sfp` supports SHA-1/SHA-256 file signatures. `.ign2` ignores a rule name, optionally tied to the MD5 of its database entry. [C3] | Prefer narrowly reviewed SHA-256 file exceptions. A rule exception must bind its rule revision; a file exception must not disable that rule for all files. |
| Certificate policy | `.crb` entries represent trusted or revoked certificates with public-key/subject/usage fields. This is separate from whole-file allowlisting. [C4] | Store publisher policy separately from file hashes, bad-certificate feeds and user exclusions. Never infer trust from the certificate's display name. |
| Configuration matters | The pinned database loader routes `.fp`/`.sfp` to whole-file false-positive checks, but can ignore `.crb` entries when PE certificate checking is disabled by configuration/engine options. [C12] | Report the effective verification configuration. Loading a policy file does not prove that a verifier ran, or that a trust decision is available. |
| Actual signature binding | Upstream ASN.1 code continues validation after a trusted certificate is found: an unused embedded good certificate is insufficient. It verifies signature material and the computed image digest. [C8] | Require cryptographic binding to this exact image before recording verified signer context. An extracted DER fingerprint is evidence of presence only. |
| Containment boundary | In the inspected scanner, `CL_VERIFIED` is converted at the current scan layer so trust cannot propagate from an embedded trusted file to its containing archive. [C9] | A trusted member never exempts siblings, its ZIP/JAR parent, decoded scripts or unrelated certificate-table data. |
| PE heuristics | The inspected PE parser has gated, format-specific checks and unpacker paths. It does not expose Vigor's additive 0–100 scorer as a recipe. [C10] | The correlation/scoring policy in section 6 is a Vigor proposal, not a ClamAV scoring algorithm or claimed Microsoft exemption. |

`libclamav` documents GPL licensing [C1]. This sprint uses it as a research
reference, without copying implementation code, linking the library or claiming
that Vigor implements ClamAV database syntax. Any future integration needs its
own dependency, compatibility and license decision.

ClamAV's certificate database and verifier are not the Windows certificate
store or Windows Authenticode policy. The observed upstream trust path can
clear evidence for its current layer after verification [C8, C9]; Vigor's
proposed policy below deliberately retains strong independent content findings.
An upstream implementation detail is not evidence that ClamAV guarantees zero
false positives, or that every Microsoft-signed image receives a blanket bypass.

## 3. Local baseline: preserve what exists; name what is missing

These are observations of this checkout, not assertions about ClamAV:

| Existing component | Current contract | Future change location |
| --- | --- | --- |
| [Rule compiler/matcher](../../src/rules/mod.rs) | Aho–Corasick already shares text/exact-hex matching and longest-literal atoms for fixed-width wildcard hex, with bounded compilation and reference fallback. | Measure remaining jump/fallback costs before extending acceleration; retain wide/nocase semantics, public-rule mutation handling and overlap tests. |
| [Worker pipeline](../../src/engine/walker.rs), [stream reader](../../src/engine/stream.rs), [profiles](../../src/engine/config.rs) | Hashing and fast matching share the read path; profile coverage differs. | Add policy orchestration after evidence collection, without a second sequential whole-file scan. Quick cannot claim Deep coverage. |
| [Feed DB](../../src/db/feeds.rs), [DB API](../../src/db.rs) | Sorted exact indexes with Bloom prefilters; file and certificate namespaces are separate. The certificate feed is a **detection** feed. | A future benign-file index must be a new typed namespace, not a reinterpretation of existing certificate/hash records. |
| [Certificate parser](../../src/parsers/pe/certificates.rs) | Bounded extraction of DER fingerprints; comments explicitly disclaim signer identity, chain trust and signature validity. | Keep extraction independent of verification. No trusted badge from the parser alone. |
| [Authentihash](../../src/hashes/authentihash.rs) | Restricted PE image fingerprinting, with unsupported-layout errors; not signature verification. | Do not reuse a successful digest calculation as a trust result or as a raw whole-file hash. |
| [PE analysis](../../src/parsers/pe/analysis.rs), [imports](../../src/heuristics/imports.rs), [scorer](../../src/heuristics/scorer.rs) | Local feature weights feed an additive scorer; imports already deduplicate roles and some correlated combinations. Other PE evidence can overlap. YARA application takes a maximum score through [rule_scan](../../src/engine/rule_scan.rs). | Extend grouping across overlapping PE layout/policy evidence before calibrating thresholds. Preserve existing import safeguards and original findings. |
| [Desktop protections](../../VigorGui/Core/ActionPolicy.cs), [hardening](../../src/hardening.rs) | File-action protection and review exist independently of a verdict. | Keep protected-system-path refusal even after any trust/scoring changes. |

Important present-day limitation: the worker assigns an 85-point contribution
when an **embedded certificate fingerprint** matches the local certificate
detection feed. It states that signer trust was not validated. That is not proof
that the certificate signed the image, and it must not be reused as either
verified malicious-signer evidence or an allowlist mechanism. Redesigning this
contribution requires the negative controls in section 8; this sprint does not
change it.

## 4. Proposed evidence and trust contracts

### Separate dimensions

Future reports should carry the following versioned concepts alongside existing
fields. These names describe a schema proposal, not current JSON fields.

- **Coverage:** completed, limited, skipped, failed or cancelled, with component
  reasons and budgets. Limited bytes, unsupported formats and expired trust
  checks never become “clean.”
- **Signature verification:** not checked, no applicable signature, embedded
  verified, catalog verified, invalid digest/signature, untrusted chain,
  revocation unknown/offline, revoked, unsupported or verifier error. Preserve
  multiple signatures and catalog attempts as separate evidence records.
- **Publisher policy:** no policy, eligible verified signer, expired/revoked
  policy, or explicitly blocked signer. OS chain trust alone is not membership
  of an organization-approved publisher policy.
- **Exception decision:** none, reviewed exact-file exception, reviewed
  rule-version exception, expired exception, or conflict. Record matched policy
  ID, generation, reviewer reason, expiry and affected evidence IDs.
- **Assessment:** raw signals, deduplicated contributions, effective score and
  action eligibility. A policy adjustment keeps the suppressed observation and
  reason available to investigators.

Future verification belongs behind a small platform boundary. For Windows,
evaluate a C# verifier using `WinVerifyTrust` with an explicit Authenticode
policy, no interactive prompts and proper state cleanup. Only a **zero** return
value means success; Microsoft warns against testing it with `SUCCEEDED` [C11].
Catalog-signed system files require catalog-aware validation, not an assumption
that missing embedded PKCS#7 means unsigned; Microsoft's SignTool documentation
distinguishes Authenticode policy and catalog verification [C5].

The safe Rust core continues to forbid `unsafe`. If verification requires native
calls, isolate them in a separately reviewed Windows helper boundary rather
than adding Rust FFI. Bind a helper response to the scan session, raw SHA-256,
size, file identity and verification-policy generation. Do not accept arbitrary
JSON from scanned bytes or a path-only “verified” result. Standalone CLI scans
without an authenticated verifier return **not checked**, with no trust credit.

### Same bytes, explicit network policy

Hash and verify against a stable, read-only file snapshot/handle, respecting
existing Windows writer exclusion. If a platform API must reopen a path, compare
identity and content hashes before and after; reject changed or ambiguous input
as incomplete. This may require extra verification I/O for selected PE files;
measure it explicitly instead of claiming all verification is free or single-pass.

Default to bounded offline/cache-only verification. Record verification time,
policy, timestamp result, chain outcome and revocation freshness. Offline or
unknown revocation cannot be promoted to a fresh revocation check. A valid
timestamp needs its own verification; an expired current signing certificate
is not automatically an invalid historical signature. Do not launch browser,
PowerShell or scanned binaries. Any future online revocation mode needs explicit
network disclosure and strict deadlines; it is outside this sprint.

Positive verification cache keys must include raw SHA-256 + size, verifier and
policy versions, trust-store generation and revocation freshness. Path/mtime
alone cannot grant trust. Use a bounded cache, invalidate on policy changes,
and never carry publisher trust into extracted archive members by inheritance.

For any scoring benefit, “eligible” means signature/image binding, chain, usage
and timestamp requirements all passed, and revocation evidence meets an explicit
freshness policy. Unknown/offline revocation is ineligible unless the reviewed
policy specifically accepts a still-current cached result; report that basis.
It never becomes an online-fresh check by implication.

Preserve **raw whole-file SHA-256** and the **Authenticode image digest** as
different fields. Authenticode hashing excludes specific PE fields and the
certificate table; the local implementation explicitly documents those
exclusions. A verified signature therefore does not cover every raw byte;
an exact-file SHA-256 exception matches the entire byte sequence. Unused
certificates, certificate-table data and other excluded content do not inherit
publisher approval. Continue bounded
inspection of their structural/content evidence, retaining exact offsets and
coverage; never key a whole-file exception by authentihash alone.

## 5. Proposed exception policy and precedence

Vigor should borrow ClamAV's **separation of scopes**, not silently reproduce all
of its short-circuit behavior. These are deliberate Vigor policy choices:

| Order | Situation | Required result |
| --- | --- | --- |
| 1 | Input changed, unreadable or analysis budget exceeded | Preserve partial evidence and explicit coverage. No verified-safe result; actions stay separately guarded. |
| 2 | Current, authenticated exact bad-file SHA-256 conflicts with a benign exception | Show a policy conflict, retain detection and require review. No automatic clean override. |
| 3 | Invalid file signature or revoked verified signer | Withhold publisher benefit. Report actual verification evidence; neither condition by itself proves malware. |
| 4 | Current reviewed whole-file SHA-256 + exact-size exception | Suppress only explicitly approved alert IDs for those exact bytes. Retain evidence and coverage. Unknown future rules require renewed review. |
| 5 | Scoped rule exception | Require rule ID + compiled/source revision digest + optional file hash and expiry. A modified rule ceases to match the exception. |
| 6 | Cryptographically verified signer with current approved publisher policy | Reduce only eligible weak PE-layout contributions under section 6; strong independent evidence survives. |
| 7 | Missing, unknown, unsupported or untrusted signature | Apply ordinary calibrated evidence policy. Do not add threat points merely for being unsigned/offline. |

For future `.fp`/`.sfp` import, parse the documented
`hash:size:label` whole-file format [C3], validate algorithm and exact size, and
translate into a reviewed Vigor policy entry. SHA-256 is the default; legacy
MD5/SHA-1 imports must remain explicitly legacy and cannot automatically confer
trusted status. Enforce line/count/size limits and duplicate-conflict handling.
Do not merge `.ign2`, `.crb`, bad-certificate records and file allowlists into one
string-key map. Unsupported semantics fail with diagnostics rather than being
silently approximated.

Publisher policy entries require a verified signing identity (certificate/public
key and chain constraints), scope, validity interval, reviewer and generation.
Subject text, PE version resources, product names, “Microsoft” strings,
`Program Files`, `System32`, filename, imphash and fuzzy similarity are never
sufficient to allow a file. Do not trust every certificate issued by a broad
root CA. Certificate rollover requires reviewed policy updates, not an automatic
wildcard publisher exception.

User **Ignore** is a case disposition. It is not a persistent security exception
unless a distinct reviewed workflow creates one. Settings exclusions report
**not scanned**, never “trusted.”

An alert exception does not skip the requested engines: collect their evidence,
then apply the scoped disposition. If a separately chosen performance policy
skips analysis of an approved exact hash, report that coverage reduction and
policy explicitly. Neither choice may turn a trusted inner member into trust
for its containing archive.

## 6. Proposed PE scoring that resists common benign patterns

Retain the published bands (`0`, `1–49`, `50–79`, `80–100`) until a separately
versioned calibration is approved. A score is an explainable rule value, not a
probability. First classify and deduplicate evidence; do not repair false
positives by subtracting an arbitrary 50 points for a signed publisher.

| Evidence family | Proposed treatment | Benign controls / required context |
| --- | --- | --- |
| Timestamp, Rich metadata, section name, overlay | Informational alone; no alert from an ordinary build artifact. | Reproducible/zero timestamps, linker changes, installers and certificate overlays. |
| Packing/layout: executable entropy, expansion, packer-like sections | One correlation group: take its strongest contribution, not the sum of labels derived from the same section. Weak layout alone must not create a high-severity result. | Compressed installers, bundled resources and protected commercial software. |
| RWX or unusual entry-point mapping | Preserve exact flags and offsets. Require independent code/content evidence for an elevated verdict; an unfamiliar section name is insufficient. | JIT/AOT runtimes, compatibility stubs and legitimate protectors. |
| Imported APIs / imphash / fuzzy similarity | Cap related capability evidence as a family; do not describe imports as executed injection. Similarity is corroboration, not exact identity. | Debuggers, profilers, deployment agents, accessibility and developer tools. |
| Structured high-specificity content rule | Retain its calibrated contribution and matched bytes/conditions. Broad strings cannot become high confidence merely by adding a second engine label. | Rule's missing-role, literal-only, metadata-only and version variants. |
| Exact authenticated bad-file SHA-256 | Strong identity evidence; publisher context cannot suppress it. | Namespace confusion, stale/unauthenticated feeds, deliberate conflict records. |
| Bad-certificate fingerprint | Distinguish embedded presence from an actual verified signer. Presence alone is review evidence, not an automatic critical verdict. | Unused certificate inserted into an otherwise benign or unsigned PE. |

Candidate policy: a group containing **only weak layout/metadata observations**
has effective contribution zero when the image has an eligible verified signer
and coverage is sufficient. Otherwise retain calibrated, bounded suspicion;
unknown trust does not mean an extra penalty. A specific content finding,
independent malicious structure or exact bad hash remains eligible regardless
of signer. Evaluate both the false-positive reduction and detection loss before
adopting this policy; do not ship these suggestions as measured weights.

For Windows, Edge/WebView2, Teams and Visual Studio, build a representative
holdout set across x64/ARM64 where available, versions, installers, updaters,
native DLLs, managed assemblies and catalog-signed components. These categories
are **test strata**, not product-name exceptions. Developer-tool APIs and bundled
web resources should be assessed in their structural context. Validate the
publisher of each sample independently; do not assume all binaries associated
with one product have one signer.

## 7. Matching, preparation and memory plan

Vigor already has AC. Proposed optimization experiments must show a baseline:

1. Instrument rule load/compile time, trie nodes/bytes, candidate hits,
   condition-evaluation time, file I/O and peak process memory separately.
2. Compile each selected pack once into a shared immutable generation. A future
   on-disk compiled cache must bind source digests, compiler version, profile,
   encoding and limits; corrupt/mismatched caches trigger a bounded rebuild or
   explicit error, never silent loss of rules.
3. Preserve existing shared text/exact-hex and fixed-width wildcard-atom matching.
   Experiment with additional bounded-jump/fallback candidate acceleration only
   where profiles show benefit, verifying the complete pattern and condition.
   Candidate pruning must have no false negatives relative to exhaustive
   evaluation. Bound common-atom hit counts;
   exhaustion reports incomplete matching instead of “no match.”
4. Preserve cross-chunk state, offsets, case folding and wide/ASCII semantics.
   Do not treat YARA wildcard jumps as ordinary fixed strings. Differentially
   test optimized and reference matchers on generated inert inputs.
5. Keep Quick/Smart preparation curated and explicit external selections honored;
   reserve exhaustive parsing/disassembly for Deep. Do not silently omit a user
   selected rulepack to meet a speed budget.
6. Retain exact verification after a Bloom hit. Hash/exception indexes combined
   get a **128 MiB ceiling**; use at most two scan/verification workers in this
   environment. Count indexes, caches and compiler generations separately.
   Reload only at session boundaries; avoid simultaneous old/new full indexes
   on an 8 GiB VM unless measured headroom exists.

Proposed acceptance: no regression greater than 10% in median warm repeated
Quick/Smart end-to-end throughput on the same inert corpus, and publish cold
preparation separately. Record five runs, hardware/storage, profile, sizes,
bytes actually inspected, pack generation, peak working set, errors and skips.
Keep the mission's 200+ files/s objective as a workload-specific target, not a
universal promise. These are future gates, not measurements from this dossier.

## 8. Implementation backlog and acceptance matrix

| Priority / future work | Main integration points | Acceptance evidence |
| --- | --- | --- |
| P0: trust and coverage schema | `src/engine/model.rs`, `VigorGui/Core/Models.cs`, report schema/renderers | Round-trip old/new reports; unknown fields/states cannot look verified; coverage survives every export. |
| P0: scoped exception DB | `src/db/`, `src/feed_startup.rs`, `src/hardening.rs` | Exact-size/hash scope, rule-revision invalidation, expiry, signed/pinned provenance, rollback and conflict tests. Local checksums alone are not publisher authentication. |
| P0: Windows verification boundary | Future isolated helper + `VigorGui/Core/EngineClient.cs` | Image digest binding, catalog verification, zero-only success, offline unknown, timeout, cancellation and file-replacement tests. Core stays safe Rust. |
| P1: grouped scoring | `src/parsers/pe/analysis.rs`, `src/heuristics/`, `src/engine/walker.rs` | Same evidence counted once; original findings retained; signed high-specificity detection still visible. |
| P1: matcher experiments | `src/rules/`, `src/engine/quick_rules.rs`, benchmark scripts | Reference parity for every chunk split; compile counts once per session; bounded memory/cancellation. |
| P1: review UI / reporting | Companion blueprint, RU/EN resources and exporters | Trust, exception, coverage and disposition are independent; no automatic file action. |

Minimum future regression cases:

| Case | Expected outcome |
| --- | --- |
| Genuine benign signed Windows/Edge/Teams/VS holdout files | No high-severity alert caused only by layout/API-family evidence; report per-product counts and every residual alert. |
| Benign unsigned binaries with equivalent layout | No “unsigned = malicious” penalty; ordinary valid structure stays clean. |
| Renamed fixture with forged Microsoft version strings | No publisher benefit; names/path cannot grant trust. |
| Good certificate embedded without signing this image | Presence only; no signer trust. Also must not fabricate a verified bad signer. |
| One changed covered byte in a signed benign file | Signature binding fails; no cached positive by path/mtime. |
| Catalog-only signature, multiple signatures, certificate rollover | Explicit per-signature/catalog results; verified policy applied only to the qualifying identity. |
| Expired signing certificate with verified timestamp; offline revocation | Preserve separate outcomes; never guess revocation freshness. |
| Exact file exception followed by one-byte mutation or new rule revision | Old exception does not suppress changed bytes or a changed/new rule. |
| Matching benign and malicious exact-file policies | Visible conflict, preserved detection and audit trail. |
| Signed sample plus strong synthetic content rule | Content finding survives signer adjustment; no blanket bypass. |
| ZIP containing a trusted PE and an unrelated scored member | Trusted member cannot clear sibling/parent evidence. |
| Truncated PE, unsupported layout, verifier crash, budget exhaustion | Explicit limited/failed state, no crash, no verified-safe presentation. |
| Cancel/reload during scan | No mixed policy generations, unbounded queue or late cache-based trust upgrade. |

Use programmatically built inert PE structures and mocked verification outcomes
for unit tests, with XOR/base64 masking at rest for active-pattern fixtures.
Mocks test policy, **not cryptographic correctness**. Real verifier tests need
independently verified benign embedded/catalog signatures and tampered copies
inside a workspace fixture. Do not mint/install a trusted system root to make a
test pass, execute samples, disable host AV or upload private binaries.

Report false-positive **file rate** as benign files alerted / eligible benign
files, plus rule and product strata, coverage and false-negative counts on safe
synthetic controls. Report “0/N observed alerts” with corpus/version provenance;
do not generalize to a population guarantee. Keep calibration and holdout
sets separate. Every proposed suppression must pass the signed-threat and
cross-container controls before release.

## 9. Validation of this documentation sprint

The acceptance matrix above is a specification, not a claim of implemented
functionality. Validation completed on **2026-12-06**: debug/release Rust builds,
formatting, the repository's Clippy gate and signature hygiene passed;
**978 Rust tests** and **213 desktop tests** passed with zero failures or skips,
including the real executable workflow. All five HTML/report suites passed.
The full commands, local dependency-cache recovery and evidence locations are
recorded in the [companion validation record](WIN11_ENTERPRISE_UI_BLUEPRINT.md#11-sprint-109-validation-record).
These checks validate the existing checkout and the documentation handoff,
not future trust verification or real-world detection accuracy.

## 10. Primary sources

All checked 2026-12-06. Source descriptions are paraphrased; no signature corpus
or active payload from the sources is reproduced.

| ID | Primary source | Use / qualification |
| --- | --- | --- |
| C1 | [ClamAV: libclamav API](https://docs.clamav.net/manual/Development/libclamav.html) | Engine lifecycle, thread safety, limits and documented license. |
| C2 | [ClamAV: scanning](https://docs.clamav.net/manual/Usage/Scanning.html) | CLI/daemon distinction and toolkit scope. |
| C3 | [ClamAV: allow lists](https://docs.clamav.net/manual/Signatures/AllowLists.html) | `.fp`, `.sfp`, `.ign2` and exception scopes. |
| C4 | [ClamAV: trusted and revoked certificates](https://docs.clamav.net/manual/Signatures/AuthenticodeRules.html) | `.crb` format; page includes historical version language. |
| C5 | [Microsoft: verify file signatures with SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/using-signtool-to-verify-a-file-signature) | Authenticode policy versus catalog verification. |
| C6 | [Pinned ClamAV AC matcher](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/libclamav/matcher-ac.c) | Trie construction and failure links. |
| C7 | [Pinned ClamAV matcher dispatch](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/libclamav/matcher.c) | Distinct BM, AC and PCRE paths. |
| C8 | [Pinned ClamAV ASN.1 verification](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/libclamav/asn1.c) | Unused embedded certificate caveat around lines 1612–1619; image-digest validation in `asn1_check_mscat`. |
| C9 | [Pinned ClamAV scanner](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/libclamav/scanners.c) | Layer-scoped treatment of `CL_VERIFIED`, around lines 4464–4470. |
| C10 | [Pinned ClamAV PE parser](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/libclamav/pe.c) | Gated PE checks and unpacker routing, not a Vigor score calibration. |
| C11 | [Microsoft: WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) | Policy/action semantics and zero-only successful return. |
| C12 | [Pinned ClamAV database loader](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/libclamav/readdb.c) | `cli_loadcrt` configuration gates around lines 3382–3390; whole-file FP routing around lines 4892–4893. |

Additional checked format references:
[ClamAV hash signatures](https://docs.clamav.net/manual/Signatures/HashSignatures.html)
and [content signatures](https://docs.clamav.net/manual/Signatures/BodySignatureFormat.html).
These describe ClamAV syntax; they do not establish Vigor compatibility.
The pinned source and commit metadata were independently rechecked over HTTPS;
the committer date identifies the snapshot, not the release date. Mutable manual
pages should be rechecked when a future implementation starts.
