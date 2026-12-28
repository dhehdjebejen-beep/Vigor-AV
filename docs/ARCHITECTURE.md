# Vigor Scanner — Deep Technical Architecture & Internals

[Русская версия (ARCHITECTURE.ru.md)](ARCHITECTURE.ru.md) · [Back to README](../README.md)

This document details every analysis layer inside **Vigor Scanner** (`src/` in pure Rust with `#![forbid(unsafe_code)]`, plus `VigorGui/` in `.NET 8 WPF`).

**Build 134 · Windows x64 · 1,243 built-in rules** · [0 open P1 and 0 open P2 findings](../VIGOR_BUG_REPORT.md)

[Audited parser dependencies](LIBRARY_SECURITY_AUDIT.md) — HTML `html5gum 0.9.2`, XML `quick-xml 0.43.0`, DEFLATE `miniz_oxide 0.9.1`, OLE2 `cfb 0.17.0`.

### Quick Triage and evidence limits

Run `vigor_scanner.exe scan . --profile quick --system-triage --threads 1 --json -` for live Windows collection. The CLI requires a path. With `--system-triage`, the collector selects process images, startup entries and scheduled task targets. It reads up to 2,048 task entries and 32 execution actions per XML file. The collector also flags debugger overrides and process exit monitors. Persistence and policy observations do not raise the target file’s score.

- HTML smuggling requires related decoding and file construction within one script. OLE2 inspection reads MSI table names and shares 4 MiB of VBA output across projects. PDF object streams allow four filter stages, 8 MiB per stream and 16 MiB total. See [validation notes](WAVE3.md).
- Desktop `AuthenticodeVerifier` checks embedded and catalog signatures against cached Windows trust. It reports signer and policy separately from file findings. Revocation is unchecked.

---

## 1. End-to-End Analysis Pipeline & Scan Profiles

```mermaid
flowchart LR
    subgraph Profiles["Scan Profiles (--profile)"]
        Q["Quick Triage<br/>Running process images · Startup/Run · Temp/Downloads"]
        S["Smart Scan<br/>Fast pre-filter · Curated YARA · feeds.vdb · Heuristics"]
        D["Deep Forensics<br/>All 1,243 YARA · Full Parsers · x86/x64 CFG Disasm · Archives"]
    end

    Profiles --> Walk["Bounded Directory Walker<br/>(src/engine/walker.rs, queue.rs)"]
    Walk --> Win["Sliding Read Window<br/>(src/engine/read_window.rs)"]
    Win --> Hash["Cryptographic & Fuzzy Hashes<br/>(src/hashes/)"]
    Hash --> DB["feeds.vdb Lookup<br/>(src/db/feeds.rs)"]
    Win --> Parse["59-File Format Parser Suite<br/>(src/parsers/)"]
    Parse --> Dis["x86/x64 Static Disassembler<br/>(src/disasm/)"]
    Win --> Yara["Pure-Rust YARA Engine<br/>(src/rules/ · 1,243 rules)"]
    DB & Parse & Dis & Yara --> Score["Multi-Signal Scorer<br/>(src/heuristics/scorer.rs)"]
    Score --> Out["JSON / HTML / CSV / WPF UI"]
```

- **Strict Read-Only Guarantee:** Files are opened read-only via bounded windows (`src/engine/read_window.rs`). Scanned binaries are never executed, loaded via `LoadLibrary`, or mapped as executable memory.
- **Memory & Thread Budgeting:** Worker threads are capped (`1..2` threads) with lock-free/non-blocking queue fallback (`src/engine/queue.rs`) and strict per-file size limits (`--max-file-size`, default `100 MiB`).

---

## 2. Cryptographic, Authenticode & Fuzzy Hashing (`src/hashes/` — 12 modules)

Every scanned file passes through pure-Rust hashers without shelling out to external tools:

| Algorithm | Module | Purpose |
|---|---|---|
| **SHA-256** | `src/hashes/sha256.rs` | Exact file identity, `feeds.vdb` lookup, quarantine integrity, optional hash-only VirusTotal lookup |
| **MD5** | `src/hashes/md5.rs` | Legacy IOC correlation & PE import hash computation |
| **Imphash** | `src/hashes/imphash.rs` | Normalized PE Import Address Table fingerprint for clustering packed/rebuilt malware variants |
| **Authentihash** | `src/hashes/authentihash.rs` | PE Authenticode digest computed directly over image bytes (excluding checksum & certificate table) for signature verification |
| **TLSH** | `src/hashes/tlsh.rs`, `tlsh_tables.rs` | Trend Micro–interoperable Locality Sensitive Hash for structural similarity across mutated binaries |

---

## 3. Binary Threat Database (`src/db/feeds.rs` → `data/feeds.vdb`)

- **Data Sources (`abuse.ch`, CC0 Public Domain):**
  - **MalwareBazaar** full SHA-256 feed (**1,114,258+ unique malware SHA-256 hashes**)
  - **CSCB (Code Signing Certificate Blocklist)** (**481 malicious/revoked SHA-256 certificate thumbprints**)
- **Index Design:** `vigor_scanner db-build <hashes.txt> <certs.txt> data/feeds.vdb` builds a single compact binary file combining:
  1. A fast in-memory **Bloom filter** that rejects clean files in nanoseconds;
  2. A **sorted binary-search table** of exact 32-byte SHA-256 digests to eliminate Bloom false positives completely (`0%` lookup FP).
- **Footprint:** `~35.35 MB` on disk and `~47.8 MB` RAM index heap for `1.11M+` entries.
- **Tamper Protection:** Verified on startup against `data/feeds.vdb.manifest` (`VIGORM1` + SHA-256).

---

## 4. Built-In YARA Engine & 1,243 Curated Rules (`src/rules/` + `rules/`)

Vigor implements a **pure-Rust YARA rule parser and multi-pattern matcher** (`src/rules/mod.rs`, `src/rules/external.rs`) supporting text strings, hex byte patterns with wildcards/jumps, regex/modifiers, metadata tags, and boolean conditions.

The engine decodes `rules/builtin.pack.xor` in memory. Run `vigor_scanner.exe rules-check` without a path to check the built-in total. The release manifest covers the pack and its SHA-256 sidecar.

| Rule Pack (`rules/`) | Rules | Detection Focus |
|---|---:|---|
| `core.yar` | 107 | Core malware families, generic droppers, suspicious PE/script patterns |
| `studio/android_dex.yar` | 18 | Android DEX bytecode |
| `studio/cloud_container_abuse.yar` | 111 | Cloud and container misuse |
| `studio/credential_access.yar` | 35 | LSASS dumping, browser credential/cookie stealers, DPAPI/keychain harvesting |
| `studio/email_phishing.yar` | 18 | `.eml` header spoofing, HTML smuggling, malicious attachments |
| `studio/evasion_antidebug.yar` | 82 | Anti-VM, anti-sandbox, IsDebuggerPresent/NtQueryInformationProcess, AMSI/ETW bypass |
| `studio/infostealers.yar` | 129 | Information theft |
| `studio/injection_techniques.yar` | 22 | Process hollowing, APC injection, `WriteProcessMemory` / `CreateRemoteThread` chains |
| `studio/java_malicious.yar` | 129 | `Runtime.exec`, `ProcessBuilder`, `ObjectInputStream` deserialization, JNDI/LDAP/RMI |
| `studio/lolbins.yar` | 73 | Living-off-the-Land binaries (`certutil`, `mshta`, `rundll32`, `bitsadmin`, `regsvr32`) |
| `studio/office_macros.yar` | 18 | VBA auto-exec macros, DDE/formula execution, external template injection |
| `studio/packers.yar` | 22 | UPX, VMProtect, Themida, custom crypters & high-entropy stubs |
| `studio/pdf_exploits.yar` | 18 | Malicious PDF JS, Launch/OpenAction, JBIG2/stream exploit primitives |
| `studio/pdf_phishing.yar` | 129 | Credential-harvesting lures, homograph/IP/shortener URI redirections |
| `studio/persistence.yar` | 92 | Run/RunOnce, Scheduled Tasks, WMI subscriptions, Services, COM hijacking |
| `studio/powershell_obfuscation.yar` | 22 | Base64 `-enc`, IEX chains, backtick/concatenation obfuscation, download cradles |
| `studio/ransomware_indicators.yar` | 22 | Shadow-copy deletion (`vssadmin`/`wbadmin`), mass-encryption API patterns, ransom notes |
| `studio/rats_c2.yar` | 18 | Remote access and command channels |
| `studio/script_droppers.yar` | 22 | VBS/JS/HTA/BAT staged downloaders and WScript/Shell execution |
| `studio/shellcode_x64.yar` | 129 | x64 shellcode patterns |
| `studio/webshells.yar` | 22 | PHP/ASP/JSP/ASPX command execution webshells |
| `local_phishing.yar` | 5 | Local phishing indicators |
| **Total Built-In Rules** | **1,243** | **Plus optional user `--rules` / `--external-rules` `.yar` packs** |

---

## 5. Multi-Format Static Parsers (`src/parsers/` — 59 modules)

- **PE & ELF (`pe/`, `elf.rs`, `certificates.rs`):** Validates headers, section alignment, `W^X` (writable+executable) sections, overlay sizes, suspicious timestamps, embedded Authenticode PKCS#7 certificates, and `.NET` CLR `#Strings`/`#US` metadata.
- **Archives (`archive.rs`, `deflate.rs`, `gzip.rs`):** Bounded-depth, zip-bomb-safe decompression for inspecting nested payloads inside ZIP/JAR/OOXML/GZIP containers.
- **PDF (`pdf.rs`):** Pure-Rust object/xref/stream parser with `FlateDecode` decompression, hex/octal name unescaping, and phishing link mismatch analysis.
- **Java (`.class` / `.jar`):** Parses `0xCAFEBABE` constant pool, method descriptors, reflection, classloaders, and deserialization sinks.
- **Office / LNK / EML / DEX:** Extracts OLE2/OOXML macros, `.lnk` target arguments & icon/working-dir tricks, `.eml` MIME parts/headers, and Dalvik `dex\n035` class/method tables.

---

## 6. Pure-Rust x86/x64 Static Disassembler & CFG (`src/disasm/` — 9 modules)

Decodes executable `.text` and anomalous sections without external disassembler libraries:
- **Control-Flow Graph (`cfg.rs`):** Identifies function prologues, `CALL`/`JMP` edges, and basic-block complexity.
- **Low-Level Evasion & Shellcode Signals (`constants.rs`, `predicates.rs`):**
  - Direct syscalls (`SYSCALL`, `INT 0x2E`, `INT 0x80`) bypassing user-mode hooks;
  - PEB/TEB walking (`fs:[0x30]`, `gs:[0x60]`) for manual DLL resolution;
  - Tight `XOR` / `ROL` / `ROR` decryption loops and NOP/shellcode sleds;
  - Known API-hashing constants (`ROR13`, `CRC32`, `DJB2`).

---

## 7. Multi-Signal Heuristics & Scoring (`src/heuristics/` — 22 modules)

Vigor avoids naive single-indicator false positives (such as flagging legitimate signed developer tools merely because they import `VirtualAlloc` or `WriteProcessMemory`):
- **Filename & Unicode Spoofing (`filename.rs`):** Detects double extensions (`notice.pdf.exe`) and Right-to-Left Override (`U+202E`) masquerading.
- **Shannon Entropy (`entropy.rs`):** Per-section and whole-file entropy scoring to detect packed/encrypted payloads.
- **Import Capability Correlation (`imports.rs`, `pe_context.rs`, `assembly.rs`):** Resolves API-set forwarding contracts and groups APIs into capabilities (process injection, persistence, network C2, crypto).
- **Corroborated Scoring (`scorer.rs`):** Combines independent signal producers (`feeds.vdb`, YARA, disasm, parsers, heuristics, Authenticode trust) into a calibrated `0–100` score. Validly signed binaries require strong corroborating evidence; lone generic API imports stay informational.

---

## 8. Encrypted Quarantine (`VQM3`) & System Audit (`src/hardening/`, `src/system_health/`)

- **Vault Cryptography (`src/hardening/vault_crypto.rs`):**
  - Each quarantined file is wrapped in a `VQM3` container encrypted with **`ChaCha20`**.
  - The per-installation symmetric key is sealed at rest via **Windows DPAPI** (`windows-dpapi`) and wiped from RAM via `zeroize`.
  - System-critical directories are protected against accidental quarantine; damaged payloads automatically disable inspection, restore, and delete actions.
  - **Safe In-Vault Inspector:** Decrypts strictly in memory inside bounded preview buffers to show SHA-256, findings, IOCs, and hex/ASCII without ever writing executable bytes back to disk.
- **Read-Only System Audit (`src/system_health/`):**
  - `hosts.rs`: Parses `%SystemRoot%\System32\drivers\etc\hosts` for hijacked entries.
  - `registry.rs`: Audits `DisableTaskMgr`, `DisableRegistryTools`, and `DisableCMD` policies (HKCU/HKLM).
  - `processes.rs` & `network.rs`: Live process/autorun inventory and active TCP/UDP connection table with PID-to-process mapping.
