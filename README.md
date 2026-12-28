# Vigor Scanner (`Vigor-AV`)

[Русская версия (README.ru.md)](README.ru.md) · [Deep Technical Architecture (docs/ARCHITECTURE.md)](docs/ARCHITECTURE.md) · [License (PolyForm Noncommercial 1.0.0)](LICENSE)

**Vigor Scanner** is a read-only, bounded-memory static malware analysis engine written in pure Rust (`#![forbid(unsafe_code)]`) paired with a native Windows `.NET 8 WPF` desktop application.

It performs deep multi-format static inspection, YARA rule evaluation, x86/x64 disassembly, fuzzy hashing, Authenticode signature verification, threat-feed hash/certificate matching (`abuse.ch`), encrypted local quarantine (`ChaCha20` + Windows `DPAPI`), and read-only Windows system health auditing — **without ever executing scanned files**.

**Build 134 · Windows x64 · 1,243 built-in rules** · [0 open P1 and 0 open P2 findings](VIGOR_BUG_REPORT.md)

Quick Triage checks startup folders, registry autoruns and scheduled tasks for persistence. Static analysis flags HTML smuggling when decoding and file construction occur in one script, inspects OLE2 macros and MSI tables, and reads compressed PDF objects. The desktop verifies embedded and catalog Authenticode signatures using cached Windows trust without revocation checks. A valid signature leaves findings visible.

![Vigor Scanner Dashboard](docs/images/dashboard.png)

---

## Architecture Overview

```mermaid
flowchart TB
    UI["VigorGui (.NET 8 WPF)<br/>RU / EN Live Switch · Dark UI · HTML Export"] -->|"JSON Progress & Reports (stdin/stdout)"| CLI["vigor_scanner.exe (Pure Rust · #![forbid(unsafe_code)])"]

    subgraph Engine["Static Analysis Pipeline (Read-Only · Bounded Memory)"]
        W["Parallel Directory Walker<br/>1–2 Threads · Symlink & Budget Guards"] --> H["Hashing & Authenticode<br/>SHA-256 · TLSH · Imphash · Authentihash"]
        H --> DB["Binary Threat Index (feeds.vdb)<br/>Bloom Filter + Sorted SHA-256 & Cert Hashes"]
        H --> P["Format Parsers<br/>PE/ELF · PDF · Java/JAR · OOXML/OLE2 · LNK · EML · DEX"]
        P --> D["x86/x64 Static Disassembler<br/>CFG · Syscalls · PEB/TEB · API Hashing · Decryption Loops"]
        P --> Y["Pure-Rust YARA Engine<br/>XOR-Packed Built-In Rules + Custom/External .yar"]
        DB & D & Y --> S["Multi-Signal Scorer<br/>Corroborated Heuristics + Signed Binary Awareness"]
    end

    CLI --> Engine
    CLI --> V["Encrypted Quarantine Vault (.vq / VQM3)<br/>ChaCha20 + Windows DPAPI + Safe In-Vault Inspector"]
    CLI --> SYS["System Health Audit (Read-Only)<br/>hosts · TaskMgr/Regedit/CMD Policies · PowerShell · TCP/UDP"]
```

---

## Core Technical Capabilities

### 1. Memory-Safe Pure-Rust Core (`#![forbid(unsafe_code)]`)
- **Zero `unsafe` blocks** in the entire Rust scanner crate (`Cargo.toml` enforces `unsafe_code = "forbid"`).
- **Read-only file handling:** scanned targets are never executed, mapped as executable, or modified in place.
- **Bounded-memory streaming:** enforces configurable file-size ceilings (`--max-file-size`, default `100 MiB`) and worker thread caps (`1..2` threads) to stay fast and predictable on ordinary desktops.
- [Audited parser dependencies](docs/LIBRARY_SECURITY_AUDIT.md) — HTML `html5gum 0.9.2`, XML `quick-xml 0.43.0`, DEFLATE `miniz_oxide 0.9.1`, OLE2 `cfb 0.17.0`.

### 2. Multi-Format Deep Static Parsers
- **PE / ELF executables:** header/section anomalies, entropy profiling, import/export analysis, Authenticode certificate extraction, CLR `.NET` metadata inspection, overlay/packer detection.
- **x86/x64 Static Disassembler & CFG (`src/disasm/`):** decodes `.text` and suspicious sections to detect function prologues, control-flow edges, direct `SYSCALL` / `INT 0x2E` / `INT 0x80`, PEB/TEB walking (`fs:[0x30]`, `gs:[0x60]`), XOR/ROL/ROR decryption loops, and API-hashing constants (ROR13/CRC32/DJB2).
- **PDF (`src/parsers/pdf.rs`):** FlateDecode stream decompression, `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, `/SubmitForm`, hex/octal name deobfuscation, and phishing URI/homograph detection.
- **Java `.class` / `.jar` (`src/parsers/java.rs`):** `0xCAFEBABE` constant-pool parser detecting `Runtime.exec`, `ProcessBuilder`, `URLClassLoader`, reflection, `ObjectInputStream` deserialization, and JNDI/LDAP/RMI patterns.
- **Office / LNK / EML / Android DEX:** OOXML/OLE2 macro & external template injection, DDE execution, `.lnk` PowerShell/CMD payloads, `.eml` phishing links/attachments, and Dalvik `dex\n035` API inspection.

### 3. Threat Intelligence Database (`data/feeds.vdb`)
- Built directly from fresh **`abuse.ch`** exports (**MalwareBazaar** SHA-256 malware feed + **CSCB** revoked/abused code-signing certificate SHA-256 thumbprints — CC0 Public Domain).
- Compiled into a compact binary index (`vigor_scanner db-build <hashes.txt> <certs.txt> data/feeds.vdb`) combining a **Bloom filter + sorted binary search table**:
  - **1,114,258+ SHA-256 file hashes + 481 malicious code-signing certificate hashes** fit in **~35 MB on disk** and **~48 MB RAM** at runtime with microsecond lookups.
  - Protected on disk by a SHA-256 integrity manifest (`data/feeds.vdb.manifest`).

### 4. Multi-Signal Scoring & False-Positive Calibration
- Combines threat-feed matches, YARA rule hits, Authenticode validity, format anomalies, and behavioral indicators into a transparent `0–100` risk score with human-readable explanations.
- Lone generic API imports never trigger high-severity verdicts on legitimate signed system/developer software without corroborating anomalies (packing, missing/invalid signature, suspicious IOCs, or YARA matches).
- **Optional VirusTotal hash lookup:** opens hash-only lookups in the browser without uploading private files.

### 5. Encrypted Quarantine Vault (`.vq` / `VQM3`) & Safe In-Vault Inspector
- Quarantined files are encrypted using **`ChaCha20`** with a per-installation key protected by **Windows DPAPI** (`windows-dpapi`) and zeroized in memory (`zeroize`).
- Quarantined items cannot be accidentally executed by Windows and can be safely inspected (SHA-256, YARA matches, parsed indicators, hex/ASCII preview) **directly inside the vault without restoring to disk**.

### 6. Read-Only Windows System Audit
- Inspects `hosts` file entries, `TaskMgr` / `Regedit` / `CMD` registry policies, PowerShell environment indicators, and live active TCP/UDP network connections with process/PID mapping.

---

## Interface Gallery (WPF Desktop)

| Scan Results & Telemetry | File Evidence Inspector |
|---|---|
| ![Results](docs/images/results.png) | ![File Inspector](docs/images/file-inspector.png) |

| Encrypted Quarantine & Safe Vault Inspector | Live Network & System Audit |
|---|---|
| ![Vault Inspector](docs/images/vault-inspector.png) | ![System Network](docs/images/system-network.png) |

| Settings (RU / EN Live Toggle) |
|---|
| ![Settings](docs/images/settings.png) |

---

## Quick Start & CLI Usage

### Download Prebuilt Release
Download the self-contained `VigorScanner.exe` and the latest `feeds.vdb` from **GitHub Releases**, or build from source below.

### Build From Source (Windows x64)
Requirements: **Rust (Edition 2024 / Cargo)**, **.NET 8 SDK**, Python 3 and Node.js.

```powershell
# Run Rust unit & integration tests
cargo test -j 1

# Run WPF GUI & core tests
dotnet test VigorGui/VigorGui.sln -c Release -m:1 --disable-build-servers

# Build self-contained desktop package into dist/
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\build_release.ps1 -SelfContained

# Live read-only Windows Quick Triage
./dist/engine/vigor_scanner.exe scan . --profile quick --system-triage --threads 1 --json -
```

### Build or Update the Threat Database (`data/feeds.vdb`)
1. Export SHA-256 hashes from [abuse.ch MalwareBazaar](https://bazaar.abuse.ch/) and SHA-256 code-signing certificate thumbprints from CSCB.
2. Compile the binary database:
```powershell
.\dist\engine\vigor_scanner.exe db-build hashes.txt certs_sha256.txt data\feeds.vdb
```

### CLI Examples
```powershell
# Smart scan with JSON + HTML report
vigor_scanner.exe scan --profile smart --db data\feeds.vdb --json report.json --html report.html C:\Path\To\Scan

# Deep forensic scan of a single file with full explanation
vigor_scanner.exe explain suspicious_sample.bin

# Local read-only web dashboard (127.0.0.1 only)
vigor_scanner.exe serve --port 8787 --db data\feeds.vdb

# Validate custom YARA rules
vigor_scanner.exe rules-check .\my_rules\
```

---

## Scope & Limitations
- **On-demand static scanner:** Vigor Scanner does not install a kernel driver or real-time filesystem minifilter; it is designed as a fast, transparent second-opinion and forensic triage tool.
- **No heuristic miracles:** encrypted/packed payloads without known signatures or structural anomalies are reported honestly with analysis-budget notices rather than fabricated certainty.

---

## License, Commercial Use & Support
- Licensed under **[PolyForm Noncommercial License 1.0.0](LICENSE)**.
- **Free** for personal, educational, research, and noncommercial use.
- **Commercial use** (paid products, corporate/enterprise deployment, or OEM integration) requires a separate commercial license — contact the repository owner on GitHub.
- Voluntary donations to support ongoing development are welcome.
