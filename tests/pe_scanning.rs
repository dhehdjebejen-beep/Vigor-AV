#[allow(dead_code)]
#[path = "support/pe.rs"]
mod fixture;
mod support;

use std::process::Command;
use support::TestDir;
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner, Severity, SkipReason, hashes::StreamingHasher,
};

#[test]
fn scanner_reports_pe_findings_and_preserves_complete_hashes() {
    let dir = TestDir::new("pe-verdicts");
    let benign = fixture::minimal(false);
    let suspicious = fixture::with_imports(
        true,
        &[(
            "kernel32.dll",
            &[
                vigor_scanner::masked!([
                    19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
                ]),
                vigor_scanner::masked!([
                    25, 50, 63, 57, 49, 8, 63, 55, 53, 46, 63, 30, 63, 56, 47, 61, 61, 63, 40, 10,
                    40, 63, 41, 63, 52, 46
                ]),
            ],
        )],
    );
    dir.write("benign.exe", &benign);
    dir.write("indicators.bin", &suspicious); // Identification uses content, never extension.
    dir.write("ordinary.txt", b"a benign document");
    for threads in [1, 2] {
        let report = Scanner::new(ScanConfig {
            threads,
            read_buffer_size: 1,
            ..ScanConfig::default()
        })
        .unwrap()
        .scan(dir.path())
        .unwrap();
        assert_eq!(report.summary.scanned, 3);
        assert_eq!(report.summary.errors, 0);
        assert_eq!(report.summary.max_score, 15);
        assert_eq!(report.files[0].score, 0);
        assert_eq!(report.files[0].severity, Severity::Clean);
        let result = &report.files[1];
        assert_eq!(result.status, FileStatus::Scanned);
        assert_eq!(result.score, 15);
        assert_eq!(result.severity, Severity::Suspicious);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "pe.imports.anti_debug")
        );
        let mut hasher = StreamingHasher::new();
        hasher.update(&suspicious);
        assert_eq!(result.hashes, Some(hasher.finalize()));
        assert_eq!(result.bytes_scanned, suspicious.len() as u64);
        assert!(report.files[2].findings.is_empty());
    }
}

#[test]
fn scanner_surfaces_static_disassembly_indicators_from_pe_code() {
    let mut bytes = fixture::minimal(true);
    // Keep the hash accumulator intact from ROR13 through ADD; the following
    // XOR still corroborates the backward transform loop independently.
    let code = vigor_scanner::masked_bytes!([
        63, 18, 209, 94, 127, 58, 90, 90, 90, 85, 95, 155, 146, 87, 217, 154, 91, 107, 154, 177,
        172, 202, 202, 202, 202, 202, 202, 202, 202,
    ]);
    bytes[0x200..0x200 + code.len()].copy_from_slice(code);
    // Keep instruction fixtures in memory: no raw synthetic shellcode is
    // persisted, and the shared decoder prevents compile-time XOR folding.
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan_bytes("synthetic.exe", &bytes)
        .unwrap();
    let result = &report.files[0];
    for id in [
        "disasm.direct_syscall",
        "disasm.peb_teb_access",
        "disasm.api_hashing",
        "disasm.decrypt_loop",
        "disasm.nop_sled",
    ] {
        assert!(
            result.findings.iter().any(|finding| finding.rule_id == id),
            "{id}"
        );
    }
    assert!(result.score > 0);
    assert!(result.hashes.is_some());
    assert_eq!(result.intelligence.disassembly.len(), 1);
    assert_eq!(result.intelligence.disassembly[0].format, "PE");
    assert_eq!(result.intelligence.disassembly[0].architecture, "x86-64");
    assert!(result.intelligence.disassembly[0].instruction_count > 0);
}

#[test]
fn malformed_pe_is_explicit_and_does_not_abort_neighboring_files() {
    let dir = TestDir::new("pe-malformed");
    dir.write("bad.exe", b"MZ synthetic truncated header");
    dir.write("good.txt", b"benign");
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(dir.path())
        .unwrap();
    assert_eq!(report.summary.scanned, 2);
    assert_eq!(report.summary.errors, 0);
    assert!(report.files[0].hashes.is_some());
    assert_eq!(report.files[0].findings[0].rule_id, "pe.malformed");
    assert_eq!(report.files[0].score, 10);
    assert_eq!(report.files[1].score, 0);
}

#[test]
fn pe_resource_limit_is_explicit_without_threat_score_or_partial_claims() {
    let dir = TestDir::new("pe-limit");
    let mut bytes = fixture::minimal(false);
    fixture::put16(&mut bytes, fixture::PE + 6, 97);
    let path = dir.write("limit.exe", &bytes);
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(path)
        .unwrap();
    assert_eq!(report.files[0].score, 0);
    assert_eq!(report.files[0].findings[0].rule_id, "pe.analysis.limit");
    assert!(
        report.files[0].findings[0]
            .explanation
            .contains("incomplete")
    );
    assert!(report.files[0].hashes.is_some());
}

#[test]
fn size_limit_precedes_pe_analysis() {
    let dir = TestDir::new("pe-size");
    let path = dir.write("too-large.exe", &fixture::minimal(false));
    let report = Scanner::new(ScanConfig {
        max_file_size: 10,
        ..ScanConfig::default()
    })
    .unwrap()
    .scan(path)
    .unwrap();
    assert_eq!(
        report.files[0].status,
        FileStatus::Skipped(SkipReason::TooLarge)
    );
    assert!(report.files[0].findings.is_empty());
    assert!(report.files[0].hashes.is_none());
}

#[test]
fn cli_exposes_pe_scores_and_findings() {
    let dir = TestDir::new("pe-cli");
    let path = dir.write(
        "fixture.exe",
        &fixture::with_imports(
            false,
            &[(
                "user32.dll",
                &[
                    vigor_scanner::masked!([
                        9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 27
                    ]),
                    vigor_scanner::masked!([
                        29, 63, 46, 27, 41, 35, 52, 57, 17, 63, 35, 9, 46, 59, 46, 63
                    ]),
                ],
            )],
        ),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .arg("scan")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Score: 15/100 | Severity: Suspicious"));
    assert!(stdout.contains("pe.imports.keylogging"));
    assert!(stdout.contains("SHA-256:"));
}
