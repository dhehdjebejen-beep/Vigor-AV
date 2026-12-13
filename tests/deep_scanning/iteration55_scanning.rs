//! Synthetic scanner regressions. All bytes remain inert and read-only.
use crate::{
    fixture::{self, ZipEntry, deep, zip},
    support::TestDir,
};
use std::io::Cursor;
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner,
    hashes::StreamingHasher,
    parsers::{
        AnalysisErrorKind, dex::DexAnalyzer, java::JavaAnalyzer, office::OfficeAnalyzer,
        pdf::PdfAnalyzer,
    },
    report::{render_html, render_json},
    rules::builtin_rules,
};

fn office(deflated: bool) -> Vec<u8> {
    let name = vigor_scanner::masked_bytes!([
        45, 53, 40, 62, 117, 62, 53, 57, 47, 55, 63, 52, 46, 116, 34, 55, 54
    ]);
    let text = vigor_scanner::masked_bytes!([
        102, 45, 96, 62, 53, 57, 47, 55, 63, 52, 46, 100, 102, 45, 96, 56, 53, 62, 35, 100, 102,
        45, 96, 42, 100, 21, 40, 62, 51, 52, 59, 40, 35, 122, 52, 53, 46, 63, 41, 102, 117, 45, 96,
        42, 100, 102, 117, 45, 96, 56, 53, 62, 35, 100, 102, 117, 45, 96, 62, 53, 57, 47, 55, 63,
        52, 46, 100
    ]);
    zip(&[if deflated {
        ZipEntry::deflated(name, text)
    } else {
        ZipEntry::stored(name, text)
    }])
}

fn apk() -> Vec<u8> {
    zip(&[
        ZipEntry::deflated(
            vigor_scanner::masked_bytes!([
                27, 52, 62, 40, 53, 51, 62, 23, 59, 52, 51, 60, 63, 41, 46, 116, 34, 55, 54
            ]),
            vigor_scanner::masked_bytes!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]),
        ),
        ZipEntry::stored(
            vigor_scanner::masked_bytes!([57, 54, 59, 41, 41, 63, 41, 116, 62, 63, 34]),
            &deep::dex(&[], &[]),
        ),
    ])
}

fn shifted_pe(corroborated: bool) -> Vec<u8> {
    let mut bytes = fixture::pe_minimal();
    // Decode complete instruction fixtures at runtime, including immediates.
    // Fragment assembly must not leave instruction constants in the harness.
    let code = if corroborated {
        vigor_scanner::masked_bytes!([
            62, 251, 106, 90, 90, 90, 226, 80, 112, 90, 90, 139, 178, 107, 136, 155, 144, 93, 47,
            163, 153
        ])
    } else {
        vigor_scanner::masked_bytes!([226, 122, 122, 90, 90, 139, 178, 153])
    };
    bytes[0x200..0x200 + code.len()].copy_from_slice(code);
    bytes
}

fn benign() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "ordinary.pdf",
            deep::pdf(&[vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 100,
                100
            ])]),
        ),
        ("ordinary.class", deep::java(&[], &[])),
        (
            "ordinary.jar",
            zip(&[ZipEntry::deflated(
                vigor_scanner::masked_bytes!([31, 34, 59, 55, 42, 54, 63, 116, 57, 54, 59, 41, 41]),
                &deep::java(&[], &[]),
            )]),
        ),
        ("ordinary.dex", deep::dex(&[], &[])),
        ("ordinary.apk", apk()),
        ("stored.docx", office(false)),
        ("deflated.docx", office(true)),
        ("routine.exe", shifted_pe(false)),
    ]
}

#[test]
fn iteration55_office_rejects_actual_length_mismatch_even_with_a_valid_crc() {
    let bytes = office(true);
    assert!(OfficeAnalyzer::analyze(&bytes).unwrap().complete);
    for length in [0u32, 1, 128, u32::MAX] {
        let mut corrupt = bytes.clone();
        corrupt[22..26].copy_from_slice(&length.to_le_bytes());
        let error = OfficeAnalyzer::analyze(&corrupt).unwrap_err();
        assert!(matches!(
            error.kind,
            AnalysisErrorKind::Malformed
                | AnalysisErrorKind::LimitExceeded
                | AnalysisErrorKind::Unsupported
        ));
    }
}

fn reader_parity(bytes: &[u8]) {
    let length = bytes.len() as u64;
    assert_eq!(
        PdfAnalyzer::analyze(bytes),
        PdfAnalyzer::analyze_reader(&mut Cursor::new(bytes), length)
    );
    assert_eq!(
        JavaAnalyzer::analyze(bytes),
        JavaAnalyzer::analyze_reader(&mut Cursor::new(bytes), length)
    );
    assert_eq!(
        DexAnalyzer::analyze(bytes),
        DexAnalyzer::analyze_reader(&mut Cursor::new(bytes), length)
    );
    assert_eq!(
        OfficeAnalyzer::analyze(bytes),
        OfficeAnalyzer::analyze_reader(&mut Cursor::new(bytes), length)
    );
}

#[test]
fn iteration55_all_formats_survive_every_prefix_and_deterministic_header_corruption() {
    for (_, bytes) in benign()
        .into_iter()
        .filter(|(name, _)| !name.ends_with(".exe"))
    {
        for end in 0..=bytes.len() {
            reader_parity(&bytes[..end]);
        }
        let mut state = 0x55f0_a781u32;
        for _ in 0..256 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let mut corrupt = bytes.clone();
            let offset = state as usize % corrupt.len();
            corrupt[offset] ^= (state >> 24) as u8 | 1;
            reader_parity(&corrupt);
        }
    }
}

#[test]
fn iteration55_benign_corpus_has_zero_scores_findings_and_rule_matches() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let rules = builtin_rules();
    let dir = TestDir::new("iteration55-benign");
    let cases = benign();
    for (name, bytes) in &cases {
        assert!(rules.scan(bytes).is_empty(), "{name}");
        let memory = scanner.scan_bytes(name, bytes).unwrap();
        assert_eq!(memory.summary.errors, 0, "{name}");
        assert_eq!(
            memory.files[0].score, 0,
            "{name}: {:?}",
            memory.files[0].findings
        );
        assert!(memory.files[0].findings.is_empty(), "{name}");
        dir.write(name, bytes);
    }
    let disk = scanner.scan(dir.path()).unwrap();
    assert_eq!(disk.summary.errors, 0);
    assert_eq!(disk.files.len(), cases.len());
    assert!(
        disk.files
            .iter()
            .all(|file| file.score == 0 && file.findings.is_empty())
    );
}

#[test]
fn iteration55_shifted_hash_and_shellcode_evidence_reaches_disk_memory_and_reports() {
    let bytes = shifted_pe(true);
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let dir = TestDir::new("iteration55-code-evidence");
    let path = dir.write("inert.exe", &bytes);
    let memory = scanner.scan_bytes("inert.exe", &bytes).unwrap();
    let disk = scanner.scan(&path).unwrap();
    let mut hasher = StreamingHasher::new();
    hasher.update(&bytes);
    let hashes = hasher.finalize();
    for report in [&memory, &disk] {
        let file = &report.files[0];
        assert_eq!(report.summary.errors, 0);
        assert_eq!(file.status, FileStatus::Scanned);
        assert_eq!(file.hashes.as_ref(), Some(&hashes));
        for id in [
            "disasm.api_hashing",
            "disasm.decrypt_loop",
            "disasm.shellcode_loader",
        ] {
            assert!(
                file.findings.iter().any(|finding| finding.rule_id == id),
                "{id}: {:?}",
                file.findings
            );
            assert!(render_json(report).contains(id));
            assert!(render_html(report).contains(id));
        }
        assert!(
            file.findings
                .iter()
                .filter_map(|finding| finding.offset)
                .all(|offset| offset < bytes.len() as u64)
        );
    }
    assert_eq!(memory.files[0].findings, disk.files[0].findings);
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}
