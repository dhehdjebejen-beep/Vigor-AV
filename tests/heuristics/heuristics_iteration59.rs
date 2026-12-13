//! Inert PE/IOC/hash regressions for the heuristics specialist sprint.
use crate::{pe, support::TestDir};
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner, Severity,
    db::{HashDatabase, IocRecord},
    hashes::StreamingHasher,
    report::{render_html, render_json},
};

fn certificate_marker(bytes: &mut Vec<u8>, plus: bool) {
    let offset = bytes.len();
    bytes.resize(offset + 16, 0);
    pe::directory(bytes, plus, 4, offset as u32, 16);
    pe::put32(bytes, offset, 16);
    pe::put16(bytes, offset + 4, 0x200);
    pe::put16(bytes, offset + 6, 2);
}

fn digest(bytes: &[u8]) -> vigor_scanner::hashes::FileHashes {
    let mut hash = StreamingHasher::new();
    hash.update(bytes);
    hash.finalize()
}

#[test]
fn resource_entropy_and_packer_names_alone_leave_pe32_and_pe64_clean() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for plus in [false, true] {
        for name in [
            ".rsrc",
            vigor_scanner::masked!([15, 10, 2, 107]),
            vigor_scanner::masked!([116, 44, 55, 42, 106]),
            vigor_scanner::masked!([116, 59, 41, 42, 59, 57, 49]),
        ] {
            let mut bytes = pe::minimal(plus);
            let table = pe::section_table(plus) + 40;
            bytes[table..table + 8].fill(0);
            bytes[table..table + name.len()].copy_from_slice(name.as_bytes());
            for (index, byte) in bytes[pe::IDATA..].iter_mut().enumerate() {
                *byte = index as u8;
            }
            let report = scanner.scan_bytes("resources.dll", &bytes).unwrap();
            let file = &report.files[0];
            assert_eq!(file.score, 0, "{name}: {:?}", file.findings);
            assert_eq!(file.severity, Severity::Clean);
            assert!(file.findings.is_empty(), "{:?}", file.findings);
            assert!(
                file.intelligence
                    .sections
                    .iter()
                    .any(|s| s.name == name && s.millibits == 8000)
            );
            assert!(file.intelligence.iocs.indicators.is_empty());
        }
    }
}

#[test]
fn certificate_table_presence_cannot_hide_packed_executable_sections() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        let name = vigor_scanner::masked!([15, 10, 2, 107]);
        let table = pe::section_table(plus);
        bytes[table..table + 8].fill(0);
        bytes[table..table + name.len()].copy_from_slice(name.as_bytes());
        for (index, byte) in bytes[0x200..0x400].iter_mut().enumerate() {
            *byte = index as u8;
        }
        certificate_marker(&mut bytes, plus);
        let report = scanner.scan_bytes("packed.exe", &bytes).unwrap();
        let file = &report.files[0];
        assert!(file.score >= 30);
        for id in ["pe.packer.section_layout", "pe.section.high_entropy"] {
            assert!(file.findings.iter().any(|f| f.rule_id == id));
            assert!(render_json(&report).contains(id));
            assert!(render_html(&report).contains(id));
        }
        assert_eq!(file.hashes, Some(digest(&bytes)));
    }
}

#[test]
fn alias_hollowing_preserves_scores_offsets_hashes_and_read_only_disk_parity() {
    let directory = TestDir::new("heuristics-59-hollowing");
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for plus in [false, true] {
        let mut bytes = pe::with_imports(
            plus,
            &[
                (
                    "KERNELBASE.DLL",
                    &[vigor_scanner::masked!([
                        25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13
                    ])],
                ),
                (
                    "kernel32.dll",
                    &[vigor_scanner::masked!([
                        12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34
                    ])],
                ),
                (
                    "ntdll.dll",
                    &[
                        vigor_scanner::masked!([
                            0, 45, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53,
                            40, 35
                        ]),
                        vigor_scanner::masked!([
                            0, 45, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
                        ]),
                        vigor_scanner::masked!([
                            0, 45, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62
                        ]),
                        vigor_scanner::masked!([
                            0, 45, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51,
                            53, 52
                        ]),
                    ],
                ),
            ],
        );
        certificate_marker(&mut bytes, plus);
        let expected_hash = digest(&bytes);
        let path = directory.write(format!("fixture-{plus}.exe"), &bytes);
        let memory = scanner.scan_bytes("fixture.exe", &bytes).unwrap();
        let disk = scanner.scan(&path).unwrap();
        for report in [&memory, &disk] {
            let file = &report.files[0];
            assert_eq!(file.status, FileStatus::Scanned);
            assert_eq!(file.score, 15, "{:?}", file.findings);
            assert_eq!(file.severity, Severity::Suspicious);
            assert_eq!(file.hashes, Some(expected_hash.clone()));
            let finding = file
                .findings
                .iter()
                .find(|f| f.rule_id == "pe.imports.process_hollowing")
                .unwrap();
            assert!(
                finding
                    .offset
                    .is_some_and(|offset| (pe::IDATA as u64..bytes.len() as u64).contains(&offset))
            );
            assert!(finding.explanation.contains("ntdll.dll!"));
            assert!(render_json(report).contains("pe.imports.process_hollowing"));
            assert!(render_html(report).contains("pe.imports.process_hollowing"));
        }
        assert_eq!(memory.files[0].findings, disk.files[0].findings);
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn padding_similarity_does_not_create_a_database_threat_on_different_content() {
    let original = vec![0; 24_000];
    let known = digest(&original);
    let database = HashDatabase::new([IocRecord {
        sha256: known.sha256,
        imphash: None,
        fuzzy_hash: Some(known.fuzzy_hash),
        label: "inert padded fixture".into(),
    }])
    .unwrap();
    let mut different = original.clone();
    let mut state = 0x5eed_u32;
    for byte in &mut different[20_000..20_500] {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = state as u8;
    }
    assert!(
        database
            .lookup_fuzzy(&digest(&different).fuzzy_hash, 80)
            .is_empty()
    );
    assert!(
        database
            .lookup_fuzzy_best(&digest(&different).fuzzy_hash, 80)
            .is_none()
    );
    let report = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap()
    .with_database(database)
    .scan_bytes("different.bin", &different)
    .unwrap();
    assert_eq!(report.files[0].score, 0, "{:?}", report.files[0].findings);
    assert_eq!(report.files[0].hashes, Some(digest(&different)));
}

#[test]
fn encoded_iocs_alone_stay_unscored_and_xor_execution_evidence_is_reported() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for (prefix, expected_threat) in [
        ("Write-Output", false),
        (
            vigor_scanner::masked!([
                19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52
            ]),
            true,
        ),
    ] {
        let plain = format!("{prefix} 'https://stage.invalid/payload'");
        let hex: String = plain.bytes().map(|b| format!("{:02x}", b ^ 0xa7)).collect();
        let source = format!("'{hex}' -bxor 167").into_bytes();
        let before = source.clone();
        let report = scanner.scan_bytes("fixture.ps1", &source).unwrap();
        let file = &report.files[0];
        assert_eq!(file.score > 0, expected_threat, "{:?}", file.findings);
        if expected_threat {
            assert!(file.findings.iter().any(|f| f.rule_id == "script.xor"));
        }
        let indicator = file
            .intelligence
            .iocs
            .indicators
            .iter()
            .find(|i| i.value == "https://stage.invalid/payload")
            .unwrap();
        let decoded = &file.intelligence.iocs.decoded[indicator.decoded_source.unwrap()];
        assert_eq!(decoded.transform, "xor");
        assert_eq!(indicator.offset, None);
        assert_eq!(file.hashes, Some(digest(&source)));
        assert_eq!(source, before);
    }
}
