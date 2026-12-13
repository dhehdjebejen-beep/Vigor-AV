//! Inert PE/entropy/IOC regressions. No scanned content is ever executed.
use crate::{pe, support::TestDir};
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner,
    hashes::StreamingHasher,
    heuristics::{entropy::shannon_entropy, imports::analyze_imports},
    ioc,
    parsers::pe::PeAnalyzer,
    report::{render_html, render_json},
};

fn native_process_roles() -> [&'static str; 6] {
    [
        vigor_scanner::masked!([
            20, 46, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 10, 40, 53, 57, 63, 41, 41
        ]),
        vigor_scanner::masked!([
            20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
        ]),
        vigor_scanner::masked!([
            20, 46, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40,
            35
        ]),
        vigor_scanner::masked!([
            20, 46, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
        ]),
        vigor_scanner::masked!([
            20, 46, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
        ]),
        vigor_scanner::masked!([20, 46, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
    ]
}

fn marker(bytes: &mut Vec<u8>, plus: bool) {
    let at = bytes.len();
    bytes.resize(at + 16, 0);
    pe::directory(bytes, plus, 4, at as u32, 16);
    pe::put32(bytes, at, 16);
    pe::put16(bytes, at + 4, 0x200);
    pe::put16(bytes, at + 6, 2);
}

#[test]
fn matching_process_boundaries_and_credentialed_aliases_keep_disk_memory_and_report_parity() {
    let directory = TestDir::new("heuristics67-imports");
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    let native = native_process_roles();
    let open = vigor_scanner::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]);
    let create = vigor_scanner::masked!([25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13]);
    let credentialed = vigor_scanner::masked!([
        25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13, 51, 46, 50, 14, 53, 49, 63, 52, 13
    ]);
    for plus in [false, true] {
        for (index, (library, name, score)) in [
            ("kernel32.dll", open, 10),
            ("kernel32.dll", create, 15),
            ("advapi32.dll", credentialed, 15),
        ]
        .into_iter()
        .enumerate()
        {
            let mut bytes = pe::with_imports(plus, &[("ntdll.dll", &native), (library, &[name])]);
            marker(&mut bytes, plus);
            let before = bytes.clone();
            let imports = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
            assert_eq!(analyze_imports(&imports.imports).score, score);
            let path = directory.write(format!("native-{plus}-{index}.exe"), &bytes);
            let memory = scanner.scan_bytes(&path.to_string_lossy(), &bytes).unwrap();
            let disk = scanner.scan(&path).unwrap();
            for report in [&memory, &disk] {
                let file = &report.files[0];
                assert_eq!(file.status, FileStatus::Scanned);
                assert_eq!(file.score, score, "{:?}", file.findings);
                let finding = file
                    .findings
                    .iter()
                    .find(|f| f.rule_id == "pe.imports.process_hollowing")
                    .unwrap();
                assert!(
                    finding
                        .offset
                        .is_some_and(|at| (pe::IDATA as u64..bytes.len() as u64).contains(&at))
                );
                if score == 15 {
                    assert!(finding.explanation.contains(&format!("{library}!{name}")));
                }
                assert!(render_json(report).contains(&finding.rule_id));
                assert!(render_html(report).contains(&finding.rule_id));
                let mut hashes = StreamingHasher::new();
                hashes.update(&bytes);
                assert_eq!(file.hashes, Some(hashes.finalize()));
            }
            assert_eq!(memory.files[0].findings, disk.files[0].findings);
            assert_eq!(memory.files[0].hashes, disk.files[0].hashes);
            assert_eq!(std::fs::read(path).unwrap(), before);
        }
    }
}

#[test]
fn entropy_histogram_preserves_packer_findings_across_alignment_tail_and_xor_keys() {
    for length in [511, 512, 1023, 1024, 1025, 4096] {
        let input: Vec<_> = (0..length).map(|n| n as u8).collect();
        let expected = shannon_entropy(&input);
        for key in [0, 1, 0x5a, 0xa7, 0xff] {
            let encoded: Vec<_> = input.iter().map(|byte| byte ^ key).collect();
            assert!((shannon_entropy(&encoded) - expected).abs() < 1e-12);
        }
    }
    for plus in [false, true] {
        for executable in [false, true] {
            let mut bytes = pe::minimal(plus);
            let name = vigor_scanner::masked!([15, 10, 2, 107]);
            let table = pe::section_table(plus) + 40;
            bytes[table..table + 8].fill(0);
            bytes[table..table + name.len()].copy_from_slice(name.as_bytes());
            pe::put32(
                &mut bytes,
                table + 36,
                if executable { 0x6000_0020 } else { 0x4000_0040 },
            );
            for (index, byte) in bytes[pe::IDATA..].iter_mut().enumerate() {
                *byte = index as u8 ^ 0xa7;
            }
            marker(&mut bytes, plus);
            let report = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
            assert_eq!(report.sections[1].entropy, 8.0);
            for id in ["pe.packer.section_layout", "pe.section.high_entropy"] {
                assert_eq!(
                    report.findings.iter().any(|f| f.rule_id == id),
                    executable,
                    "{:?}",
                    report.findings
                );
            }
            assert_eq!(report.score, if executable { 30 } else { 0 });
        }
    }
}

#[test]
fn metadata_before_xor_stagers_keeps_decoded_iocs_hashes_and_json_reports() {
    let directory = TestDir::new("heuristics67-iocs");
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        let mut text = String::new();
        for index in 0..64 {
            text.push_str(&format!("RuntimeComponentMetadata{index:04}\0"));
        }
        let url = "https://explicit.invalid/config";
        let cipher: String = url.bytes().map(|b| format!("{:02x}", b ^ 0xa7)).collect();
        text.push_str(&format!("'{cipher}' -bxor 167\0"));
        let at = 0x600;
        bytes[at..at + text.len()].copy_from_slice(text.as_bytes());
        let before = bytes.clone();
        let path = directory.write(format!("metadata-{plus}.dll"), &bytes);
        let memory = scanner.scan_bytes(&path.to_string_lossy(), &bytes).unwrap();
        let disk = scanner.scan(&path).unwrap();
        let file = &memory.files[0];
        assert_eq!(file.score, 0);
        assert_eq!(disk.files[0].score, 0);
        let iocs = &file.intelligence.iocs;
        assert!(!iocs.complete);
        let indicator = iocs.indicators.iter().find(|i| i.value == url).unwrap();
        let index = indicator.decoded_source.unwrap();
        assert_eq!(indicator.offset, None);
        assert_eq!(iocs.decoded[index].transform, "xor");
        assert!(
            iocs.decoded[index]
                .parent
                .is_some_and(|parent| parent < index)
        );
        assert!(render_json(&memory).contains(url));
        assert_eq!(memory.files[0].hashes, disk.files[0].hashes);
        assert_eq!(memory.files[0].intelligence.iocs, ioc::extract(&bytes));
        assert_eq!(ioc::extract(&std::fs::read(&path).unwrap()), *iocs);
        assert_eq!(std::fs::read(path).unwrap(), before);
    }
}
