//! Exercise the lone-import regression through the complete scanner pipeline.
//! All trigger bytes are masked at rest and materialized only in memory.
use crate::pe;
use vigor_scanner::{FileStatus, ScanConfig, ScanProfile, Scanner, Severity};

fn remote_apis() -> [&'static str; 3] {
    [
        vigor_scanner::masked!([
            13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
        ]),
        vigor_scanner::masked!([
            25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62
        ]),
        vigor_scanner::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
    ]
}

#[test]
fn repeated_single_import_and_wide_literals_stay_informational_in_every_profile() {
    for profile in [
        ScanProfile::QuickTriage,
        ScanProfile::SmartScan,
        ScanProfile::DeepForensics,
    ] {
        let scanner = Scanner::new(ScanConfig {
            profile,
            threads: 1,
            ..ScanConfig::default()
        })
        .unwrap();
        for plus in [false, true] {
            for api in remote_apis() {
                for certificate in [false, true] {
                    let mut bytes = pe::with_imports(plus, &[("kernel32.dll", &[api; 16])]);
                    // Repeated ASCII and UTF-16 strings are the same observation,
                    // regardless of the number of IAT entries or literal copies.
                    for _ in 0..16 {
                        bytes.push(0);
                        bytes.extend_from_slice(api.as_bytes());
                        bytes.push(0);
                        bytes.extend(api.encode_utf16().flat_map(u16::to_le_bytes));
                    }
                    if certificate {
                        let start = (bytes.len() + 7) & !7;
                        bytes.resize(start + 16, 0);
                        pe::directory(&mut bytes, plus, 4, start as u32, 16);
                        pe::put32(&mut bytes, start, 16);
                        pe::put16(&mut bytes, start + 4, 0x200);
                        pe::put16(&mut bytes, start + 6, 2);
                    }
                    let before = bytes.clone();
                    let file = scanner
                        .scan_bytes("component.exe", &bytes)
                        .unwrap()
                        .files
                        .remove(0);
                    assert_eq!(file.status, FileStatus::Scanned);
                    assert!(
                        file.score < 20,
                        "{profile:?}/{plus}/{certificate}: {file:?}"
                    );
                    assert!(file.severity < Severity::Suspicious);
                    assert!(!file.findings.iter().any(|f| f.engine == "pe-imports"));
                    if profile != ScanProfile::DeepForensics {
                        assert!(
                            file.findings
                                .iter()
                                .any(|f| f.rule_id.starts_with("triage.process."))
                        );
                    }
                    assert_eq!(bytes, before);
                }
            }
        }
    }
}
