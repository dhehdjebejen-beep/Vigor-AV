//! End-to-end regressions for the scanner-internals sprint. All bytes are inert.
use crate::{
    ScanConfig, Scanner,
    hashes::{FileHashes, StreamingHasher},
    parsers::test_support::{ZipEntry, deep, zip},
    report::{render_html, render_json},
};

fn hash_bytes(bytes: &[u8]) -> FileHashes {
    let mut hasher = StreamingHasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

#[test]
fn normalized_archive_script_findings_reach_hashes_and_reports_without_changing_input() {
    let payload = crate::masked_bytes!([
        30, 53, 45, 52, 54, 53, 59, 62, 9, 46, 40, 51, 52, 61, 122, 19, 52, 44, 53, 49, 63, 119,
        31, 34, 42, 40, 63, 41, 41, 51, 53, 52
    ]);
    let nested = zip(&[ZipEntry::deflated("folder/payload.ps1. ", payload)]);
    let bytes = zip(&[ZipEntry::stored("nested.zip", &nested)]);
    let original = bytes.clone();
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let report = scanner.scan_bytes("fixture.zip", &bytes).unwrap();
    let verdict = &report.files[0];
    assert!(verdict.score > 0);
    assert!(
        verdict
            .findings
            .iter()
            .any(|finding| finding.engine == "script" && finding.offset.is_none())
    );
    assert_eq!(verdict.hashes.as_ref(), Some(&hash_bytes(&bytes)));
    assert_eq!(verdict.bytes_scanned, bytes.len() as u64);
    for output in [render_json(&report), render_html(&report)] {
        assert!(output.contains("script.invoke_expression"));
        assert!(output.contains("nested.zip!/folder/payload.ps1."));
    }
    assert_eq!(bytes, original);
}

#[test]
fn richer_document_destinations_and_incomplete_ioc_status_reach_scanner_reports() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let bytes = deep::pdf(&[b"<< /URI (HXXPS[://]user@host[.]invalid/a[.]b?q=[.]) >>"]);
    let report = scanner.scan_bytes("manual.pdf", &bytes).unwrap();
    let normalized = "https://user@host.invalid/a[.]b?q=[.]";
    assert!(
        report.files[0]
            .intelligence
            .phishing_iocs
            .iter()
            .any(|ioc| ioc.value == normalized)
    );
    assert!(
        report.files[0]
            .intelligence
            .iocs
            .indicators
            .iter()
            .any(|ioc| ioc.value == normalized)
    );
    assert!(render_json(&report).contains(normalized));
    assert!(render_html(&report).contains(normalized));

    let bytes = (0..257)
        .map(|index| format!("host{index}.invalid "))
        .collect::<String>()
        .into_bytes();
    let report = scanner.scan_bytes("manual.txt", &bytes).unwrap();
    assert!(!report.files[0].intelligence.iocs.complete);
    assert_eq!(report.files[0].score, 0);
    assert_eq!(report.files[0].hashes.as_ref(), Some(&hash_bytes(&bytes)));
}
