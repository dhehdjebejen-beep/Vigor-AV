use super::support::TestDir;
use vigor_scanner::{
    FileStatus, ScanReport, Scanner,
    hashes::StreamingHasher,
    report::{render_html, render_json},
};

#[track_caller]
pub fn assert_complete(report: &ScanReport, bytes: &[u8]) {
    let mut hasher = StreamingHasher::new();
    hasher.update(bytes);
    assert_eq!(report.summary.errors, 0);
    assert_eq!(report.files.len(), 1);
    let file = &report.files[0];
    assert_eq!(file.status, FileStatus::Scanned);
    assert_eq!(file.size, bytes.len() as u64);
    assert_eq!(file.bytes_scanned, file.size);
    assert_eq!(file.hashes.as_ref(), Some(&hasher.finalize()));
}

#[track_caller]
pub fn assert_detection(scanner: &Scanner, dir: &TestDir, name: &str, bytes: &[u8], rule: &str) {
    let control = b"Ordinary read-only test document.";
    let path = dir.write(name, control);
    let label = path.to_str().unwrap();
    let disk = scanner.scan(&path).unwrap();
    let memory = scanner.scan_bytes(label, control).unwrap();
    for report in [&disk, &memory] {
        assert_complete(report, control);
        assert!(
            report.files[0]
                .findings
                .iter()
                .all(|hit| hit.rule_id != rule)
        );
    }
    assert_eq!(disk.files[0].score, memory.files[0].score);
    assert_eq!(disk.files[0].findings, memory.files[0].findings);

    let upload = scanner.scan_bytes(label, bytes).unwrap();
    let standalone = scanner.scan_bytes(name, bytes).unwrap();
    for report in [&upload, &standalone] {
        assert_complete(report, bytes);
        let file = &report.files[0];
        assert!(file.score > 0, "{name}");
        assert!(
            file.findings.iter().any(|hit| hit.rule_id == rule),
            "{name}: {:?}",
            file.findings
        );
        assert!(render_json(report).contains(rule), "{name}");
        assert!(render_html(report).contains(rule), "{name}");
    }
    assert_eq!(upload.files[0].score, standalone.files[0].score);
    assert_eq!(upload.files[0].findings, standalone.files[0].findings);
    assert_eq!(std::fs::read(path).unwrap(), control);
}
