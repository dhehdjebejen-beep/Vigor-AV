#[path = "support/rule_cases.rs"]
mod rule_fixtures;
mod support;

use std::{fs, process::Command};
use support::TestDir;
use vigor_scanner::{FileStatus, ScanConfig, Scanner, hashes::StreamingHasher};

#[test]
fn script_analysis_limit_is_explicit_while_hashes_cover_the_entire_input() {
    let dir = TestDir::new("sprint-script-limit");
    let mut bytes = vec![b' '; 4 * 1024 * 1024 + 64];
    let text = vigor_scanner::masked_bytes!([
        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 42, 59, 35,
        54, 53, 59, 62
    ]);
    let start = bytes.len() - text.len();
    bytes[start..].copy_from_slice(text);
    let path = dir.write("large.ps1", &bytes);
    let mut hasher = StreamingHasher::new();
    hasher.update(&bytes);
    let expected = hasher.finalize();
    let report = Scanner::new(ScanConfig {
        threads: 2,
        ..Default::default()
    })
    .unwrap()
    .scan(&path)
    .unwrap();
    let file = &report.files[0];
    assert_eq!(file.status, FileStatus::Scanned);
    assert_eq!(file.hashes.as_ref(), Some(&expected));
    assert_eq!(file.bytes_scanned, bytes.len() as u64);
    assert_eq!(file.score, 0);
    assert!(
        file.findings
            .iter()
            .any(|f| f.rule_id == "script.analysis.limit")
    );
    assert!(
        !file
            .findings
            .iter()
            .any(|f| f.rule_id == "script.invoke_expression")
    );
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn new_wide_rule_findings_reach_cli_json_and_html_reports() {
    let dir = TestDir::new("sprint-wide-rule-reports");
    let (name, atoms) = &rule_fixtures::CASES[0];
    let text = atoms.join(" ; ");
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let input = dir.write("inert.dat", &bytes);
    let json = dir.path().join("report.json");
    let html = dir.path().join("report.html");
    let output = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .arg("scan")
        .arg(&input)
        .args(["--threads", "2", "--rules"])
        .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules"))
        .arg("--json")
        .arg(&json)
        .arg("--html")
        .arg(&html)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for report in [
        fs::read_to_string(json).unwrap(),
        fs::read_to_string(html).unwrap(),
        String::from_utf8(output.stdout).unwrap(),
    ] {
        assert!(report.contains(&format!("yara.{name}")), "{report}");
    }
    assert_eq!(fs::read(input).unwrap(), bytes);
}
