#[path = "../src/parsers/test_support.rs"]
mod fixtures;
mod support;

use support::TestDir;
use vigor_scanner::{FileStatus, ScanConfig, Scanner, Severity};

fn xor_text(values: &[u8]) -> String {
    vigor_scanner::masked::decode(values)
        .into_iter()
        .map(char::from)
        .collect()
}

fn class_file(with_process_reference: bool) -> Vec<u8> {
    let mut cp: Vec<Vec<u8>> = Vec::new();
    let utf8 = |text: &str, cp: &mut Vec<Vec<u8>>| {
        let mut entry = vec![1];
        entry.extend_from_slice(&(text.len() as u16).to_be_bytes());
        entry.extend_from_slice(text.as_bytes());
        cp.push(entry);
        cp.len() as u16
    };
    let class = |name: &str, cp: &mut Vec<Vec<u8>>| {
        let name = utf8(name, cp);
        let mut entry = vec![7];
        entry.extend_from_slice(&name.to_be_bytes());
        cp.push(entry);
        cp.len() as u16
    };

    let this = class("fixture/Probe", &mut cp);
    let parent = class("java/lang/Object", &mut cp);
    let method_name = utf8("main", &mut cp);
    let method_desc = utf8("()V", &mut cp);
    let code_name = utf8("Code", &mut cp);
    if with_process_reference {
        let owner = xor_text(&[
            48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63,
        ]);
        let owner_class = class(&owner, &mut cp);
        let target = xor_text(&[63, 34, 63, 57]);
        let target_name = utf8(&target, &mut cp);
        let target_desc = utf8("()V", &mut cp);
        let mut name_and_type = vec![12];
        name_and_type.extend_from_slice(&target_name.to_be_bytes());
        name_and_type.extend_from_slice(&target_desc.to_be_bytes());
        cp.push(name_and_type);
        let nat = cp.len() as u16;
        let mut method = vec![10];
        method.extend_from_slice(&owner_class.to_be_bytes());
        method.extend_from_slice(&nat.to_be_bytes());
        cp.push(method);
    }

    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&61u16.to_be_bytes());
    bytes.extend_from_slice(&((cp.len() + 1) as u16).to_be_bytes());
    for entry in cp {
        bytes.extend_from_slice(&entry);
    }
    bytes.extend_from_slice(&0x0021u16.to_be_bytes());
    bytes.extend_from_slice(&this.to_be_bytes());
    bytes.extend_from_slice(&parent.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&0x0009u16.to_be_bytes());
    bytes.extend_from_slice(&method_name.to_be_bytes());
    bytes.extend_from_slice(&method_desc.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&code_name.to_be_bytes());
    bytes.extend_from_slice(&13u32.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.push(0xb1);
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes
}

#[test]
fn scanner_routes_standalone_classes_and_jar_members_into_file_verdicts() {
    let dir = TestDir::new("java-scanning");
    dir.write("benign.class", &class_file(false));
    dir.write("probe.class", &class_file(true));
    let jar = fixtures::zip(&[fixtures::ZipEntry::deflated(
        "fixture/Probe.class",
        &class_file(true),
    )]);
    dir.write("probe.jar", &jar);

    let report = Scanner::new(ScanConfig {
        threads: 2,
        ..ScanConfig::default()
    })
    .unwrap()
    .scan(dir.path())
    .unwrap();
    assert_eq!(report.summary.scanned, 3);
    assert_eq!(report.summary.errors, 0);
    for file in &report.files {
        assert_eq!(file.status, FileStatus::Scanned);
        assert!(file.hashes.is_some());
        match file
            .path
            .extension()
            .and_then(|extension| extension.to_str())
        {
            Some("class") if file.path.ends_with("benign.class") => {
                assert_eq!(file.score, 0);
                assert_eq!(file.severity, Severity::Clean);
                assert!(file.findings.is_empty());
            }
            Some("class") | Some("jar") => {
                assert_eq!(file.score, 25);
                assert_eq!(file.severity, Severity::Suspicious);
                assert!(
                    file.findings
                        .iter()
                        .any(|finding| finding.rule_id == "java.runtime_exec")
                );
            }
            extension => panic!("unexpected fixture extension: {extension:?}"),
        }
    }
}

#[test]
fn malformed_class_files_receive_an_explicit_incomplete_analysis_finding() {
    let dir = TestDir::new("java-malformed");
    dir.write("truncated.class", &[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]);
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(dir.path())
        .unwrap();
    let file = &report.files[0];
    assert_eq!(file.status, FileStatus::Scanned);
    assert_eq!(file.score, 10);
    assert_eq!(file.findings[0].rule_id, "java.malformed");
}
