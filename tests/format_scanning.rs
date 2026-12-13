#[path = "../src/parsers/test_support.rs"]
mod fixtures;
mod support;

use fixtures::*;
use std::{fs, process::Command};
use support::TestDir;
use vigor_scanner::{FileStatus, ScanConfig, Scanner, Severity};

#[test]
fn elf_macho_and_filename_findings_reach_normalized_scanner_verdicts() {
    let dir = TestDir::new("formats-verdicts");
    let mut elf = elf(true, true);
    put32(&mut elf, 68, 7, true);
    dir.write("elf.bin", &elf);
    let mut mach = macho(false, false);
    put32(&mut mach, 28 + 40, 7, false);
    put32(&mut mach, 28 + 44, 7, false);
    dir.write("macho.bin", &mach);
    dir.write("invoice.pdf.exe", b"inert filename fixture");
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(dir.path())
        .unwrap();
    assert_eq!(report.summary.scanned, 3);
    assert_eq!(report.summary.errors, 0);
    for file in &report.files {
        assert_eq!(file.status, FileStatus::Scanned);
        assert!(file.hashes.is_some());
        assert!(file.score > 0);
        assert_eq!(file.severity, Severity::from_score(file.score));
        assert!(file.findings.iter().any(|f| matches!(
            f.rule_id.as_str(),
            "elf.segment.wx" | "macho.segment.wx" | "filename.double_extension"
        )));
        assert_eq!(
            fs::read(&file.path).unwrap().len() as u64,
            file.bytes_scanned
        );
    }
    let macho = report
        .files
        .iter()
        .find(|file| {
            file.path
                .file_name()
                .is_some_and(|name| name == "macho.bin")
        })
        .unwrap();
    assert_eq!(macho.intelligence.disassembly[0].format, "Mach-O");
    assert!(macho.intelligence.disassembly[0].instruction_count > 0);
}

#[test]
fn nested_archives_are_inspected_without_extracting_or_changing_input() {
    let dir = TestDir::new("formats-archives");
    let inner = zip(&[ZipEntry::deflated("folder/invoice.pdf.exe", b"inert")]);
    let bytes = zip(&[ZipEntry::deflated("inner.dat", &inner)]);
    let path = dir.write("outer.bin", &bytes);
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(&path)
        .unwrap();
    let file = &report.files[0];
    assert_eq!(file.status, FileStatus::Scanned);
    assert!(file.hashes.is_some());
    assert_eq!(file.score, 20);
    assert!(
        file.findings
            .iter()
            .any(|f| f.explanation.contains("inner.dat!/folder/invoice.pdf.exe"))
    );
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn malformed_and_limited_formats_are_explicit_without_aborting_neighbors() {
    let dir = TestDir::new("formats-errors");
    dir.write("bad-elf", b"\x7fELF");
    dir.write("bad-macho", &[0xcf, 0xfa, 0xed, 0xfe]);
    dir.write("bad-zip", b"PK\x03\x04");
    let mut limited = elf(true, false);
    put16(&mut limited, 60, 4097, false);
    dir.write("limited-elf", &limited);
    let mut bomb = ZipEntry::deflated("large", &vec![0; 4096]);
    bomb.compressed = vec![3, 0];
    dir.write("limited-zip", &zip(&[bomb]));
    dir.write("healthy.txt", b"hello");
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(dir.path())
        .unwrap();
    assert_eq!(report.summary.scanned, 6);
    assert_eq!(report.summary.errors, 0);
    for file in &report.files {
        assert!(file.hashes.is_some());
        let name = file.path.file_name().unwrap().to_str().unwrap();
        if name.starts_with("bad-") {
            assert!(
                file.findings
                    .iter()
                    .any(|f| f.rule_id.ends_with(".malformed"))
            );
        } else if name.starts_with("limited-") {
            assert_eq!(file.score, 0);
            assert!(
                file.findings
                    .iter()
                    .any(|f| f.rule_id.ends_with(".analysis.limit"))
            );
        } else {
            assert_eq!(file.score, 0);
            assert!(file.findings.is_empty());
        }
    }
}

#[test]
fn benign_format_corpus_has_no_threat_score() {
    let dir = TestDir::new("formats-benign");
    for wide in [false, true] {
        for big in [false, true] {
            dir.write(format!("elf-{wide}-{big}"), &elf(wide, big));
            dir.write(format!("mach-{wide}-{big}"), &macho(wide, big));
            dir.write(format!("fat-{wide}-{big}"), &fat(wide, big));
        }
    }
    dir.write(
        "benign.zip",
        &zip(&[
            ZipEntry::stored("readme.txt", b"synthetic benign text"),
            ZipEntry::deflated("script.min.js", b"console.log('hello');"),
        ]),
    );
    dir.write("archive.tar.gz", b"plain benign data");
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(dir.path())
        .unwrap();
    assert_eq!(report.summary.scanned, 14);
    assert_eq!(report.summary.max_score, 0);
    assert_eq!(report.summary.errors, 0);
    for file in &report.files {
        assert_eq!(file.severity, Severity::Clean);
        assert!(
            !file
                .findings
                .iter()
                .any(|f| f.rule_id.contains("malformed") || f.rule_id.contains("limit"))
        );
    }
}

#[test]
fn archive_and_filename_findings_are_visible_in_cli_output() {
    let dir = TestDir::new("formats-cli");
    let path = dir.write(
        "payload.zip",
        &zip(&[ZipEntry::stored("report.pdf.exe", b"synthetic")]),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .arg("scan")
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("filename.double_extension"));
    assert!(text.contains("Score: 20/100"));
    assert!(text.contains("report.pdf.exe"));
}

#[test]
fn pdf_urls_and_executable_disassembly_are_available_in_both_report_views() {
    let dir = TestDir::new("format-intelligence-views");
    let pdf = fixtures::deep::pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>",
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 10, 59, 40, 63,
            52, 46, 122, 107, 122, 106, 122, 8, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 96,
            117, 117, 107, 99, 104, 116, 106, 116, 104, 116, 110, 111, 117, 54, 53, 61, 51, 52,
            115, 122, 100, 100
        ]),
    ]);
    let pdf_path = dir.write("document.bin", &pdf);
    let executable = dir.write("program.exe", &pe_fixture());
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(dir.path())
        .unwrap();

    let pdf_file = report
        .files
        .iter()
        .find(|file| file.path == pdf_path)
        .unwrap();
    assert_eq!(pdf_file.intelligence.phishing_iocs.len(), 1);
    assert_eq!(
        pdf_file.intelligence.phishing_iocs[0].value,
        "http://192.0.2.45/login"
    );
    assert!(
        pdf_file.intelligence.phishing_iocs[0]
            .indicators
            .iter()
            .any(|indicator| indicator == "pdf.ip_url")
    );

    let pe_file = report
        .files
        .iter()
        .find(|file| file.path == executable)
        .unwrap();
    assert!(!pe_file.intelligence.disassembly.is_empty());

    let html = vigor_scanner::report::render_html(&report);
    let json = vigor_scanner::report::render_json(&report);
    assert!(html.contains("Disassembly intelligence"));
    assert!(html.contains("Disassembly regions by format"));
    assert!(html.contains("<span class=\"format-badge\">PE</span>"));
    assert!(html.contains("Phishing IOC view"));
    assert!(html.contains("Phishing URLs by format"));
    assert!(html.contains("<span class=\"format-badge\">PDF</span>"));
    assert!(html.contains("http://192.0.2.45/login"));
    assert!(html.contains("pdf.ip_url"));
    assert!(json.contains("\"phishing_iocs\""));
    assert!(json.contains("\"disassembly\""));
}

fn pe_fixture() -> Vec<u8> {
    let mut bytes = fixtures::pe_minimal();
    bytes[0x200..0x400].fill(0xc3);
    bytes
}

#[test]
fn size_limit_precedes_every_new_analyzer() {
    let dir = TestDir::new("formats-size");
    let path = dir.write("large.pdf.exe", &zip(&[ZipEntry::stored("a", b"inert")]));
    let report = Scanner::new(ScanConfig {
        max_file_size: 0,
        ..ScanConfig::default()
    })
    .unwrap()
    .scan(path)
    .unwrap();
    assert_eq!(report.summary.skipped, 1);
    assert!(report.files[0].hashes.is_none());
    assert!(report.files[0].findings.is_empty());
}
