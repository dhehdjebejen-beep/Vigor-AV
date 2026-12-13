#[path = "../src/parsers/test_support.rs"]
mod fixtures;
#[path = "support/pe.rs"]
#[allow(dead_code)]
mod pe;
mod support;

use vigor_scanner::{FileStatus, ScanConfig, Scanner, SkipReason, web::Dashboard};

#[test]
fn memory_scans_preserve_file_parser_scoring_and_decode_the_actual_pe_entry_byte() {
    let dir = support::TestDir::new("dashboard-parity");
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        // Entry point deliberately starts inside a section-sweep instruction.
        // The new listing must start at this byte, not at the next sweep boundary.
        pe::put32(&mut bytes, pe::OPTIONAL + 16, 0x1001);
        bytes[0x200..0x210].fill(0);
        bytes[0x201] = 0xc3; // Inert synthetic RET; never executed.
        let name = if plus { "sample64.exe" } else { "sample32.exe" };
        let path = dir.write(name, &bytes);
        let disk = scanner.scan(&path).unwrap();
        let memory = scanner.scan_bytes(name, &bytes).unwrap();
        let (disk, memory) = (&disk.files[0], &memory.files[0]);
        assert_eq!(disk.hashes, memory.hashes);
        assert_eq!(disk.score, memory.score);
        assert_eq!(disk.findings, memory.findings);
        assert_eq!(disk.intelligence.sections, memory.intelligence.sections);
        assert_eq!(
            disk.intelligence.entry_instructions,
            memory.intelligence.entry_instructions
        );
        assert_eq!(memory.intelligence.sections.len(), 2);
        let entry = &memory.intelligence.entry_instructions[0];
        assert_eq!(entry.offset, 0x201);
        assert_eq!(entry.kind, "ret");
        assert_eq!(entry.bytes, "c3");
        assert_eq!(entry.address, if plus { 0x1_4000_1001 } else { 0x40_1001 });
        assert!(memory.intelligence.entry_instructions.len() <= 64);
        assert!(memory.intelligence.entry_instructions_truncated);
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn elf_pdf_and_email_intelligence_reaches_memory_reports() {
    let scanner = Scanner::new(ScanConfig::default()).unwrap();
    for wide in [false, true] {
        let bytes = fixtures::elf(wide, false);
        let report = scanner.scan_bytes("program.bin", &bytes).unwrap();
        assert!(!report.files[0].intelligence.sections.is_empty());
        assert!(!report.files[0].intelligence.entry_instructions.is_empty());
    }
    let pdf = fixtures::deep::pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>",
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 10, 59, 40, 63,
            52, 46, 122, 107, 122, 106, 122, 8, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41,
            96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 62, 53,
            57, 47, 55, 63, 52, 46, 115, 122, 100, 100
        ]),
    ]);
    let mail = b"From: help@example.invalid\r\nSubject: Documentation\r\n\r\n<a href=\"https://example.invalid/help\">Help</a>";
    for (name, bytes, expected) in [
        (
            "sample.bin",
            pdf.as_slice(),
            "https://example.invalid/document",
        ),
        (
            "message.eml",
            mail.as_slice(),
            "https://example.invalid/help",
        ),
    ] {
        let report = scanner.scan_bytes(name, bytes).unwrap();
        let file = &report.files[0];
        assert!(matches!(file.status, FileStatus::Scanned));
        assert!(
            file.intelligence
                .phishing_iocs
                .iter()
                .any(|ioc| ioc.value == expected)
        );
        assert_eq!(
            file.intelligence
                .phishing_iocs
                .iter()
                .find(|ioc| ioc.value == expected)
                .unwrap()
                .format,
            if name.ends_with("eml") { "EML" } else { "PDF" }
        );
        if name.ends_with("eml") {
            assert!(
                file.intelligence
                    .phishing_iocs
                    .iter()
                    .all(|ioc| ioc.offset.is_none())
            );
        }
        let json = vigor_scanner::report::render_json(&report);
        let html = vigor_scanner::report::render_html(&report);
        assert!(
            json.contains(expected) && json.contains("\"iocs\"") && json.contains("\"format\"")
        );
        assert!(html.contains("Phishing IOC view"));
        assert!(html.contains(if name.ends_with("eml") { "EML" } else { "PDF" }));
    }
    let url = "https://decoded-document.invalid/guide";
    let encoded: String = url.bytes().map(|byte| format!("{byte:02x}")).collect();
    let object = format!("<< /Type /Page /Parent 1 0 R /URI <{encoded}> >>");
    let pdf = fixtures::deep::pdf(&[b"<< /Type /Catalog /Pages 2 0 R >>", object.as_bytes()]);
    let report = scanner.scan_bytes("encoded.pdf", &pdf).unwrap();
    assert!(
        report.files[0]
            .intelligence
            .iocs
            .indicators
            .iter()
            .any(|i| i.value == url && i.source == "document" && i.offset.is_none())
    );
}

#[test]
fn memory_limits_cancellation_and_filename_only_names_are_honored() {
    let scanner = Scanner::new(ScanConfig {
        max_file_size: 3,
        ..ScanConfig::default()
    })
    .unwrap();
    let report = scanner.scan_bytes("never-open-this-path", b"abcd").unwrap();
    assert_eq!(
        report.files[0].status,
        FileStatus::Skipped(SkipReason::TooLarge)
    );
    assert!(report.files[0].hashes.is_none());
    assert_eq!(
        scanner
            .scan_bytes("not-an-existing-file", b"abc")
            .unwrap()
            .summary
            .scanned,
        1
    );
    scanner.cancellation_token().cancel();
    let report = scanner.scan_bytes("anything", b"abc").unwrap();
    assert!(report.cancelled);
    assert_eq!(
        report.files[0].status,
        FileStatus::Skipped(SkipReason::Cancelled)
    );
    assert!(report.files[0].hashes.is_none());
}

#[test]
fn benign_ioc_candidates_and_static_decoding_alone_never_add_threat_scores() {
    let dashboard = Dashboard::new(Scanner::new(ScanConfig::default()).unwrap());
    for bytes in [
        b"Documentation: https://example.invalid/help 192.0.2.1".as_slice(),
        b"aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvcGF0aA==",
        b"Wallet sample 0x0123456789abcdef0123456789abcdef01234567",
    ] {
        let report = dashboard.analyze("notes.txt", bytes).unwrap();
        assert_eq!(report.files[0].score, 0);
        assert!(report.files[0].findings.is_empty());
        assert!(!report.files[0].intelligence.iocs.indicators.is_empty());
    }
}
