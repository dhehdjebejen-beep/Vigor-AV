//! Synthetic throughput/regression corpus. No scanned content is ever executed.
#[path = "../src/parsers/test_support.rs"]
mod fixtures;
#[path = "support/pe.rs"]
#[allow(dead_code)]
mod pe;
mod support;

use std::time::Instant;
use vigor_scanner::{
    ScanConfig, Scanner,
    report::{render_html, render_json},
};

fn corpus() -> Vec<(&'static str, Vec<u8>)> {
    let pdf = fixtures::deep::pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>",
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 10, 59, 40, 63,
            52, 46, 122, 107, 122, 106, 122, 8, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41,
            96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 55, 59,
            52, 47, 59, 54, 115, 122, 100, 100
        ]),
    ]);
    let class = fixtures::deep::java(&[], &["Synthetic manual"]);
    let dex = fixtures::deep::dex(&[], &["Synthetic manual"]);
    let mut macho = fixtures::macho(true, false);
    // Add one inert symbol so the benign corpus excludes the informational
    // stripped-binary finding, while retaining a real executable code region.
    fixtures::put32(&mut macho, 16, 3, false);
    fixtures::put32(&mut macho, 20, 200, false);
    for (offset, value) in [
        (208, 2),
        (212, 24),
        (216, 0x500),
        (220, 1),
        (224, 0x510),
        (228, 1),
    ] {
        fixtures::put32(&mut macho, offset, value, false);
    }
    let archive = fixtures::zip(&[
        fixtures::ZipEntry::deflated("notes.txt", &vec![b'x'; 128 * 1024]),
        fixtures::ZipEntry::stored(
            "nested.zip",
            &fixtures::zip(&[fixtures::ZipEntry::deflated(
                "manual.txt",
                b"ordinary synthetic manual",
            )]),
        ),
    ]);
    vec![
        ("pe32.exe", pe::minimal(false)),
        ("pe64.exe", pe::minimal(true)),
        ("elf.bin", fixtures::elf_with_symbols()),
        ("macho.bin", macho),
        ("manual.pdf", pdf),
        ("manual.class", class.clone()),
        ("manual.jar", fixtures::zip(&[fixtures::ZipEntry::deflated("Manual.class", &class)])),
        ("manual.dex", dex.clone()),
        ("manual.apk", fixtures::zip(&[fixtures::ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"), fixtures::ZipEntry::deflated("classes.dex", &dex)])),
        ("manual.docx", fixtures::zip(&[fixtures::ZipEntry::deflated("word/document.xml", b"<document><p>Ordinary manual</p></document>")])),
        ("manual.eml", b"From: help@example.invalid\r\nSubject: Manual\r\n\r\n<a href=\"https://example.invalid/help\">Help</a>".to_vec()),
        ("manual.py", b"print('ordinary synthetic manual')\n".to_vec()),
        ("nested.zip", archive),
    ]
}

#[test]
fn mixed_format_directory_preserves_hashes_findings_and_intelligence_across_workers() {
    let dir = support::TestDir::new("iteration10-mixed");
    let cases = corpus();
    for branch in 0..16 {
        for (name, bytes) in &cases {
            dir.write(format!("branch-{branch:02}/{name}"), bytes);
        }
    }
    let mut previous = None;
    for (threads, buffer_size) in [(1, 64 * 1024), (2, 256 * 1024)] {
        let scanner = Scanner::new(ScanConfig {
            threads,
            read_buffer_size: buffer_size,
            ..Default::default()
        })
        .unwrap();
        let start = Instant::now();
        let report = scanner.scan(dir.path()).unwrap();
        let seconds = start.elapsed().as_secs_f64();
        assert_eq!(report.summary.scanned, 16 * cases.len());
        assert_eq!(report.summary.errors, 0);
        assert_eq!(report.summary.skipped, 0);
        assert!(!report.cancelled);
        println!(
            "mixed directory ({threads} workers): {:.2} MiB/s, {:.0} files/s",
            report.summary.bytes_scanned as f64 / (1024.0 * 1024.0) / seconds,
            report.summary.scanned as f64 / seconds
        );
        for file in &report.files {
            assert_eq!(
                file.score,
                0,
                "{}: {:?}",
                file.path.display(),
                file.findings
            );
            assert!(
                file.findings.is_empty(),
                "{}: {:?}",
                file.path.display(),
                file.findings
            );
            let name = file.path.file_name().unwrap().to_str().unwrap();
            let bytes = &cases.iter().find(|(n, _)| *n == name).unwrap().1;
            let memory = scanner.scan_bytes(name, bytes).unwrap();
            assert_eq!(file.hashes, memory.files[0].hashes, "{name}");
            assert_eq!(file.findings, memory.files[0].findings, "{name}");
            let mut memory_intelligence = memory.files[0].intelligence.clone();
            // Uploads additionally extract generic/decoded IOC candidates from
            // the complete byte slice. Disk scans intentionally stay streaming.
            memory_intelligence.iocs = file.intelligence.iocs.clone();
            assert_eq!(file.intelligence, memory_intelligence, "{name}");
            assert_eq!(std::fs::read(&file.path).unwrap(), *bytes);
        }
        if let Some(previous) = previous {
            let previous: vigor_scanner::ScanReport = previous;
            assert_eq!(report.summary, previous.summary);
            for (a, b) in report.files.iter().zip(&previous.files) {
                assert_eq!(a.path, b.path);
                assert_eq!(a.hashes, b.hashes);
                assert_eq!(a.intelligence, b.intelligence);
            }
        }
        previous = Some(report);
    }
}

#[test]
fn per_format_profile_covers_full_scanner_and_document_code_views() {
    let dir = support::TestDir::new("iteration10-profile");
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    for (name, bytes) in corpus() {
        let path = dir.write(name, &bytes);
        let started = Instant::now();
        for _ in 0..8 {
            let report = scanner.scan(&path).unwrap();
            assert_eq!(report.summary.scanned, 1);
            assert_eq!(
                report.files[0].score, 0,
                "{name}: {:?}",
                report.files[0].findings
            );
        }
        let seconds = started.elapsed().as_secs_f64();
        let rate = bytes.len() as f64 * 8.0 / (1024.0 * 1024.0) / seconds;
        assert!(rate.is_finite() && rate > 0.0);
        println!(
            "format {name}: {rate:.2} MiB/s, {:.0} files/s",
            8.0 / seconds
        );
    }
    let report = scanner.scan(dir.path()).unwrap();
    let json = render_json(&report);
    let html = render_html(&report);
    assert!(html.contains("id=\"format-profile\""));
    for format in [
        "PE",
        "ELF",
        "Mach-O",
        "PDF",
        "Java class",
        "DEX",
        "APK",
        "OOXML",
        "EML",
        "Python",
        "ZIP",
    ] {
        assert!(
            html.contains(&format!("<td>{format}</td>")),
            "missing per-format performance profile for {format}"
        );
    }
    for format in ["PE", "ELF", "Mach-O", "PDF", "EML"] {
        assert!(
            json.contains(&format!("\"format\": \"{format}\"")),
            "{format}"
        );
        assert!(
            html.contains(&format!("data-format=\"{format}\"")),
            "{format}"
        );
    }
    assert!(html.contains("Entry-point instructions"));
    assert!(html.contains("id=\"code-format\""));
    assert!(html.contains("id=\"ioc-format\""));
    assert!(!html.contains("href=\"https://"));
}
