//! Inert adversarial inputs: resource failures must not become threat evidence.
use super::{
    AnalysisErrorKind,
    archive::{ArchiveInspector, ArchiveLimits},
    office::OfficeAnalyzer,
    pdf::PdfAnalyzer,
    script::{IocKind, ScriptAnalyzer, ScriptLanguage},
    test_support::{self as fixtures, ZipEntry, deep, zip},
};
use std::io::Cursor;

#[test]
fn iteration56_ooxml_nesting_guard_applies_to_correlated_parts() {
    let document =
        "<w:document><o:OLEObject Type='Link' UpdateMode='Always' r:id='r1'/></w:document>";
    let relationships = crate::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59, 46, 51,
        53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 40, 107, 125, 122, 14, 35, 42, 63, 103, 125,
        47, 40, 52, 96, 46, 63, 41, 46, 117, 53, 54, 63, 21, 56, 48, 63, 57, 46, 125, 122, 14, 59,
        40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59,
        40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 60, 51, 54, 63, 41, 116, 51,
        52, 44, 59, 54, 51, 62, 117, 51, 46, 63, 55, 125, 117, 100, 102, 117, 8, 63, 54, 59, 46,
        51, 53, 52, 41, 50, 51, 42, 41, 100
    ]);
    let analyze = |document: &str, relationships: &str| {
        OfficeAnalyzer::analyze(&zip(&[
            ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
            ZipEntry::stored("word/document.xml", document.as_bytes()),
            ZipEntry::deflated("word/_rels/document.xml.rels", relationships.as_bytes()),
        ]))
        .unwrap()
    };
    assert!(
        analyze(document, relationships)
            .findings
            .iter()
            .any(|finding| { finding.rule_id == "office.automatic_ole_link" })
    );
    for deep_document in [false, true] {
        let nested = format!("{}{}", "<n>".repeat(65), "</n>".repeat(65));
        let document = format!("{document}{}", if deep_document { &nested } else { "" });
        let relationships = format!(
            "{relationships}{}",
            if deep_document { "" } else { &nested }
        );
        let result = analyze(&document, &relationships);
        assert!(!result.complete);
        assert!(
            result
                .findings
                .iter()
                .any(|finding| { finding.rule_id == "office.xml_nesting_limit" })
        );
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| { finding.rule_id == "office.automatic_ole_link" }),
            "{result:?}"
        );
    }
}

#[test]
fn iteration56_failed_pdf_filters_do_not_supply_xfa_or_url_evidence() {
    let xml = crate::masked!([
        102, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 60, 51, 63, 54, 62, 100, 102, 42, 59, 41,
        41, 45, 53, 40, 62, 31, 62, 51, 46, 117, 100, 102, 117, 60, 51, 63, 54, 62, 100, 102, 41,
        47, 56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117,
        117, 60, 53, 40, 55, 41, 116, 51, 52, 44, 59, 54, 51, 62, 117, 42, 53, 41, 46, 125, 117,
        100, 102, 117, 46, 63, 55, 42, 54, 59, 46, 63, 100
    ]);
    let valid = PdfAnalyzer::analyze(&deep::xfa_pdf(xml)).unwrap();
    assert!(
        valid
            .findings
            .iter()
            .any(|finding| { finding.rule_id == "pdf.xfa_credential_submission" })
    );
    for filter in ["ASCIIHexDecode", "FlateDecode", "UnknownFilter"] {
        let stream = format!(
            "<< /Filter /{filter} /Length {} >>\nstream\n{xml}\nendstream",
            xml.len()
        );
        let bytes = deep::pdf(&[
            b"<< /Type /Catalog /AcroForm << /XFA 2 0 R >> >>",
            stream.as_bytes(),
        ]);
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(!result.complete);
        assert!(!result.objects[1].decoded_stream);
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| { finding.rule_id == "pdf.xfa_credential_submission" }),
            "{filter}: {result:?}"
        );
        assert!(result.urls.is_empty(), "{filter}: {:?}", result.urls);
    }
}

#[test]
fn iteration56_pdf_xfa_nesting_is_bounded_before_scoring() {
    let xml = format!(
        "{0}{3}{1}{4}{2}",
        crate::masked!([102, 46, 63, 55, 42, 54, 59, 46, 63, 100]),
        crate::masked!([
            102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62, 51, 46, 117, 100, 102, 41, 47, 56, 55, 51,
            46, 122, 46, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 60, 53,
            40, 55, 41, 116, 51, 52, 44, 59, 54, 51, 62, 117, 42, 53, 41, 46, 125, 117, 100
        ]),
        crate::masked!([102, 117, 46, 63, 55, 42, 54, 59, 46, 63, 100]),
        "<n>".repeat(64),
        "</n>".repeat(64)
    );
    let result = PdfAnalyzer::analyze(&deep::xfa_pdf(&xml)).unwrap();
    assert!(!result.complete);
    assert!(result.issues.iter().any(|issue| {
        issue.kind == AnalysisErrorKind::LimitExceeded && issue.message.contains("nesting")
    }));
    assert!(
        !result
            .findings
            .iter()
            .any(|finding| { finding.rule_id == "pdf.xfa_credential_submission" })
    );
}

#[test]
fn iteration56_invalid_url_authorities_do_not_fabricate_network_iocs() {
    for invalid in [
        "https:///guide",
        "https://?query",
        "https://#fragment",
        "https://@/guide",
        "https://host.invalid:65536/guide",
        "https://host.invalid:port/guide",
        "https://[not-an-ip]/guide",
        "https://[2001:db8::1/guide",
        "https://host..invalid/guide",
        "https://-host.invalid/guide",
        "https://user@other@host.invalid/guide",
        "https://host.invalid\\other.invalid/guide",
    ] {
        let source = format!("文 '{invalid}' https://good.invalid/guide");
        let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
        assert!(result.complete, "{invalid}");
        assert_eq!(result.score, 0);
        assert_eq!(result.urls, ["https://good.invalid/guide"], "{invalid}");
        assert!(
            result.iocs.iter().all(|ioc| {
                ioc.kind != IocKind::Email
                    && (ioc.kind != IocKind::Domain || ioc.value == "good.invalid")
            }),
            "{invalid}: {:?}",
            result.iocs
        );
    }
}

#[test]
fn iteration56_valid_url_spellings_preserve_unicode_offsets_without_threat_scores() {
    let source = "文 HXXPS[://]User:Password@почта[.]invalid[:]443/a[.]b?q={.} https://intranet/guide ssh://[2001:db8::8]:22/ https://host.invalid./guide";
    let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    assert!(result.complete);
    assert_eq!(result.score, 0);
    for (value, spelling) in [
        (
            "https://User:Password@почта.invalid:443/a[.]b?q={.}",
            "HXXPS",
        ),
        ("https://intranet/guide", "https://intranet"),
        ("ssh://[2001:db8::8]:22/", "ssh://"),
        ("https://host.invalid./guide", "https://host"),
    ] {
        let ioc = result.iocs.iter().find(|ioc| ioc.value == value).unwrap();
        assert_eq!(ioc.offset, Some(source.find(spelling).unwrap() as u64));
    }
    assert!(result.iocs.iter().all(|ioc| ioc.kind != IocKind::Email));
}

#[test]
fn iteration56_malformed_xfa_cannot_join_unbalanced_scopes() {
    for xml in [
        crate::masked!([
            102, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62,
            51, 46, 117, 100, 102, 41, 47, 56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103, 125,
            50, 46, 46, 42, 41, 96, 117, 117, 60, 53, 40, 55, 41, 116, 51, 52, 44, 59, 54, 51, 62,
            117, 42, 53, 41, 46, 125, 117, 100, 102, 117, 45, 40, 53, 52, 61, 100
        ]),
        crate::masked!([
            102, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62,
            51, 46, 117, 100, 102, 41, 47, 56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103, 125,
            50, 46, 46, 42, 41, 96, 117, 117, 60, 53, 40, 55, 41, 116, 51, 52, 44, 59, 54, 51, 62,
            117, 42, 53, 41, 46, 125, 117, 100, 102, 117, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102,
            47, 52, 57, 54, 53, 41, 63, 62, 100
        ]),
        crate::masked!([
            102, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62,
            51, 46, 117, 100, 102, 117, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 46, 63, 55, 42,
            54, 59, 46, 63, 100, 102, 41, 47, 56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103,
            125, 50, 46, 46, 42, 41, 96, 117, 117, 60, 53, 40, 55, 41, 116, 51, 52, 44, 59, 54, 51,
            62, 117, 42, 53, 41, 46, 125, 117, 100, 102, 117, 46, 63, 55, 42, 54, 59, 46, 63, 100
        ]),
    ] {
        let result = PdfAnalyzer::analyze(&deep::xfa_pdf(xml)).unwrap();
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| { finding.rule_id == "pdf.xfa_credential_submission" }),
            "{xml}"
        );
    }
}

#[test]
fn iteration56_pdf_active_destinations_require_valid_authorities() {
    let invalid = [
        "https:///guide",
        "https://@/guide",
        "https://host.invalid:65536/guide",
        "https://host.invalid:port/guide",
        "https://[not-an-ip]/guide",
        "https://[2001:db8::1/guide",
        "https://host..invalid/guide",
        "https://-host.invalid/guide",
        "https://user name@host.invalid/guide",
        "https://host.invalid\\other.invalid/guide",
    ];
    let valid = [
        "https://forms.invalid/post",
        "HTTPS://forms.invalid:443/post",
        "https://[2001:db8::8]:443/post",
        "http://intranet/post",
    ];
    for (targets, expected) in [(invalid.as_slice(), false), (valid.as_slice(), true)] {
        for target in targets {
            let xml = format!("<template><passwordEdit/><submit target='{target}'/></template>");
            let xfa = PdfAnalyzer::analyze(&deep::xfa_pdf(&xml)).unwrap();
            assert!(xfa.complete, "{target}: {:?}", xfa.issues);
            assert_eq!(
                xfa.findings
                    .iter()
                    .any(|finding| { finding.rule_id == "pdf.xfa_credential_submission" }),
                expected,
                "{target}: {:?}",
                xfa.findings
            );

            for indirect in [false, true] {
                let destination = format!("({})", target.replace('\\', "\\\\"));
                let file = format!("<< /F {destination} >>");
                let destination = if indirect { "4 0 R" } else { &destination };
                let action = format!("<< /S /SubmitForm /F {destination} /Flags 256 >>");
                let bytes = deep::pdf(&[
                    crate::masked_bytes!([
                        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61,
                        122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 105, 122, 106, 122,
                        8, 122, 100, 100
                    ]),
                    crate::masked_bytes!([
                        102, 102, 122, 117, 28, 14, 122, 117, 14, 34, 122, 117, 28, 60, 122, 98,
                        107, 99, 104, 122, 117, 27, 27, 122, 102, 102, 122, 117, 17, 122, 105, 122,
                        106, 122, 8, 122, 100, 100, 122, 100, 100
                    ]),
                    action.as_bytes(),
                    file.as_bytes(),
                ]);
                let result = PdfAnalyzer::analyze(&bytes).unwrap();
                assert!(result.complete, "{target}: {:?}", result.issues);
                for id in [
                    "pdf.credential_submission",
                    "pdf.automatic_document_submission",
                ] {
                    assert_eq!(
                        result.findings.iter().any(|finding| finding.rule_id == id),
                        expected,
                        "{target}, indirect {indirect}, {id}: {:?}",
                        result.findings
                    );
                }
                if !expected {
                    assert_eq!(result.score, 0, "{target}: {:?}", result.findings);
                    assert!(result.urls.is_empty(), "{target}: {:?}", result.urls);
                    assert_eq!(xfa.score, 0, "{target}: {:?}", xfa.findings);
                }
            }
            if !expected {
                for display in ["", "/Contents (https://docs.invalid/guide)"] {
                    let object = format!(
                        "<< /Type /Catalog /URI ({}) {display} >>",
                        target.replace('\\', "\\\\")
                    );
                    let result = PdfAnalyzer::analyze(&deep::pdf(&[object.as_bytes()])).unwrap();
                    assert_eq!(result.score, 0, "{target}: {:?}", result.findings);
                    assert!(
                        result
                            .urls
                            .iter()
                            .all(|url| { url.value == "https://docs.invalid/guide" }),
                        "{target}: {:?}",
                        result.urls
                    );
                }
            }
        }
    }
}

/// A fixed-Huffman stream with one literal and distance-one repeats. It expands
/// to harmless ASCII in memory, with a genuine ratio above the default ceiling.
fn repeated_member(name: &str, repeats: usize) -> ZipEntry {
    let mut compressed = Vec::<u8>::new();
    let mut bit = 0usize;
    let mut write = |value: u16, width: usize, huffman: bool| {
        for index in 0..width {
            if bit.is_multiple_of(8) {
                compressed.push(0);
            }
            let shift = if huffman { width - 1 - index } else { index };
            let byte = compressed.last_mut().unwrap();
            *byte |= (((value >> shift) & 1) as u8) << (bit % 8);
            bit += 1;
        }
    };
    write(3, 3, false); // final block, fixed Huffman codes
    write(0x30 + u16::from(b'A'), 8, true);
    for _ in 0..repeats {
        write(0xc5, 8, true); // symbol 285: length 258
        write(0, 5, true); // distance one
    }
    write(0, 7, true); // end of block
    ZipEntry {
        compressed,
        method: 8,
        ..ZipEntry::stored(name, &vec![b'A'; 1 + repeats * 258])
    }
}

fn inspect_archive(bytes: &[u8], limits: &ArchiveLimits) -> super::archive::ArchiveAnalysis {
    let before = bytes.to_vec();
    let result = ArchiveInspector::analyze_with_limits(bytes, limits).unwrap();
    assert_eq!(
        result,
        ArchiveInspector::analyze_reader_with_limits(
            &mut Cursor::new(bytes),
            bytes.len() as u64,
            limits
        )
        .unwrap()
    );
    assert_eq!(bytes, before);
    assert!(result.expanded_bytes <= limits.max_total_size);
    result
}

#[test]
fn iteration56_real_deflate_bombs_obey_ratio_and_aggregate_limits() {
    let member = repeated_member("word/document.xml", 512);
    let expanded = member.data.len();
    assert_eq!(
        super::deflate::inflate(&member.compressed, expanded, &|| false).unwrap(),
        member.data
    );
    assert!(member.data.len() > member.compressed.len() * 100);
    let bytes = zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        member,
        ZipEntry::stored("safe.txt", b"ordinary note"),
    ]);
    let result = inspect_archive(&bytes, &ArchiveLimits::default());
    assert!(!result.complete);
    assert!(!result.entries[1].inspected);
    assert!(result.entries[2].inspected);
    assert_eq!(result.score, 0);
    assert!(
        result
            .issues
            .iter()
            .all(|issue| issue.error.kind == AnalysisErrorKind::LimitExceeded)
    );
    assert_eq!(
        OfficeAnalyzer::analyze(&bytes).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );

    let total = (expanded + b"<Types/>".len() + b"ordinary note".len()) as u64;
    let limits = ArchiveLimits {
        max_compression_ratio: 200,
        max_total_size: total,
        ..Default::default()
    };
    let result = inspect_archive(&bytes, &limits);
    assert!(result.complete, "{:?}", result.issues);
    assert!(result.entries.iter().all(|entry| entry.inspected));
    assert_eq!(result.expanded_bytes, total);
    assert_eq!(result.score, 0);
    let result = inspect_archive(
        &bytes,
        &ArchiveLimits {
            max_total_size: total - 1,
            ..limits
        },
    );
    assert!(!result.complete);
    assert_eq!(result.score, 0);
}

#[test]
fn iteration56_nested_ooxml_archives_stop_at_each_configured_depth() {
    let leaf = zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::deflated(
            "word/document.xml",
            b"<document><text>ordinary note</text></document>",
        ),
    ]);
    let mut bytes = leaf;
    for depth in 0..=8 {
        let limits = ArchiveLimits {
            max_depth: depth,
            ..Default::default()
        };
        let result = inspect_archive(&bytes, &limits);
        assert!(result.complete, "depth {depth}: {:?}", result.issues);
        assert_eq!(result.score, 0);
        if depth > 0 {
            let result = inspect_archive(
                &bytes,
                &ArchiveLimits {
                    max_depth: depth - 1,
                    ..limits
                },
            );
            assert!(!result.complete);
            assert_eq!(result.score, 0);
            assert!(
                result
                    .issues
                    .iter()
                    .all(|issue| issue.error.kind == AnalysisErrorKind::LimitExceeded)
            );
            assert!(
                result
                    .entries
                    .iter()
                    .any(|entry| entry.path == "safe.txt" && entry.inspected)
            );
        }
        bytes = zip(&[
            ZipEntry::deflated("nested.docx", &bytes),
            ZipEntry::stored("safe.txt", b"ordinary note"),
        ]);
    }
}

#[test]
fn iteration56_oversized_header_offsets_and_counts_fail_closed() {
    use super::{dex::DexAnalyzer, elf::ElfAnalyzer, macho::MachOAnalyzer, pe::PeAnalyzer};
    let mut pe = fixtures::pe_minimal();
    fixtures::put32(&mut pe, 60, u32::MAX, false);
    assert!(PeAnalyzer::analyze(&pe).is_err());
    for big in [false, true] {
        for wide in [false, true] {
            let mut elf = fixtures::elf(wide, big);
            if wide {
                fixtures::put64(&mut elf, 32, u64::MAX - 7, big);
            } else {
                fixtures::put32(&mut elf, 28, u32::MAX, big);
            }
            assert!(ElfAnalyzer::analyze(&elf).is_err());
            let mut macho = fixtures::macho(wide, big);
            fixtures::put32(&mut macho, 16, u32::MAX, big);
            assert_eq!(
                MachOAnalyzer::analyze(&macho).unwrap_err().kind,
                AnalysisErrorKind::LimitExceeded
            );
        }
    }
    for offset in [56, 60, 64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108] {
        let mut dex = deep::dex(&[("Lfixture/Note;", "read")], &[]);
        fixtures::put32(&mut dex, offset, u32::MAX, false);
        match DexAnalyzer::analyze(&dex) {
            Ok(result) => assert!(!result.complete, "DEX header offset {offset}"),
            Err(error) => assert!(matches!(
                error.kind,
                AnalysisErrorKind::Malformed | AnalysisErrorKind::LimitExceeded
            )),
        }
    }
}

#[test]
fn iteration56_parser_prefixes_and_deterministic_mutations_keep_reader_parity() {
    use super::{
        dex::DexAnalyzer, elf::ElfAnalyzer, java::JavaAnalyzer, macho::MachOAnalyzer,
        pe::PeAnalyzer,
    };
    let archive = zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::deflated("word/document.xml", b"<document>ordinary note</document>"),
    ]);
    let cases = [
        (0, fixtures::pe_minimal()),
        (1, fixtures::elf(true, false)),
        (1, fixtures::elf(false, true)),
        (2, fixtures::macho(true, true)),
        (2, fixtures::macho(false, false)),
        (
            3,
            deep::java(&[("fixture/Note", "read")], &["ordinary note"]),
        ),
        (
            4,
            deep::dex(&[("Lfixture/Note;", "read")], &["ordinary note"]),
        ),
        (
            5,
            deep::pdf(&[
                b"<< /Type /Catalog >>",
                crate::masked_bytes!([
                    102, 102, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 62,
                    53, 57, 41, 116, 51, 52, 44, 59, 54, 51, 62, 117, 61, 47, 51, 62, 63, 115, 122,
                    100, 100
                ]),
            ]),
        ),
        (6, archive.clone()),
        (7, archive),
    ];
    for (kind, original) in cases {
        for step in 0..=original.len() + 128 {
            let mut bytes = original.clone();
            if step <= original.len() {
                bytes.truncate(step);
            } else {
                let seed = (step as u64)
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1);
                let at = (seed >> 32) as usize % bytes.len();
                bytes[at] ^= ((seed >> 8) as u8) | 1;
            }
            let before = bytes.clone();
            let length = bytes.len() as u64;
            let mut reader = Cursor::new(bytes.as_slice());
            macro_rules! parity {
                ($memory:expr, $reader:expr) => {
                    assert_eq!(
                        format!("{:?}", $memory),
                        format!("{:?}", $reader),
                        "kind {kind}, step {step}"
                    )
                };
            }
            match kind {
                0 => parity!(
                    PeAnalyzer::analyze_at(&bytes, 1_700_000_000),
                    PeAnalyzer::analyze_reader_with(&mut reader, length, 1_700_000_000, &|| false)
                ),
                1 => parity!(
                    ElfAnalyzer::analyze(&bytes),
                    ElfAnalyzer::analyze_reader(&mut reader, length)
                ),
                2 => parity!(
                    MachOAnalyzer::analyze(&bytes),
                    MachOAnalyzer::analyze_reader(&mut reader, length)
                ),
                3 => parity!(
                    JavaAnalyzer::analyze(&bytes),
                    JavaAnalyzer::analyze_reader(&mut reader, length)
                ),
                4 => parity!(
                    DexAnalyzer::analyze(&bytes),
                    DexAnalyzer::analyze_reader(&mut reader, length)
                ),
                5 => parity!(
                    PdfAnalyzer::analyze(&bytes),
                    PdfAnalyzer::analyze_reader(&mut reader, length)
                ),
                6 => parity!(
                    OfficeAnalyzer::analyze(&bytes),
                    OfficeAnalyzer::analyze_reader(&mut reader, length)
                ),
                _ => parity!(
                    ArchiveInspector::analyze(&bytes),
                    ArchiveInspector::analyze_reader(&mut reader, length)
                ),
            }
            assert_eq!(bytes, before);
        }
    }
}
