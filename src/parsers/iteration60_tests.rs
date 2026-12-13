//! Safe malformed containers and decoy indicators share the production limits.
use super::{
    AnalysisErrorKind,
    archive::{ArchiveInspector, ArchiveLimits},
    network,
    office::OfficeAnalyzer,
    pdf::PdfAnalyzer,
    script::{ScriptAnalyzer, ScriptLanguage},
    test_support::{self as fixtures, ZipEntry, deep, zip},
};
use std::io::Cursor;

fn package(xml: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::deflated("word/_rels/document.xml.rels", xml.as_bytes()),
    ])
}

#[test]
fn iteration60_dtd_and_instruction_examples_cannot_supply_office_relationships() {
    let relationship = crate::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 120, 47, 40,
        52, 96, 60, 51, 34, 46, 47, 40, 63, 117, 51, 55, 59, 61, 63, 120, 122, 14, 59, 40, 61, 63,
        46, 23, 53, 62, 63, 103, 120, 31, 34, 46, 63, 40, 52, 59, 54, 120, 122, 14, 59, 40, 61, 63,
        46, 103, 120, 60, 51, 54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 51, 52, 44, 59, 54,
        51, 62, 117, 41, 50, 59, 40, 63, 117, 42, 51, 57, 46, 47, 40, 63, 116, 42, 52, 61, 120,
        117, 100
    ]);
    let declarations = [
        format!("<!DOCTYPE Relationships [<!-- ]> {relationship} -->] >"),
        format!("<?example <note/> {relationship} ?>"),
        format!(
            "<!DOCTYPE Relationships [<!ELEMENT Relationships ANY><!ENTITY sample '{relationship}'>]>"
        ),
    ];
    for declaration in declarations {
        let bytes = package(&format!("{declaration}<Relationships/>"));
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 0, "{:?}", result.findings);
        assert!(result.findings.is_empty());
        assert!(result.urls.is_empty(), "{:?}", result.urls);
        assert_eq!(
            result,
            OfficeAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap()
        );
    }
}

#[test]
fn iteration60_deep_ooxml_parts_stop_without_scoring_or_retaining_hidden_evidence() {
    let relationship = crate::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40,
        52, 96, 60, 51, 34, 46, 47, 40, 63, 117, 51, 55, 59, 61, 63, 125, 122, 14, 59, 40, 61, 63,
        46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63,
        46, 103, 125, 60, 51, 54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 51, 52, 44, 59, 54,
        51, 62, 117, 41, 50, 59, 40, 63, 117, 42, 51, 57, 46, 47, 40, 63, 116, 42, 52, 61, 125,
        117, 100
    ]);
    for depth in [63, 64, 65, 256, 4096] {
        let xml = format!(
            "{}{}{}",
            "<n>".repeat(depth),
            if depth > 64 { relationship } else { "note" },
            "</n>".repeat(depth)
        );
        let bytes = package(&xml);
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.complete, depth <= 64);
        assert_eq!(result.score, 0);
        assert!(result.urls.is_empty());
        assert_eq!(result.findings.len(), usize::from(depth > 64));
        for finding in &result.findings {
            assert_eq!(finding.rule_id, "office.xml_nesting_limit");
        }
        assert_eq!(
            result,
            OfficeAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap()
        );
    }
}

#[test]
fn iteration60_entity_declarations_require_their_own_unquoted_keyword() {
    let external = crate::masked!([
        102, 123, 31, 20, 14, 19, 14, 3, 122, 52, 53, 46, 63, 122, 9, 3, 9, 14, 31, 23, 122, 125,
        60, 51, 54, 63, 96, 117, 117, 117, 41, 35, 52, 46, 50, 63, 46, 51, 57, 119, 52, 53, 46, 63,
        125, 100
    ]);
    for inert in [
        format!("<!ATTLIST Relationships note CDATA \"{external}\">"),
        format!("<?example {external} ?>"),
        "<!ENTITYnote SYSTEM 'ordinary'>".to_owned(),
    ] {
        let bytes = package(&format!(
            "<!DOCTYPE Relationships [{inert}]><Relationships/>"
        ));
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 0, "{inert}: {:?}", result.findings);
        assert!(result.findings.is_empty());
        assert!(result.urls.is_empty());
    }
    for prefix in ["", "<!-- ]> -->", "<?example ]> ?>", "<!-- [ -->"] {
        let bytes = package(&format!(
            "<!DOCTYPE Relationships [{prefix}{external}]><Relationships/>"
        ));
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 30, "{prefix}: {:?}", result.findings);
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].rule_id, "office.xml_external_entity");
        assert!(result.urls.is_empty());
    }
}

#[test]
fn iteration60_external_dtd_subsets_require_a_root_name_and_ignore_instruction_examples() {
    for declaration in [
        crate::masked!([
            102, 123, 30, 21, 25, 14, 3, 10, 31, 122, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51,
            42, 41, 122, 9, 3, 9, 14, 31, 23, 122, 125, 60, 51, 54, 63, 96, 117, 117, 117, 41, 35,
            52, 46, 50, 63, 46, 51, 57, 119, 52, 53, 46, 63, 125, 100
        ]),
        crate::masked!([
            102, 123, 30, 21, 25, 14, 3, 10, 31, 122, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51,
            42, 41, 122, 10, 15, 24, 22, 19, 25, 122, 125, 60, 51, 34, 46, 47, 40, 63, 125, 122,
            125, 50, 46, 46, 42, 41, 96, 117, 117, 62, 53, 57, 41, 116, 51, 52, 44, 59, 54, 51, 62,
            117, 60, 51, 34, 46, 47, 40, 63, 116, 62, 46, 62, 125, 100
        ]),
    ] {
        let result =
            OfficeAnalyzer::analyze(&package(&format!("{declaration}<Relationships/>"))).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 30, "{declaration}");
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].rule_id, "office.xml_external_entity");
    }
    for declaration in [
        "<!DOCTYPE SYSTEM [<!ELEMENT SYSTEM EMPTY>]>",
        "<!DOCTYPE PUBLIC [<!ELEMENT PUBLIC EMPTY>]>",
        crate::masked!([
            102, 101, 63, 34, 59, 55, 42, 54, 63, 122, 102, 123, 30, 21, 25, 14, 3, 10, 31, 122, 8,
            63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 122, 1, 102, 123, 31, 20, 14, 19, 14,
            3, 122, 52, 53, 46, 63, 122, 9, 3, 9, 14, 31, 23, 122, 125, 60, 51, 54, 63, 96, 117,
            117, 117, 41, 35, 52, 46, 50, 63, 46, 51, 57, 119, 52, 53, 46, 63, 125, 100, 7, 100,
            122, 101, 100
        ]),
    ] {
        let result =
            OfficeAnalyzer::analyze(&package(&format!("{declaration}<Relationships/>"))).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 0, "{declaration}: {:?}", result.findings);
        assert!(result.findings.is_empty());
    }
}

#[test]
fn iteration60_invalid_network_file_authorities_do_not_create_document_evidence() {
    for value in [
        "file://bad host/share/note",
        "file://[]/share/note",
        "file://-host/share/note",
        "file://host..invalid/share/note",
        "file://host.invalid/",
        "file://host.invalid///",
        "file://host.invalid/?guide",
        "file://host.invalid/#guide",
        "file://host.invalid/./note",
        "file://host.invalid/../note",
        "file://host.invalid/share:invalid/note",
        "file://host.invalid/share*/note",
        "file://user@host.invalid/share/note",
        "\\\\bad host\\share\\note",
        "\\\\[]\\share\\note",
        "\\\\host..invalid\\share\\note",
        "\\\\user@host.invalid\\share\\note",
        "\\\\host.invalid\\?guide\\note",
        "\\\\host.invalid\\..\\note",
        "\\\\host.invalid\\share\u{7f}\\note",
    ] {
        assert!(!network::is_network_path(value), "{value}");
        assert!(network::extract_urls(value, 8).is_empty(), "{value}");
        let xml = format!(
            "{0}{value}{1}",
            crate::masked!([
                102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59,
                46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 60,
                51, 34, 46, 47, 40, 63, 117, 51, 55, 59, 61, 63, 125, 122, 14, 59, 40, 61, 63, 46,
                23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61,
                63, 46, 103, 125
            ]),
            crate::masked!([
                125, 117, 100, 102, 117, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
            ])
        );
        let result = OfficeAnalyzer::analyze(&package(&xml)).unwrap();
        assert_eq!(result.score, 0, "{value}: {:?}", result.findings);
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| finding.rule_id == "office.network_image")
        );
    }
    for value in [
        "file://files.invalid/share/note",
        "FILE://192.0.2.7/share/note",
        "\\\\files.invalid\\share\\note",
        "//files.invalid/share/note",
        "\\\\files[.]invalid\\share\\note",
        "\\\\files(.)invalid\\share\\note",
        "\\\\files{.}invalid\\share\\note",
        "file://files.invalid/team%20notes/note?view=1#heading",
        "\\\\files.invalid\\team notes\\note",
        "\\\\files.invalid\\#notes\\note",
    ] {
        assert!(network::is_network_path(value), "{value}");
    }
    for source in ["\\\\[]\\share\\note", "\\\\host..invalid\\share\\note"] {
        let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
        assert_eq!(result.score, 0);
        assert!(result.iocs.is_empty(), "{source}: {:?}", result.iocs);
    }
}

#[test]
fn iteration60_automatic_office_links_require_valid_remote_destinations() {
    let document =
        b"<document><OLEObject Type='Link' UpdateMode='Always' r:id='linked'/></document>";
    for (target, expected) in [
        ("https:///note", false),
        ("https://@/note", false),
        ("https://host..invalid/note", false),
        ("https://[not-an-ip]/note", false),
        ("https://host.invalid:65536/note", false),
        ("https://host.invalid:port/note", false),
        ("https://host.invalid\\other.invalid/note", false),
        ("https://docs.invalid/note", true),
        ("  HTTPS://docs.invalid:443/note  ", true),
        ("https://[2001:db8::8]:443/note", true),
        ("file://files.invalid/share/note", true),
        ("\\\\files[.]invalid\\share\\note", true),
    ] {
        let relationship = format!(
            "{0}{target}{1}",
            crate::masked!([
                102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59,
                46, 51, 53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 54, 51, 52, 49, 63, 62, 125,
                122, 14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 60, 51, 34, 46, 47, 40, 63, 117, 53,
                54, 63, 21, 56, 48, 63, 57, 46, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63,
                103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63, 46, 103,
                125
            ]),
            crate::masked!([
                125, 117, 100, 102, 117, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
            ])
        );
        let bytes = zip(&[
            ZipEntry::stored("word/document.xml", document),
            ZipEntry::deflated("word/_rels/document.xml.rels", relationship.as_bytes()),
        ]);
        let before = bytes.clone();
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete, "{target}: {:?}", result.findings);
        assert_eq!(
            result
                .findings
                .iter()
                .any(|finding| finding.rule_id == "office.automatic_ole_link"),
            expected,
            "{target}: {:?}",
            result.findings
        );
        assert_eq!(
            result,
            OfficeAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap()
        );
        assert_eq!(bytes, before);
    }
}

#[test]
fn iteration60_truncated_office_member_headers_cannot_report_complete_analysis() {
    let name = "[Content_Types].xml";
    let content = b"<Types/>";
    let first = zip(&[ZipEntry::stored(name, content)]);
    let first_end = 30 + name.len() + content.len();
    let next = zip(&[ZipEntry::stored("word/document.xml", b"<document/>")]);
    for end in 1..30 {
        let mut bytes = first[..first_end].to_vec();
        bytes.extend_from_slice(&next[..end]);
        let before = bytes.clone();
        let error = OfficeAnalyzer::analyze(&bytes).unwrap_err();
        assert_eq!(
            error.kind,
            AnalysisErrorKind::Malformed,
            "header bytes: {end}"
        );
        assert_eq!(error.offset, first_end as u64);
        assert_eq!(
            error,
            OfficeAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64)
                .unwrap_err()
        );
        assert_eq!(bytes, before);
    }
}

#[test]
fn iteration60_office_rejects_unsupported_flags_and_classifies_size_limits() {
    let original = zip(&[ZipEntry::deflated("word/document.xml", b"<document/>")]);
    for flags in [1u16, 8, 16, 32, 64, 128, 0x2000, 0x8000] {
        let mut bytes = original.clone();
        fixtures::put16(&mut bytes, 6, flags, false);
        assert_eq!(
            OfficeAnalyzer::analyze(&bytes).unwrap_err().kind,
            AnalysisErrorKind::Unsupported,
            "{flags:x}"
        );
    }
    for offset in [18, 22] {
        for size in [16 * 1024 * 1024 + 1, u32::MAX] {
            let mut bytes = original.clone();
            fixtures::put32(&mut bytes, offset, size, false);
            assert_eq!(
                OfficeAnalyzer::analyze(&bytes).unwrap_err().kind,
                AnalysisErrorKind::LimitExceeded,
                "{offset}: {size}"
            );
        }
    }
}

/// Independent fixed-Huffman encoder: one literal, then distance-one repeats.
fn repeated_member(repeats: usize) -> ZipEntry {
    let mut compressed = Vec::new();
    let mut bits = 0usize;
    let mut write = |value: u16, width: usize, code: bool| {
        for bit in 0..width {
            if bits.is_multiple_of(8) {
                compressed.push(0);
            }
            let shift = if code { width - 1 - bit } else { bit };
            *compressed.last_mut().unwrap() |= (((value >> shift) & 1) as u8) << (bits % 8);
            bits += 1;
        }
    };
    write(3, 3, false);
    write(0x30 + u16::from(b'A'), 8, true);
    for _ in 0..repeats {
        write(0xc5, 8, true);
        write(0, 5, true);
    }
    write(0, 7, true);
    ZipEntry {
        compressed,
        method: 8,
        ..ZipEntry::stored("word/document.xml", &vec![b'A'; 1 + repeats * 258])
    }
}

#[test]
fn iteration60_real_expansion_bombs_stay_bounded_in_nested_office_and_pdf_streams() {
    let member = repeated_member(1024);
    assert!(member.data.len() > member.compressed.len() * 100);
    let mut bytes = zip(&[member]);
    assert_eq!(
        OfficeAnalyzer::analyze(&bytes).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    for depth in 0..=4 {
        let limits = ArchiveLimits {
            max_depth: 4,
            ..Default::default()
        };
        let before = bytes.clone();
        let result = ArchiveInspector::analyze_with_limits(&bytes, &limits).unwrap();
        assert!(!result.complete);
        assert!(result.entries.len() <= limits.max_entries);
        assert!(result.expanded_bytes <= limits.max_total_size);
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.error.kind == AnalysisErrorKind::LimitExceeded)
        );
        assert_eq!(
            result,
            ArchiveInspector::analyze_reader_with_limits(
                &mut Cursor::new(&bytes),
                bytes.len() as u64,
                &limits
            )
            .unwrap()
        );
        assert_eq!(bytes, before);
        assert_eq!(
            result
                .entries
                .iter()
                .filter(|entry| entry.depth == depth)
                .count(),
            1
        );
        bytes = zip(&[ZipEntry::deflated("nested.docx", &bytes)]);
    }

    // A tiny input really expands past the PDF's 8 MiB per-stream ceiling.
    let member = repeated_member(32_514);
    assert!(member.data.len() > 8 * 1024 * 1024);
    let mut zlib = vec![0x78, 0x01];
    zlib.extend_from_slice(&member.compressed);
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in &member.data {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut stream = format!(
        "<< /Filter /FlateDecode /Length {} >>\nstream\n",
        zlib.len()
    )
    .into_bytes();
    stream.extend(zlib);
    stream.extend_from_slice(b"\nendstream");
    let bytes = deep::pdf(&[b"<< /Type /Catalog >>", &stream]);
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(!result.complete);
    assert_eq!(result.score, 0);
    assert!(result.urls.is_empty());
    assert!(!result.objects[1].decoded_stream);
    assert!(
        result
            .issues
            .iter()
            .any(|issue| issue.kind == AnalysisErrorKind::LimitExceeded)
    );
    assert_eq!(
        result,
        PdfAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap()
    );
}

#[test]
fn iteration60_table_integer_extremes_keep_memory_and_reader_results_identical() {
    use super::{
        dex::DexAnalyzer, elf::ElfAnalyzer, java::JavaAnalyzer, macho::MachOAnalyzer,
        pe::PeAnalyzer,
    };

    #[derive(Clone, Copy, Debug)]
    enum Format {
        Pe,
        Elf,
        Mach,
        Java,
        Dex,
        Zip,
    }
    let archive = zip(&[ZipEntry::deflated("word/document.xml", b"<document/>")]);
    let central = u32::from_le_bytes(
        archive[archive.len() - 6..archive.len() - 2]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut cases = vec![
        (
            Format::Pe,
            fixtures::pe_minimal(),
            false,
            vec![
                (60, 4),
                (0x86, 2),
                (0x94, 2),
                (0x98 + 92, 4),
                (0x178 + 8, 4),
                (0x178 + 12, 4),
                (0x178 + 16, 4),
                (0x178 + 20, 4),
            ],
        ),
        (
            Format::Java,
            deep::java(&[("fixture/Note", "read")], &[]),
            true,
            vec![(6, 2), (8, 2)],
        ),
        (
            Format::Dex,
            deep::dex(&[("Lfixture/Note;", "read")], &[]),
            false,
            (32..112).step_by(4).map(|at| (at, 4)).collect(),
        ),
        (
            Format::Zip,
            archive,
            false,
            vec![
                (6, 2),
                (8, 2),
                (14, 4),
                (18, 4),
                (22, 4),
                (26, 2),
                (28, 2),
                (central + 20, 4),
                (central + 24, 4),
                (central + 28, 2),
                (central + 30, 2),
                (central + 42, 4),
            ],
        ),
    ];
    for wide in [false, true] {
        for big in [false, true] {
            let elf_fields = if wide {
                vec![
                    (32, 8),
                    (40, 8),
                    (54, 2),
                    (56, 2),
                    (58, 2),
                    (60, 2),
                    (62, 2),
                    (72, 8),
                    (96, 8),
                    (104, 8),
                    (112, 8),
                ]
            } else {
                vec![
                    (28, 4),
                    (32, 4),
                    (42, 2),
                    (44, 2),
                    (46, 2),
                    (48, 2),
                    (50, 2),
                    (56, 4),
                    (68, 4),
                    (72, 4),
                    (80, 4),
                ]
            };
            cases.push((Format::Elf, fixtures::elf(wide, big), big, elf_fields));
            let header = if wide { 32 } else { 28 };
            cases.push((
                Format::Mach,
                fixtures::macho(wide, big),
                big,
                vec![
                    (16, 4),
                    (20, 4),
                    (header + 4, 4),
                    (
                        header + if wide { 40 } else { 32 },
                        if wide { 8 } else { 4 },
                    ),
                    (header + if wide { 64 } else { 48 }, 4),
                ],
            ));
        }
    }
    for (format, original, big, fields) in cases {
        for (offset, width) in fields {
            for value in [
                0,
                1,
                original.len() as u64,
                u16::MAX as u64,
                u32::MAX as u64,
                u64::MAX - 7,
                u64::MAX,
            ] {
                let mut bytes = original.clone();
                let encoded = if big {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                };
                bytes[offset..offset + width].copy_from_slice(if big {
                    &encoded[8 - width..]
                } else {
                    &encoded[..width]
                });
                let before = bytes.clone();
                let length = bytes.len() as u64;
                let mut reader = Cursor::new(bytes.as_slice());
                macro_rules! parity {
                    ($memory:expr, $reader:expr) => {
                        assert_eq!(
                            format!("{:?}", $memory),
                            format!("{:?}", $reader),
                            "{format:?} at {offset}, width {width}, value {value}, big {big}"
                        )
                    };
                }
                match format {
                    Format::Pe => parity!(
                        PeAnalyzer::analyze_at(&bytes, 1_700_000_000),
                        PeAnalyzer::analyze_reader_with(
                            &mut reader,
                            length,
                            1_700_000_000,
                            &|| false
                        )
                    ),
                    Format::Elf => parity!(
                        ElfAnalyzer::analyze(&bytes),
                        ElfAnalyzer::analyze_reader(&mut reader, length)
                    ),
                    Format::Mach => parity!(
                        MachOAnalyzer::analyze(&bytes),
                        MachOAnalyzer::analyze_reader(&mut reader, length)
                    ),
                    Format::Java => parity!(
                        JavaAnalyzer::analyze(&bytes),
                        JavaAnalyzer::analyze_reader(&mut reader, length)
                    ),
                    Format::Dex => parity!(
                        DexAnalyzer::analyze(&bytes),
                        DexAnalyzer::analyze_reader(&mut reader, length)
                    ),
                    Format::Zip => {
                        parity!(
                            ArchiveInspector::analyze(&bytes),
                            ArchiveInspector::analyze_reader(&mut reader, length)
                        );
                        parity!(
                            OfficeAnalyzer::analyze(&bytes),
                            OfficeAnalyzer::analyze_reader(&mut reader, length)
                        );
                    }
                }
                assert_eq!(bytes, before);
            }
        }
    }
}
