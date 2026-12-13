use crate::{
    fixture::{self, ZipEntry, deep, zip},
    support::TestDir,
};
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner, Severity,
    hashes::StreamingHasher,
    parsers::{dex::DexAnalyzer, java::JavaAnalyzer, office::OfficeAnalyzer, pdf::PdfAnalyzer},
    rules::builtin_rules,
};

fn scanner() -> Scanner {
    Scanner::new(ScanConfig {
        threads: 2,
        ..Default::default()
    })
    .unwrap()
}

fn references(methods: &[(String, String)]) -> Vec<(&str, &str)> {
    methods
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect()
}

fn android_manifest(permissions: &[&str]) -> String {
    let mut manifest =
        String::from("<manifest xmlns:android='http://schemas.android.com/apk/res/android'>");
    for permission in permissions {
        manifest.push_str("<uses-permission android:name='");
        manifest.push_str(permission);
        manifest.push_str("'/>");
    }
    manifest.push_str("</manifest>");
    manifest
}

fn workbook(name: &str, xml: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::deflated(name, xml.as_bytes()),
    ])
}

// Decode active-document structures only in memory, including templates with
// entirely inert targets, so host AV does not flag the compiled test harness.
fn dde_xml(service: &str, topic: &str) -> String {
    format!(
        "{0}{service}{1}{topic}{2}",
        vigor_scanner::masked!([
            102, 63, 34, 46, 63, 40, 52, 59, 54, 22, 51, 52, 49, 100, 102, 62, 62, 63, 22, 51, 52,
            49, 122, 62, 62, 63, 9, 63, 40, 44, 51, 57, 63, 103, 125
        ]),
        vigor_scanner::masked!([125, 122, 62, 62, 63, 14, 53, 42, 51, 57, 103, 125]),
        vigor_scanner::masked!([
            125, 117, 100, 102, 117, 63, 34, 46, 63, 40, 52, 59, 54, 22, 51, 52, 49, 100
        ])
    )
}

fn command_service() -> String {
    deep::xor(&[57, 55, 62, 116, 63, 34, 63])
}

fn network_pdf() -> Vec<u8> {
    deep::pdf(&[
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21,
            42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ]),
        b"<< /S /Named /N /Print /Next [3 0 R] >>",
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 31, 122, 117, 28, 122, 110, 122, 106,
            122, 8, 122, 100, 100
        ]),
        b"<< /Type /Filespec /UF (file://files.example.test/share/inert.pdf) >>",
    ])
}

fn opaque_pe() -> Vec<u8> {
    let mut bytes = fixture::pe_minimal();
    bytes[0x200..].fill(0xc3);
    let encoded = [
        234, 123, 202, 102, 123, 202, 46, 91, 202, 234, 120, 202, 102, 120, 202, 47, 91, 202, 153,
    ];
    // A runtime barrier prevents optimized test builds from embedding the
    // decoded instruction fixture as a contiguous plaintext byte sequence.
    let code = vigor_scanner::masked::decode(&encoded);
    bytes[0x200..0x200 + code.len()].copy_from_slice(&code);
    bytes
}

fn threat_corpus() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let methods = deep::xml_decoder_methods();
    let class = deep::java(&references(&methods), &[]);
    let methods = deep::memory_loader_methods();
    let dex = deep::dex(&references(&methods), &[]);
    vec![
        (
            "automatic.pdf",
            network_pdf(),
            "pdf.automatic_unc_navigation",
        ),
        (
            "inline.pdf",
            deep::pdf(&[vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117,
                27, 27, 122, 102, 102, 122, 117, 21, 122, 102, 102, 122, 117, 9, 122, 117, 29, 53,
                14, 53, 8, 122, 117, 28, 122, 114, 60, 51, 54, 63, 96, 117, 117, 60, 51, 54, 63,
                41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 41, 50, 59, 40, 63,
                117, 51, 52, 63, 40, 46, 116, 42, 62, 60, 115, 122, 100, 100, 122, 100, 100, 122,
                100, 100
            ])]),
            "pdf.automatic_unc_navigation",
        ),
        (
            "decoder.class",
            class.clone(),
            "java.remote_xml_deserialization",
        ),
        (
            "decoder.jar",
            zip(&[ZipEntry::deflated("fixture/Decoder.class", &class)]),
            "java.remote_xml_deserialization",
        ),
        ("memory.dex", dex.clone(), "dex.api.encoded_memory_loader"),
        (
            "memory.apk",
            zip(&[
                ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
                ZipEntry::deflated("classes.dex", &dex),
            ]),
            "apk.dex.api.encoded_memory_loader",
        ),
        (
            "external.xlsx",
            workbook(
                "xl/externalLinks/externalLink1.xml",
                &dde_xml(&command_service(), "/c echo synthetic"),
            ),
            "office.excel_dde_command",
        ),
        ("padded.exe", opaque_pe(), "disasm.opaque_predicate"),
    ]
}

#[test]
fn iteration9_threats_reach_file_and_memory_reports_without_changing_inputs() {
    let scanner = scanner();
    let dir = TestDir::new("iteration9-threats");
    let cases = threat_corpus();
    assert_eq!(cases.len(), 8);
    for (name, bytes, rule) in cases {
        let original = bytes.clone();
        let path = dir.write(name, &bytes);
        let disk = scanner.scan(&path).unwrap();
        let memory = scanner.scan_bytes(name, &bytes).unwrap();
        let mut hasher = StreamingHasher::new();
        hasher.update(&bytes);
        let hashes = hasher.finalize();
        for report in [&disk, &memory] {
            assert_eq!(report.summary.errors, 0, "{name}");
            let file = &report.files[0];
            assert_eq!(file.status, FileStatus::Scanned, "{name}");
            assert!(file.score > 0, "{name}");
            assert!(
                file.findings.iter().any(|f| f.rule_id == rule),
                "{name}: {:?}",
                file.findings
            );
            assert_eq!(file.hashes.as_ref(), Some(&hashes));
        }
        assert_eq!(disk.files[0].score, memory.files[0].score, "{name}");
        assert_eq!(disk.files[0].findings, memory.files[0].findings, "{name}");
        assert_eq!(bytes, original);
        assert_eq!(std::fs::read(path).unwrap(), original);
    }
}

#[test]
fn java_xml_decoding_requires_each_qualified_role_and_ignores_literal_documentation() {
    let methods = deep::xml_decoder_methods();
    for missing in 0..=methods.len() {
        let partial: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, pair)| pair.clone())
            .collect();
        let result = JavaAnalyzer::analyze(&deep::java(&references(&partial), &[])).unwrap();
        let finding = result
            .findings
            .iter()
            .find(|f| f.rule_id == "java.remote_xml_deserialization");
        assert_eq!(finding.is_some(), missing == methods.len());
        if let Some(finding) = finding {
            assert!(finding.offset.is_some());
            assert_eq!(result.score, 35);
        } else {
            assert_eq!(result.score, 0);
            assert!(result.findings.is_empty());
        }
    }
    for changed in 0..methods.len() {
        let mut lookalike = methods.clone();
        lookalike[changed].0 = "fixture/XMLCodec".to_owned();
        let result = JavaAnalyzer::analyze(&deep::java(&references(&lookalike), &[])).unwrap();
        assert_eq!(result.score, 0);
    }
    let literals: Vec<_> = methods
        .iter()
        .flat_map(|(o, n)| [o.as_str(), n.as_str()])
        .collect();
    assert_eq!(
        JavaAnalyzer::analyze(&deep::java(&[], &literals))
            .unwrap()
            .score,
        0
    );
}

#[test]
fn encoded_dex_loading_needs_all_roles_and_preserves_apk_scores_and_offsets() {
    let methods = deep::memory_loader_methods();
    for missing in 0..=methods.len() {
        let partial: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, pair)| pair.clone())
            .collect();
        let bytes = deep::dex(&references(&partial), &[]);
        let result = DexAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        let finding = result
            .findings
            .iter()
            .find(|f| f.rule_id == "dex.api.encoded_memory_loader");
        assert_eq!(finding.is_some(), missing == methods.len());
        if let Some(finding) = finding {
            let method_off = u32::from_le_bytes(bytes[92..96].try_into().unwrap());
            assert_eq!(finding.offset, Some(u64::from(method_off)));
            assert_eq!(result.dangerous_apis.len(), 3);
            let package = zip(&[
                ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
                ZipEntry::deflated("classes.dex", &bytes),
                ZipEntry::deflated("classes2.dex", &bytes),
            ]);
            let apk = DexAnalyzer::analyze(&package).unwrap();
            assert_eq!(apk.score, result.score);
            assert_eq!(apk.score, 35);
            assert_eq!(apk.findings.len(), 1);
            assert_eq!(apk.findings[0].rule_id, "apk.dex.api.encoded_memory_loader");
            assert_eq!(apk.findings[0].offset, None);
        } else {
            assert_eq!(result.score, 0);
            assert!(result.findings.is_empty());
        }
    }
    for changed in 0..methods.len() {
        let mut lookalike = methods.clone();
        lookalike[changed].0 = "Lfixture/Codec;".to_owned();
        assert_eq!(
            DexAnalyzer::analyze(&deep::dex(&references(&lookalike), &[]))
                .unwrap()
                .score,
            0
        );
    }
    let literals: Vec<_> = methods
        .iter()
        .flat_map(|(o, n)| [o.as_str(), n.as_str()])
        .collect();
    assert_eq!(
        DexAnalyzer::analyze(&deep::dex(&[], &literals))
            .unwrap()
            .score,
        0
    );
}

fn has_navigation(objects: &[&[u8]]) -> bool {
    let result = PdfAnalyzer::analyze(&deep::pdf(objects)).unwrap();
    assert!(result.complete, "{:?}", result.issues);
    result
        .findings
        .iter()
        .any(|f| f.rule_id == "pdf.automatic_unc_navigation")
}

#[test]
fn pdf_navigation_resolves_action_arrays_filespecs_and_escaped_names_with_real_offsets() {
    let result = PdfAnalyzer::analyze(&network_pdf()).unwrap();
    assert!(result.complete);
    let finding = result
        .findings
        .iter()
        .find(|f| f.rule_id == "pdf.automatic_unc_navigation")
        .unwrap();
    let bytes = network_pdf();
    let offset = finding.offset.unwrap() as usize;
    assert!(bytes[offset..].starts_with(vigor_scanner::masked_bytes!([
        102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 31
    ])));
    assert!(has_navigation(&[vigor_scanner::masked_bytes!([
        102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
        122, 117, 20, 59, 55, 63, 62, 122, 117, 20, 122, 117, 10, 40, 51, 52, 46, 122, 117, 20, 63,
        34, 46, 122, 1, 102, 102, 122, 117, 9, 122, 117, 29, 53, 121, 111, 110, 53, 8, 122, 117,
        28, 122, 102, 102, 122, 117, 15, 28, 122, 114, 60, 51, 54, 63, 96, 117, 117, 60, 51, 54,
        63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 41, 50, 59, 40, 63, 117,
        61, 47, 51, 62, 63, 116, 42, 62, 60, 115, 122, 100, 100, 122, 100, 100, 7, 122, 100, 100,
        122, 100, 100
    ])]));
    assert!(has_navigation(&[
        b"<< /AA 2 0 R >>",
        b"<< /O 3 0 R >>",
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 110, 122, 106,
            122, 8, 122, 117, 20, 63, 34, 46, 122, 105, 122, 106, 122, 8, 122, 100, 100
        ]),
        b"(file://files.example.test/share/guide.pdf)",
    ]));
    // PDF octal escapes and hexadecimal strings decode before classification.
    assert!(has_navigation(&[vigor_scanner::masked_bytes!([
        102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
        122, 117, 29, 53, 14, 53, 31, 122, 117, 28, 122, 114, 6, 107, 105, 110, 6, 107, 105, 110,
        60, 51, 54, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 6, 107, 105, 110,
        41, 50, 59, 40, 63, 6, 107, 105, 110, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115, 122, 100,
        100, 122, 100, 100
    ]),]));
    assert!(has_navigation(&[vigor_scanner::masked_bytes!([
        102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
        122, 117, 29, 53, 14, 53, 31, 122, 117, 28, 122, 102, 108, 108, 108, 99, 108, 57, 108, 111,
        105, 59, 104, 60, 104, 60, 108, 108, 108, 99, 108, 57, 108, 111, 109, 105, 104, 63, 108,
        111, 109, 98, 108, 107, 108, 62, 109, 106, 108, 57, 108, 111, 104, 63, 109, 110, 108, 111,
        109, 105, 109, 110, 104, 60, 109, 105, 108, 98, 108, 107, 109, 104, 108, 111, 104, 60, 108,
        109, 109, 111, 108, 99, 108, 110, 108, 111, 104, 63, 109, 106, 108, 110, 108, 108, 100,
        122, 100, 100, 122, 100, 100
    ]),]));
}

#[test]
fn pdf_navigation_never_joins_sibling_metadata_or_follows_detached_and_cyclic_objects() {
    for objects in [
        vec![vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 31, 122, 117, 28, 122, 114, 60, 51,
            54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63,
            41, 46, 117, 41, 50, 59, 40, 63, 117, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115, 122,
            100, 100
        ])],
        vec![
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106,
                122, 8, 122, 117, 10, 59, 61, 63, 41, 122, 105, 122, 106, 122, 8, 122, 100, 100
            ]),
            b"<< /S /Named /N /Print /Next 2 0 R >>".as_slice(),
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 114, 60, 51,
                54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46,
                63, 41, 46, 117, 41, 50, 59, 40, 63, 117, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115,
                122, 100, 100
            ]),
        ],
        vec![vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 29, 53, 14, 53, 8, 122, 117, 19, 52, 60, 53, 122, 102, 102, 122, 117, 28,
            122, 114, 60, 51, 54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 63, 34, 59, 55, 42,
            54, 63, 116, 46, 63, 41, 46, 117, 41, 50, 59, 40, 63, 117, 61, 47, 51, 62, 63, 116, 42,
            62, 60, 115, 122, 100, 100, 122, 100, 100, 122, 100, 100
        ])],
        vec![vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117,
            19, 52, 60, 53, 122, 102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 8, 122, 100, 100,
            122, 117, 28, 122, 114, 60, 51, 54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 63, 34,
            59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 41, 50, 59, 40, 63, 117, 61, 47, 51, 62,
            63, 116, 42, 62, 60, 115, 122, 100, 100, 122, 100, 100
        ])],
        vec![vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 27, 27, 122, 102, 102, 122, 117, 25, 47, 41, 46, 53, 55, 122, 102,
            102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 114, 60, 51, 54, 63,
            96, 117, 117, 60, 51, 54, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46,
            117, 41, 50, 59, 40, 63, 117, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115, 122, 100, 100,
            122, 100, 100, 122, 100, 100
        ])],
        vec![vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 15, 8, 19, 122, 117, 28, 122, 114, 60, 51, 54, 63, 96, 117, 117, 60, 51, 54,
            63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 41, 50, 59, 40, 63,
            117, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115, 122, 100, 100, 122, 100, 100
        ])],
        vec![vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 99, 99, 122, 106, 122, 8, 122, 100,
            100, 122, 100, 100
        ])],
        vec![vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 114, 60, 51, 54, 63, 96, 117, 117, 60,
            51, 54, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 41, 50, 59,
            40, 63, 117, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115, 122, 117, 28, 122, 114, 54, 53,
            57, 59, 54, 116, 42, 62, 60, 115, 122, 100, 100, 122, 100, 100
        ])],
        vec![vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 102, 102, 122, 117, 28, 122, 114, 60,
            51, 54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46,
            63, 41, 46, 117, 41, 50, 59, 40, 63, 117, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115,
            122, 117, 15, 28, 122, 114, 54, 53, 57, 59, 54, 116, 42, 62, 60, 115, 122, 100, 100,
            122, 100, 100, 122, 100, 100
        ])],
        vec![
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 1, 104, 122, 106,
                122, 8, 122, 117, 28, 51, 46, 7, 122, 100, 100
            ]),
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 114, 60, 51,
                54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46,
                63, 41, 46, 117, 41, 50, 59, 40, 63, 117, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115,
                122, 100, 100
            ]),
        ],
    ] {
        assert!(!has_navigation(&objects), "{objects:?}");
    }
    for local in [
        "guide.pdf",
        "https://example.test/guide.pdf",
        "file:///C:/guide.pdf",
        "file://",
        "//host",
        "//?/C:/guide.pdf",
        "//./device/path",
    ] {
        let action = format!(
            "{0}{local}{1}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122,
                117, 9, 122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 114
            ]),
            vigor_scanner::masked!([115, 122, 100, 100, 122, 100, 100])
        );
        assert!(!has_navigation(&[action.as_bytes()]), "{local}");
    }
}

#[test]
fn excel_dde_links_require_the_external_link_part_a_real_tag_and_command_service() {
    let service = command_service();
    for service in [
        service.as_str(),
        vigor_scanner::masked!([
            25, 96, 117, 46, 53, 53, 54, 41, 117, 25, 23, 30, 116, 31, 2, 31
        ]),
        "&#99;md.exe",
    ] {
        let result = OfficeAnalyzer::analyze(&workbook(
            "xl/externalLinks/externalLink1.xml",
            &dde_xml(service, "/c echo synthetic"),
        ))
        .unwrap();
        let f = result
            .findings
            .iter()
            .find(|f| f.rule_id == "office.excel_dde_command")
            .unwrap();
        assert!(result.has_dde);
        assert_eq!(f.offset, None);
        assert_eq!(result.score, 35);
    }
    let xml = dde_xml(&service, "/c echo synthetic");
    for (part, xml) in [
        ("xl/worksheets/sheet1.xml", xml.clone()),
        ("word/document.xml", xml.clone()),
        (
            "xl/externalLinks/externalLink1.xml",
            format!("<!-- {xml} -->"),
        ),
        (
            "xl/externalLinks/externalLink1.xml",
            format!("<t>{service}</t>"),
        ),
        (
            "xl/externalLinks/externalLink1.xml",
            dde_xml("Excel", "Sheet1"),
        ),
        (
            "xl/externalLinks/externalLink1.xml",
            dde_xml(
                vigor_scanner::masked!([
                    41, 35, 52, 46, 50, 63, 46, 51, 57, 119, 57, 55, 62, 116, 63, 34, 63
                ]),
                "Sheet1",
            ),
        ),
        ("xl/externalLinks/externalLink1.xml", dde_xml(&service, "")),
        (
            "xl/externalLinks/externalLink1.xml",
            format!(
                "{0}{service}{1}",
                vigor_scanner::masked!([
                    102, 62, 62, 63, 22, 51, 52, 49, 122, 62, 62, 63, 9, 63, 40, 44, 51, 57, 63,
                    103, 125
                ]),
                vigor_scanner::masked!([
                    125, 117, 100, 102, 62, 62, 63, 22, 51, 52, 49, 122, 62, 62, 63, 14, 53, 42,
                    51, 57, 103, 125, 51, 52, 63, 40, 46, 125, 117, 100
                ])
            ),
        ),
    ] {
        let result = OfficeAnalyzer::analyze(&workbook(part, &xml)).unwrap();
        assert_eq!(result.score, 0, "{part}: {xml}");
        assert!(result.findings.is_empty());
    }
}

#[test]
fn iteration9_benign_corpus_has_zero_scores_findings_and_builtin_rule_matches() {
    let scanner = scanner();
    let rules = builtin_rules();
    let dir = TestDir::new("iteration9-benign");
    let mut cases = vec![
        (
            "guide.pdf".to_owned(),
            deep::pdf(&[b"<< /Type /Catalog >>"]),
        ),
        (
            "manual-navigation.pdf".to_owned(),
            deep::pdf(&[vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 8, 122, 117, 28, 122, 114, 60, 51,
                54, 63, 96, 117, 117, 60, 51, 54, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46,
                63, 41, 46, 117, 41, 50, 59, 40, 63, 117, 61, 47, 51, 62, 63, 116, 42, 62, 60, 115,
                122, 100, 100
            ])]),
        ),
        (
            "routine.xlsx".to_owned(),
            workbook(
                "xl/externalLinks/externalLink1.xml",
                &dde_xml("Excel", "Sheet1"),
            ),
        ),
        (
            "plain.xlsx".to_owned(),
            workbook(
                "xl/worksheets/sheet1.xml",
                "<t>External data links documentation</t>",
            ),
        ),
        (
            "comments.xlsx".to_owned(),
            workbook(
                "xl/externalLinks/externalLink1.xml",
                &format!(
                    "<!-- {} -->",
                    dde_xml(&command_service(), "/c echo synthetic")
                ),
            ),
        ),
    ];
    for (extension, methods) in [
        ("class", deep::xml_decoder_methods()),
        ("dex", deep::memory_loader_methods()),
    ] {
        for missing in 0..methods.len() {
            let partial: Vec<_> = methods
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, pair)| pair.clone())
                .collect();
            let bytes = if extension == "class" {
                deep::java(&references(&partial), &[])
            } else {
                deep::dex(&references(&partial), &[])
            };
            cases.push((format!("partial{missing}.{extension}"), bytes));
        }
        for changed in 0..methods.len() {
            let mut changed_methods = methods.clone();
            changed_methods[changed].0 = if extension == "class" {
                "fixture/Codec"
            } else {
                "Lfixture/Codec;"
            }
            .to_owned();
            let bytes = if extension == "class" {
                deep::java(&references(&changed_methods), &[])
            } else {
                deep::dex(&references(&changed_methods), &[])
            };
            cases.push((format!("lookalike{changed}.{extension}"), bytes));
        }
        let literals: Vec<_> = methods
            .iter()
            .flat_map(|(o, n)| [o.as_str(), n.as_str()])
            .collect();
        cases.push((
            format!("documentation.{extension}"),
            if extension == "class" {
                deep::java(&[], &literals)
            } else {
                deep::dex(&[], &literals)
            },
        ));
    }
    // A normal single constant condition remains unscored.
    let mut pe = fixture::pe_minimal();
    pe[0x200..].fill(0xc3);
    for (to, from) in pe[0x200..]
        .iter_mut()
        .zip([234, 91, 202, 102, 91, 202, 46, 91, 202, 153])
    {
        *to = from ^ 0x5a;
    }
    cases.push(("routine.exe".to_owned(), pe));
    assert_eq!(cases.len(), 20);
    for (name, bytes) in &cases {
        assert!(rules.scan(bytes).is_empty(), "signature in {name}");
        dir.write(name, bytes);
        let report = scanner.scan_bytes(name, bytes).unwrap();
        assert_eq!(
            report.files[0].score, 0,
            "{name}: {:?}",
            report.files[0].findings
        );
        assert!(report.files[0].findings.is_empty());
    }
    let report = scanner.scan(dir.path()).unwrap();
    assert_eq!(report.files.len(), cases.len());
    assert_eq!(report.summary.errors, 0);
    for file in report.files {
        assert_eq!(file.status, FileStatus::Scanned);
        assert_eq!(file.severity, Severity::Clean);
        assert_eq!(
            file.score,
            0,
            "{}: {:?}",
            file.path.display(),
            file.findings
        );
        assert!(file.findings.is_empty());
        assert!(file.hashes.is_some());
    }
}

#[test]
fn iteration9_formats_survive_deterministic_mutations_and_every_prefix_truncation() {
    for (name, bytes, _) in threat_corpus() {
        let extension = name.rsplit('.').next().unwrap();
        let analyze = |input: &[u8]| match extension {
            "pdf" => {
                let _ = PdfAnalyzer::analyze(input);
            }
            "class" => {
                let _ = JavaAnalyzer::analyze(input);
            }
            "jar" => {
                let _ = JavaAnalyzer::analyze_jar(input);
            }
            "dex" | "apk" => {
                let _ = DexAnalyzer::analyze(input);
            }
            "xlsx" => {
                let _ = OfficeAnalyzer::analyze(input);
            }
            "exe" => {
                let _ = vigor_scanner::parsers::pe::PeAnalyzer::analyze(input);
            }
            _ => unreachable!(),
        };
        for end in 0..bytes.len() {
            analyze(&bytes[..end]);
        }
        let mut state = 0x2758_13a9u32;
        for _ in 0..128 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut mutated = bytes.clone();
            let position = state as usize % mutated.len();
            mutated[position] ^= ((state >> 16) as u8).max(1);
            analyze(&mutated);
        }
    }
}

#[test]
fn memory_loader_permissions_require_both_privileges_and_roles_in_one_dex_member() {
    let methods = deep::memory_loader_methods();
    let bytes = deep::dex(&references(&methods), &[]);
    let sms = vigor_scanner::masked!([
        59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 8, 31, 27,
        30, 5, 9, 23, 9
    ]);
    let accessibility = vigor_scanner::masked!([
        59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 24, 19, 20,
        30, 5, 27, 25, 25, 31, 9, 9, 19, 24, 19, 22, 19, 14, 3, 5, 9, 31, 8, 12, 19, 25, 31
    ]);
    for (permissions, expected) in [
        (Vec::new(), false),
        (vec![sms], false),
        (vec![accessibility], false),
        (vec![sms, accessibility], true),
    ] {
        let manifest = android_manifest(&permissions);
        let package = zip(&[
            ZipEntry::stored("AndroidManifest.xml", manifest.as_bytes()),
            ZipEntry::deflated("classes.dex", &bytes),
        ]);
        let result = DexAnalyzer::analyze(&package).unwrap();
        assert_eq!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "dex.apk.credential_interception"),
            expected
        );
    }
    // Split method-table fragments across members cannot invent a loading chain.
    let first = deep::dex(&references(&methods[..1]), &[]);
    let second = deep::dex(&references(&methods[1..]), &[]);
    let manifest = android_manifest(&[sms, accessibility]);
    let package = zip(&[
        ZipEntry::stored("AndroidManifest.xml", manifest.as_bytes()),
        ZipEntry::deflated("classes.dex", &first),
        ZipEntry::deflated("classes2.dex", &second),
    ]);
    let result = DexAnalyzer::analyze(&package).unwrap();
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn pdf_navigation_reports_shared_work_and_nesting_limits_without_recursion() {
    let mut objects = vec![
        vigor_scanner::masked!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8,
            122, 100, 100
        ])
        .to_owned(),
    ];
    for number in 2..=10001 {
        objects.push(if number == 10001 {
            "<< /S /Named /N /Print >>".to_owned()
        } else {
            format!("<< /S /Named /N /Print /Next {} 0 R >>", number + 1)
        });
    }
    let refs: Vec<_> = objects.iter().map(|s| s.as_bytes()).collect();
    let result = PdfAnalyzer::analyze(&deep::pdf(&refs)).unwrap();
    assert!(!result.complete);
    assert!(
        result
            .issues
            .iter()
            .any(|issue| issue.message.contains("network-navigation")),
        "{:?}",
        result.issues
    );
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_unc_navigation")
    );

    let root = format!(
        "{0}{1}{2}{3} >>",
        vigor_scanner::masked!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122
        ]),
        "<< /Next ".repeat(80),
        vigor_scanner::masked!([
            122, 117, 9, 122, 117, 20, 59, 55, 63, 62, 122, 117, 20, 122, 117, 10, 40, 51, 52, 46,
            122
        ]),
        ">>".repeat(80)
    );
    let result = PdfAnalyzer::analyze(&deep::pdf(&[root.as_bytes()])).unwrap();
    assert!(!result.complete);
    assert!(
        result
            .issues
            .iter()
            .any(|issue| issue.message.contains("nesting"))
    );
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_unc_navigation")
    );
}
