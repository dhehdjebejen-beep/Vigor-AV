//! Synthetic, inert format correlations and independent benign controls.
use crate::{
    corpus,
    fixture::{self, ZipEntry, deep, zip},
    support::TestDir,
};
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner,
    parsers::{dex::DexAnalyzer, java::JavaAnalyzer, office::OfficeAnalyzer, pdf::PdfAnalyzer},
    rules::builtin_rules,
};

fn java_roles() -> [(&'static str, &'static str); 3] {
    [
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 34, 117, 57, 40, 35, 42, 46, 53, 117, 25, 51, 42, 50, 63, 40
            ]),
            vigor_scanner::masked!([62, 53, 28, 51, 52, 59, 54]),
        ),
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 51, 52, 44, 53, 49, 63, 117, 23, 63, 46,
                50, 53, 62, 18, 59, 52, 62, 54, 63, 41, 126, 22, 53, 53, 49, 47, 42
            ]),
            vigor_scanner::masked!([
                62, 63, 60, 51, 52, 63, 18, 51, 62, 62, 63, 52, 25, 54, 59, 41, 41
            ]),
        ),
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 51, 52, 44, 53, 49, 63, 117, 23, 63, 46,
                50, 53, 62, 18, 59, 52, 62, 54, 63, 41, 126, 22, 53, 53, 49, 47, 42
            ]),
            vigor_scanner::masked!([60, 51, 52, 62, 9, 46, 59, 46, 51, 57]),
        ),
    ]
}
fn dex_roles() -> [(&'static str, &'static str); 3] {
    [
        (
            vigor_scanner::masked!([
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 12, 23, 8, 47, 52,
                46, 51, 55, 63, 97
            ]),
            vigor_scanner::masked!([61, 63, 46, 8, 47, 52, 46, 51, 55, 63]),
        ),
        (
            vigor_scanner::masked!([
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 12, 23, 8, 47, 52,
                46, 51, 55, 63, 97
            ]),
            vigor_scanner::masked!([
                41, 63, 46, 18, 51, 62, 62, 63, 52, 27, 42, 51, 31, 34, 63, 55, 42, 46, 51, 53, 52,
                41
            ]),
        ),
        (
            vigor_scanner::masked!([
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 19, 52, 23, 63, 55,
                53, 40, 35, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40, 97
            ]),
            vigor_scanner::masked!([102, 51, 52, 51, 46, 100]),
        ),
    ]
}
fn spec() -> &'static str {
    vigor_scanner::masked!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117, 28,
        122, 114, 52, 53, 46, 63, 41, 116, 42, 62, 60, 116, 63, 34, 63, 115, 122, 117, 31, 28, 122,
        102, 102, 122, 117, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
    ])
}
fn attachment(specification: &str, data: &[u8], encoded: bool) -> Vec<u8> {
    let stream = if encoded {
        let text: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(
            "{}{}{}{}{}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 31, 55, 56, 63, 62, 62, 63, 62, 28,
                51, 54, 63, 122, 117, 28, 51, 54, 46, 63, 40, 122, 117, 27, 9, 25, 19, 19, 18, 63,
                34, 30, 63, 57, 53, 62, 63, 122, 117, 22, 63, 52, 61, 46, 50, 122
            ]),
            text.len() + 1,
            vigor_scanner::masked!([122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80]),
            text,
            vigor_scanner::masked!([100, 80, 63, 52, 62, 41, 46, 40, 63, 59, 55])
        )
        .into_bytes()
    } else {
        let mut bytes = format!(
            "{}{}{}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 31, 55, 56, 63, 62, 62, 63, 62, 28,
                51, 54, 63, 122, 117, 22, 63, 52, 61, 46, 50, 122
            ]),
            data.len(),
            vigor_scanner::masked!([122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80])
        )
        .into_bytes();
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(vigor_scanner::masked_bytes!([
            80, 63, 52, 62, 41, 46, 40, 63, 59, 55
        ]));
        bytes
    };
    deep::pdf(&[
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 100, 100
        ]),
        specification.as_bytes(),
        &stream,
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100
        ]),
        vigor_scanner::masked_bytes!([
            114, 52, 53, 46, 63, 41, 116, 42, 62, 60, 116, 63, 34, 63, 115
        ]),
    ])
}
fn document() -> &'static str {
    vigor_scanner::masked!([
        102, 45, 96, 62, 53, 57, 47, 55, 63, 52, 46, 100, 102, 45, 96, 56, 53, 62, 35, 100, 102,
        45, 96, 59, 54, 46, 25, 50, 47, 52, 49, 122, 40, 96, 51, 62, 103, 125, 57, 50, 47, 52, 49,
        107, 125, 117, 100, 102, 117, 45, 96, 56, 53, 62, 35, 100, 102, 117, 45, 96, 62, 53, 57,
        47, 55, 63, 52, 46, 100
    ])
}
fn relations() -> &'static str {
    vigor_scanner::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59, 46, 51,
        53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 57, 50, 47, 52, 49, 107, 125, 122, 14, 35,
        42, 63, 103, 125, 50, 46, 46, 42, 96, 117, 117, 41, 57, 50, 63, 55, 59, 41, 116, 53, 42,
        63, 52, 34, 55, 54, 60, 53, 40, 55, 59, 46, 41, 116, 53, 40, 61, 117, 53, 60, 60, 51, 57,
        63, 30, 53, 57, 47, 55, 63, 52, 46, 117, 104, 106, 106, 108, 117, 40, 63, 54, 59, 46, 51,
        53, 52, 41, 50, 51, 42, 41, 117, 59, 28, 25, 50, 47, 52, 49, 125, 122, 14, 59, 40, 61, 63,
        46, 103, 125, 57, 50, 47, 52, 49, 41, 117, 42, 59, 35, 54, 53, 59, 62, 116, 50, 46, 55, 54,
        125, 117, 100, 102, 117, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
    ])
}
fn html() -> &'static str {
    vigor_scanner::masked!([
        102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 53, 56, 48, 63, 57, 46, 122, 46,
        35, 42, 63, 103, 125, 46, 63, 34, 46, 117, 34, 119, 41, 57, 40, 51, 42, 46, 54, 63, 46,
        125, 122, 62, 59, 46, 59, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42,
        54, 63, 116, 46, 63, 41, 46, 117, 51, 52, 63, 40, 46, 116, 41, 57, 46, 101, 59, 103, 107,
        124, 59, 55, 42, 97, 56, 103, 104, 125, 100, 102, 117, 53, 56, 48, 63, 57, 46, 100, 102,
        117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100
    ])
}
fn office(doc: &str, rel: &str, content: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored(
            "[Content_Types].xml",
            vigor_scanner::masked_bytes!([102, 14, 35, 42, 63, 41, 117, 100]),
        ),
        ZipEntry::deflated("word/document.xml", doc.as_bytes()),
        ZipEntry::deflated("word/_rels/document.xml.rels", rel.as_bytes()),
        ZipEntry::deflated("word/chunks/payload.html", content.as_bytes()),
    ])
}
fn apk(members: &[Vec<u8>]) -> Vec<u8> {
    let names: Vec<_> = (0..members.len())
        .map(|i| format!("classes{i}.dex"))
        .collect();
    let mut entries = vec![ZipEntry::stored(
        "AndroidManifest.xml",
        vigor_scanner::masked_bytes!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]),
    )];
    entries.extend(
        names
            .iter()
            .zip(members)
            .map(|(n, b)| ZipEntry::deflated(n, b)),
    );
    zip(&entries)
}
fn jar(members: &[Vec<u8>]) -> Vec<u8> {
    let names: Vec<_> = (0..members.len())
        .map(|i| format!("Fixture{i}.class"))
        .collect();
    zip(&names
        .iter()
        .zip(members)
        .map(|(n, b)| ZipEntry::deflated(n, b))
        .collect::<Vec<_>>())
}
fn has(findings: &[vigor_scanner::Finding], id: &str) -> bool {
    findings.iter().any(|f| f.rule_id == id)
}

#[test]
fn pdf_attachments_correlate_exact_file_specs_successful_decoding_and_pe_headers() {
    let pe = fixture::pe_minimal();
    for specification in [
        spec(),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            15, 28, 122, 114, 52, 53, 46, 63, 41, 116, 42, 62, 60, 116, 63, 34, 63, 115, 122, 117,
            28, 122, 114, 52, 53, 46, 63, 41, 116, 46, 34, 46, 115, 122, 117, 31, 28, 122, 102,
            102, 122, 117, 15, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            28, 122, 111, 122, 106, 122, 8, 122, 117, 31, 28, 122, 110, 122, 106, 122, 8, 122, 100,
            100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 121, 109, 105, 42, 63,
            57, 122, 117, 28, 122, 114, 52, 53, 46, 63, 41, 116, 10, 30, 28, 116, 31, 2, 31, 116,
            122, 115, 122, 117, 31, 28, 122, 102, 102, 122, 117, 28, 122, 105, 122, 106, 122, 8,
            122, 100, 100, 122, 100, 100
        ]),
    ] {
        for encoded in [false, true] {
            let bytes = attachment(specification, &pe, encoded);
            let a = PdfAnalyzer::analyze(&bytes).unwrap();
            assert!(a.complete, "{:?}", a.issues);
            assert_eq!(a.score, 40);
            assert_eq!(a.findings.len(), 1, "{:?}", a.findings);
            let finding = &a.findings[0];
            assert_eq!(finding.rule_id, "pdf.disguised_embedded_executable");
            let offset = finding.offset.unwrap() as usize;
            assert_eq!(bytes[offset], b'(');
            assert!(a.objects[2].decoded_stream);
        }
    }
}

fn pdf_controls() -> Vec<Vec<u8>> {
    let pe = fixture::pe_minimal();
    let mut cases = Vec::new();
    for specification in [
        spec().replace("notes.pdf.exe", "notes.exe"),
        spec().replace("notes.pdf.exe", "notes.pdf"),
        spec().replace("notes.pdf.exe", "notes.exe.txt"),
        spec().replace("/F 3 0 R", "/F 5 0 R"),
        spec().replace("/Type /Filespec", "/Type /Metadata"),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            15, 28, 122, 114, 52, 53, 46, 63, 41, 116, 42, 62, 60, 115, 122, 117, 28, 122, 114, 52,
            53, 46, 63, 41, 116, 42, 62, 60, 116, 63, 34, 63, 115, 122, 117, 31, 28, 122, 102, 102,
            122, 117, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ])
        .into(),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 23, 63, 46, 59, 62, 59, 46, 59, 122, 117,
            19, 52, 60, 53, 122, 102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41,
            42, 63, 57, 122, 117, 28, 122, 114, 52, 53, 46, 63, 41, 116, 42, 62, 60, 116, 63, 34,
            63, 115, 122, 117, 31, 28, 122, 102, 102, 122, 117, 28, 122, 105, 122, 106, 122, 8,
            122, 100, 100, 122, 100, 100, 122, 100, 100
        ])
        .into(),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            28, 122, 114, 52, 53, 46, 63, 41, 116, 42, 62, 60, 116, 63, 34, 63, 115, 122, 117, 31,
            28, 122, 102, 102, 122, 117, 15, 28, 122, 111, 122, 106, 122, 8, 122, 117, 28, 122,
            105, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ])
        .into(),
    ] {
        cases.push(attachment(&specification, &pe, true));
    }
    cases.push(attachment(
        spec(),
        vigor_scanner::masked_bytes!([
            21, 40, 62, 51, 52, 59, 40, 35, 122, 59, 46, 46, 59, 57, 50, 55, 63, 52, 46, 122, 62,
            53, 57, 47, 55, 63, 52, 46, 59, 46, 51, 53, 52, 116
        ]),
        true,
    ));
    let mut corrupt = pe.clone();
    corrupt[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    cases.push(attachment(spec(), &corrupt, true));
    let mut corrupt = pe.clone();
    corrupt[0x80] = 0;
    cases.push(attachment(spec(), &corrupt, true));
    cases.push(attachment(spec(), &pe[..64], true));
    cases
}

#[test]
fn pdf_does_not_combine_ambiguous_keys_identities_or_partial_filter_outputs() {
    let pe = fixture::pe_minimal();
    for specification in [
        spec().replace("/Type /Filespec", "/Type /Filespec /Type /Metadata"),
        spec().replace("/F (notes.pdf.exe)", "/F (notes.pdf.exe) /F (notes.pdf)"),
        spec().replace("/EF << /F 3 0 R >>", "/EF << /F 3 0 R /F 5 0 R >>"),
        spec().replace(
            "/EF << /F 3 0 R >>",
            "/EF << /F 3 0 R >> /EF << /F 5 0 R >>",
        ),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            28, 122, 114, 52, 53, 46, 63, 41, 116, 42, 62, 60, 116, 63, 34, 63, 115, 122, 117, 31,
            28, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ])
        .into(),
    ] {
        let a = PdfAnalyzer::analyze(&attachment(&specification, &pe, true)).unwrap();
        assert!(!has(&a.findings, "pdf.disguised_embedded_executable"));
    }
    let bytes = attachment(spec(), &pe, true);
    let duplicate = String::from_utf8(bytes.clone())
        .unwrap()
        .replace("4 0 obj", "3 0 obj")
        .into_bytes();
    let a = PdfAnalyzer::analyze(&duplicate).unwrap();
    assert!(!has(&a.findings, "pdf.disguised_embedded_executable"));
    let corrupt = String::from_utf8(bytes)
        .unwrap()
        .replace("ASCIIHexDecode", "UnsupportedFilter")
        .into_bytes();
    let a = PdfAnalyzer::analyze(&corrupt).unwrap();
    assert!(!a.complete);
    assert!(!has(&a.findings, "pdf.disguised_embedded_executable"));
}

#[test]
fn internal_altchunk_activation_requires_the_import_relationship_and_same_html_object() {
    for target in [
        "chunks/payload.html",
        "/word/chunks/payload.html",
        "chunks/../chunks/payload.html",
    ] {
        let rel = relations().replace("chunks/payload.html", target);
        let a = OfficeAnalyzer::analyze(&office(document(), &rel, html())).unwrap();
        assert!(a.complete);
        assert_eq!(a.score, 40);
        assert_eq!(a.findings.len(), 1);
        assert!(has(&a.findings, "office.imported_scriptlet"));
        assert_eq!(a.findings[0].offset, None);
        assert!(
            a.findings[0]
                .explanation
                .contains("word/chunks/payload.html")
        );
        assert!(
            a.urls
                .iter()
                .any(|u| u == "https://example.test/inert.sct?a=1&b=2")
        );
    }
}

fn office_controls() -> Vec<Vec<u8>> {
    let mut cases = Vec::new();
    for doc in [
        vigor_scanner::masked!([
            102, 45, 96, 62, 53, 57, 47, 55, 63, 52, 46, 100, 102, 45, 96, 56, 53, 62, 35, 100,
            102, 45, 96, 42, 100, 21, 40, 62, 51, 52, 59, 40, 35, 122, 52, 53, 46, 63, 41, 116,
            102, 117, 45, 96, 42, 100, 102, 117, 45, 96, 56, 53, 62, 35, 100, 102, 117, 45, 96, 62,
            53, 57, 47, 55, 63, 52, 46, 100
        ])
        .to_owned(),
        document().replace("chunk1", "absent"),
        format!(
            "{}{}{}",
            vigor_scanner::masked!([
                102, 62, 53, 57, 47, 55, 63, 52, 46, 100, 102, 56, 53, 62, 35, 100, 102, 123, 119,
                119
            ]),
            document(),
            vigor_scanner::masked!([
                119, 119, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 62, 53, 57, 47, 55, 63, 52,
                46, 100
            ])
        ),
        document()
            .replace("<w:altChunk", "<w:metadata><w:altChunk")
            .replace("/></w:body>", "/></w:metadata></w:body>"),
    ] {
        cases.push(office(&doc, relations(), html()))
    }
    for rel in [
        relations().replace("/aFChunk", "/hyperlink"),
        relations().replace("chunks/payload.html", "absent.html"),
        relations().replace("chunks/payload.html", "../../outside.html"),
        relations().replace("chunks/payload.html", "chunks%2fpayload.html"),
        relations().replace("chunks/payload.html", "chunks\\payload.html"),
        relations().replace("chunks/payload.html", "//word/chunks/payload.html"),
        relations()
            .replace("<Relationship Id", "<Metadata><Relationship Id")
            .replace("/></Relationships>", "/></Metadata></Relationships>"),
    ] {
        cases.push(office(document(), &rel, html()))
    }
    for content in [
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 42, 100, 21, 40, 62, 51, 52,
            59, 40, 35, 122, 52, 53, 46, 63, 41, 116, 102, 117, 42, 100, 102, 117, 56, 53, 62, 35,
            100, 102, 117, 50, 46, 55, 54, 100
        ])
        .to_owned(),
        html().replace(
            vigor_scanner::masked!([
                46, 63, 34, 46, 117, 34, 119, 41, 57, 40, 51, 42, 46, 54, 63, 46
            ]),
            "text/plain",
        ),
        html().replace("https://example.test/inert.sct?a=1&amp;b=2", "notes.txt"),
        html().replace("https://example.test/inert.sct?a=1&amp;b=2", "https://"),
        html().replace(
            "https://example.test/inert.sct?a=1&amp;b=2",
            "https:///#empty",
        ),
        html()
            .replace("<object", "<!-- <object")
            .replace("</object>", "</object> -->"),
        html()
            .replace("<object", "<script><object")
            .replace("</object>", "</object></script>"),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 124, 54, 46, 97, 53, 56, 48, 63,
            57, 46, 122, 46, 35, 42, 63, 103, 125, 46, 63, 34, 46, 117, 34, 119, 41, 57, 40, 51,
            42, 46, 54, 63, 46, 125, 122, 62, 59, 46, 59, 103, 125, 50, 46, 46, 42, 41, 96, 117,
            117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 51, 52, 63, 40, 46, 116, 41,
            57, 46, 125, 117, 124, 61, 46, 97, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55,
            54, 100
        ])
        .into(),
    ] {
        cases.push(office(document(), relations(), &content))
    }
    cases
}

#[test]
fn altchunks_reject_duplicate_parts_ids_attributes_roots_and_cross_object_roles() {
    let active = office(document(), relations(), html());
    assert!(has(
        &OfficeAnalyzer::analyze(&active).unwrap().findings,
        "office.imported_scriptlet"
    ));
    for rel in [
        relations().replace(
            "</Relationships>",
            &format!(
                "{}{}",
                vigor_scanner::masked!([
                    102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 57,
                    50, 47, 52, 49, 107, 125, 122, 14, 35, 42, 63, 103, 125, 50, 35, 42, 63, 40,
                    54, 51, 52, 49, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 52, 53, 46, 63, 41,
                    116, 50, 46, 55, 54, 125, 117, 100
                ]),
                "</Relationships>"
            ),
        ),
        format!("{}{}", relations(), relations()),
        relations().replace("Id='chunk1'", "Id='chunk1' Id='other'"),
    ] {
        let a = OfficeAnalyzer::analyze(&office(document(), &rel, html())).unwrap();
        assert!(!has(&a.findings, "office.imported_scriptlet"));
    }
    for content in [
        format!("{}{}", html(), html()),
        html().replace(
            vigor_scanner::masked!([
                46, 35, 42, 63, 103, 125, 46, 63, 34, 46, 117, 34, 119, 41, 57, 40, 51, 42, 46, 54,
                63, 46, 125
            ]),
            vigor_scanner::masked!([
                46, 35, 42, 63, 103, 125, 46, 63, 34, 46, 117, 34, 119, 41, 57, 40, 51, 42, 46, 54,
                63, 46, 125, 122, 46, 35, 42, 63, 103, 125, 46, 63, 34, 46, 117, 42, 54, 59, 51,
                52, 125
            ]),
        ),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 53, 56, 48, 63, 57, 46, 122,
            46, 35, 42, 63, 103, 125, 46, 63, 34, 46, 117, 34, 119, 41, 57, 40, 51, 42, 46, 54, 63,
            46, 125, 117, 100, 102, 53, 56, 48, 63, 57, 46, 122, 62, 59, 46, 59, 103, 125, 50, 46,
            46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 51, 52,
            63, 40, 46, 116, 41, 57, 46, 125, 117, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117,
            50, 46, 55, 54, 100
        ])
        .into(),
        html().replace("</body>", ""),
    ] {
        let a = OfficeAnalyzer::analyze(&office(document(), relations(), &content)).unwrap();
        assert!(!has(&a.findings, "office.imported_scriptlet"));
    }
    for duplicate in [
        "word/document.xml",
        "word/_rels/document.xml.rels",
        "word/chunks/payload.html",
    ] {
        let bytes = zip(&[
            ZipEntry::stored(
                "[Content_Types].xml",
                vigor_scanner::masked_bytes!([102, 14, 35, 42, 63, 41, 117, 100]),
            ),
            ZipEntry::stored("word/document.xml", document().as_bytes()),
            ZipEntry::stored("word/_rels/document.xml.rels", relations().as_bytes()),
            ZipEntry::stored("word/chunks/payload.html", html().as_bytes()),
            ZipEntry::stored(
                duplicate,
                vigor_scanner::masked_bytes!([102, 53, 40, 62, 51, 52, 59, 40, 35, 117, 100]),
            ),
        ]);
        let a = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(!has(&a.findings, "office.imported_scriptlet"));
    }
}

#[test]
fn imported_content_limits_are_explicit_and_never_score_partial_evidence() {
    let content = format!(
        "{}{}{}{}{}",
        vigor_scanner::masked!([102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100]),
        vigor_scanner::masked!([102, 62, 51, 44, 100]).repeat(64),
        html(),
        vigor_scanner::masked!([102, 117, 62, 51, 44, 100]).repeat(64),
        vigor_scanner::masked!([102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100])
    );
    let a = OfficeAnalyzer::analyze(&office(document(), relations(), &content)).unwrap();
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    assert!(has(&a.findings, "office.altchunk_limit"));
    let rel = format!(
        "{}{}{}",
        vigor_scanner::masked!([102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100]),
        vigor_scanner::masked!([
            102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 47, 52, 47,
            41, 63, 62, 125, 117, 100
        ])
        .repeat(4097),
        vigor_scanner::masked!([
            102, 117, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
        ])
    );
    let a = OfficeAnalyzer::analyze(&office(document(), &rel, html())).unwrap();
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    assert!(has(&a.findings, "office.altchunk_limit"));
}

#[test]
fn java_and_dex_new_loading_capabilities_require_every_qualified_role() {
    let java = deep::java(&java_roles(), &[]);
    let a = JavaAnalyzer::analyze(&java).unwrap();
    assert_eq!(a.score, 35);
    assert_eq!(a.findings.len(), 1);
    assert_eq!(a.findings[0].rule_id, "java.encrypted_hidden_class");
    assert_eq!(java[a.findings[0].offset.unwrap() as usize], 10);
    let dex = deep::dex(&dex_roles(), &[]);
    let a = DexAnalyzer::analyze(&dex).unwrap();
    assert!(a.complete);
    assert_eq!(a.score, 35);
    assert_eq!(a.findings.len(), 1);
    assert_eq!(a.findings[0].rule_id, "dex.api.hidden_api_memory_loader");
    let method_off = u32::from_le_bytes(dex[92..96].try_into().unwrap()) as u64;
    assert_eq!(a.findings[0].offset, Some(method_off + 8));
    assert_eq!(a.dangerous_apis.len(), 3);
    for (java, roles) in [(true, java_roles()), (false, dex_roles())] {
        for subset in 0..7 {
            let methods: Vec<_> = roles
                .iter()
                .enumerate()
                .filter(|(i, _)| subset & (1 << i) != 0)
                .map(|(_, role)| *role)
                .collect();
            if java {
                let a = JavaAnalyzer::analyze(&deep::java(&methods, &[])).unwrap();
                assert_eq!(a.score, 0);
                assert!(a.findings.is_empty());
            } else {
                let a = DexAnalyzer::analyze(&deep::dex(&methods, &[])).unwrap();
                assert_eq!(a.score, 0);
                assert!(a.findings.is_empty());
            }
        }
    }
}

fn method_controls() -> Vec<(String, Vec<u8>)> {
    let mut cases = Vec::new();
    for (java, roles, extension) in [(true, java_roles(), "class"), (false, dex_roles(), "dex")] {
        for subset in 0..7 {
            let methods: Vec<_> = roles
                .iter()
                .enumerate()
                .filter(|(i, _)| subset & (1 << i) != 0)
                .map(|(_, role)| *role)
                .collect();
            let bytes = if java {
                deep::java(&methods, &[])
            } else {
                deep::dex(&methods, &[])
            };
            cases.push((format!("subset-{subset}.{extension}"), bytes));
        }
        for index in 0..roles.len() {
            let mut methods = roles;
            methods[index].0 =
                vigor_scanner::masked!([60, 51, 34, 46, 47, 40, 63, 117, 21, 46, 50, 63, 40]);
            let bytes = if java {
                deep::java(&methods, &[])
            } else {
                deep::dex(&methods, &[])
            };
            cases.push((format!("owner-{index}.{extension}"), bytes));
        }
        let literals: Vec<_> = roles
            .iter()
            .flat_map(|(owner, name)| [*owner, *name])
            .collect();
        let bytes = if java {
            deep::java(&[], &literals)
        } else {
            deep::dex(&[], &literals)
        };
        cases.push((format!("documentation.{extension}"), bytes));
    }
    cases
}

#[test]
fn archive_correlations_cannot_cross_members_and_duplicate_capabilities_keep_their_weight() {
    let jr = java_roles();
    let dr = dex_roles();
    let jars = jar(&[deep::java(&jr[..1], &[]), deep::java(&jr[1..], &[])]);
    let apks = apk(&[deep::dex(&dr[..1], &[]), deep::dex(&dr[1..], &[])]);
    let a = JavaAnalyzer::analyze_jar(&jars).unwrap();
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
    let a = DexAnalyzer::analyze(&apks).unwrap();
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
    let full = deep::dex(&dr, &[]);
    let a = DexAnalyzer::analyze(&apk(&[full.clone(), full])).unwrap();
    assert_eq!(a.score, 35);
    assert_eq!(a.findings.len(), 1);
    assert_eq!(
        a.findings[0].rule_id,
        "apk.dex.api.hidden_api_memory_loader"
    );
    assert_eq!(a.findings[0].offset, None);
    assert!(a.findings[0].explanation.contains("classes0.dex"));
}

#[test]
fn expanded_synthetic_benign_corpus_has_zero_scores_findings_or_rule_matches() {
    let mut cases = method_controls();
    cases.push(("routine.exe".into(), indirect_pe(false)));
    cases.extend(
        pdf_controls()
            .into_iter()
            .enumerate()
            .map(|(i, b)| (format!("attachment-{i}.pdf"), b)),
    );
    cases.extend(
        office_controls()
            .into_iter()
            .enumerate()
            .map(|(i, b)| (format!("import-{i}.docx"), b)),
    );
    let jr = java_roles();
    let dr = dex_roles();
    cases.push((
        "split.jar".into(),
        jar(&[deep::java(&jr[..1], &[]), deep::java(&jr[1..], &[])]),
    ));
    cases.push((
        "split.apk".into(),
        apk(&[deep::dex(&dr[..1], &[]), deep::dex(&dr[1..], &[])]),
    ));
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let rules = builtin_rules();
    assert!(cases.len() >= 50);
    for (name, bytes) in &cases {
        let matches = rules.scan(bytes);
        assert!(matches.is_empty(), "{name}: {matches:?}");
        let report = scanner.scan_bytes(name, bytes).unwrap();
        corpus::assert_complete(&report, bytes);
        assert_eq!(
            report.files[0].score, 0,
            "{name}: {:?}",
            report.files[0].findings
        );
        assert!(
            report.files[0].findings.is_empty(),
            "{name}: {:?}",
            report.files[0].findings
        );
    }
}

#[test]
fn ordinary_documents_have_identical_directory_and_upload_verdicts() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let dir = TestDir::new("iteration47-directory");
    let class = deep::java(&[], &[]);
    let dex = deep::dex(&[], &[]);
    let cases = [
        (
            "guide.pdf",
            deep::pdf(&[b"<< /Contents (Ordinary guide) >>"]),
        ),
        (
            "guide.docx",
            office("<document/>", "<Relationships/>", "<p>Guide</p>"),
        ),
        ("guide.jar", jar(std::slice::from_ref(&class))),
        ("guide.apk", apk(std::slice::from_ref(&dex))),
        ("guide.class", class),
        ("guide.dex", dex),
        ("guide.exe", fixture::pe_minimal()),
    ];
    let mut expected = std::collections::BTreeMap::new();
    for (name, bytes) in &cases {
        expected.insert(dir.write(name, bytes), bytes);
    }
    let report = scanner.scan(dir.path()).unwrap();
    assert_eq!(report.summary.scanned, cases.len());
    assert_eq!(report.summary.errors, 0);
    for file in report.files {
        let bytes = expected.remove(&file.path).unwrap();
        let upload = scanner
            .scan_bytes(file.path.to_str().unwrap(), bytes)
            .unwrap();
        corpus::assert_complete(&upload, bytes);
        assert_eq!(file.status, FileStatus::Scanned);
        assert_eq!(file.bytes_scanned, bytes.len() as u64);
        assert_eq!(file.hashes, upload.files[0].hashes);
        assert_eq!(file.score, 0, "{:?}", file.path);
        assert_eq!(file.score, upload.files[0].score);
        assert!(file.findings.is_empty(), "{:?}", file.findings);
        assert_eq!(file.findings, upload.files[0].findings);
        assert_eq!(std::fs::read(file.path).unwrap(), *bytes);
    }
    assert!(expected.is_empty());
}

fn threats() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let java = deep::java(&java_roles(), &[]);
    let dex = deep::dex(&dex_roles(), &[]);
    vec![
        ("decoder.exe", indirect_pe(true), "disasm.api_hashing"),
        (
            "attachment.pdf",
            attachment(spec(), &fixture::pe_minimal(), true),
            "pdf.disguised_embedded_executable",
        ),
        (
            "active.docx",
            office(document(), relations(), html()),
            "office.imported_scriptlet",
        ),
        ("hidden.class", java.clone(), "java.encrypted_hidden_class"),
        ("hidden.jar", jar(&[java]), "java.encrypted_hidden_class"),
        (
            "hidden.dex",
            dex.clone(),
            "dex.api.hidden_api_memory_loader",
        ),
        (
            "hidden.apk",
            apk(&[dex]),
            "apk.dex.api.hidden_api_memory_loader",
        ),
    ]
}

#[test]
fn new_capabilities_reach_upload_reports_with_exact_hashes_and_unchanged_files() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let dir = TestDir::new("iteration47-threats");
    for (name, bytes, rule) in threats() {
        corpus::assert_detection(&scanner, &dir, name, &bytes, rule);
    }
}

#[test]
fn new_format_paths_survive_every_prefix_and_deterministic_corruption() {
    for (name, bytes, _) in threats() {
        let analyze = |data: &[u8]| match name.rsplit('.').next().unwrap() {
            "pdf" => {
                let _ = PdfAnalyzer::analyze(data);
            }
            "docx" => {
                let _ = OfficeAnalyzer::analyze(data);
            }
            "class" => {
                let _ = JavaAnalyzer::analyze(data);
            }
            "jar" => {
                let _ = JavaAnalyzer::analyze_jar(data);
            }
            "exe" => {
                let _ = vigor_scanner::parsers::pe::PeAnalyzer::analyze(data);
            }
            _ => {
                let _ = DexAnalyzer::analyze(data);
            }
        };
        for length in 0..=bytes.len() {
            analyze(&bytes[..length])
        }
        for step in 0..192 {
            let mut mutation = bytes.clone();
            let at = step * 17 % mutation.len();
            mutation[at] ^= (step + 1) as u8;
            analyze(&mutation);
        }
    }
}

#[test]
fn pdf_unicode_filenames_preserve_directional_spoofing_and_reject_malformed_units() {
    let name = vigor_scanner::masked!([
        52, 53, 46, 63, 41, 184, 218, 244, 60, 62, 42, 116, 63, 34, 63
    ]);
    for little in [false, true] {
        let mut units = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for unit in name.encode_utf16() {
            units.extend_from_slice(&if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        let hex: String = units.iter().map(|b| format!("{b:02x}")).collect();
        let specification = format!(
            "{}{}{}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122,
                117, 15, 28, 122, 102
            ]),
            hex,
            vigor_scanner::masked!([
                100, 122, 117, 28, 122, 114, 52, 53, 46, 63, 41, 116, 46, 34, 46, 115, 122, 117,
                31, 28, 122, 102, 102, 122, 117, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100,
                122, 100, 100
            ])
        );
        let bytes = attachment(&specification, &fixture::pe_minimal(), true);
        let a = PdfAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(a.score, 40);
        assert!(has(&a.findings, "pdf.disguised_embedded_executable"));
        assert_eq!(bytes[a.findings[0].offset.unwrap() as usize], b'<');
    }
    for unicode in ["feff00", "feffd800", "fffe00dc"] {
        let specification = format!(
            "{}{}{}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122,
                117, 15, 28, 122, 102
            ]),
            unicode,
            vigor_scanner::masked!([
                100, 122, 117, 31, 28, 122, 102, 102, 122, 117, 28, 122, 105, 122, 106, 122, 8,
                122, 100, 100, 122, 100, 100
            ])
        );
        assert!(
            PdfAnalyzer::analyze(&attachment(&specification, &fixture::pe_minimal(), true))
                .is_err()
        );
    }
}

#[test]
fn shared_pdf_dictionary_work_budget_bounds_repeated_indirect_file_specs() {
    let mut ef =
        vigor_scanner::masked!([102, 102, 122, 117, 28, 122, 105, 122, 106, 122, 8]).to_owned();
    for i in 0..5000 {
        ef.push_str(&format!(" /Note{i} 0"));
    }
    ef.push_str(" >>");
    let specification = vigor_scanner::masked!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117, 28,
        122, 114, 52, 53, 46, 63, 41, 116, 42, 62, 60, 116, 63, 34, 63, 115, 122, 117, 31, 28, 122,
        110, 122, 106, 122, 8, 122, 100, 100
    ]);
    let mut objects = vec![
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 100, 100
        ])
        .to_vec(),
        specification.as_bytes().to_vec(),
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 31, 55, 56, 63, 62, 62, 63, 62, 28, 51,
            54, 63, 122, 117, 22, 63, 52, 61, 46, 50, 122, 110, 122, 100, 100, 80, 41, 46, 40, 63,
            59, 55, 80, 62, 59, 46, 59, 80, 63, 52, 62, 41, 46, 40, 63, 59, 55
        ])
        .to_vec(),
        ef.into_bytes(),
    ];
    objects.extend((0..512).map(|_| specification.as_bytes().to_vec()));
    let bytes = deep::pdf(&objects.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let a = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
    assert!(a.issues.iter().any(|i| i.kind
        == vigor_scanner::parsers::AnalysisErrorKind::LimitExceeded
        && i.message.contains("embedded-file dictionary work limit")));
}

#[test]
fn imported_html_rejects_unterminated_trailing_markup_but_accepts_trailing_comments() {
    for tail in ["<unfinished", "<unfinished value='x>", "<!-- unfinished"] {
        let content = format!("{}{}", html(), tail);
        let a = OfficeAnalyzer::analyze(&office(document(), relations(), &content)).unwrap();
        assert!(!has(&a.findings, "office.imported_scriptlet"));
    }
    let content = format!(
        "{}{}",
        html(),
        vigor_scanner::masked!([
            122, 102, 123, 119, 119, 122, 53, 40, 62, 51, 52, 59, 40, 35, 122, 57, 53, 55, 55, 63,
            52, 46, 122, 119, 119, 100, 122, 80
        ])
    );
    assert!(has(
        &OfficeAnalyzer::analyze(&office(document(), relations(), &content))
            .unwrap()
            .findings,
        "office.imported_scriptlet"
    ));
}

fn indirect_pe(corroborated: bool) -> Vec<u8> {
    let mut pe = fixture::pe_minimal();
    pe[0x200..].fill(0xc3);
    let mut code = vigor_scanner::masked_bytes!([226]).to_vec();
    code.extend_from_slice(&(0x401007u32).to_le_bytes());
    code.extend_from_slice(vigor_scanner::masked_bytes!([165, 186]));
    if corroborated {
        // Segment-relative process-environment access, rotate/add hashing and
        // a backward XOR/rotate transform loop are synthetic static evidence.
        code.extend_from_slice(vigor_scanner::masked_bytes!([
            62, 251, 106, 90, 90, 90, 155, 146, 87, 217, 154, 91, 107, 154, 177, 172
        ]));
    }
    pe[0x200..0x200 + code.len()].copy_from_slice(&code);
    pe
}

#[test]
fn recovered_pe_transfers_reach_parser_cfg_and_keep_ordinary_indirect_code_clean() {
    use vigor_scanner::parsers::pe::PeAnalyzer;
    let pe = indirect_pe(false);
    let a = PeAnalyzer::analyze(&pe).unwrap();
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
    assert_eq!(
        a.code_analysis[0].instructions[1].branch_target,
        Some(0x401007)
    );
    assert!(
        a.code_analysis[0]
            .cfg_edges
            .iter()
            .any(|e| e.source == 0x401005 && e.target == 0x401007)
    );
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let report = scanner.scan_bytes("routine.exe", &pe).unwrap();
    assert_eq!(report.files[0].score, 0);
    assert!(report.files[0].findings.is_empty());
}
