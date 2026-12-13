//! Synthetic format correlations, benign controls and scanner evidence.
use crate::{
    fixture::{self, ZipEntry, deep, zip},
    pe_fixture,
    support::TestDir,
};
use std::io::Cursor;
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner,
    hashes::StreamingHasher,
    parsers::{dex::DexAnalyzer, java::JavaAnalyzer, office::OfficeAnalyzer, pdf::PdfAnalyzer},
    report::{render_html, render_json},
    rules::builtin_rules,
};

fn has(findings: &[vigor_scanner::Finding], rule: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule)
}
fn catalog() -> &'static str {
    vigor_scanner::masked!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21, 42,
        63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 100, 100
    ])
}
fn launch() -> &'static str {
    vigor_scanner::masked!([
        102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 28, 122, 105, 122, 106,
        122, 8, 122, 100, 100
    ])
}
fn spec() -> &'static str {
    vigor_scanner::masked!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117, 28,
        122, 114, 47, 46, 51, 54, 51, 46, 35, 116, 63, 34, 63, 115, 122, 117, 31, 28, 122, 102,
        102, 122, 117, 28, 122, 110, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
    ])
}
fn stream(payload: &[u8], encoded: bool) -> Vec<u8> {
    let data = if encoded {
        let mut hex = payload
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into_bytes();
        hex.push(b'>');
        hex
    } else {
        payload.to_vec()
    };
    let filter = if encoded {
        vigor_scanner::masked!([
            117, 28, 51, 54, 46, 63, 40, 122, 117, 27, 9, 25, 19, 19, 18, 63, 34, 30, 63, 57, 53,
            62, 63
        ])
    } else {
        ""
    };
    let mut object = format!(
        "{} {} {}{}",
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 31, 55, 56, 63, 62, 62, 63, 62, 28, 51,
            54, 63, 122, 117, 22, 63, 52, 61, 46, 50
        ]),
        data.len(),
        filter,
        vigor_scanner::masked!([122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80])
    )
    .into_bytes();
    object.extend_from_slice(&data);
    object.extend_from_slice(
        vigor_scanner::masked!([80, 63, 52, 62, 41, 46, 40, 63, 59, 55]).as_bytes(),
    );
    object
}
fn pdf_with(root: &str, action: &str, file: &str, payload: &[u8], extra: &[&[u8]]) -> Vec<u8> {
    let stream = stream(payload, true);
    let mut objects = vec![root.as_bytes(), action.as_bytes(), file.as_bytes(), &stream];
    objects.extend_from_slice(extra);
    deep::pdf(&objects)
}
fn launch_pdf() -> Vec<u8> {
    pdf_with(catalog(), launch(), spec(), &fixture::pe_minimal(), &[])
}
fn document() -> &'static str {
    vigor_scanner::masked!([
        102, 45, 96, 62, 53, 57, 47, 55, 63, 52, 46, 100, 102, 45, 96, 56, 53, 62, 35, 100, 102,
        45, 96, 59, 54, 46, 25, 50, 47, 52, 49, 122, 40, 96, 51, 62, 103, 125, 51, 55, 42, 53, 40,
        46, 107, 125, 117, 100, 102, 117, 45, 96, 56, 53, 62, 35, 100, 102, 117, 45, 96, 62, 53,
        57, 47, 55, 63, 52, 46, 100
    ])
}
fn relations() -> &'static str {
    vigor_scanner::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59, 46, 51,
        53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 51, 55, 42, 53, 40, 46, 107, 125, 122, 14,
        35, 42, 63, 103, 125, 50, 46, 46, 42, 96, 117, 117, 41, 57, 50, 63, 55, 59, 41, 116, 53,
        42, 63, 52, 34, 55, 54, 60, 53, 40, 55, 59, 46, 41, 116, 53, 40, 61, 117, 53, 60, 60, 51,
        57, 63, 30, 53, 57, 47, 55, 63, 52, 46, 117, 104, 106, 106, 108, 117, 40, 63, 54, 59, 46,
        51, 53, 52, 41, 50, 51, 42, 41, 117, 59, 28, 25, 50, 47, 52, 49, 125, 122, 14, 59, 40, 61,
        63, 46, 103, 125, 57, 53, 52, 46, 63, 52, 46, 117, 42, 40, 53, 56, 63, 116, 50, 46, 55, 54,
        125, 117, 100, 102, 117, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
    ])
}
fn html() -> &'static str {
    vigor_scanner::masked!([
        102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 51, 60, 40, 59, 55, 63, 122, 41,
        40, 57, 103, 125, 55, 41, 119, 55, 41, 62, 46, 96, 117, 51, 62, 117, 51, 52, 63, 40, 46,
        119, 60, 51, 34, 46, 47, 40, 63, 125, 100, 102, 117, 51, 60, 40, 59, 55, 63, 100, 102, 117,
        56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100
    ])
}
fn office_with(doc: &str, rel: &str, html: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored(
            "[Content_Types].xml",
            vigor_scanner::masked!([102, 14, 35, 42, 63, 41, 117, 100]).as_bytes(),
        ),
        ZipEntry::deflated("word/document.xml", doc.as_bytes()),
        ZipEntry::deflated("word/_rels/document.xml.rels", rel.as_bytes()),
        ZipEntry::deflated("word/content/probe.html", html.as_bytes()),
    ])
}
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
                62, 63, 60, 51, 52, 63, 18, 51, 62, 62, 63, 52, 25, 54, 59, 41, 41, 13, 51, 46, 50,
                25, 54, 59, 41, 41, 30, 59, 46, 59
            ]),
        ),
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 51, 52, 44, 53, 49, 63, 117, 23, 63, 46,
                50, 53, 62, 18, 59, 52, 62, 54, 63, 41, 126, 22, 53, 53, 49, 47, 42
            ]),
            vigor_scanner::masked!([60, 51, 52, 62, 12, 51, 40, 46, 47, 59, 54]),
        ),
    ]
}
fn dex_roles() -> [(&'static str, &'static str); 3] {
    [
        (
            vigor_scanner::masked!([
                22, 48, 59, 44, 59, 34, 117, 57, 40, 35, 42, 46, 53, 117, 25, 51, 42, 50, 63, 40,
                97
            ]),
            vigor_scanner::masked!([62, 53, 28, 51, 52, 59, 54]),
        ),
        (
            vigor_scanner::masked!([
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 28, 51,
                54, 63, 97
            ]),
            vigor_scanner::masked!([54, 53, 59, 62, 30, 63, 34]),
        ),
        (
            vigor_scanner::masked!([
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 28, 51,
                54, 63, 97
            ]),
            vigor_scanner::masked!([54, 53, 59, 62, 25, 54, 59, 41, 41]),
        ),
    ]
}
fn apk(members: &[Vec<u8>]) -> Vec<u8> {
    let names: Vec<_> = (0..members.len())
        .map(|i| {
            if i == 0 {
                "classes.dex".to_owned()
            } else {
                format!("classes{}.dex", i + 1)
            }
        })
        .collect();
    let mut entries = vec![ZipEntry::stored(
        "AndroidManifest.xml",
        vigor_scanner::masked!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]).as_bytes(),
    )];
    entries.extend(
        names
            .iter()
            .zip(members)
            .map(|(name, data)| ZipEntry::deflated(name, data)),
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
        .map(|(name, data)| ZipEntry::deflated(name, data))
        .collect::<Vec<_>>())
}

#[test]
fn automatic_pdf_launch_requires_exact_embedded_pe_and_typed_action_edges() {
    for encoded in [false, true] {
        let stream = stream(&fixture::pe_minimal(), encoded);
        for (root, action, extra) in [
            (catalog(), launch(), vec![]),
            (
                vigor_scanner::masked!([
                    102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122,
                    117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9, 122,
                    117, 22, 59, 47, 52, 57, 50, 122, 117, 28, 122, 105, 122, 106, 122, 8, 122,
                    100, 100, 122, 100, 100
                ]),
                vigor_scanner::masked!([52, 47, 54, 54]),
                vec![],
            ),
            (
                catalog(),
                vigor_scanner::masked!([
                    102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 122, 117, 30, 122, 1, 106,
                    122, 117, 28, 51, 46, 7, 122, 117, 20, 63, 34, 46, 122, 102, 102, 122, 117, 9,
                    122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 28, 122, 105, 122, 106, 122, 8,
                    122, 100, 100, 122, 100, 100
                ]),
                vec![],
            ),
            (
                catalog(),
                vigor_scanner::masked!([
                    102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 122, 117, 30, 122, 1, 106,
                    122, 117, 28, 51, 46, 7, 122, 117, 20, 63, 34, 46, 122, 111, 122, 106, 122, 8,
                    122, 100, 100
                ]),
                vec![
                    vigor_scanner::masked!([
                        1, 104, 122, 106, 122, 8, 122, 102, 102, 122, 117, 9, 122, 117, 22, 59, 47,
                        52, 57, 50, 122, 117, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100, 7
                    ])
                    .as_bytes(),
                ],
            ),
            (
                catalog(),
                vigor_scanner::masked!([
                    102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 122, 117, 30, 122, 1, 106,
                    122, 117, 28, 51, 46, 7, 122, 117, 20, 63, 34, 46, 122, 1, 111, 122, 106, 122,
                    8, 122, 111, 122, 106, 122, 8, 7, 122, 100, 100
                ]),
                vec![launch().as_bytes()],
            ),
        ] {
            let mut objects = vec![
                root.as_bytes(),
                action.as_bytes(),
                spec().as_bytes(),
                &stream,
            ];
            objects.extend(extra);
            let bytes = deep::pdf(&objects);
            let a = PdfAnalyzer::analyze(&bytes).unwrap();
            assert!(a.complete, "{:?}", a.issues);
            let findings: Vec<_> = a
                .findings
                .iter()
                .filter(|f| f.rule_id == "pdf.automatic_embedded_executable")
                .collect();
            assert_eq!(findings.len(), 1, "{:?}", a.findings);
            let offset = findings[0].offset.unwrap() as usize;
            assert_eq!(
                &bytes[offset..offset + 2],
                vigor_scanner::masked!([102, 102]).as_bytes()
            );
            assert!(a.score >= 40);
        }
    }
}

#[test]
fn pdf_launch_rejects_destinations_metadata_missing_and_ambiguous_roles() {
    let pe = fixture::pe_minimal();
    let mut cases = Vec::new();
    for root in [
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 23, 63, 46, 59, 62, 59, 46, 59, 122, 117,
            21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 19,
            52, 60, 53, 122, 102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104,
            122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21,
            42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 1, 104, 122, 106, 122, 8, 122, 117, 28, 51,
            46, 7, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21,
            42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 117, 21, 42, 63,
            52, 27, 57, 46, 51, 53, 52, 122, 105, 122, 106, 122, 8, 122, 100, 100
        ]),
    ] {
        cases.push(pdf_with(root, launch(), spec(), &pe, &[]));
    }
    for action in [
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 122, 117, 28, 122, 105, 122, 106, 122,
            8, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 28, 122, 111, 122,
            106, 122, 8, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 19, 52, 60, 53, 122,
            102, 102, 122, 117, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 28, 122, 105, 122,
            106, 122, 8, 122, 117, 28, 122, 111, 122, 106, 122, 8, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 9, 122, 117, 29, 53,
            14, 53, 122, 117, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 122, 117, 30, 122, 1, 105, 122, 106,
            122, 8, 122, 117, 28, 51, 46, 7, 122, 117, 20, 63, 34, 46, 122, 104, 122, 106, 122, 8,
            122, 100, 100
        ]),
    ] {
        cases.push(pdf_with(catalog(), action, spec(), &pe, &[]));
    }
    for file in [
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            28, 122, 114, 47, 46, 51, 54, 51, 46, 35, 116, 63, 34, 63, 115, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 23, 63, 46, 59, 62, 59, 46, 59, 122, 117,
            31, 28, 122, 102, 102, 122, 117, 28, 122, 110, 122, 106, 122, 8, 122, 100, 100, 122,
            100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            31, 28, 122, 102, 102, 122, 117, 28, 122, 110, 122, 106, 122, 8, 122, 117, 28, 122,
            111, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            31, 28, 122, 102, 102, 122, 117, 15, 28, 122, 111, 122, 106, 122, 8, 122, 117, 28, 122,
            110, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 28, 51, 54, 63, 41, 42, 63, 57, 122, 117,
            31, 28, 122, 102, 102, 122, 117, 28, 122, 110, 122, 106, 122, 8, 122, 100, 100, 122,
            117, 31, 28, 122, 102, 102, 122, 117, 28, 122, 111, 122, 106, 122, 8, 122, 100, 100,
            122, 100, 100
        ]),
    ] {
        cases.push(pdf_with(catalog(), launch(), file, &pe, &[]));
    }
    cases.push(pdf_with(
        catalog(),
        launch(),
        spec(),
        vigor_scanner::masked!([
            21, 40, 62, 51, 52, 59, 40, 35, 122, 59, 46, 46, 59, 57, 50, 55, 63, 52, 46
        ])
        .as_bytes(),
        &[],
    ));
    cases.push(pdf_with(catalog(), launch(), spec(), &pe[..64], &[]));
    let text = String::from_utf8(launch_pdf()).unwrap();
    for (from, to) in [
        ("4 0 obj", "3 0 obj"),
        ("3 0 obj", "2 0 obj"),
        (
            vigor_scanner::masked!([27, 9, 25, 19, 19, 18, 63, 34, 30, 63, 57, 53, 62, 63]),
            vigor_scanner::masked!([
                15, 52, 41, 47, 42, 42, 53, 40, 46, 63, 62, 28, 51, 54, 46, 63, 40
            ]),
        ),
        (
            vigor_scanner::masked!([
                117, 14, 35, 42, 63, 122, 117, 31, 55, 56, 63, 62, 62, 63, 62, 28, 51, 54, 63
            ]),
            vigor_scanner::masked!([
                117, 14, 35, 42, 63, 122, 117, 23, 63, 46, 59, 62, 59, 46, 59
            ]),
        ),
    ] {
        cases.push(text.replace(from, to).into_bytes());
    }
    for bytes in cases {
        let a = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(
            !has(&a.findings, "pdf.automatic_embedded_executable"),
            "{:?}",
            a.findings
        );
    }
}

#[test]
fn imported_protocols_require_an_automatic_element_in_the_exact_active_html_part() {
    for content in [
        html(),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 51, 60, 40, 59, 55, 63, 122,
            41, 40, 57, 103, 125, 122, 23, 124, 121, 98, 105, 97, 119, 23, 41, 30, 46, 96, 117, 51,
            62, 117, 51, 52, 63, 40, 46, 119, 60, 51, 34, 46, 47, 40, 63, 122, 125, 100, 102, 117,
            51, 60, 40, 59, 55, 63, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54,
            100
        ]),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 53, 56, 48, 63, 57, 46, 122,
            62, 59, 46, 59, 103, 125, 55, 50, 46, 55, 54, 96, 50, 46, 46, 42, 41, 96, 117, 117, 63,
            34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 51, 52, 63, 40, 46, 125, 100, 102,
            117, 53, 56, 48, 63, 57, 46, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55,
            54, 100
        ]),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 51, 60, 40, 59, 55, 63, 122,
            41, 40, 57, 103, 125, 41, 63, 59, 40, 57, 50, 119, 55, 41, 96, 43, 47, 63, 40, 35, 103,
            51, 52, 63, 40, 46, 125, 100, 102, 117, 51, 60, 40, 59, 55, 63, 100, 102, 51, 60, 40,
            59, 55, 63, 122, 41, 40, 57, 103, 125, 41, 63, 59, 40, 57, 50, 119, 55, 41, 96, 43, 47,
            63, 40, 35, 103, 51, 52, 63, 40, 46, 125, 100, 102, 117, 51, 60, 40, 59, 55, 63, 100,
            102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100
        ]),
    ] {
        let a = OfficeAnalyzer::analyze(&office_with(document(), relations(), content)).unwrap();
        assert!(a.complete);
        assert_eq!(a.score, 40, "{:?}", a.findings);
        assert_eq!(a.findings.len(), 1);
        assert!(has(&a.findings, "office.imported_protocol_handler"));
        assert_eq!(a.urls.len(), 1);
        assert_eq!(a.findings[0].offset, None);
        assert!(
            a.findings[0]
                .explanation
                .contains("word/content/probe.html")
        );
    }
    for content in [
        html().replace("iframe", "a"),
        html().replace("src=", "title="),
        html().replace(
            vigor_scanner::masked!([55, 41, 119, 55, 41, 62, 46, 96]),
            "https:",
        ),
        html().replace(
            vigor_scanner::masked!([55, 41, 119, 55, 41, 62, 46, 96]),
            vigor_scanner::masked!([34, 119, 55, 41, 119, 55, 41, 62, 46, 96]),
        ),
        html().replace(
            vigor_scanner::masked!([
                55, 41, 119, 55, 41, 62, 46, 96, 117, 51, 62, 117, 51, 52, 63, 40, 46, 119, 60, 51,
                34, 46, 47, 40, 63
            ]),
            vigor_scanner::masked!([55, 41, 119, 55, 41, 62, 46, 96]),
        ),
        format!(
            "{}{}{}",
            vigor_scanner::masked!([
                102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 123, 119, 119, 122
            ]),
            html(),
            vigor_scanner::masked!([
                122, 119, 119, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100
            ])
        ),
        format!(
            "{}{}",
            html(),
            vigor_scanner::masked!([102, 47, 52, 60, 51, 52, 51, 41, 50, 63, 62])
        ),
        html().replace(
            "src=",
            vigor_scanner::masked!([
                41, 40, 57, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63,
                116, 46, 63, 41, 46, 125, 122, 41, 40, 57, 103
            ]),
        ),
        html().replace("</body>", ""),
    ] {
        let a = OfficeAnalyzer::analyze(&office_with(document(), relations(), &content)).unwrap();
        assert_eq!(a.score, 0, "{:?}", a.findings);
    }
    for (doc, rel) in [
        (
            document().replace("import1", "unused"),
            relations().to_owned(),
        ),
        (
            document().to_owned(),
            relations().replace("aFChunk", "hyperlink"),
        ),
        (
            document().to_owned(),
            relations().replace("Id='import1'", "Id='import1' Id='other'"),
        ),
        (
            document().to_owned(),
            relations().replace("content/probe.html", "../outside.html"),
        ),
    ] {
        let a = OfficeAnalyzer::analyze(&office_with(&doc, &rel, html())).unwrap();
        assert!(!has(&a.findings, "office.imported_protocol_handler"));
    }
}

#[test]
fn encrypted_loader_variants_resolve_exact_owners_and_preserve_apk_weights() {
    for definition in [
        vigor_scanner::masked!([
            62, 63, 60, 51, 52, 63, 18, 51, 62, 62, 63, 52, 25, 54, 59, 41, 41
        ]),
        vigor_scanner::masked!([
            62, 63, 60, 51, 52, 63, 18, 51, 62, 62, 63, 52, 25, 54, 59, 41, 41, 13, 51, 46, 50, 25,
            54, 59, 41, 41, 30, 59, 46, 59
        ]),
    ] {
        for lookup in [
            vigor_scanner::masked!([60, 51, 52, 62, 9, 46, 59, 46, 51, 57]),
            vigor_scanner::masked!([60, 51, 52, 62, 12, 51, 40, 46, 47, 59, 54]),
        ] {
            let mut roles = java_roles();
            roles[1].1 = definition;
            roles[2].1 = lookup;
            let bytes = deep::java(&roles, &[]);
            let a = JavaAnalyzer::analyze(&bytes).unwrap();
            assert_eq!(a.score, 35);
            assert_eq!(a.findings.len(), 1);
            assert!(has(&a.findings, "java.encrypted_hidden_class"));
            assert_eq!(bytes[a.findings[0].offset.unwrap() as usize], 10);
        }
    }
    for resolve in [
        vigor_scanner::masked!([54, 53, 59, 62, 25, 54, 59, 41, 41]),
        vigor_scanner::masked!([
            54, 53, 59, 62, 25, 54, 59, 41, 41, 24, 51, 52, 59, 40, 35, 20, 59, 55, 63
        ]),
    ] {
        let mut roles = dex_roles();
        roles[2].1 = resolve;
        let bytes = deep::dex(&roles, &[]);
        let a = DexAnalyzer::analyze(&bytes).unwrap();
        assert!(a.complete);
        assert_eq!(a.score, 35);
        assert_eq!(a.findings.len(), 1);
        assert!(has(&a.findings, "dex.api.encrypted_dexfile_loader"));
        let table = u32::from_le_bytes(bytes[92..96].try_into().unwrap()) as u64;
        assert_eq!(a.findings[0].offset, Some(table + 8));
        let a = DexAnalyzer::analyze(&apk(&[bytes.clone(), bytes])).unwrap();
        assert_eq!(a.score, 35);
        assert_eq!(a.findings.len(), 1);
        assert_eq!(
            a.findings[0].rule_id,
            "apk.dex.api.encrypted_dexfile_loader"
        );
        assert_eq!(a.findings[0].offset, None);
        assert!(a.findings[0].explanation.contains("classes.dex"));
    }
}

fn benign_cases() -> Vec<(String, Vec<u8>)> {
    let mut cases = Vec::new();
    for omitted in 0..3 {
        let jr = java_roles();
        let dr = dex_roles();
        let java: Vec<_> = jr
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != omitted)
            .map(|(_, r)| *r)
            .collect();
        let dex: Vec<_> = dr
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != omitted)
            .map(|(_, r)| *r)
            .collect();
        cases.push((format!("missing{omitted}.class"), deep::java(&java, &[])));
        cases.push((format!("missing{omitted}.dex"), deep::dex(&dex, &[])));
        let mut jr = jr;
        let mut dr = dr;
        jr[omitted].0 = vigor_scanner::masked!([
            60, 51, 34, 46, 47, 40, 63, 117, 21, 40, 62, 51, 52, 59, 40, 35, 27, 42, 51
        ]);
        dr[omitted].0 = vigor_scanner::masked!([
            22, 60, 51, 34, 46, 47, 40, 63, 117, 21, 40, 62, 51, 52, 59, 40, 35, 27, 42, 51, 97
        ]);
        cases.push((format!("owner{omitted}.class"), deep::java(&jr, &[])));
        cases.push((format!("owner{omitted}.dex"), deep::dex(&dr, &[])));
        let mut jr = java_roles();
        let mut dr = dex_roles();
        jr[omitted].1 = vigor_scanner::masked!([
            53, 40, 62, 51, 52, 59, 40, 35, 21, 42, 63, 40, 59, 46, 51, 53, 52
        ]);
        dr[omitted].1 = vigor_scanner::masked!([
            53, 40, 62, 51, 52, 59, 40, 35, 21, 42, 63, 40, 59, 46, 51, 53, 52
        ]);
        cases.push((format!("name{omitted}.class"), deep::java(&jr, &[])));
        cases.push((format!("name{omitted}.dex"), deep::dex(&dr, &[])));
    }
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
    cases.push((
        "words.class".into(),
        deep::java(&[], &[jr[0].0, jr[0].1, jr[1].0, jr[1].1, jr[2].0, jr[2].1]),
    ));
    cases.push((
        "words.dex".into(),
        deep::dex(&[], &[dr[0].0, dr[0].1, dr[1].0, dr[1].1, dr[2].0, dr[2].1]),
    ));
    cases.push((
        "attachment.pdf".into(),
        pdf_with(
            vigor_scanner::masked!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 100,
                100
            ]),
            vigor_scanner::masked!([52, 47, 54, 54]),
            spec(),
            &fixture::pe_minimal(),
            &[],
        ),
    ));
    for (i, content) in [
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 51, 60, 40, 59, 55, 63, 122,
            41, 40, 57, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63,
            116, 46, 63, 41, 46, 117, 51, 52, 63, 40, 46, 125, 100, 102, 117, 51, 60, 40, 59, 55,
            63, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100
        ]),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 59, 122, 50, 40, 63, 60, 103,
            125, 55, 41, 119, 55, 41, 62, 46, 96, 117, 51, 62, 117, 51, 52, 63, 40, 46, 119, 60,
            51, 34, 46, 47, 40, 63, 125, 100, 8, 63, 60, 63, 40, 63, 52, 57, 63, 122, 62, 53, 57,
            47, 55, 63, 52, 46, 59, 46, 51, 53, 52, 102, 117, 59, 100, 102, 117, 56, 53, 62, 35,
            100, 102, 117, 50, 46, 55, 54, 100
        ]),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 42, 100, 124, 54, 46, 97, 51,
            60, 40, 59, 55, 63, 122, 41, 40, 57, 103, 125, 55, 41, 119, 55, 41, 62, 46, 96, 117,
            51, 62, 117, 51, 52, 63, 40, 46, 119, 60, 51, 34, 46, 47, 40, 63, 125, 124, 61, 46, 97,
            102, 117, 42, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100
        ]),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 123, 119, 119, 122, 102, 51,
            60, 40, 59, 55, 63, 122, 41, 40, 57, 103, 125, 41, 63, 59, 40, 57, 50, 119, 55, 41, 96,
            43, 47, 63, 40, 35, 103, 51, 52, 63, 40, 46, 125, 100, 102, 117, 51, 60, 40, 59, 55,
            63, 100, 122, 119, 119, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54,
            100
        ]),
    ]
    .iter()
    .enumerate()
    {
        cases.push((
            format!("ordinary{i}.docx"),
            office_with(document(), relations(), content),
        ));
    }
    cases.push(("routine-rip.exe".into(), rip_pe(false)));
    for (i, content) in srcdoc_controls().iter().enumerate() {
        cases.push((
            format!("inline{i}.docx"),
            office_with(document(), relations(), content),
        ));
    }
    cases
}

#[test]
fn expanded_benign_corpus_has_zero_scores_findings_or_builtin_rule_matches() {
    let cases = benign_cases();
    assert!(cases.len() >= 30);
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let rules = builtin_rules();
    let dir = TestDir::new("iteration51-benign");
    for (name, bytes) in &cases {
        assert!(rules.scan(bytes).is_empty(), "{name}");
        let report = scanner.scan_bytes(name, bytes).unwrap();
        assert_eq!(report.summary.errors, 0, "{name}");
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
        dir.write(name, bytes);
    }
    let report = scanner.scan(dir.path()).unwrap();
    assert_eq!(report.summary.errors, 0);
    assert_eq!(report.files.len(), cases.len());
    assert!(
        report
            .files
            .iter()
            .all(|f| f.score == 0 && f.findings.is_empty())
    );
}

fn threats() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let java = deep::java(&java_roles(), &[]);
    let dex = deep::dex(&dex_roles(), &[]);
    vec![
        (
            "launch.pdf",
            launch_pdf(),
            "pdf.automatic_embedded_executable",
        ),
        (
            "import.docx",
            office_with(document(), relations(), html()),
            "office.imported_protocol_handler",
        ),
        (
            "encrypted.class",
            java.clone(),
            "java.encrypted_hidden_class",
        ),
        ("encrypted.jar", jar(&[java]), "java.encrypted_hidden_class"),
        (
            "encrypted.dex",
            dex.clone(),
            "dex.api.encrypted_dexfile_loader",
        ),
        (
            "encrypted.apk",
            apk(&[dex]),
            "apk.dex.api.encrypted_dexfile_loader",
        ),
    ]
}

#[test]
fn new_capabilities_reach_reports_with_complete_hashes_and_unchanged_source_bytes() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    for (name, bytes, rule) in threats() {
        // Decode active-document/code fixtures only in memory. The benign
        // corpus separately verifies the disk scanner and unchanged inputs.
        let original = bytes.clone();
        let report = scanner.scan_bytes(name, &bytes).unwrap();
        let mut hasher = StreamingHasher::new();
        hasher.update(&bytes);
        let hashes = hasher.finalize();
        assert_eq!(report.summary.errors, 0, "{name}");
        assert_eq!(report.summary.scanned, 1, "{name}");
        assert_eq!(report.summary.skipped, 0, "{name}");
        let f = report.files.first().unwrap();
        assert_eq!(report.files.len(), 1);
        assert_eq!(f.status, FileStatus::Scanned);
        assert_eq!(f.hashes.as_ref(), Some(&hashes));
        assert!(has(&f.findings, rule), "{name}: {:?}", f.findings);
        assert!(render_json(&report).contains(rule), "{name}");
        assert!(render_html(&report).contains(rule), "{name}");
        assert_eq!(bytes, original);
    }
}

#[test]
fn reader_paths_preserve_new_parser_evidence() {
    let pdf = launch_pdf();
    assert_eq!(
        PdfAnalyzer::analyze(&pdf),
        PdfAnalyzer::analyze_reader(&mut Cursor::new(&pdf), pdf.len() as u64)
    );
    let office = office_with(document(), relations(), html());
    assert_eq!(
        OfficeAnalyzer::analyze(&office),
        OfficeAnalyzer::analyze_reader(&mut Cursor::new(&office), office.len() as u64)
    );
    let java = deep::java(&java_roles(), &[]);
    assert_eq!(
        JavaAnalyzer::analyze(&java),
        JavaAnalyzer::analyze_reader(&mut Cursor::new(&java), java.len() as u64)
    );
    let dex = deep::dex(&dex_roles(), &[]);
    assert_eq!(
        DexAnalyzer::analyze(&dex),
        DexAnalyzer::analyze_reader(&mut Cursor::new(&dex), dex.len() as u64)
    );
}

#[test]
fn new_format_paths_survive_every_prefix_and_deterministic_corruption() {
    for (name, bytes, _) in threats() {
        let inspect = |data: &[u8]| match name.rsplit('.').next().unwrap() {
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
            _ => {
                let _ = DexAnalyzer::analyze(data);
            }
        };
        for end in 0..=bytes.len() {
            inspect(&bytes[..end]);
        }
        for step in 0..128 {
            let mut mutation = bytes.clone();
            mutation[step * 13 % bytes.len()] ^= (step + 1) as u8;
            inspect(&mutation);
        }
    }
}

#[test]
fn indirect_next_arrays_reject_missing_terminators_and_trailing_values_before_scoring() {
    for actions in [
        vigor_scanner::masked!([
            1, 102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 28, 122, 105,
            122, 106, 122, 8, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            1, 102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 28, 122, 105,
            122, 106, 122, 8, 122, 100, 100, 7, 122, 117, 21, 46, 50, 63, 40, 122, 1, 7, 7
        ]),
        vigor_scanner::masked!([
            1, 102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 117, 28, 122, 105,
            122, 106, 122, 8, 122, 100, 100, 7, 7
        ]),
    ] {
        let bytes = pdf_with(
            catalog(),
            vigor_scanner::masked!([
                102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 122, 117, 30, 122, 1, 106, 122,
                117, 28, 51, 46, 7, 122, 117, 20, 63, 34, 46, 122, 111, 122, 106, 122, 8, 122, 100,
                100
            ]),
            spec(),
            &fixture::pe_minimal(),
            &[actions.as_bytes()],
        );
        let a = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(!has(&a.findings, "pdf.automatic_embedded_executable"));
    }
}

fn srcdoc_controls() -> [&'static str; 2] {
    [
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 51, 60, 40, 59, 55, 63, 122,
            41, 40, 57, 62, 53, 57, 103, 125, 102, 42, 100, 21, 40, 62, 51, 52, 59, 40, 35, 122,
            51, 52, 54, 51, 52, 63, 122, 62, 53, 57, 47, 55, 63, 52, 46, 102, 117, 42, 100, 125,
            122, 41, 40, 57, 103, 125, 55, 41, 119, 55, 41, 62, 46, 96, 117, 51, 62, 117, 51, 52,
            63, 40, 46, 119, 60, 51, 34, 46, 47, 40, 63, 125, 100, 102, 117, 51, 60, 40, 59, 55,
            63, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100
        ]),
        vigor_scanner::masked!([
            102, 50, 46, 55, 54, 100, 102, 56, 53, 62, 35, 100, 102, 51, 60, 40, 59, 55, 63, 122,
            41, 40, 57, 103, 125, 41, 63, 59, 40, 57, 50, 119, 55, 41, 96, 43, 47, 63, 40, 35, 103,
            51, 52, 63, 40, 46, 125, 122, 41, 40, 57, 62, 53, 57, 103, 125, 125, 100, 102, 117, 51,
            60, 40, 59, 55, 63, 100, 102, 117, 56, 53, 62, 35, 100, 102, 117, 50, 46, 55, 54, 100
        ]),
    ]
}

#[test]
fn inline_frame_documents_override_protocol_fallback_urls() {
    for html in srcdoc_controls() {
        let a = OfficeAnalyzer::analyze(&office_with(document(), relations(), html)).unwrap();
        assert!(a.complete);
        assert_eq!(a.score, 0, "{:?}", a.findings);
        assert!(a.findings.is_empty());
    }
}

fn rip_pe(corroborated: bool) -> Vec<u8> {
    let mut pe = pe_fixture::minimal(true);
    pe[0x200..0x400].fill(0xc3);
    let mut code = vigor_scanner::masked_bytes!([18, 215, 95, 88, 90, 90, 90, 165, 186]).to_vec();
    if corroborated {
        code.extend_from_slice(vigor_scanner::masked_bytes!([
            63, 18, 209, 94, 127, 58, 90, 90, 90, 155, 154, 105, 91, 146, 107, 154, 155, 154, 91,
            177, 163
        ]));
    }
    pe[0x200..0x200 + code.len()].copy_from_slice(&code);
    pe
}

#[test]
fn rip_dispatch_and_normalized_hashes_reach_pe_analysis_and_scanner_reports() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    for corroborated in [false, true] {
        let bytes = rip_pe(corroborated);
        let a = vigor_scanner::parsers::pe::PeAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(
            a.code_analysis[0].instructions[1].branch_target,
            Some(0x1_4000_1009)
        );
        assert!(
            a.code_analysis[0]
                .cfg_edges
                .iter()
                .any(|edge| { edge.source == 0x1_4000_1007 && edge.target == 0x1_4000_1009 })
        );
        let report = scanner.scan_bytes("dispatch.exe", &bytes).unwrap();
        let rule = "disasm.shellcode_loader";
        assert_eq!(has(&report.files[0].findings, rule), corroborated);
        if corroborated {
            assert!(render_json(&report).contains(rule));
            assert!(render_html(&report).contains(rule));
        } else {
            assert_eq!(report.files[0].score, 0);
            assert!(report.files[0].findings.is_empty());
        }
    }
}

#[test]
fn automatic_pdf_action_traversal_has_an_explicit_shared_work_bound() {
    let mut objects = vec![catalog().as_bytes().to_vec()];
    for index in 2..=4100 {
        objects.push(
            format!(
                "{} {} {}",
                vigor_scanner::masked!([
                    102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 122, 117, 30, 122, 1, 106,
                    122, 117, 28, 51, 46, 7, 122, 117, 20, 63, 34, 46
                ]),
                index + 1,
                vigor_scanner::masked!([106, 122, 8, 122, 100, 100])
            )
            .into_bytes(),
        );
    }
    objects.push(
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 29, 53, 14, 53, 122, 117, 30, 122, 1, 106, 122, 117,
            28, 51, 46, 7, 122, 100, 100
        ])
        .as_bytes()
        .to_vec(),
    );
    let bytes = deep::pdf(&objects.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let a = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(!a.complete);
    assert!(
        a.issues
            .iter()
            .any(|i| i.message.contains("embedded launch action limit"))
    );
    assert!(!has(&a.findings, "pdf.automatic_embedded_executable"));
}
