//! Inert cross-format capability and benign-control regression corpus.
//! Navigation dictionaries and formula fragments are decoded only at runtime;
//! their plaintext must not be embedded in the integration-test executable.
use crate::{
    fixture::{self, ZipEntry, deep, zip},
    support::TestDir,
};
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner,
    hashes::StreamingHasher,
    parsers::{dex::DexAnalyzer, java::JavaAnalyzer, office::OfficeAnalyzer, pdf::PdfAnalyzer},
    report::{render_html, render_json},
    rules::builtin_rules,
};

fn java_methods() -> [(&'static str, &'static str); 3] {
    [
        (
            vigor_scanner::masked!([48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22]),
            vigor_scanner::masked!([53, 42, 63, 52, 9, 46, 40, 63, 59, 55]),
        ),
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 117, 51, 53, 117, 19, 52, 42, 47, 46, 9, 46, 40, 63, 59, 55, 8, 63,
                59, 62, 63, 40
            ]),
            vigor_scanner::masked!([102, 51, 52, 51, 46, 100]),
        ),
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 34, 117, 41, 57, 40, 51, 42, 46, 117, 9, 57, 40, 51, 42, 46, 31,
                52, 61, 51, 52, 63
            ]),
            "eval",
        ),
    ]
}

fn dex_methods() -> [(&'static str, &'static str); 3] {
    [
        (
            vigor_scanner::masked!([
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 28, 51,
                54, 63, 97
            ]),
            "loadDex",
        ),
        (
            vigor_scanner::masked!([
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 28, 51,
                54, 63, 97
            ]),
            "loadClass",
        ),
        (
            vigor_scanner::masked!([
                22, 59, 52, 62, 40, 53, 51, 62, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110,
                97
            ]),
            "decode",
        ),
    ]
}

fn workbook(part: &str, xml: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored(
            "[Content_Types].xml",
            vigor_scanner::masked_bytes!([102, 14, 35, 42, 63, 41, 117, 100]),
        ),
        ZipEntry::deflated(part, xml.as_bytes()),
    ])
}

fn formula_xml(formula: &str) -> String {
    format!(
        "{0}{formula}{1}",
        vigor_scanner::masked!([
            102, 45, 53, 40, 49, 41, 50, 63, 63, 46, 100, 102, 41, 50, 63, 63, 46, 30, 59, 46, 59,
            100, 102, 40, 53, 45, 100, 102, 57, 100, 102, 60, 100
        ]),
        vigor_scanner::masked!([
            102, 117, 60, 100, 102, 117, 57, 100, 102, 117, 40, 53, 45, 100, 102, 117, 41, 50, 63,
            63, 46, 30, 59, 46, 59, 100, 102, 117, 45, 53, 40, 49, 41, 50, 63, 63, 46, 100
        ])
    )
}

fn handler_uri() -> String {
    format!(
        "{}:query=inert",
        vigor_scanner::masked!([41, 63, 59, 40, 57, 50, 119, 55, 41])
    )
}

fn automatic_uri(uri: &str) -> Vec<u8> {
    let action = format!(
        "{0}{uri}{1}",
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 114
        ]),
        vigor_scanner::masked!([115, 122, 100, 100])
    );
    deep::pdf(&[
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21,
            42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ]),
        action.as_bytes(),
    ])
}

fn counter_pe(corroborated: bool) -> Vec<u8> {
    let mut bytes = fixture::pe_minimal();
    bytes[0x200..].fill(0xc3);
    let mut code = Vec::new();
    if corroborated {
        code.extend(vigor_scanner::masked::decode(&[62, 251, 106, 90, 90, 90]));
    }
    code.extend(vigor_scanner::masked::decode(&[
        227, 91, 90, 90, 90, 184, 91, 153, 153,
    ]));
    bytes[0x200..0x200 + code.len()].copy_from_slice(&code);
    bytes
}

fn threats() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let java = deep::java(&java_methods(), &[]);
    let dex = deep::dex(&dex_methods(), &[]);
    vec![
        (
            "handler.pdf",
            automatic_uri(&handler_uri()),
            "pdf.automatic_external_protocol",
        ),
        (
            "reader.class",
            java.clone(),
            "java.remote_script_evaluation",
        ),
        (
            "reader.jar",
            zip(&[ZipEntry::deflated("Reader.class", &java)]),
            "java.remote_script_evaluation",
        ),
        (
            "formula.xlsx",
            workbook(
                "xl/worksheets/sheet1.xml",
                &formula_xml(&format!(
                    "{1}{0}",
                    vigor_scanner::masked!([
                        38, 125, 51, 52, 63, 40, 46, 122, 46, 53, 42, 51, 57, 125, 123, 27, 106
                    ]),
                    vigor_scanner::masked!([57, 55, 62])
                )),
            ),
            "office.excel_dde_formula",
        ),
        ("loader.dex", dex.clone(), "dex.api.encoded_dexfile_loader"),
        (
            "loader.apk",
            zip(&[
                ZipEntry::stored(
                    "AndroidManifest.xml",
                    vigor_scanner::masked_bytes!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]),
                ),
                ZipEntry::deflated("classes.dex", &dex),
            ]),
            "apk.dex.api.encoded_dexfile_loader",
        ),
        ("counter.exe", counter_pe(true), "disasm.opaque_predicate"),
    ]
}

fn method_controls(methods: &[(&str, &str)], java: bool) -> Vec<Vec<u8>> {
    let build = |refs: &[(&str, &str)], literals: &[&str]| {
        if java {
            deep::java(refs, literals)
        } else {
            deep::dex(refs, literals)
        }
    };
    let mut cases = Vec::new();
    for missing in 0..methods.len() {
        let refs: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, r)| *r)
            .collect();
        cases.push(build(&refs, &[]));
        let fake = format!("fixture/{}", methods[missing].0);
        let refs: Vec<_> = methods
            .iter()
            .enumerate()
            .map(|(i, &(o, n))| (if i == missing { fake.as_str() } else { o }, n))
            .collect();
        cases.push(build(&refs, &[]));
    }
    let literals: Vec<_> = methods.iter().flat_map(|&(o, n)| [o, n]).collect();
    cases.push(build(&[], &literals));
    cases
}

#[test]
fn streamed_java_script_evaluation_requires_all_owner_qualified_roles() {
    let result = JavaAnalyzer::analyze(&deep::java(&java_methods(), &[])).unwrap();
    assert_eq!(result.score, 35);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].rule_id, "java.remote_script_evaluation");
    for bytes in method_controls(&java_methods(), true) {
        let result = JavaAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }
}

#[test]
fn encoded_dexfile_loading_requires_all_roles_and_keeps_qualified_api_evidence() {
    let bytes = deep::dex(&dex_methods(), &[]);
    let result = DexAnalyzer::analyze(&bytes).unwrap();
    assert_eq!(result.score, 35);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.dangerous_apis.len(), 3);
    assert_eq!(result.findings[0].rule_id, "dex.api.encoded_dexfile_loader");
    let offset = result.findings[0].offset.unwrap() as usize;
    assert!(offset + 8 <= bytes.len());
    for bytes in method_controls(&dex_methods(), false) {
        let result = DexAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
        assert!(result.dangerous_apis.is_empty());
    }
}

#[test]
fn apk_aggregates_one_score_without_inventing_offsets_or_joining_roles_across_members() {
    let dex = deep::dex(&dex_methods(), &[]);
    let bytes = zip(&[
        ZipEntry::stored(
            "AndroidManifest.xml",
            vigor_scanner::masked_bytes!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]),
        ),
        ZipEntry::deflated("classes.dex", &dex),
        ZipEntry::deflated("classes2.dex", &dex),
    ]);
    let result = DexAnalyzer::analyze(&bytes).unwrap();
    assert!(result.complete);
    assert_eq!(result.score, 35);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].offset, None);
    assert_eq!(result.dangerous_apis.len(), 3);
    let methods = dex_methods();
    let part1 = deep::dex(&methods[..2], &[]);
    let part2 = deep::dex(&methods[2..], &[]);
    let bytes = zip(&[
        ZipEntry::stored(
            "AndroidManifest.xml",
            vigor_scanner::masked_bytes!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]),
        ),
        ZipEntry::deflated("classes.dex", &part1),
        ZipEntry::deflated("classes2.dex", &part2),
    ]);
    let result = DexAnalyzer::analyze(&bytes).unwrap();
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

fn protocol_controls() -> Vec<Vec<u8>> {
    let uri = handler_uri();
    let action = format!(
        "{0}{uri}{1}",
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 114
        ]),
        vigor_scanner::masked!([115, 122, 100, 100])
    );
    let templates = [
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 10,
            59, 61, 63, 41, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ])
        .to_owned(),
        vigor_scanner::masked!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 1, 104, 122, 106, 122,
            8, 122, 117, 28, 51, 46, 7, 122, 100, 100
        ])
        .to_owned(),
        vigor_scanner::masked!([
            102, 102, 122, 117, 27, 27, 122, 102, 102, 122, 117, 25, 47, 41, 46, 53, 55, 122, 104,
            122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ])
        .to_owned(),
        format!(
            "{0}{uri}{1}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122,
                117, 9, 122, 117, 15, 8, 19, 122, 117, 19, 52, 60, 53, 122, 102, 102, 122, 117, 15,
                8, 19, 122, 114
            ]),
            vigor_scanner::masked!([115, 122, 100, 100, 122, 100, 100, 122, 100, 100])
        ),
        format!(
            "{0}{uri}{1}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122,
                117, 19, 52, 60, 53, 122, 102, 102, 122, 117, 9, 122, 117, 15, 8, 19, 122, 100,
                100, 122, 117, 15, 8, 19, 122, 114
            ]),
            vigor_scanner::masked!([115, 122, 100, 100, 122, 100, 100])
        ),
        format!(
            "{0}{uri}{1}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122,
                117, 9, 122, 117, 20, 59, 55, 63, 62, 122, 117, 15, 8, 19, 122, 114
            ]),
            vigor_scanner::masked!([115, 122, 100, 100, 122, 100, 100])
        ),
        format!(
            "{0}{uri}{1}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122,
                117, 9, 122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 114
            ]),
            vigor_scanner::masked!([
                115, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59,
                55, 42, 54, 63, 116, 46, 63, 41, 46, 115, 122, 100, 100, 122, 100, 100
            ])
        ),
        format!(
            "{0}{uri}{1}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122,
                117, 9, 122, 117, 15, 8, 19, 122, 117, 9, 122, 117, 20, 59, 55, 63, 62, 122, 117,
                15, 8, 19, 122, 114
            ]),
            vigor_scanner::masked!([115, 122, 100, 100, 122, 100, 100])
        ),
        vigor_scanner::masked!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 99, 99, 122, 106, 122, 8, 122, 117, 20,
            63, 34, 46, 122, 107, 122, 106, 122, 8, 122, 100, 100, 122, 100, 100
        ])
        .to_owned(),
    ];
    let mut cases: Vec<_> = templates
        .iter()
        .map(|root| deep::pdf(&[root.as_bytes(), action.as_bytes()]))
        .collect();
    for uri in [
        "https://example.test/manual",
        "mailto:help@example.test",
        "file:///C:/manual.pdf",
        vigor_scanner::masked!([
            41, 63, 59, 40, 57, 50, 119, 55, 41, 119, 54, 53, 53, 49, 59, 54, 51, 49, 63, 96, 51,
            52, 63, 40, 46
        ]),
        vigor_scanner::masked!([
            50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117,
            41, 63, 59, 40, 57, 50, 119, 55, 41, 96, 51, 52, 63, 40, 46
        ]),
    ] {
        cases.push(automatic_uri(uri));
    }
    cases
}

#[test]
fn automatic_pdf_protocols_follow_typed_next_and_additional_actions_with_exact_offsets() {
    for scheme in [
        vigor_scanner::masked!([41, 63, 59, 40, 57, 50, 119, 55, 41]),
        vigor_scanner::masked!([55, 41, 119, 55, 41, 62, 46]),
        vigor_scanner::masked!([55, 50, 46, 55, 54]),
    ] {
        let uri = format!("{}:inert", scheme.to_ascii_uppercase());
        let action = format!(
            "{0}{uri}{1}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 9, 122, 117, 15, 121, 111, 104, 19, 122, 117, 15, 8, 19, 122,
                114
            ]),
            vigor_scanner::masked!([
                115, 122, 117, 20, 63, 34, 46, 122, 104, 122, 106, 122, 8, 122, 100, 100
            ])
        );
        for root in [
            vigor_scanner::masked!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106,
                122, 8, 122, 100, 100
            ]),
            vigor_scanner::masked!([
                102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122,
                117, 9, 122, 117, 20, 59, 55, 63, 62, 122, 117, 20, 122, 117, 10, 40, 51, 52, 46,
                122, 117, 20, 63, 34, 46, 122, 1, 104, 122, 106, 122, 8, 7, 122, 100, 100, 122,
                100, 100
            ]),
            vigor_scanner::masked!([
                102, 102, 122, 117, 27, 27, 122, 102, 102, 122, 117, 21, 122, 104, 122, 106, 122,
                8, 122, 100, 100, 122, 100, 100
            ]),
        ] {
            let bytes = deep::pdf(&[root.as_bytes(), action.as_bytes()]);
            let result = PdfAnalyzer::analyze(&bytes).unwrap();
            assert!(result.complete);
            let findings: Vec<_> = result
                .findings
                .iter()
                .filter(|f| f.rule_id == "pdf.automatic_external_protocol")
                .collect();
            assert_eq!(findings.len(), 1);
            let offset = findings[0].offset.unwrap() as usize;
            assert!(bytes[offset..].starts_with(vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 9, 122, 117, 15, 121, 111, 104, 19
            ])));
        }
    }
    let text = format!("({})", handler_uri());
    let bytes = deep::pdf(&[
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 104, 122, 106, 122, 8, 122, 100, 100,
            122, 100, 100
        ]),
        text.as_bytes(),
    ]);
    assert!(
        PdfAnalyzer::analyze(&bytes)
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_external_protocol")
    );
    let hex: String = handler_uri().bytes().map(|b| format!("{b:02x}")).collect();
    let action = format!(
        "{0}{hex}{1}",
        vigor_scanner::masked!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 102
        ]),
        vigor_scanner::masked!([100, 122, 100, 100, 122, 100, 100])
    );
    assert!(
        PdfAnalyzer::analyze(&deep::pdf(&[action.as_bytes()]))
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_external_protocol")
    );
}

#[test]
fn pdf_protocol_checks_ignore_detached_sibling_duplicate_and_ordinary_uri_values() {
    for bytes in protocol_controls() {
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.score, 0, "{:?}", result.findings);
        assert!(result.findings.is_empty());
    }
}

fn formula_controls() -> Vec<Vec<u8>> {
    let service = vigor_scanner::masked!([57, 55, 62]);
    let formulas = [
        format!(
            "{service}{0}",
            vigor_scanner::masked!([38, 125, 51, 52, 63, 40, 46, 125])
        ),
        format!(
            "{service}{0}",
            vigor_scanner::masked!([38, 125, 125, 123, 27, 106])
        ),
        format!(
            "{service}{0}",
            vigor_scanner::masked!([38, 125, 51, 52, 63, 40, 46, 125, 123])
        ),
        format!(
            "{service}{0}",
            vigor_scanner::masked!([
                38, 125, 47, 52, 46, 63, 40, 55, 51, 52, 59, 46, 63, 62, 123, 27, 106
            ])
        ),
        format!(
            "{0}{service}{1}",
            vigor_scanner::masked!([41, 35, 52, 46, 50, 63, 46, 51, 57, 119]),
            vigor_scanner::masked!([38, 125, 51, 52, 63, 40, 46, 125, 123, 27, 106])
        ),
        format!(
            "{0}{service}{1}",
            vigor_scanner::masked!([125]),
            vigor_scanner::masked!([
                122, 55, 59, 52, 47, 59, 54, 125, 38, 125, 51, 52, 63, 40, 46, 125, 123, 27, 106
            ])
        ),
        format!(
            "{0}{service}{1}",
            vigor_scanner::masked!([9, 15, 23, 114]),
            vigor_scanner::masked!([38, 125, 51, 52, 63, 40, 46, 125, 123, 27, 106, 115])
        ),
        format!(
            "{0}{service}{1}",
            vigor_scanner::masked!([124, 43, 47, 53, 46, 97]),
            vigor_scanner::masked!([
                38, 125, 51, 52, 63, 40, 46, 125, 123, 27, 106, 124, 43, 47, 53, 46, 97
            ])
        ),
        format!(
            "{0}{service}{1}",
            vigor_scanner::masked!([25, 21, 20, 25, 27, 14, 114, 124, 43, 47, 53, 46, 97]),
            vigor_scanner::masked!([
                38, 124, 43, 47, 53, 46, 97, 118, 124, 43, 47, 53, 46, 97, 125, 51, 52, 63, 40, 46,
                125, 123, 27, 106, 124, 43, 47, 53, 46, 97, 115
            ])
        ),
        vigor_scanner::masked!([
            31, 34, 57, 63, 54, 38, 125, 9, 50, 63, 63, 46, 107, 125, 123, 27, 107
        ])
        .to_owned(),
        "SUM(A1:A10)".to_owned(),
    ];
    let mut cases: Vec<_> = formulas
        .iter()
        .map(|f| workbook("xl/worksheets/sheet1.xml", &formula_xml(f)))
        .collect();
    let formula = format!(
        "{service}{0}",
        vigor_scanner::masked!([38, 125, 51, 52, 63, 40, 46, 125, 123, 27, 106])
    );
    cases.push(workbook(
        "xl/worksheets/sheet1.xml",
        &format!(
            "{0}{formula}{1}",
            vigor_scanner::masked!([102, 46, 100]),
            vigor_scanner::masked!([102, 117, 46, 100])
        ),
    ));
    cases.push(workbook(
        "xl/worksheets/sheet1.xml",
        &format!(
            "{0}{formula}{1}",
            vigor_scanner::masked!([102, 123, 119, 119, 122, 102, 60, 100]),
            vigor_scanner::masked!([102, 117, 60, 100, 122, 119, 119, 100])
        ),
    ));
    cases.push(workbook("custom/document.xml", &formula_xml(&formula)));
    cases
}

#[test]
fn excel_dde_formulas_require_a_command_service_topic_item_and_real_worksheet_formula() {
    for service in [
        vigor_scanner::masked!([57, 55, 62]),
        vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63]),
        vigor_scanner::masked!([
            25, 96, 117, 46, 53, 53, 54, 41, 117, 25, 23, 30, 116, 31, 2, 31
        ]),
    ] {
        for formula in [
            format!(
                "{service}{0}",
                vigor_scanner::masked!([
                    38, 125, 51, 52, 63, 40, 46, 122, 46, 53, 42, 51, 57, 125, 123, 27, 106
                ])
            ),
            format!(
                "{0}{service}{1}",
                vigor_scanner::masked!([103, 125]),
                vigor_scanner::masked!([
                    125, 38, 125, 51, 52, 63, 40, 46, 123, 38, 59, 125, 125, 56, 125, 123, 8, 107,
                    25, 107
                ])
            ),
            format!(
                "{service}{0}",
                vigor_scanner::masked!([38, 51, 52, 63, 40, 46, 123, 27, 106])
            ),
        ] {
            let bytes = workbook("XL/WORKSHEETS/sheet1.XML", &formula_xml(&formula));
            let result = OfficeAnalyzer::analyze(&bytes).unwrap();
            assert_eq!(result.score, 35, "{formula}: {:?}", result.findings);
            assert!(result.has_dde);
            assert_eq!(result.findings.len(), 1);
            assert_eq!(result.findings[0].rule_id, "office.excel_dde_formula");
            assert_eq!(result.findings[0].offset, None);
        }
    }
    for bytes in formula_controls() {
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.score, 0, "{:?}", result.findings);
        assert!(!result.has_dde);
        assert!(result.findings.is_empty());
    }
}

#[test]
fn new_detectors_reach_memory_json_and_html_with_complete_hashes_and_unchanged_inputs() {
    let scanner = Scanner::new(ScanConfig {
        threads: 2,
        ..Default::default()
    })
    .unwrap();
    let cases = threats();
    for (name, bytes, rule) in &cases {
        let original = bytes.clone();
        // Keep decoded active-document and code fixtures in memory. The benign
        // corpus below exercises the filesystem path with unchanged-byte checks.
        let report = scanner.scan_bytes(name, bytes).unwrap();
        let mut hasher = StreamingHasher::new();
        hasher.update(bytes);
        let hashes = hasher.finalize();
        assert_eq!(report.summary.errors, 0);
        assert_eq!(report.summary.scanned, 1);
        assert_eq!(report.summary.skipped, 0);
        assert_eq!(report.files.len(), 1);
        let file = &report.files[0];
        assert_eq!(file.status, FileStatus::Scanned);
        assert_eq!(file.hashes.as_ref(), Some(&hashes));
        assert!(file.score > 0, "{name}");
        assert!(
            file.findings.iter().any(|f| f.rule_id == *rule),
            "{name}: {:?}",
            file.findings
        );
        assert!(render_json(&report).contains(rule));
        assert!(render_html(&report).contains(rule));
        assert_eq!(bytes, &original);
    }
}

#[test]
fn expanded_benign_corpus_has_zero_scores_findings_and_builtin_matches() {
    let mut cases = Vec::new();
    cases.extend(
        method_controls(&java_methods(), true)
            .into_iter()
            .enumerate()
            .map(|(i, b)| (format!("reader-{i}.class"), b)),
    );
    cases.extend(
        method_controls(&dex_methods(), false)
            .into_iter()
            .enumerate()
            .map(|(i, b)| (format!("loader-{i}.dex"), b)),
    );
    // Ambiguous dictionaries containing handler actions are parser-negative
    // controls, not benign documents. Use ordinary destinations and links here.
    cases.push((
        "opening-page.pdf".to_owned(),
        deep::pdf(&[
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117,
                21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 1, 104, 122, 106, 122, 8, 122, 117,
                28, 51, 46, 7, 122, 100, 100
            ]),
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 23, 63, 62,
                51, 59, 24, 53, 34, 122, 1, 106, 122, 106, 122, 108, 107, 104, 122, 109, 99, 104,
                7, 122, 100, 100
            ]),
        ]),
    ));
    cases.push((
        "print.pdf".to_owned(),
        deep::pdf(&[vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 27,
            27, 122, 102, 102, 122, 117, 13, 25, 122, 102, 102, 122, 117, 9, 122, 117, 20, 59, 55,
            63, 62, 122, 117, 20, 122, 117, 10, 40, 51, 52, 46, 122, 100, 100, 122, 100, 100, 122,
            100, 100
        ])]),
    ));
    for (i, uri) in [
        "https://example.test/manual",
        "mailto:help@example.test",
        "file:///C:/manual.pdf",
        vigor_scanner::masked!([
            50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117,
            41, 63, 59, 40, 57, 50, 119, 55, 41, 96, 51, 52, 63, 40, 46
        ]),
    ]
    .iter()
    .enumerate()
    {
        cases.push((format!("links-{i}.pdf"), automatic_uri(uri)));
    }
    cases.extend(
        formula_controls()
            .into_iter()
            .enumerate()
            .map(|(i, b)| (format!("formulas-{i}.xlsx"), b)),
    );
    cases.push((
        "hyperlink.pdf".to_owned(),
        deep::pdf(&[
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117,
                10, 59, 61, 63, 41, 122, 104, 122, 106, 122, 8, 122, 100, 100
            ]),
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 27, 52, 52,
                53, 46, 41, 122, 1, 105, 122, 106, 122, 8, 7, 122, 100, 100
            ]),
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 27, 52, 52, 53, 46, 122, 117, 9, 47,
                56, 46, 35, 42, 63, 122, 117, 22, 51, 52, 49, 122, 117, 27, 122, 102, 102, 122,
                117, 9, 122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96,
                117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 55, 59, 52, 47, 59,
                54, 115, 122, 100, 100, 122, 100, 100
            ]),
        ]),
    ));
    cases.push(("routine.exe".to_owned(), counter_pe(false)));
    let scanner = Scanner::new(ScanConfig {
        threads: 2,
        ..Default::default()
    })
    .unwrap();
    let rules = builtin_rules();
    let dir = TestDir::new("deepening-benign");
    for (name, bytes) in &cases {
        let matches = rules.scan(bytes);
        assert!(matches.is_empty(), "built-in match: {name}: {matches:?}");
        dir.write(name, bytes);
        let report = scanner.scan_bytes(name, bytes).unwrap();
        assert_eq!(report.summary.errors, 0);
        let file = &report.files[0];
        assert_eq!(file.status, FileStatus::Scanned);
        assert_eq!(file.score, 0, "{name}: {:?}", file.findings);
        assert!(file.findings.is_empty(), "{name}: {:?}", file.findings);
    }
    let report = scanner.scan(dir.path()).unwrap();
    assert_eq!(report.files.len(), cases.len());
    assert_eq!(report.summary.errors, 0);
    assert!(
        report
            .files
            .iter()
            .all(|f| f.score == 0 && f.findings.is_empty())
    );
    eprintln!(
        "Expanded benign corpus: {} files, zero scores/findings/rule matches",
        cases.len()
    );
}

#[test]
fn pdf_navigation_rules_require_both_credential_lures_and_retain_complete_positive_matches() {
    let rules = builtin_rules();
    for (name, first, second) in [
        (
            "vigor_pdf_link_action_external_uri",
            vigor_scanner::masked!([117, 9, 47, 56, 46, 35, 42, 63, 122, 117, 22, 51, 52, 49]),
            vigor_scanner::masked!([117, 27, 122, 102, 102, 122, 117, 9, 122, 117, 15, 8, 19]),
        ),
        (
            "vigor_pdf_open_action_external_target",
            vigor_scanner::masked!([117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52]),
            vigor_scanner::masked!([117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117]),
        ),
    ] {
        let atoms = [
            first,
            second,
            vigor_scanner::masked!([
                44, 63, 40, 51, 60, 35, 122, 35, 53, 47, 40, 122, 59, 57, 57, 53, 47, 52, 46
            ]),
            vigor_scanner::masked!([42, 59, 41, 41, 45, 53, 40, 62]),
        ];
        for missing in 0..=atoms.len() {
            let text = atoms
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, atom)| *atom)
                .collect::<Vec<_>>()
                .join("\n");
            for bytes in [
                text.as_bytes().to_vec(),
                text.to_ascii_uppercase().into_bytes(),
            ] {
                assert_eq!(
                    rules.scan(&bytes).iter().any(|m| m.rule == name),
                    missing == atoms.len(),
                    "{name}, missing {missing}"
                );
            }
        }
    }
}

#[cfg(windows)]
#[test]
fn rulepack_refresh_applies_pdf_guards_idempotently_without_changing_neighboring_rules() {
    use std::{fs, path::Path, process::Command};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = TestDir::new("deepening-rule-refresh");
    let script = dir.write(
        "scripts/sync_rulepack.ps1",
        &fs::read(root.join("scripts/sync_rulepack.ps1")).unwrap(),
    );
    dir.write(
        "rules/studio/email_phishing.yar",
        &fs::read(root.join("rules/studio/email_phishing.yar")).unwrap(),
    );
    let expected = fs::read_to_string(root.join("rules/studio/pdf_phishing.yar"))
        .unwrap()
        .replace("\r\n", "\n");
    let mut legacy = expected.clone();
    for name in [
        "vigor_pdf_link_action_external_uri",
        "vigor_pdf_open_action_external_target",
        "vigor_pdf_form_submit_post_flag",
        "vigor_pdf_annotation_action_submit",
    ] {
        let start = legacy.find(&format!("rule {name} ")).unwrap();
        let end = start + legacy[start..].find("\n}").unwrap();
        let rule = legacy[start..end]
            .replace(
                &format!(
                    "        $signal_c = {:?} ascii nocase\n",
                    vigor_scanner::masked!([
                        44, 63, 40, 51, 60, 35, 122, 35, 53, 47, 40, 122, 59, 57, 57, 53, 47, 52,
                        46
                    ])
                ),
                "",
            )
            .replace(
                vigor_scanner::masked!([
                    122, 122, 122, 122, 122, 122, 122, 122, 126, 41, 51, 61, 52, 59, 54, 5, 62,
                    122, 103, 122, 120, 42, 59, 41, 41, 45, 53, 40, 62, 120, 122, 59, 41, 57, 51,
                    51, 122, 52, 53, 57, 59, 41, 63, 80
                ]),
                "",
            )
            .replace("        all of them", "        $signal_a and $signal_b");
        legacy.replace_range(start..end, &rule);
    }
    assert_ne!(legacy, expected);
    let pdf = dir.write("rules/studio/pdf_phishing.yar", legacy.as_bytes());
    let mut encoded = None;
    for _ in 0..2 {
        let output = Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&script)
            .arg("-RebuildOnly")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(&pdf).unwrap().replace("\r\n", "\n"),
            expected
        );
        let pack = fs::read(dir.path().join("rules/builtin.pack.xor")).unwrap();
        if let Some(previous) = &encoded {
            assert_eq!(&pack, previous);
        }
        encoded = Some(pack);
    }
}

#[test]
fn deepened_formats_survive_every_prefix_and_deterministic_mutations_without_modifying_input() {
    for (name, bytes, _) in threats() {
        let check = |input: &[u8]| match name.rsplit('.').next().unwrap() {
            "pdf" => {
                let _ = PdfAnalyzer::analyze(input);
            }
            "class" => {
                let _ = JavaAnalyzer::analyze(input);
            }
            "jar" => {
                let _ = JavaAnalyzer::analyze_jar(input);
            }
            "xlsx" => {
                let _ = OfficeAnalyzer::analyze(input);
            }
            "dex" | "apk" => {
                let _ = DexAnalyzer::analyze(input);
            }
            "exe" => {
                let _ = vigor_scanner::parsers::pe::PeAnalyzer::analyze(input);
            }
            _ => panic!("uncovered fixture format: {name}"),
        };
        for end in 0..=bytes.len() {
            check(&bytes[..end]);
        }
        let original = bytes.clone();
        let mut state = 0xabcdef12u32;
        for _ in 0..256 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let mut mutated = bytes.clone();
            let at = state as usize % mutated.len();
            mutated[at] ^= (state >> 8) as u8;
            check(&mutated);
        }
        assert_eq!(bytes, original);
    }
}
