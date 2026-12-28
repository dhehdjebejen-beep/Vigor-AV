//! Iteration 45: synthetic, inert fixtures decoded in memory only.
use crate::{
    fixture::{ZipEntry, deep, zip},
    support,
};
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner,
    hashes::StreamingHasher,
    parsers::{dex::DexAnalyzer, java::JavaAnalyzer, office::OfficeAnalyzer, pdf::PdfAnalyzer},
    rules::builtin_rules,
};

fn run_length(bytes: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for chunk in bytes.chunks(128) {
        encoded.push(chunk.len() as u8 - 1);
        encoded.extend_from_slice(chunk);
    }
    encoded.push(128);
    encoded
}

fn spray() -> Vec<u8> {
    format!(
        "{}{}{}",
        vigor_scanner::masked!([
            44, 59, 40, 122, 42, 59, 62, 62, 51, 52, 61, 122, 103, 122, 47, 52, 63, 41, 57, 59, 42,
            63, 114, 125
        ]),
        vigor_scanner::masked!([127, 47, 110, 107, 110, 107]).repeat(32),
        vigor_scanner::masked!([125, 115, 97])
    )
    .into_bytes()
}

fn pdf_stream(encoded: &[u8], filters: &str, active: bool) -> Vec<u8> {
    let mut stream = vigor_scanner::masked!([
        102, 102, 122, 117, 22, 63, 52, 61, 46, 50, 122, 33, 39, 122, 117, 28, 51, 54, 46, 63, 40,
        122, 33, 39, 122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80
    ])
    .replacen("{}", &encoded.len().to_string(), 1)
    .replacen("{}", filters, 1)
    .into_bytes();
    stream.extend_from_slice(encoded);
    stream.extend_from_slice(
        vigor_scanner::masked!([80, 63, 52, 62, 41, 46, 40, 63, 59, 55]).as_bytes(),
    );
    let catalog = if active {
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21,
            42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ])
    } else {
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 10,
            59, 61, 63, 41, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ])
    };
    let action = if active {
        vigor_scanner::masked!([
            102, 102, 122, 117, 9, 122, 117, 16, 59, 44, 59, 9, 57, 40, 51, 42, 46, 122, 117, 16,
            9, 122, 105, 122, 106, 122, 8, 122, 100, 100
        ])
    } else {
        vigor_scanner::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 25, 53, 52, 46,
            63, 52, 46, 41, 122, 105, 122, 106, 122, 8, 122, 100, 100
        ])
    };
    deep::pdf(&[catalog.as_bytes(), action.as_bytes(), &stream])
}

fn pdf_cases() -> Vec<Vec<u8>> {
    let encoded = run_length(&spray());
    let mut ascii = encoded
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    ascii.push('>');
    vec![
        pdf_stream(
            &encoded,
            vigor_scanner::masked!([
                117, 8, 47, 52, 22, 63, 52, 61, 46, 50, 30, 63, 57, 53, 62, 63
            ]),
            true,
        ),
        pdf_stream(&encoded, vigor_scanner::masked!([117, 8, 22]), true),
        pdf_stream(
            ascii.as_bytes(),
            vigor_scanner::masked!([1, 117, 27, 18, 34, 122, 117, 8, 22, 7]),
            true,
        ),
    ]
}

fn java_methods() -> Vec<(String, String)> {
    vec![
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 34, 117, 57, 40, 35, 42, 46, 53, 117, 25, 51, 42, 50, 63, 40
            ])
            .into(),
            vigor_scanner::masked!([62, 53, 28, 51, 52, 59, 54]).into(),
        ),
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63,
                40
            ])
            .into(),
            vigor_scanner::masked!([62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41]).into(),
        ),
        (
            vigor_scanner::masked!([48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41])
                .into(),
            vigor_scanner::masked!([
                61, 63, 46, 30, 63, 57, 54, 59, 40, 63, 62, 23, 63, 46, 50, 53, 62
            ])
            .into(),
        ),
    ]
}

fn dex_methods() -> Vec<(String, String)> {
    vec![
        (
            vigor_scanner::masked!([
                22, 48, 59, 44, 59, 34, 117, 57, 40, 35, 42, 46, 53, 117, 25, 51, 42, 50, 63, 40,
                97
            ])
            .into(),
            vigor_scanner::masked!([62, 53, 28, 51, 52, 59, 54]).into(),
        ),
        (
            vigor_scanner::masked!([
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 19, 52, 23, 63, 55,
                53, 40, 35, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40, 97
            ])
            .into(),
            vigor_scanner::masked!([102, 51, 52, 51, 46, 100]).into(),
        ),
        (
            vigor_scanner::masked!([
                22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62,
                63, 40, 97
            ])
            .into(),
            vigor_scanner::masked!([54, 53, 59, 62, 25, 54, 59, 41, 41]).into(),
        ),
    ]
}

fn refs(methods: &[(String, String)]) -> Vec<(&str, &str)> {
    methods
        .iter()
        .map(|(owner, name)| (owner.as_str(), name.as_str()))
        .collect()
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
            .map(|(n, d)| ZipEntry::deflated(n, d)),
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
        .map(|(n, d)| ZipEntry::deflated(n, d))
        .collect::<Vec<_>>())
}

fn workbook() -> &'static str {
    vigor_scanner::masked!([
        102, 45, 53, 40, 49, 56, 53, 53, 49, 100, 102, 41, 50, 63, 63, 46, 41, 100, 102, 41, 50,
        63, 63, 46, 122, 52, 59, 55, 63, 103, 125, 23, 59, 57, 40, 53, 122, 20, 53, 46, 63, 41,
        125, 122, 41, 50, 63, 63, 46, 19, 62, 103, 125, 107, 125, 122, 41, 46, 59, 46, 63, 103,
        125, 44, 63, 40, 35, 18, 51, 62, 62, 63, 52, 125, 122, 40, 96, 51, 62, 103, 125, 40, 107,
        125, 117, 100, 102, 117, 41, 50, 63, 63, 46, 41, 100, 102, 62, 63, 60, 51, 52, 63, 62, 20,
        59, 55, 63, 41, 100, 102, 62, 63, 60, 51, 52, 63, 62, 20, 59, 55, 63, 122, 52, 59, 55, 63,
        103, 125, 5, 34, 54, 52, 55, 116, 27, 47, 46, 53, 5, 21, 42, 63, 52, 125, 100, 125, 23, 59,
        57, 40, 53, 122, 20, 53, 46, 63, 41, 125, 123, 126, 27, 126, 107, 102, 117, 62, 63, 60, 51,
        52, 63, 62, 20, 59, 55, 63, 100, 102, 117, 62, 63, 60, 51, 52, 63, 62, 20, 59, 55, 63, 41,
        100, 102, 117, 45, 53, 40, 49, 56, 53, 53, 49, 100
    ])
}

fn relationships() -> &'static str {
    vigor_scanner::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59, 46, 51,
        53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 40, 107, 125, 122, 14, 35, 42, 63, 103, 125,
        50, 46, 46, 42, 96, 117, 117, 41, 57, 50, 63, 55, 59, 41, 116, 55, 51, 57, 40, 53, 41, 53,
        60, 46, 116, 57, 53, 55, 117, 53, 60, 60, 51, 57, 63, 117, 104, 106, 106, 108, 117, 40, 63,
        54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 117, 34, 54, 23, 59, 57, 40, 53, 41, 50, 63,
        63, 46, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46,
        41, 117, 41, 50, 63, 63, 46, 107, 116, 34, 55, 54, 125, 117, 100, 102, 117, 8, 63, 54, 59,
        46, 51, 53, 52, 41, 50, 51, 42, 41, 100
    ])
}

fn macro_xml() -> &'static str {
    vigor_scanner::masked!([
        102, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 100, 102, 41, 50, 63, 63, 46, 30, 59, 46, 59,
        100, 102, 40, 53, 45, 122, 40, 103, 125, 107, 125, 100, 102, 57, 122, 40, 103, 125, 27,
        107, 125, 100, 102, 60, 100, 31, 2, 31, 25, 114, 124, 43, 47, 53, 46, 97, 41, 35, 52, 46,
        50, 63, 46, 51, 57, 119, 42, 54, 59, 57, 63, 50, 53, 54, 62, 63, 40, 124, 43, 47, 53, 46,
        97, 115, 102, 117, 60, 100, 102, 117, 57, 100, 102, 117, 40, 53, 45, 100, 102, 117, 41, 50,
        63, 63, 46, 30, 59, 46, 59, 100, 102, 117, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 100
    ])
}

fn office(book: &str, rel: &str, sheet: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored(
            "[Content_Types].xml",
            vigor_scanner::masked!([102, 14, 35, 42, 63, 41, 117, 100]).as_bytes(),
        ),
        ZipEntry::deflated("xl/workbook.xml", book.as_bytes()),
        ZipEntry::deflated("xl/_rels/workbook.xml.rels", rel.as_bytes()),
        ZipEntry::deflated("xl/macrosheets/sheet1.xml", sheet.as_bytes()),
    ])
}

#[test]
fn run_length_filters_expose_scoped_script_evidence_without_invented_offsets() {
    for bytes in pdf_cases() {
        let a = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(a.complete, "{:?}", a.issues);
        assert!(a.objects[2].decoded_stream);
        let f = a
            .findings
            .iter()
            .find(|f| f.rule_id == "pdf.javascript_encoded_spray")
            .unwrap();
        assert_eq!(f.offset, None);
    }
    let detached = PdfAnalyzer::analyze(&pdf_stream(
        &run_length(&spray()),
        vigor_scanner::masked!([117, 8, 22]),
        false,
    ))
    .unwrap();
    assert!(
        !detached
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.javascript_encoded_spray")
    );
    assert_eq!(detached.score, 0);
}

#[test]
fn malformed_run_length_packets_cannot_expose_partial_exploit_payloads() {
    let mut missing_eod = run_length(&spray());
    missing_eod.pop();
    let mut truncated_packet = missing_eod.clone();
    truncated_packet.extend_from_slice(&[127, 1]);
    for encoded in [missing_eod, truncated_packet, vec![255], vec![2, 1]] {
        let a = PdfAnalyzer::analyze(&pdf_stream(
            &encoded,
            vigor_scanner::masked!([117, 8, 22]),
            true,
        ))
        .unwrap();
        assert!(!a.complete);
        assert!(!a.objects[2].decoded_stream);
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "pdf.javascript_encoded_spray")
        );
    }
}

#[test]
fn encrypted_loading_requires_all_qualified_roles_and_ignores_plain_strings() {
    for is_java in [true, false] {
        let methods = if is_java {
            java_methods()
        } else {
            dex_methods()
        };
        for missing in 0..=methods.len() {
            let partial: Vec<_> = methods
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, m)| m.clone())
                .collect();
            let (findings, score) = if is_java {
                let a = JavaAnalyzer::analyze(&deep::java(&refs(&partial), &[])).unwrap();
                (a.findings, a.score)
            } else {
                let a = DexAnalyzer::analyze(&deep::dex(&refs(&partial), &[])).unwrap();
                (a.findings, a.score)
            };
            let id = if is_java {
                "java.encrypted_class_loading"
            } else {
                "dex.api.encrypted_memory_loader"
            };
            assert_eq!(
                findings.iter().any(|f| f.rule_id == id),
                missing == methods.len()
            );
            if !is_java {
                assert_eq!(score, if missing == methods.len() { 35 } else { 0 });
            }
        }
        for role in 0..methods.len() {
            let mut lookalike = methods.clone();
            lookalike[role].0.insert_str(1, "example/");
            if is_java {
                let a = JavaAnalyzer::analyze(&deep::java(&refs(&lookalike), &[])).unwrap();
                assert!(
                    !a.findings
                        .iter()
                        .any(|f| f.rule_id == "java.encrypted_class_loading")
                );
            } else {
                assert_eq!(
                    DexAnalyzer::analyze(&deep::dex(&refs(&lookalike), &[]))
                        .unwrap()
                        .score,
                    0
                );
            }
        }
        let literals: Vec<_> = methods
            .iter()
            .flat_map(|(o, n)| [o.as_str(), n.as_str()])
            .collect();
        if is_java {
            assert_eq!(
                JavaAnalyzer::analyze(&deep::java(&[], &literals))
                    .unwrap()
                    .score,
                0
            );
        } else {
            assert_eq!(
                DexAnalyzer::analyze(&deep::dex(&[], &literals))
                    .unwrap()
                    .score,
                0
            );
        }
    }
}

#[test]
fn android_cipher_rule_requires_class_resolution() {
    let rules = builtin_rules();
    let rule = rules
        .rule("vigor_android_dex_memory_cipher_loader")
        .unwrap();
    let methods = dex_methods();
    for missing in 0..=methods.len() {
        let mut partial = methods.clone();
        if missing < partial.len() {
            partial.remove(missing);
        }
        let bytes = deep::dex(&refs(&partial), &[]);
        assert_eq!(rule.matches(&bytes), missing == methods.len());
    }
}

#[test]
fn encrypted_dex_member_scores_are_deduplicated_and_roles_never_cross_members() {
    let methods = dex_methods();
    let bytes = deep::dex(&refs(&methods), &[]);
    let a = DexAnalyzer::analyze(&bytes).unwrap();
    assert_eq!(
        a.findings[0].offset,
        Some(u32::from_le_bytes(bytes[92..96].try_into().unwrap()) as u64)
    );
    let a = DexAnalyzer::analyze(&apk(&[bytes.clone(), bytes])).unwrap();
    assert_eq!(a.score, 35);
    assert_eq!(a.findings.len(), 1);
    assert_eq!(a.findings[0].rule_id, "apk.dex.api.encrypted_memory_loader");
    assert_eq!(a.findings[0].offset, None);
    let split: Vec<_> = methods
        .iter()
        .map(|m| deep::dex(&refs(std::slice::from_ref(m)), &[]))
        .collect();
    assert_eq!(DexAnalyzer::analyze(&apk(&split)).unwrap().score, 0);
    let methods = java_methods();
    let split: Vec<_> = methods
        .iter()
        .map(|m| deep::java(&refs(std::slice::from_ref(m)), &[]))
        .collect();
    assert!(
        !JavaAnalyzer::analyze_jar(&jar(&split))
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "java.encrypted_class_loading")
    );
}

#[test]
fn hidden_macro_autorun_requires_a_hidden_sheet_exact_relationship_and_entry_cell() {
    let good = OfficeAnalyzer::analyze(&office(workbook(), relationships(), macro_xml())).unwrap();
    assert!(good.complete);
    assert!(
        good.findings
            .iter()
            .any(|f| f.rule_id == "office.hidden_macro_autorun" && f.offset.is_none())
    );
    for (book, rel, sheet) in [
        (
            workbook().replace("veryHidden", "visible"),
            relationships().to_owned(),
            macro_xml().to_owned(),
        ),
        (
            workbook().replace(
                vigor_scanner::masked!([5, 34, 54, 52, 55, 116, 27, 47, 46, 53, 5, 21, 42, 63, 52]),
                "Manual",
            ),
            relationships().to_owned(),
            macro_xml().to_owned(),
        ),
        (
            workbook().replace("$A$1", "$B$1"),
            relationships().to_owned(),
            macro_xml().to_owned(),
        ),
        (
            workbook().replace("r:id='r1'", "r:id='r2'"),
            relationships().to_owned(),
            macro_xml().to_owned(),
        ),
        (
            workbook().to_owned(),
            relationships().replace("xlMacrosheet", "worksheet"),
            macro_xml().to_owned(),
        ),
        (
            workbook().to_owned(),
            relationships().replace("macrosheets/sheet1.xml", "../xl/macrosheets/sheet1.xml"),
            macro_xml().to_owned(),
        ),
        (
            workbook().to_owned(),
            relationships().replace(
                "Target=",
                vigor_scanner::masked!([
                    14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59,
                    54, 125, 122, 14, 59, 40, 61, 63, 46, 103
                ]),
            ),
            macro_xml().to_owned(),
        ),
        (
            workbook().to_owned(),
            relationships().to_owned(),
            macro_xml().replace(vigor_scanner::masked!([31, 2, 31, 25]), "SUM"),
        ),
        (
            workbook().to_owned(),
            relationships().to_owned(),
            format!("<!--{}-->", macro_xml()),
        ),
        (
            workbook()
                .replace("<definedNames>", "<notes>")
                .replace("</definedNames>", "</notes>"),
            relationships().to_owned(),
            macro_xml().to_owned(),
        ),
        (
            workbook().to_owned(),
            relationships().to_owned(),
            macro_xml().replace("r='A1'", "r='B1'"),
        ),
    ] {
        let a = OfficeAnalyzer::analyze(&office(&book, &rel, &sheet)).unwrap();
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "office.hidden_macro_autorun")
        );
    }
}

#[test]
fn macro_autorun_rejects_duplicate_parts_sheets_relationships_and_cells() {
    let duplicate_book = workbook().replace(
        "</sheets>",
        vigor_scanner::masked!([
            102, 41, 50, 63, 63, 46, 122, 52, 59, 55, 63, 103, 125, 23, 59, 57, 40, 53, 122, 20,
            53, 46, 63, 41, 125, 122, 41, 50, 63, 63, 46, 19, 62, 103, 125, 104, 125, 122, 41, 46,
            59, 46, 63, 103, 125, 50, 51, 62, 62, 63, 52, 125, 122, 40, 96, 51, 62, 103, 125, 40,
            104, 125, 117, 100, 102, 117, 41, 50, 63, 63, 46, 41, 100
        ]),
    );
    let duplicate_rel = relationships().replace(
        "</Relationships>",
        &format!(
            "{}{}",
            &relationships()[15..relationships().len() - 16],
            "</Relationships>"
        ),
    );
    let duplicate_cell = macro_xml().replace(
        "</row>",
        vigor_scanner::masked!([
            102, 57, 122, 40, 103, 125, 27, 107, 125, 100, 102, 60, 100, 9, 15, 23, 114, 107, 115,
            102, 117, 60, 100, 102, 117, 57, 100, 102, 117, 40, 53, 45, 100
        ]),
    );
    for (book, rel, sheet) in [
        (duplicate_book.as_str(), relationships(), macro_xml()),
        (workbook(), duplicate_rel.as_str(), macro_xml()),
        (workbook(), relationships(), duplicate_cell.as_str()),
        (
            &workbook()[..workbook().len() - 11],
            relationships(),
            macro_xml(),
        ),
    ] {
        let a = OfficeAnalyzer::analyze(&office(book, rel, sheet)).unwrap();
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "office.hidden_macro_autorun")
        );
    }
    let bytes = zip(&[
        ZipEntry::stored("xl/workbook.xml", workbook().as_bytes()),
        ZipEntry::stored("xl/_rels/workbook.xml.rels", relationships().as_bytes()),
        ZipEntry::stored("xl/macrosheets/sheet1.xml", macro_xml().as_bytes()),
        ZipEntry::stored(
            "xl/macrosheets/sheet1.xml",
            vigor_scanner::masked!([102, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 117, 100])
                .as_bytes(),
        ),
    ]);
    assert!(
        !OfficeAnalyzer::analyze(&bytes)
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "office.hidden_macro_autorun")
    );
}

#[test]
fn macro_autorun_supports_quoted_names_absolute_parts_and_namespaced_sheet_roots() {
    let book = workbook().replace("Macro Notes", "Macro''s");
    let sheet = macro_xml().replace("macrosheet", "x:worksheet");
    let book = book.replace("name='Macro''s'", "name=\"Macro's\"");
    let rel = relationships().replace("macrosheets/sheet1.xml", "/xl/macrosheets/sheet1.xml");
    let a = OfficeAnalyzer::analyze(&office(&book, &rel, &sheet)).unwrap();
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "office.hidden_macro_autorun")
    );
    let a = OfficeAnalyzer::analyze(&office(
        &workbook().replace("$A$1", "A1"),
        relationships(),
        macro_xml(),
    ))
    .unwrap();
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "office.hidden_macro_autorun")
    );
}

#[test]
fn macro_autorun_limits_are_explicit_without_scoring_or_crossing_xml_roots() {
    let start = vigor_scanner::masked!([
        102, 62, 63, 60, 51, 52, 63, 62, 20, 59, 55, 63, 122, 52, 59, 55, 63, 103, 125, 5, 34, 54,
        52, 55, 116, 27, 47, 46, 53, 5, 21, 42, 63, 52, 125, 100, 125, 23, 59, 57, 40, 53, 122, 20,
        53, 46, 63, 41, 125, 123, 126, 24, 126, 107, 102, 117, 62, 63, 60, 51, 52, 63, 62, 20, 59,
        55, 63, 100
    ]);
    let prefix = vigor_scanner::masked!([
        102, 45, 53, 40, 49, 56, 53, 53, 49, 100, 102, 41, 50, 63, 63, 46, 41, 100, 102, 41, 50,
        63, 63, 46, 122, 52, 59, 55, 63, 103, 125, 23, 59, 57, 40, 53, 122, 20, 53, 46, 63, 41,
        125, 122, 41, 46, 59, 46, 63, 103, 125, 50, 51, 62, 62, 63, 52, 125, 122, 40, 96, 51, 62,
        103, 125, 40, 107, 125, 117, 100, 102, 117, 41, 50, 63, 63, 46, 41, 100, 102, 62, 63, 60,
        51, 52, 63, 62, 20, 59, 55, 63, 41, 100
    ]);
    let suffix = vigor_scanner::masked!([
        102, 117, 62, 63, 60, 51, 52, 63, 62, 20, 59, 55, 63, 41, 100, 102, 117, 45, 53, 40, 49,
        56, 53, 53, 49, 100
    ]);
    let book = format!("{}{}{}", prefix, start.repeat(257), suffix);
    let sheet = vigor_scanner::masked!([102, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 117, 100]);
    let a = OfficeAnalyzer::analyze(&office(&book, relationships(), sheet)).unwrap();
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "office.macro_sheet_limit")
    );
    let book = format!("{}{}{}", prefix, start.repeat(3), suffix);
    // Three individually bounded inspections must still share one byte budget.
    let large_sheet = format!(
        "{}{}{}",
        vigor_scanner::masked!([
            102, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 100, 102, 123, 119, 119
        ]),
        "x".repeat(12 * 1024 * 1024),
        vigor_scanner::masked!([
            119, 119, 100, 102, 117, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 100
        ])
    );
    let a = OfficeAnalyzer::analyze(&office(&book, relationships(), &large_sheet)).unwrap();
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "office.macro_sheet_limit")
    );
    let nested = format!(
        "{}{}{}{}",
        vigor_scanner::masked!([102, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 100]),
        vigor_scanner::masked!([102, 52, 53, 62, 63, 100]).repeat(64),
        vigor_scanner::masked!([102, 117, 52, 53, 62, 63, 100]).repeat(64),
        vigor_scanner::masked!([102, 117, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 100])
    );
    let a = OfficeAnalyzer::analyze(&office(workbook(), relationships(), &nested)).unwrap();
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    for book in [
        format!(
            "{}{}",
            &workbook()[..workbook().find("<definedNames>").unwrap()],
            "</workbook>"
        ),
        format!("{}{}", workbook(), workbook()),
    ] {
        let a = OfficeAnalyzer::analyze(&office(&book, relationships(), macro_xml())).unwrap();
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "office.hidden_macro_autorun")
        );
    }
}

#[test]
fn malformed_or_out_of_range_macro_entry_references_cannot_invent_an_entry_cell() {
    for cell in [
        "$XFE$1",
        "$A$0",
        "$A$1048577",
        "$A$$1",
        "A01",
        "$A$1:$B$2",
        "A1,A2",
        "A1+1",
    ] {
        let book = workbook().replace("$A$1", cell);
        let a = OfficeAnalyzer::analyze(&office(&book, relationships(), macro_xml())).unwrap();
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "office.hidden_macro_autorun")
        );
    }
}

fn benign_corpus() -> Vec<(String, Vec<u8>)> {
    let mut cases = vec![
        (
            "manual.pdf".into(),
            pdf_stream(
                &run_length(
                    vigor_scanner::masked!([
                        21, 40, 62, 51, 52, 59, 40, 35, 122, 41, 35, 52, 46, 50, 63, 46, 51, 57,
                        122, 62, 53, 57, 47, 55, 63, 52, 46, 116
                    ])
                    .as_bytes(),
                ),
                vigor_scanner::masked!([117, 8, 22]),
                false,
            ),
        ),
        (
            "page.pdf".into(),
            pdf_stream(
                &run_length(&spray()),
                vigor_scanner::masked!([117, 8, 22]),
                false,
            ),
        ),
        (
            "ordinary.xlsm".into(),
            office(
                workbook(),
                relationships(),
                &macro_xml().replace(vigor_scanner::masked!([31, 2, 31, 25]), "SUM"),
            ),
        ),
        (
            "manual.xlsx".into(),
            office(
                &workbook().replace(
                    vigor_scanner::masked!([
                        5, 34, 54, 52, 55, 116, 27, 47, 46, 53, 5, 21, 42, 63, 52
                    ]),
                    "Manual",
                ),
                relationships(),
                vigor_scanner::masked!([102, 55, 59, 57, 40, 53, 41, 50, 63, 63, 46, 117, 100]),
            ),
        ),
    ];
    let dm = dex_methods();
    for missing in 0..dm.len() {
        let partial: Vec<_> = dm
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, m)| m.clone())
            .collect();
        let bytes = deep::dex(&refs(&partial), &[]);
        cases.push((format!("library{missing}.dex"), bytes.clone()));
        cases.push((format!("library{missing}.apk"), apk(&[bytes])));
    }
    let jm = java_methods();
    let methods = [jm[0].clone(), jm[2].clone()];
    let class = deep::java(&refs(&methods), &[]);
    cases.push(("crypto.class".into(), class.clone()));
    cases.push(("crypto.jar".into(), jar(&[class])));
    cases
}

#[test]
fn expanded_benign_corpus_has_zero_scores_findings_and_builtin_matches() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let rules = builtin_rules();
    let dir = support::TestDir::new("iteration45-benign");
    let cases = benign_corpus();
    assert_eq!(cases.len(), 12);
    for (name, bytes) in cases {
        assert!(rules.scan(&bytes).is_empty(), "{name}");
        let path = dir.write(&name, &bytes);
        let disk = scanner.scan(&path).unwrap();
        let memory = scanner.scan_bytes(&name, &bytes).unwrap();
        for report in [&disk, &memory] {
            assert_eq!(report.summary.errors, 0);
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
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
    assert_eq!(scanner.scan(dir.path()).unwrap().summary.scanned, 12);
}

fn threat_corpus() -> Vec<(String, Vec<u8>, &'static str)> {
    let mut cases: Vec<_> = pdf_cases()
        .into_iter()
        .enumerate()
        .map(|(i, b)| (format!("encoded{i}.pdf"), b, "pdf.javascript_encoded_spray"))
        .collect();
    cases.push((
        "hidden.xlsm".into(),
        office(workbook(), relationships(), macro_xml()),
        "office.hidden_macro_autorun",
    ));
    let dex = deep::dex(&refs(&dex_methods()), &[]);
    cases.push((
        "encrypted.dex".into(),
        dex.clone(),
        "dex.api.encrypted_memory_loader",
    ));
    cases.push((
        "encrypted.apk".into(),
        apk(&[dex]),
        "apk.dex.api.encrypted_memory_loader",
    ));
    let class = deep::java(&refs(&java_methods()), &[]);
    cases.push((
        "encrypted.class".into(),
        class.clone(),
        "java.encrypted_class_loading",
    ));
    cases.push((
        "encrypted.jar".into(),
        jar(&[class]),
        "java.encrypted_class_loading",
    ));
    cases
}

#[test]
fn new_threats_reach_disk_memory_and_reports_with_complete_hashes_and_unchanged_inputs() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let dir = support::TestDir::new("iteration45-threats");
    for (name, bytes, expected) in threat_corpus() {
        let path = dir.write(&name, &bytes);
        let disk = scanner.scan(&path).unwrap();
        let memory = scanner.scan_bytes(&name, &bytes).unwrap();
        let mut hasher = StreamingHasher::new();
        hasher.update(&bytes);
        let hashes = hasher.finalize();
        for report in [&disk, &memory] {
            assert_eq!(report.summary.errors, 0);
            assert_eq!(report.files[0].status, FileStatus::Scanned);
            assert!(report.files[0].score > 0);
            assert!(
                report.files[0]
                    .findings
                    .iter()
                    .any(|f| f.rule_id == expected),
                "{name}: {:?}",
                report.files[0].findings
            );
            assert_eq!(report.files[0].hashes.as_ref(), Some(&hashes));
            let json = vigor_scanner::report::render_json(report);
            let html = vigor_scanner::report::render_html(report);
            assert!(json.contains(expected));
            assert!(html.contains(expected));
        }
        assert_eq!(disk.files[0].findings, memory.files[0].findings);
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn all_new_format_paths_survive_every_prefix_and_deterministic_mutations() {
    let mut state = 0x45ab_1234u32;
    for (name, bytes, _) in threat_corpus() {
        let analyze = |input: &[u8]| {
            if name.ends_with(".pdf") {
                let _ = PdfAnalyzer::analyze(input);
            } else if name.ends_with(".xlsm") {
                let _ = OfficeAnalyzer::analyze(input);
            } else if name.ends_with(".dex") || name.ends_with(".apk") {
                let _ = DexAnalyzer::analyze(input);
            } else if name.ends_with(".jar") {
                let _ = JavaAnalyzer::analyze_jar(input);
            } else {
                let _ = JavaAnalyzer::analyze(input);
            }
        };
        for end in 0..bytes.len() {
            analyze(&bytes[..end]);
        }
        for _ in 0..128 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut damaged = bytes.clone();
            let at = state as usize % damaged.len();
            damaged[at] ^= (state >> 16) as u8;
            analyze(&damaged);
        }
    }
}
