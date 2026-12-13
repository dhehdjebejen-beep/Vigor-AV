//! Iteration 43: inert memory-only fixtures; scanned bytes are never executed.
use crate::{
    fixture::{self, ZipEntry, deep, zip},
    support,
};

#[test]
fn ambiguous_relationship_ids_and_duplicate_parts_cannot_establish_automatic_links() {
    let external = ole_relationships();
    let internal = external.replace(
        vigor_scanner::masked!([
            14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125
        ]),
        vigor_scanner::masked!([
            14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 19, 52, 46, 63, 40, 52, 59, 54, 125
        ]),
    );
    let close = external.len() - 16;
    let duplicate = format!(
        "{}{}{}",
        &external[..close],
        &internal[15..close],
        &external[close..]
    );
    let a = OfficeAnalyzer::analyze(&office(
        ole_xml(),
        &duplicate,
        "word/_rels/document.xml.rels",
    ))
    .unwrap();
    assert!(
        !a.findings
            .iter()
            .any(|f| f.rule_id == "office.automatic_ole_link")
    );
    let bytes = zip(&[
        ZipEntry::stored(
            "[Content_Types].xml",
            vigor_scanner::masked!([102, 14, 35, 42, 63, 41, 117, 100]).as_bytes(),
        ),
        ZipEntry::deflated("word/document.xml", ole_xml().as_bytes()),
        ZipEntry::deflated("word/_rels/document.xml.rels", external.as_bytes()),
        ZipEntry::deflated("word/_rels/document.xml.rels", internal.as_bytes()),
    ]);
    let a = OfficeAnalyzer::analyze(&bytes).unwrap();
    assert!(
        !a.findings
            .iter()
            .any(|f| f.rule_id == "office.automatic_ole_link")
    );
}

use vigor_scanner::{
    FileStatus, ScanConfig, Scanner,
    hashes::StreamingHasher,
    parsers::{dex::DexAnalyzer, office::OfficeAnalyzer, pdf::PdfAnalyzer},
    rules::builtin_rules,
};

fn ascii_hex(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2 + 1);
    for b in bytes {
        out.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    out.push(b'>');
    out
}

fn ascii85(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut word = [0; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        let mut value = u32::from_be_bytes(word);
        let mut digits = [0; 5];
        for digit in digits.iter_mut().rev() {
            *digit = (value % 85) as u8 + b'!';
            value /= 85;
        }
        out.extend_from_slice(&digits[..chunk.len() + 1]);
    }
    out.extend_from_slice(b"~>");
    out
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&fixture::stored_deflate(bytes));
    let (mut a, mut b) = (1u32, 0u32);
    for byte in bytes {
        a = (a + u32::from(*byte)) % 65521;
        b = (b + a) % 65521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

fn spray() -> Vec<u8> {
    let mut script = vigor_scanner::masked!([
        44, 59, 40, 122, 42, 59, 62, 62, 51, 52, 61, 122, 103, 122, 47, 52, 63, 41, 57, 59, 42, 63,
        114, 125
    ])
    .as_bytes()
    .to_vec();
    for _ in 0..32 {
        script.extend_from_slice(vigor_scanner::masked!([127, 47, 110, 107, 110, 107]).as_bytes());
    }
    script.extend_from_slice(vigor_scanner::masked!([125, 115, 97]).as_bytes());
    script
}

fn filtered_pdf(payload: &[u8], filters: &str, active: bool) -> Vec<u8> {
    let mut stream = vigor_scanner::masked!([
        102, 102, 122, 117, 22, 63, 52, 61, 46, 50, 122, 33, 39, 122, 117, 28, 51, 54, 46, 63, 40,
        122, 33, 39, 122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80
    ])
    .replacen("{}", &payload.len().to_string(), 1)
    .replacen("{}", filters, 1)
    .into_bytes();
    stream.extend_from_slice(payload);
    stream.extend_from_slice(
        vigor_scanner::masked!([80, 63, 52, 62, 41, 46, 40, 63, 59, 55]).as_bytes(),
    );
    deep::pdf(&[
        if active {
            vigor_scanner::masked!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117,
                21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 100, 100
            ])
            .as_bytes()
        } else {
            vigor_scanner::masked!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117,
                10, 59, 61, 63, 41, 122, 104, 122, 106, 122, 8, 122, 100, 100
            ])
            .as_bytes()
        },
        if active {
            vigor_scanner::masked!([
                102, 102, 122, 117, 9, 122, 117, 16, 59, 44, 59, 9, 57, 40, 51, 42, 46, 122, 117,
                16, 9, 122, 105, 122, 106, 122, 8, 122, 100, 100
            ])
            .as_bytes()
        } else {
            vigor_scanner::masked!([
                102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 25, 53, 52,
                46, 63, 52, 46, 41, 122, 105, 122, 106, 122, 8, 122, 100, 100
            ])
            .as_bytes()
        },
        &stream,
    ])
}

fn pdf_cases(script: &[u8], active: bool) -> Vec<Vec<u8>> {
    vec![
        filtered_pdf(
            &ascii_hex(script),
            vigor_scanner::masked!([117, 27, 9, 25, 19, 19, 18, 63, 34, 30, 63, 57, 53, 62, 63]),
            active,
        ),
        filtered_pdf(
            &ascii85(script),
            vigor_scanner::masked!([117, 27, 9, 25, 19, 19, 98, 111, 30, 63, 57, 53, 62, 63]),
            active,
        ),
        filtered_pdf(
            &ascii_hex(&zlib(script)),
            vigor_scanner::masked!([1, 117, 27, 18, 34, 122, 117, 28, 54, 7]),
            active,
        ),
        filtered_pdf(
            &ascii85(&zlib(script)),
            vigor_scanner::masked!([
                1, 117, 27, 98, 111, 122, 117, 28, 54, 59, 46, 63, 30, 63, 57, 53, 62, 63, 7
            ]),
            active,
        ),
        filtered_pdf(
            &ascii85(&ascii_hex(&zlib(script))),
            vigor_scanner::masked!([
                1, 117, 27, 98, 111, 122, 117, 27, 18, 34, 122, 117, 28, 54, 7
            ]),
            active,
        ),
    ]
}

fn office(document: &str, rels: &str, relpath: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored(
            "[Content_Types].xml",
            vigor_scanner::masked!([102, 14, 35, 42, 63, 41, 117, 100]).as_bytes(),
        ),
        ZipEntry::deflated("word/document.xml", document.as_bytes()),
        ZipEntry::deflated(relpath, rels.as_bytes()),
    ])
}

fn native_methods() -> Vec<(String, String)> {
    vec![
        (
            vigor_scanner::masked!([22, 48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 97])
                .into(),
            vigor_scanner::masked!([53, 42, 63, 52, 9, 46, 40, 63, 59, 55]).into(),
        ),
        (
            vigor_scanner::masked!([
                22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 9, 35, 41, 46, 63, 55, 97
            ])
            .into(),
            vigor_scanner::masked!([54, 53, 59, 62]).into(),
        ),
        (
            vigor_scanner::masked!([
                22, 48, 59, 44, 59, 117, 51, 53, 117, 28, 51, 54, 63, 21, 47, 46, 42, 47, 46, 9,
                46, 40, 63, 59, 55, 97
            ])
            .into(),
            vigor_scanner::masked!([45, 40, 51, 46, 63]).into(),
        ),
    ]
}

fn code_pe(suspicious: bool) -> Vec<u8> {
    let mut bytes = fixture::pe_minimal();
    bytes[0x200..].fill(0xc3);
    let code = if suspicious {
        vigor_scanner::masked_bytes!([
            226, 34, 12, 110, 72, 111, 39, 25, 110, 72, 178, 90, 90, 90, 90, 4, 218, 108, 121, 154,
            92, 91, 177, 162, 153
        ])
    } else {
        vigor_scanner::masked_bytes!([178, 90, 90, 90, 90, 4, 153])
    };
    bytes[0x200..0x200 + code.len()].copy_from_slice(code);
    bytes
}

fn dex(methods: &[(String, String)]) -> Vec<u8> {
    deep::dex(
        &methods
            .iter()
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .collect::<Vec<_>>(),
        &[],
    )
}

fn apk(dexes: &[Vec<u8>]) -> Vec<u8> {
    let mut entries = vec![ZipEntry::stored(
        "AndroidManifest.xml",
        vigor_scanner::masked!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]).as_bytes(),
    )];
    for (i, bytes) in dexes.iter().enumerate() {
        let name = if i == 0 {
            "classes.dex".to_owned()
        } else {
            format!("classes{}.dex", i + 1)
        };
        entries.push(ZipEntry::deflated(&name, bytes));
    }
    zip(&entries)
}

#[test]
fn pdf_filter_chains_expose_real_javascript_and_never_invent_decoded_offsets() {
    for bytes in pdf_cases(&spray(), true) {
        let analysis = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(analysis.complete, "{:?}", analysis.issues);
        assert!(analysis.objects[2].decoded_stream);
        let finding = analysis
            .findings
            .iter()
            .find(|f| f.rule_id == "pdf.javascript_encoded_spray")
            .unwrap();
        assert_eq!(finding.offset, None);
    }
    for bytes in pdf_cases(&spray(), false) {
        let analysis = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(
            !analysis
                .findings
                .iter()
                .any(|f| f.rule_id == "pdf.javascript_encoded_spray")
        );
    }
}

#[test]
fn damaged_ascii_streams_report_incompleteness_without_a_partial_exploit_match() {
    let mut bad = ascii85(&spray());
    bad.truncate(bad.len() - 2);
    bad.extend_from_slice(vigor_scanner::masked!([36, 34]).as_bytes());
    for bytes in [
        filtered_pdf(
            &bad,
            vigor_scanner::masked!([117, 27, 9, 25, 19, 19, 98, 111, 30, 63, 57, 53, 62, 63]),
            true,
        ),
        filtered_pdf(
            &ascii_hex(&spray())[..8],
            vigor_scanner::masked!([117, 27, 9, 25, 19, 19, 18, 63, 34, 30, 63, 57, 53, 62, 63]),
            true,
        ),
    ] {
        let analysis = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(!analysis.complete);
        assert!(!analysis.objects[2].decoded_stream);
        assert!(
            !analysis
                .findings
                .iter()
                .any(|f| f.rule_id == "pdf.javascript_encoded_spray")
        );
    }
}

#[test]
fn automatic_ole_links_require_the_object_mode_id_and_own_relationship_part() {
    let positive = office(
        ole_xml(),
        ole_relationships(),
        "word/_rels/document.xml.rels",
    );
    let a = OfficeAnalyzer::analyze(&positive).unwrap();
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "office.automatic_ole_link" && f.offset.is_none())
    );
    for (doc, rels, part) in [
        (
            ole_xml().replace(
                vigor_scanner::masked!([14, 35, 42, 63, 103, 125, 22, 51, 52, 49, 125]),
                vigor_scanner::masked!([14, 35, 42, 63, 103, 125, 31, 55, 56, 63, 62, 125]),
            ),
            ole_relationships().to_owned(),
            "word/_rels/document.xml.rels",
        ),
        (
            ole_xml().replace(
                vigor_scanner::masked!([
                    15, 42, 62, 59, 46, 63, 23, 53, 62, 63, 103, 125, 27, 54, 45, 59, 35, 41, 125
                ]),
                vigor_scanner::masked!([
                    15, 42, 62, 59, 46, 63, 23, 53, 62, 63, 103, 125, 21, 52, 25, 59, 54, 54, 125
                ]),
            ),
            ole_relationships().to_owned(),
            "word/_rels/document.xml.rels",
        ),
        (
            ole_xml().replace(
                vigor_scanner::masked!([40, 96, 51, 62, 103, 125, 40, 22, 51, 52, 49, 125]),
                vigor_scanner::masked!([40, 96, 51, 62, 103, 125, 53, 46, 50, 63, 40, 125]),
            ),
            ole_relationships().to_owned(),
            "word/_rels/document.xml.rels",
        ),
        (
            ole_xml().to_owned(),
            ole_relationships().replace(
                vigor_scanner::masked!([
                    14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59,
                    54, 125
                ]),
                vigor_scanner::masked!([
                    14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 19, 52, 46, 63, 40, 52, 59,
                    54, 125
                ]),
            ),
            "word/_rels/document.xml.rels",
        ),
        (
            ole_xml().to_owned(),
            ole_relationships().replace(
                vigor_scanner::masked!([
                    40, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 117, 53, 54, 63, 21, 56,
                    48, 63, 57, 46
                ]),
                vigor_scanner::masked!([
                    40, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 117, 50, 35, 42, 63, 40,
                    54, 51, 52, 49
                ]),
            ),
            "word/_rels/document.xml.rels",
        ),
        (
            ole_xml().to_owned(),
            ole_relationships().to_owned(),
            "word/_rels/header1.xml.rels",
        ),
        (
            ole_xml().to_owned(),
            ole_relationships().replace(
                "</Relationships>",
                &format!(
                    "{}{}",
                    &ole_relationships()[15..ole_relationships().len() - 16],
                    "</Relationships>"
                ),
            ),
            "word/_rels/document.xml.rels",
        ),
    ] {
        let a = OfficeAnalyzer::analyze(&office(&doc, &rels, part)).unwrap();
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "office.automatic_ole_link")
        );
    }
}

#[test]
fn dex_native_delivery_needs_all_qualified_roles_and_ignores_literal_strings() {
    let methods = native_methods();
    for missing in 0..=methods.len() {
        let partial: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, m)| m.clone())
            .collect();
        let bytes = dex(&partial);
        let a = DexAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(a.score, if missing == methods.len() { 35 } else { 0 });
        let finding = a
            .findings
            .iter()
            .find(|f| f.rule_id == "dex.api.remote_native_loading");
        assert_eq!(finding.is_some(), missing == methods.len());
        if let Some(f) = finding {
            assert_eq!(
                f.offset,
                Some(u32::from_le_bytes(bytes[92..96].try_into().unwrap()) as u64)
            );
        }
    }
    for role in 0..methods.len() {
        let mut lookalike = methods.clone();
        lookalike[role].0.insert_str(1, "example/");
        assert_eq!(DexAnalyzer::analyze(&dex(&lookalike)).unwrap().score, 0);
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

#[test]
fn apk_native_delivery_stays_within_members_and_preserves_score_without_fake_offsets() {
    let methods = native_methods();
    let complete = dex(&methods);
    let a = DexAnalyzer::analyze(&apk(&[complete.clone(), complete])).unwrap();
    assert_eq!(a.score, 35);
    assert_eq!(a.findings.len(), 1);
    assert_eq!(a.findings[0].rule_id, "apk.dex.api.remote_native_loading");
    assert_eq!(a.findings[0].offset, None);
    let split = apk(&[dex(&methods[..1]), dex(&methods[1..])]);
    assert_eq!(DexAnalyzer::analyze(&split).unwrap().score, 0);
}

fn benign_corpus() -> Vec<(String, Vec<u8>)> {
    let mut cases: Vec<_> = pdf_cases(
        vigor_scanner::masked!([
            27, 52, 122, 53, 40, 62, 51, 52, 59, 40, 35, 122, 41, 35, 52, 46, 50, 63, 46, 51, 57,
            122, 55, 59, 52, 47, 59, 54, 122, 45, 51, 46, 50, 122, 52, 53, 122, 59, 57, 46, 51, 44,
            63, 122, 57, 53, 52, 46, 63, 52, 46, 116
        ])
        .as_bytes(),
        false,
    )
    .into_iter()
    .enumerate()
    .map(|(i, b)| (format!("manual{i}.pdf"), b))
    .collect();
    for (i, methods) in native_methods().into_iter().enumerate() {
        let bytes = dex(&[methods]);
        cases.push((format!("library{i}.dex"), bytes.clone()));
        cases.push((format!("library{i}.apk"), apk(&[bytes])));
    }
    cases.push((
        "internal.docx".into(),
        office(
            ole_xml(),
            &ole_relationships().replace(
                vigor_scanner::masked!([
                    14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59,
                    54, 125
                ]),
                vigor_scanner::masked!([
                    14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 19, 52, 46, 63, 40, 52, 59,
                    54, 125
                ]),
            ),
            "word/_rels/document.xml.rels",
        ),
    ));
    cases.push((
        "hyperlink.docx".into(),
        office(
            ole_xml(),
            &ole_relationships().replace(
                vigor_scanner::masked!([
                    40, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 117, 53, 54, 63, 21, 56,
                    48, 63, 57, 46
                ]),
                vigor_scanner::masked!([
                    40, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 117, 50, 35, 42, 63, 40,
                    54, 51, 52, 49
                ]),
            ),
            "word/_rels/document.xml.rels",
        ),
    ));
    cases.push((
        "manual.class".into(),
        deep::java(
            &[],
            &[vigor_scanner::masked!([
                30, 53, 57, 47, 55, 63, 52, 46, 59, 46, 51, 53, 52, 122, 52, 59, 55, 63, 41, 122,
                46, 50, 63, 122, 40, 63, 55, 53, 46, 63, 119, 41, 46, 40, 63, 59, 55, 122, 59, 52,
                62, 122, 52, 59, 46, 51, 44, 63, 119, 54, 53, 59, 62, 122, 27, 10, 19, 41, 122, 45,
                51, 46, 50, 53, 47, 46, 122, 57, 59, 54, 54, 51, 52, 61, 122, 46, 50, 63, 55, 116
            ])],
        ),
    ));
    cases.push(("position-independent.exe".into(), code_pe(false)));
    cases
}

#[test]
fn expanded_benign_corpus_has_zero_findings_scores_or_builtin_matches() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let rules = builtin_rules();
    let dir = support::TestDir::new("iteration43-benign");
    assert!(dir.path().is_dir());
    for (name, bytes) in benign_corpus() {
        assert!(rules.scan(&bytes).is_empty(), "{name}");
        let path = dir.write(&name, &bytes);
        for report in [
            scanner.scan(&path).unwrap(),
            scanner.scan_bytes(&name, &bytes).unwrap(),
        ] {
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
        }
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn new_threats_reach_disk_and_memory_reports_with_complete_unchanged_hashes() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let mut cases: Vec<_> = pdf_cases(&spray(), true)
        .into_iter()
        .enumerate()
        .map(|(i, b)| (format!("encoded{i}.pdf"), b, "pdf.javascript_encoded_spray"))
        .collect();
    cases.push((
        "linked.docx".into(),
        office(
            ole_xml(),
            ole_relationships(),
            "word/_rels/document.xml.rels",
        ),
        "office.automatic_ole_link",
    ));
    let bytes = dex(&native_methods());
    cases.push((
        "native.dex".into(),
        bytes.clone(),
        "dex.api.remote_native_loading",
    ));
    cases.push((
        "native.apk".into(),
        apk(&[bytes]),
        "apk.dex.api.remote_native_loading",
    ));
    cases.push((
        "transform.exe".into(),
        code_pe(true),
        "disasm.getpc_transform",
    ));
    let dir = support::TestDir::new("iteration43-threats");
    for (name, bytes, expected) in cases {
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
        }
        assert_eq!(disk.files[0].findings, memory.files[0].findings);
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn parser_paths_survive_all_prefixes_and_deterministic_mutations() {
    let corpus = [
        (pdf_cases(&spray(), true).remove(4), 0),
        (
            office(
                ole_xml(),
                ole_relationships(),
                "word/_rels/document.xml.rels",
            ),
            1,
        ),
        (dex(&native_methods()), 2),
    ];
    let mut state = 0x4312_75abu32;
    for (bytes, parser) in corpus {
        let analyze = |input: &[u8]| match parser {
            0 => {
                let _ = PdfAnalyzer::analyze(input);
            }
            1 => {
                let _ = OfficeAnalyzer::analyze(input);
            }
            _ => {
                let _ = DexAnalyzer::analyze(input);
            }
        };
        for end in 0..bytes.len() {
            analyze(&bytes[..end]);
        }
        for _ in 0..256 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let mut mutated = bytes.clone();
            let at = state as usize % mutated.len();
            mutated[at] ^= (state >> 8) as u8 | 1;
            analyze(&mutated);
        }
    }
}

fn ole_xml() -> &'static str {
    vigor_scanner::masked!([
        102, 45, 96, 62, 53, 57, 47, 55, 63, 52, 46, 122, 34, 55, 54, 52, 41, 96, 45, 103, 125, 47,
        40, 52, 96, 45, 53, 40, 62, 125, 122, 34, 55, 54, 52, 41, 96, 53, 103, 125, 47, 40, 52, 96,
        53, 60, 60, 51, 57, 63, 125, 122, 34, 55, 54, 52, 41, 96, 40, 103, 125, 47, 40, 52, 96, 40,
        63, 54, 125, 100, 102, 45, 96, 53, 56, 48, 63, 57, 46, 100, 102, 53, 96, 21, 22, 31, 21,
        56, 48, 63, 57, 46, 122, 14, 35, 42, 63, 103, 125, 22, 51, 52, 49, 125, 122, 15, 42, 62,
        59, 46, 63, 23, 53, 62, 63, 103, 125, 27, 54, 45, 59, 35, 41, 125, 122, 40, 96, 51, 62,
        103, 125, 40, 22, 51, 52, 49, 125, 117, 100, 102, 117, 45, 96, 53, 56, 48, 63, 57, 46, 100,
        102, 117, 45, 96, 62, 53, 57, 47, 55, 63, 52, 46, 100
    ])
}

fn ole_relationships() -> &'static str {
    vigor_scanner::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59, 46, 51,
        53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 40, 22, 51, 52, 49, 125, 122, 14, 35, 42,
        63, 103, 125, 50, 46, 46, 42, 96, 117, 117, 41, 57, 50, 63, 55, 59, 41, 116, 53, 42, 63,
        52, 34, 55, 54, 60, 53, 40, 55, 59, 46, 41, 116, 53, 40, 61, 117, 53, 60, 60, 51, 57, 63,
        30, 53, 57, 47, 55, 63, 52, 46, 117, 104, 106, 106, 108, 117, 40, 63, 54, 59, 46, 51, 53,
        52, 41, 50, 51, 42, 41, 117, 53, 54, 63, 21, 56, 48, 63, 57, 46, 125, 122, 14, 59, 40, 61,
        63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61,
        63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 57, 53, 52, 46, 63, 52, 46, 116, 63,
        34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 51, 52, 63, 40, 46, 116, 56, 51, 52, 125,
        117, 100, 102, 117, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
    ])
}
