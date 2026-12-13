//! Synthetic end-to-end coverage; generated inputs are never executed.
use crate::{
    corpus,
    fixture::{self, ZipEntry, deep, zip},
    support::TestDir,
};
use std::io::Cursor;
use vigor_scanner::{
    ScanConfig, Scanner,
    parsers::{
        archive::ArchiveInspector, dex::DexAnalyzer, java::JavaAnalyzer, office::OfficeAnalyzer,
        pdf::PdfAnalyzer,
    },
    rules::builtin_rules,
};

fn class_with_code(base: &[u8], code: &[u8]) -> Vec<u8> {
    // deep::java emits a class with no interfaces, fields, methods or attributes.
    // Append three UTF-8 constants and one inert Code attribute, preserving all
    // original pool indices so capability-reference fixtures can use casts too.
    let count = u16::from_be_bytes([base[8], base[9]]);
    let body = base.len() - 14;
    let mut bytes = base[..body].to_vec();
    bytes[8..10].copy_from_slice(&(count + 3).to_be_bytes());
    for text in ["probe", "()V", "Code"] {
        bytes.push(1);
        bytes.extend_from_slice(&(text.len() as u16).to_be_bytes());
        bytes.extend_from_slice(text.as_bytes());
    }
    bytes.extend_from_slice(&base[body..body + 10]);
    for value in [1, 9, count, count + 1, 1, count + 2] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&(12 + code.len() as u32).to_be_bytes());
    for value in [1u16, 1] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&(code.len() as u32).to_be_bytes());
    bytes.extend_from_slice(code);
    bytes.extend_from_slice(&[0; 6]); // exception table, nested/class attributes
    bytes
}

fn cast_class(opcode: u8) -> Vec<u8> {
    let mut code = vigor_scanner::masked_bytes!([91]).to_vec();
    code.push(opcode);
    code.extend_from_slice(vigor_scanner::masked_bytes!([90, 88, 13, 235]));
    class_with_code(&deep::java(&[], &[]), &code)
}

fn apk(dex: &[u8], deflated: bool) -> Vec<u8> {
    zip(&[
        ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
        if deflated {
            ZipEntry::deflated("classes.dex", dex)
        } else {
            ZipEntry::stored("classes.dex", dex)
        },
    ])
}

fn office(deflated: bool, remote_image: bool) -> Vec<u8> {
    let target = if remote_image {
        vigor_scanner::masked!([
            6, 6, 60, 51, 54, 63, 41, 116, 51, 52, 44, 59, 54, 51, 62, 6, 41, 50, 59, 40, 63, 6,
            51, 55, 59, 61, 63, 116, 42, 52, 61
        ])
    } else {
        "media/image.png"
    };
    let relation = format!(
        "{0}{3}{1}{target}{2}",
        vigor_scanner::masked!([
            102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59, 46,
            51, 53, 52, 41, 50, 51, 42, 122, 19, 62, 103, 125, 51, 55, 59, 61, 63, 107, 125, 122,
            14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 46, 63, 41, 46, 117, 51, 55, 59, 61, 63, 125,
            122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125
        ]),
        vigor_scanner::masked!([125, 122, 14, 59, 40, 61, 63, 46, 103, 125]),
        vigor_scanner::masked!([
            125, 117, 100, 102, 117, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
        ]),
        if remote_image { "External" } else { "Internal" }
    );
    zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::stored(
            "word/document.xml",
            b"<document><p>Ordinary guide</p></document>",
        ),
        if deflated {
            ZipEntry::deflated("word/_rels/document.xml.rels", relation.as_bytes())
        } else {
            ZipEntry::stored("word/_rels/document.xml.rels", relation.as_bytes())
        },
    ])
}

fn transformed_pe(group: u8, corroborated: bool) -> Vec<u8> {
    let value = if corroborated {
        u32::from_le_bytes(
            vigor_scanner::masked_bytes!([122, 217, 226, 183])
                .try_into()
                .unwrap(),
        )
    } else {
        42
    };
    let initial = match group {
        0 => value.swap_bytes(),
        2 => !value,
        _ => value.wrapping_neg(),
    };
    let mut code = if corroborated {
        vigor_scanner::masked_bytes!([62, 251, 106, 90, 90, 90]).to_vec()
    } else {
        Vec::new()
    };
    code.extend_from_slice(vigor_scanner::masked_bytes!([227])); // MOV ECX
    code.extend_from_slice(&initial.to_le_bytes());
    code.extend_from_slice(match group {
        0 => vigor_scanner::masked_bytes!([85, 147]),
        2 => vigor_scanner::masked_bytes!([173, 139]),
        _ => vigor_scanner::masked_bytes!([173, 131]),
    });
    if corroborated {
        code.extend_from_slice(vigor_scanner::masked_bytes!([
            107, 136, 155, 144, 93, 47, 163
        ]));
    }
    code.extend_from_slice(vigor_scanner::masked_bytes!([153]));
    let mut bytes = fixture::pe_minimal();
    bytes[0x200..0x400].fill(vigor_scanner::masked_bytes!([153])[0]);
    bytes[0x200..0x200 + code.len()].copy_from_slice(&code);
    bytes
}

fn benign() -> Vec<(String, Vec<u8>)> {
    let mut cases = Vec::new();
    for index in 0..8 {
        let object = format!(
            "{0}{index}{1}{index}{2}",
            vigor_scanner::masked!([
                102, 102, 122, 117, 25, 53, 52, 46, 63, 52, 46, 41, 122, 114, 50, 46, 46, 42, 41,
                96, 117, 117, 61, 47, 51, 62, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 42, 59, 61,
                63
            ]),
            vigor_scanner::masked!([
                115, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 61, 47, 51,
                62, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 42, 59, 61, 63
            ]),
            vigor_scanner::masked!([
                115, 122, 117, 8, 63, 57, 46, 122, 1, 106, 122, 106, 122, 104, 106, 122, 104, 106,
                7, 122, 100, 100
            ])
        );
        cases.push((format!("guide{index}.pdf"), deep::pdf(&[object.as_bytes()])));
    }
    for &opcode in vigor_scanner::masked_bytes!([154, 155]) {
        let bytes = cast_class(opcode);
        cases.push((format!("cast{opcode}.class"), bytes.clone()));
        cases.push((
            format!("cast{opcode}.jar"),
            zip(&[ZipEntry::deflated("fixture/Type.class", &bytes)]),
        ));
    }
    for group in [0, 2, 3] {
        cases.push((format!("scalar{group}.exe"), transformed_pe(group, false)));
    }
    let dex = deep::dex(&[("Lfixture/Type;", "inspect")], &["ordinary guide"]);
    cases.push(("ordinary.dex".into(), dex.clone()));
    for deflated in [false, true] {
        cases.push((format!("guide{deflated}.docx"), office(deflated, false)));
        cases.push((format!("guide{deflated}.apk"), apk(&dex, deflated)));
        let inner = zip(&[ZipEntry::stored("guide.txt", b"ordinary guide")]);
        cases.push((
            format!("guide{deflated}.zip"),
            zip(&[if deflated {
                ZipEntry::deflated("inner.zip", &inner)
            } else {
                ZipEntry::stored("inner.zip", &inner)
            }]),
        ));
    }
    cases
}

fn threats() -> Vec<(String, Vec<u8>, &'static str)> {
    let mut cases = Vec::new();
    for group in [0, 2, 3] {
        cases.push((
            format!("transform{group}.exe"),
            transformed_pe(group, true),
            "disasm.shellcode_loader",
        ));
    }
    cases.push((
        "mismatch.pdf".into(),
        deep::pdf(&[
            b"<< /Contents (https://shown.invalid/) /A 2 0 R >>",
            vigor_scanner::masked_bytes!([
                102, 102, 122, 117, 9, 122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 114, 50, 46,
                46, 42, 41, 96, 117, 117, 46, 59, 40, 61, 63, 46, 116, 51, 52, 44, 59, 54, 51, 62,
                117, 115, 122, 100, 100
            ]),
        ]),
        "pdf.display_uri_mismatch",
    ));
    let methods = deep::native_library_methods();
    let refs = methods
        .iter()
        .map(|(owner, name)| (owner.as_str(), name.as_str()))
        .collect::<Vec<_>>();
    let code = vigor_scanner::masked_bytes!([91, 154, 90, 88, 13, 235]);
    let class = class_with_code(&deep::java(&refs, &[]), code);
    cases.push((
        "capability.class".into(),
        class.clone(),
        "java.remote_native_library",
    ));
    cases.push((
        "capability.jar".into(),
        zip(&[ZipEntry::deflated("fixture/Type.class", &class)]),
        "java.remote_native_library",
    ));
    let methods = deep::tls_bridge_methods();
    let refs = methods
        .iter()
        .map(|(owner, name)| (owner.as_str(), name.as_str()))
        .collect::<Vec<_>>();
    let dex = deep::dex(&refs, &[]);
    cases.push((
        "capability.dex".into(),
        dex.clone(),
        "dex.api.webview_tls_bridge",
    ));
    cases.push((
        "capability.apk".into(),
        apk(&dex, true),
        "apk.dex.api.webview_tls_bridge",
    ));
    cases.push((
        "network-image.docx".into(),
        office(true, true),
        "office.network_image",
    ));
    cases
}

#[test]
fn iteration57_benign_corpus_has_zero_scores_findings_and_builtin_matches() {
    let cases = benign();
    assert!(cases.len() >= 22);
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let rules = builtin_rules();
    let dir = TestDir::new("iteration57-benign");
    for (name, bytes) in &cases {
        assert!(rules.scan(bytes).is_empty(), "{name}");
        let report = scanner.scan_bytes(name, bytes).unwrap();
        assert_eq!(report.summary.errors, 0, "{name}");
        assert_eq!(
            report.files[0].score, 0,
            "{name}: {:?}",
            report.files[0].findings
        );
        assert!(report.files[0].findings.is_empty(), "{name}");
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

#[test]
fn iteration57_threat_evidence_survives_upload_reports_and_complete_hashing() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let dir = TestDir::new("iteration57-evidence");
    for (name, bytes, rule) in threats() {
        corpus::assert_detection(&scanner, &dir, &name, &bytes, rule);
    }
}

fn parity(bytes: &[u8]) {
    let length = bytes.len() as u64;
    assert_eq!(
        PdfAnalyzer::analyze(bytes),
        PdfAnalyzer::analyze_reader(&mut Cursor::new(bytes), length)
    );
    assert_eq!(
        JavaAnalyzer::analyze(bytes),
        JavaAnalyzer::analyze_reader(&mut Cursor::new(bytes), length)
    );
    assert_eq!(
        DexAnalyzer::analyze(bytes),
        DexAnalyzer::analyze_reader(&mut Cursor::new(bytes), length)
    );
    assert_eq!(
        OfficeAnalyzer::analyze(bytes),
        OfficeAnalyzer::analyze_reader(&mut Cursor::new(bytes), length)
    );
    let _ = ArchiveInspector::analyze(bytes);
}

#[test]
fn iteration57_formats_survive_every_prefix_and_2048_deterministic_corruptions() {
    let mut fixtures = threats()
        .into_iter()
        .filter(|(name, _, _)| !name.ends_with(".exe"))
        .map(|(_, bytes, _)| bytes)
        .collect::<Vec<_>>();
    fixtures.push(cast_class(vigor_scanner::masked_bytes!([155])[0]));
    fixtures.push(zip(&[ZipEntry::stored("guide.txt", b"ordinary guide")]));
    for bytes in fixtures {
        for end in 0..=bytes.len() {
            parity(&bytes[..end]);
        }
        let mut state = 0x57f0_a781u32;
        for _ in 0..256 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let mut corrupt = bytes.clone();
            let offset = state as usize % corrupt.len();
            corrupt[offset] ^= (state >> 24) as u8 | 1;
            parity(&corrupt);
        }
    }
}
