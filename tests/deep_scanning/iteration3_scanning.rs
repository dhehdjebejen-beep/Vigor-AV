//! Safe structured threat fixtures and independent negative controls.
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
            "openStream",
        ),
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9,
                46, 40, 63, 59, 55
            ]),
            "<init>",
        ),
        (
            vigor_scanner::masked!([
                48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9,
                46, 40, 63, 59, 55
            ]),
            "readUnshared",
        ),
    ]
}

fn dex_methods() -> [(&'static str, &'static str); 3] {
    [
        (
            vigor_scanner::masked!([
                22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 12,
                51, 63, 45, 97
            ]),
            "postUrl",
        ),
        (
            vigor_scanner::masked!([
                22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 9, 41, 54, 31,
                40, 40, 53, 40, 18, 59, 52, 62, 54, 63, 40, 97
            ]),
            "proceed",
        ),
        (
            vigor_scanner::masked!([
                22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 12,
                51, 63, 45, 97
            ]),
            "addJavascriptInterface",
        ),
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

fn automatic_submission(action: &str) -> Vec<u8> {
    deep::pdf(&[
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21,
            42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ]),
        action.as_bytes(),
    ])
}

fn submission() -> &'static str {
    "<< /S /SubmitForm /Flags 256 /F (https://example.test/collect) >>"
}

fn office(part: &str, xml: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::deflated(part, xml.as_bytes()),
    ])
}

fn relationship(kind: &str, mode: &str, target: &str) -> String {
    format!(
        "{0}{kind}{1}{mode}{2}{target}{3}",
        vigor_scanner::masked!([
            102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 8, 63, 54, 59, 46,
            51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 46, 63, 41,
            46, 117
        ]),
        vigor_scanner::masked!([125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125]),
        vigor_scanner::masked!([125, 122, 14, 59, 40, 61, 63, 46, 103, 125]),
        vigor_scanner::masked!([
            125, 117, 100, 102, 117, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
        ])
    )
}

fn pdf_controls() -> Vec<Vec<u8>> {
    let mut cases: Vec<_> = [
        "<< /S /SubmitForm /F (https://example.test/collect) >>",
        "<< /S /SubmitForm /Flags 4 /F (https://example.test/collect) >>",
        "<< /S /SubmitForm /Flags 256 /F (local.pdf) >>",
        "<< /S /SubmitForm /Flags 256 /F (https:///local) >>",
        "<< /S /SubmitForm /Flags 256 /F (https://) >>",
        "<< /S /SubmitForm /Flags 256 /F (https://bad host/path) >>",
        "<< /S /Named /Flags 256 /F (https://example.test/collect) >>",
        "<< /S /SubmitForm /Flags (256) /F (https://example.test/collect) >>",
        "<< /S /SubmitForm /Info << /Flags 256 >> /F (https://example.test/collect) >>",
        "<< /S /SubmitForm /Flags 256 /Info << /F (https://example.test/collect) >> >>",
        "<< /S /SubmitForm /Flags 256 /F << /UF (local.pdf) /F (https://example.test/collect) >> >>",
    ].iter().map(|a| automatic_submission(a)).collect();
    cases.push(deep::pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>",
        submission().as_bytes(),
    ]));
    cases.push(deep::pdf(&[
        b"<< /Type /Annot /A 2 0 R >>",
        submission().as_bytes(),
    ]));
    cases
}

#[test]
fn automatic_pdf_document_submission_follows_only_typed_scoped_actions() {
    for root in [
        vigor_scanner::masked!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8,
            122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 27, 27, 122, 102, 102, 122, 117, 21, 122, 104, 122, 106, 122, 8,
            122, 100, 100, 122, 100, 100
        ]),
        vigor_scanner::masked!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 20, 59, 55, 63, 62, 122, 117, 20, 122, 117, 10, 40, 51, 52, 46, 122, 117, 20,
            63, 34, 46, 122, 1, 104, 122, 106, 122, 8, 7, 122, 100, 100, 122, 100, 100
        ]),
    ] {
        for action in [
            submission(),
            "<< /S /Submit#46orm /Flags 260 /F << /Type /Filespec /UF (HTTPS://example.test/collect) >> /Next 2 0 R >>",
        ] {
            let bytes = deep::pdf(&[root.as_bytes(), action.as_bytes()]);
            let result = PdfAnalyzer::analyze(&bytes).unwrap();
            assert!(result.complete);
            let findings: Vec<_> = result
                .findings
                .iter()
                .filter(|f| f.rule_id == "pdf.automatic_document_submission")
                .collect();
            assert_eq!(findings.len(), 1, "{result:?}");
            assert!(bytes[findings[0].offset.unwrap() as usize..].starts_with(b"<< /S /Submit"));
        }
    }
    let indirect = deep::pdf(&[
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102, 102, 122, 117, 9,
            122, 117, 9, 47, 56, 55, 51, 46, 28, 53, 40, 55, 122, 117, 28, 54, 59, 61, 41, 122,
            104, 122, 106, 122, 8, 122, 117, 28, 122, 105, 122, 106, 122, 8, 122, 100, 100, 122,
            100, 100
        ]),
        b"256",
        b"<< /F 4 0 R >>",
        b"(https://example.test/collect)",
    ]);
    assert!(
        PdfAnalyzer::analyze(&indirect)
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_document_submission")
    );
    for bytes in pdf_controls() {
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.score, 0, "{result:?}");
    }
}

#[test]
fn pdf_ambiguous_dictionaries_cannot_combine_submission_roles() {
    for action in [
        "<< /S /SubmitForm /S /Named /Flags 256 /F (https://example.test/collect) >>",
        "<< /S /SubmitForm /Flags 0 /Flags 256 /F (https://example.test/collect) >>",
        "<< /S /SubmitForm /Flags 256 /F << /F (local.pdf) /F (https://example.test/collect) >> >>",
        "<< /S /SubmitForm /Flags 256 /F /https://example.test/collect >>",
    ] {
        let result = PdfAnalyzer::analyze(&automatic_submission(action)).unwrap();
        assert!(
            !result
                .findings
                .iter()
                .any(|f| f.rule_id == "pdf.automatic_document_submission")
        );
    }
}

fn office_controls() -> Vec<Vec<u8>> {
    let mut cases: Vec<_> = [
        ("image", "Internal", "media/image1.png"),
        ("image", "External", "https://example.test/image.png"),
        ("image", "External", "file:///C:/image.png"),
        ("hyperlink", "External", "//example.test/share/image.png"),
        ("image", "External", "//./pipe/item"),
        ("image", "External", "//?/C:/image.png"),
        ("image", "External", "//example.test"),
        ("image", "External", "//example.test/"),
    ]
    .iter()
    .map(|(k, m, t)| office("word/_rels/document.xml.rels", &relationship(k, m, t)))
    .collect();
    let xml = relationship("image", "External", "//example.test/share/image.png");
    cases.push(office("word/document.xml", &xml));
    cases.push(office(
        "word/_rels/document.xml.rels",
        &format!("<!-- {xml} -->"),
    ));
    cases
}

#[test]
fn network_images_require_external_image_relationships_and_remote_file_hosts() {
    for target in [
        "//example.test/share/image.png",
        "file://example.test/share/image.png",
        "FILE://example.test/share/image.png",
        r"\\example.test\share\image.png",
    ] {
        let xml =
            relationship("image", "eXTeRnal", target).replace("example.test", "example&#46;test");
        let bytes = office("word/_rels/document.xml.rels", &xml);
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 30);
        assert_eq!(result.findings[0].rule_id, "office.network_image");
        assert_eq!(result.findings[0].offset, None);
        assert!(
            result.findings[0]
                .explanation
                .contains("word/_rels/document.xml.rels")
        );
        assert_eq!(result.urls.len(), 1);
    }
    for bytes in office_controls() {
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.score, 0, "{result:?}");
    }
}

#[test]
fn java_remote_object_decoding_requires_owner_qualified_stream_constructor_and_decode() {
    let bytes = deep::java(&java_methods(), &[]);
    let result = JavaAnalyzer::analyze(&bytes).unwrap();
    assert_eq!(result.score, 35);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(
        result.findings[0].rule_id,
        "java.remote_object_deserialization"
    );
    assert!(result.findings[0].offset.unwrap() < bytes.len() as u64);
    let mut refs = java_methods();
    refs[2].1 = vigor_scanner::masked!([40, 63, 59, 62, 21, 56, 48, 63, 57, 46]);
    assert!(
        JavaAnalyzer::analyze(&deep::java(&refs, &[]))
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "java.remote_object_deserialization")
    );
    for bytes in method_controls(&java_methods(), true) {
        let result = JavaAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }
}

#[test]
fn dex_tls_form_posting_requires_all_roles_and_retains_qualified_evidence() {
    let bytes = deep::dex(&dex_methods(), &[]);
    let result = DexAnalyzer::analyze(&bytes).unwrap();
    assert_eq!(result.score, 35);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].rule_id, "dex.api.webview_tls_post");
    assert_eq!(result.dangerous_apis.len(), 3);
    assert!(result.findings[0].offset.unwrap() + 8 <= bytes.len() as u64);
    for bytes in method_controls(&dex_methods(), false) {
        let result = DexAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
        assert!(result.dangerous_apis.is_empty());
    }
}

#[test]
fn apk_cannot_assemble_roles_across_members_and_deduplicates_complete_correlations() {
    let methods = dex_methods();
    let dex = deep::dex(&methods, &[]);
    let first = deep::dex(&methods[..2], &[]);
    let second = deep::dex(&methods[2..], &[]);
    for (a, b, score) in [(&dex, &dex, 35), (&first, &second, 0)] {
        let bytes = zip(&[
            ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
            ZipEntry::deflated("classes.dex", a),
            ZipEntry::deflated("classes2.dex", b),
        ]);
        let result = DexAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, score);
        assert!(result.findings.iter().all(|f| f.offset.is_none()));
        assert_eq!(result.findings.len(), usize::from(score != 0));
    }
}

#[test]
fn jar_capability_roles_stay_in_their_own_class() {
    let methods = java_methods();
    let first = deep::java(&methods[..2], &[]);
    let second = deep::java(&methods[2..], &[]);
    let bytes = zip(&[
        ZipEntry::deflated("First.class", &first),
        ZipEntry::deflated("Second.class", &second),
    ]);
    let result = JavaAnalyzer::analyze_jar(&bytes).unwrap();
    assert!(result.complete);
    assert_eq!(result.class_count, 2);
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn ordinary_form_rules_require_each_account_lure_and_keep_the_full_rulepack() {
    let rules = builtin_rules();
    assert_eq!(rules.rules.len(), 1_243);
    for (name, atom) in [
        ("vigor_pdf_form_submit_post_flag", "/Flags 4"),
        ("vigor_pdf_annotation_action_submit", "/Type /Annot"),
    ] {
        let atoms = [
            "/S /SubmitForm",
            atom,
            vigor_scanner::masked!([
                44, 63, 40, 51, 60, 35, 122, 35, 53, 47, 40, 122, 59, 57, 57, 53, 47, 52, 46
            ]),
            "password",
        ];
        let rule = rules.rule(name).unwrap();
        assert!(rule.matches(atoms.join(" ").as_bytes()));
        for missing in 0..atoms.len() {
            let partial = atoms
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, a)| *a)
                .collect::<Vec<_>>()
                .join(" ");
            assert!(!rule.matches(partial.as_bytes()), "{name}/{missing}");
        }
    }
}

#[test]
fn automatic_submission_work_and_nesting_limits_fail_explicitly() {
    let mut action = submission().to_owned();
    for _ in 0..70 {
        action = format!("<< /S /Named /Next {action} >>");
    }
    let result = PdfAnalyzer::analyze(&automatic_submission(&action)).unwrap();
    assert!(!result.complete);
    assert!(
        result
            .issues
            .iter()
            .any(|i| i.kind == vigor_scanner::parsers::AnalysisErrorKind::LimitExceeded)
    );
    let large_host = format!(
        "<< /S /SubmitForm /Flags 256 /F (https://{}/collect) >>",
        "a".repeat(4096)
    );
    let result = PdfAnalyzer::analyze(&automatic_submission(&large_host)).unwrap();
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_document_submission")
    );
}

fn zero_pe(corroborated: bool) -> Vec<u8> {
    let mut bytes = fixture::pe_minimal();
    bytes[0x200..].fill(0xc3);
    let mut code = Vec::new();
    if corroborated {
        code.extend(vigor_scanner::masked::decode(&[62, 251, 106, 90, 90, 90]));
    }
    code.extend(vigor_scanner::masked::decode(&[
        107, 147, 185, 91, 153, 153,
    ]));
    bytes[0x200..0x200 + code.len()].copy_from_slice(&code);
    bytes
}

fn threats() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let java = deep::java(&java_methods(), &[]);
    let dex = deep::dex(&dex_methods(), &[]);
    vec![
        (
            "submission.pdf",
            automatic_submission(submission()),
            "pdf.automatic_document_submission",
        ),
        (
            "image.docx",
            office(
                "word/_rels/document.xml.rels",
                &relationship("image", "External", "//example.test/share/image.png"),
            ),
            "office.network_image",
        ),
        (
            "stream.class",
            java.clone(),
            "java.remote_object_deserialization",
        ),
        (
            "stream.jar",
            zip(&[ZipEntry::deflated("Stream.class", &java)]),
            "java.remote_object_deserialization",
        ),
        ("form.dex", dex.clone(), "dex.api.webview_tls_post"),
        (
            "form.apk",
            zip(&[
                ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
                ZipEntry::deflated("classes.dex", &dex),
            ]),
            "apk.dex.api.webview_tls_post",
        ),
        ("zero.exe", zero_pe(true), "disasm.opaque_predicate"),
    ]
}

#[test]
fn new_threats_reach_masked_fixtures_memory_and_reports_with_exact_hashes() {
    let scanner = Scanner::new(ScanConfig {
        threads: 2,
        ..Default::default()
    })
    .unwrap();
    let dir = TestDir::new("iteration3-threats");
    for (name, bytes, rule) in threats() {
        // Active document and code fixtures are materialized only in memory.
        let encoded: Vec<_> = bytes.iter().map(|byte| byte ^ 0x5a).collect();
        let path = dir.write(format!("{name}.xor"), &encoded);
        let decoded = vigor_scanner::masked::decode(&std::fs::read(&path).unwrap());
        assert_eq!(decoded, bytes);
        let persisted = scanner.scan_bytes(name, &decoded).unwrap();
        let memory = scanner.scan_bytes(name, &bytes).unwrap();
        let mut hasher = StreamingHasher::new();
        hasher.update(&bytes);
        let hashes = hasher.finalize();
        for report in [&persisted, &memory] {
            assert_eq!(report.summary.errors, 0);
            let file = &report.files[0];
            assert_eq!(file.status, FileStatus::Scanned);
            assert_eq!(file.hashes.as_ref(), Some(&hashes));
            assert!(
                file.findings.iter().any(|f| f.rule_id == rule),
                "{name}: {:?}",
                file.findings
            );
            assert!(render_json(report).contains(rule));
            assert!(render_html(report).contains(rule));
        }
        assert_eq!(persisted.files[0].score, memory.files[0].score);
        assert_eq!(persisted.files[0].findings, memory.files[0].findings);
        assert_eq!(std::fs::read(path).unwrap(), encoded);
    }
}

#[test]
fn expanded_synthetic_benign_corpus_has_zero_false_positives() {
    let mut cases = Vec::new();
    for (java, extension, methods) in [
        (true, "class", java_methods()),
        (false, "dex", dex_methods()),
    ] {
        cases.extend(
            method_controls(&methods, java)
                .into_iter()
                .enumerate()
                .map(|(i, b)| (format!("control-{i}.{extension}"), b)),
        );
    }
    cases.extend(
        pdf_controls()
            .into_iter()
            .enumerate()
            .map(|(i, b)| (format!("form-{i}.pdf"), b)),
    );
    cases.extend(
        office_controls()
            .into_iter()
            .enumerate()
            .map(|(i, b)| (format!("image-{i}.docx"), b)),
    );
    cases.push(("routine.exe".to_owned(), zero_pe(false)));
    let rules = builtin_rules();
    let scanner = Scanner::new(ScanConfig {
        threads: 2,
        ..Default::default()
    })
    .unwrap();
    let dir = TestDir::new("iteration3-benign");
    for (name, bytes) in &cases {
        let matches = rules.scan(bytes);
        assert!(matches.is_empty(), "{name}: {matches:?}");
        let encoded: Vec<_> = bytes.iter().map(|byte| byte ^ 0x5a).collect();
        dir.write(format!("{name}.xor"), &encoded);
        let report = scanner.scan_bytes(name, bytes).unwrap();
        assert_eq!(report.summary.errors, 0);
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
    assert!(
        report
            .files
            .iter()
            .all(|f| f.score == 0 && f.findings.is_empty())
    );
}

#[test]
fn expanded_format_paths_survive_every_prefix_and_deterministic_corruption() {
    for (name, bytes, _) in threats() {
        let analyze = |data: &[u8]| match name.rsplit('.').next().unwrap() {
            "pdf" => {
                let _ = PdfAnalyzer::analyze(data);
            }
            "class" => {
                let _ = JavaAnalyzer::analyze(data);
            }
            "docx" => {
                let _ = OfficeAnalyzer::analyze(data);
            }
            "dex" | "apk" => {
                let _ = DexAnalyzer::analyze(data);
            }
            "jar" => {
                let _ = JavaAnalyzer::analyze_jar(data);
            }
            "exe" => {
                let _ = vigor_scanner::parsers::pe::PeAnalyzer::analyze(data);
            }
            _ => panic!("uncovered format: {name}"),
        };
        for end in 0..=bytes.len() {
            analyze(&bytes[..end]);
        }
        let mut state = 0x10203040u32;
        for _ in 0..128 {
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
