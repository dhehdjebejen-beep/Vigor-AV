use crate::{
    corpus,
    fixture::{
        self, ZipEntry,
        deep::{self, xor},
        zip,
    },
    support::TestDir,
};
use vigor_scanner::{FileStatus, ScanConfig, Scanner, rules::builtin_rules};

fn scanner() -> Scanner {
    Scanner::new(ScanConfig {
        threads: 2,
        ..Default::default()
    })
    .unwrap()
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

fn loading_methods() -> Vec<(String, String)> {
    vec![
        (
            xor(&[
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 25, 54,
                59, 41, 41, 22, 53, 59, 62, 63, 40, 97,
            ]),
            xor(&[102, 51, 52, 51, 46, 100]),
        ),
        (
            xor(&[
                22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23,
                63, 46, 50, 53, 62, 97,
            ]),
            xor(&[51, 52, 44, 53, 49, 63]),
        ),
    ]
}

fn staged_methods() -> Vec<(String, String)> {
    vec![
        (
            xor(&[
                48, 59, 44, 59, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110, 126, 30, 63,
                57, 53, 62, 63, 40,
            ]),
            xor(&[62, 63, 57, 53, 62, 63]),
        ),
        (
            xor(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63,
                40,
            ]),
            xor(&[62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41]),
        ),
        (
            xor(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63,
                46, 50, 53, 62,
            ]),
            xor(&[51, 52, 44, 53, 49, 63]),
        ),
    ]
}

fn ooxml(name: &str, xml: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::deflated(name, xml.as_bytes()),
    ])
}

#[test]
fn expanded_deep_format_benign_corpus_has_zero_scores_findings_or_builtin_matches() {
    let dir = TestDir::new("deep-benign");
    let mut cases = vec![
        ("receipt.pdf", deep::pdf(&[vigor_scanner::masked_bytes!([102, 102, 122, 117, 25, 53, 52, 46, 63, 52, 46, 41, 122, 114, 19, 52, 44, 53, 51, 57, 63, 122, 60, 53, 40, 122, 46, 50, 63, 122, 59, 52, 52, 47, 59, 54, 122, 40, 63, 42, 53, 40, 46, 115, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 40, 63, 57, 63, 51, 42, 46, 115, 122, 100, 100])])),
        ("form.pdf", deep::pdf(&[b"<< /FT /Tx /Ff 8192 /T (Access code) >>"])),
        ("plain.class", deep::java(&[], &[])),
        ("decode.class", deep::java(&[("java/util/Base64$Decoder", "decode")], &[])),
        ("prose.docx", ooxml("word/document.xml", vigor_scanner::masked!([102, 45, 96, 46, 100, 14, 40, 59, 51, 52, 51, 52, 61, 122, 59, 56, 53, 47, 46, 122, 59, 46, 46, 59, 57, 50, 63, 62, 14, 63, 55, 42, 54, 59, 46, 63, 122, 59, 52, 62, 122, 55, 59, 57, 40, 53, 122, 41, 63, 57, 47, 40, 51, 46, 35, 102, 117, 45, 96, 46, 100]))),
        ("internal.docx", ooxml("word/_rels/settings.xml.rels", vigor_scanner::masked!([102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 46, 63, 41, 46, 117, 59, 46, 46, 59, 57, 50, 63, 62, 14, 63, 55, 42, 54, 59, 46, 63, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 19, 52, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 54, 53, 57, 59, 54, 116, 62, 53, 46, 34, 125, 117, 100]))),
        ("link.docx", ooxml("word/_rels/document.xml.rels", vigor_scanner::masked!([102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 46, 63, 41, 46, 117, 50, 35, 42, 63, 40, 54, 51, 52, 49, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 61, 47, 51, 62, 63, 125, 117, 100]))),
        ("sum.xlsx", ooxml("xl/worksheets/sheet1.xml", "<worksheet><f>SUM(A1:A3)</f></worksheet>")),
        ("plain.dex", deep::dex(&[], &[])),
        ("network.dex", deep::dex(&[("Ljava/net/URL;", "openConnection")], &[])),
        ("reflect.dex", deep::dex(&[("Ljava/lang/Class;", "forName")], &[])),
        (
            "role-only.apk",
            zip(&[
                ZipEntry::stored(
                    "AndroidManifest.xml",
                    android_manifest(&[
                        vigor_scanner::masked!([
                            59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51,
                            53, 52, 116, 8, 31, 25, 31, 19, 12, 31, 5, 24, 21, 21, 14, 5, 25,
                            21, 23, 10, 22, 31, 14, 31, 30
                        ])
                        ,
                        vigor_scanner::masked!([
                            59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51,
                            53, 52, 116, 8, 31, 11, 15, 31, 9, 14, 5, 19, 20, 9, 14, 27, 22,
                            22, 5, 10, 27, 25, 17, 27, 29, 31, 9
                        ])
                        ,
                    ])
                    .as_bytes(),
                ),
                ZipEntry::deflated("classes.dex", &deep::dex(&[], &[])),
            ]),
        ),
        ("invoice.eml", b"From: billing@example.test\r\nSubject: invoice\r\n\r\nYour receipt is at https://example.test/receipt".to_vec()),
        ("helpdesk.eml", b"From: team@example.test\r\nReply-To: support@service.test\r\nSubject: ticket update\r\n\r\nRead https://docs.example.test/".to_vec()),
        ("guidance.eml", b"From: team@example.test\nSubject: password guidance\n\nUse a unique password.".to_vec()),
    ];
    let loaders = loading_methods();
    let strings: Vec<_> = loaders
        .iter()
        .flat_map(|(o, n)| [o.as_str(), n.as_str()])
        .collect();
    cases.push(("strings.dex", deep::dex(&[], &strings)));
    cases.push((
        "loader-api.dex",
        deep::dex(&[(loaders[0].0.as_str(), loaders[0].1.as_str())], &[]),
    ));
    let empty = deep::dex(&[], &[]);
    cases.push((
        "ordinary.apk",
        zip(&[
            ZipEntry::stored(
                "AndroidManifest.xml",
                android_manifest(&[vigor_scanner::masked!([
                    59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116,
                    8, 31, 27, 30, 5, 9, 23, 9
                ])])
                .as_bytes(),
            ),
            ZipEntry::deflated("classes.dex", &empty),
        ]),
    ));
    let clean_class = deep::java(&[], &[]);
    cases.push((
        "ordinary.jar",
        zip(&[ZipEntry::deflated("fixture/Probe.class", &clean_class)]),
    ));
    let signatures = builtin_rules();
    for (name, bytes) in &cases {
        assert!(
            signatures.scan(bytes).is_empty(),
            "built-in match in {name}"
        );
        dir.write(name, bytes);
    }
    let report = scanner().scan(dir.path()).unwrap();
    assert_eq!(report.files.len(), cases.len());
    assert_eq!(report.summary.errors, 0);
    for file in report.files {
        assert_eq!(file.status, FileStatus::Scanned);
        assert_eq!(
            file.score,
            0,
            "{}: {:?}",
            file.path.display(),
            file.findings
        );
        assert!(
            file.findings.is_empty(),
            "{}: {:?}",
            file.path.display(),
            file.findings
        );
        assert!(file.hashes.is_some());
    }
    println!(
        "deep benign corpus: {} files, zero false positives",
        cases.len()
    );
}

#[test]
fn deep_threats_reach_scanner_verdicts_with_complete_hashes_and_unchanged_inputs() {
    let dir = TestDir::new("deep-threat");
    let form = deep::pdf(&[
        b"<< /Type /Catalog /AcroForm << /Fields [2 0 R] >> >>",
        vigor_scanner::masked_bytes!([
            102, 102, 122, 117, 28, 14, 122, 117, 14, 34, 122, 117, 28, 60, 122, 98, 107, 99, 104,
            122, 117, 27, 27, 122, 102, 102, 122, 117, 17, 122, 105, 122, 106, 122, 8, 122, 100,
            100, 122, 100, 100
        ]),
        b"<< /S /SubmitForm /F 4 0 R >>",
        b"<< /Type /Filespec /FS /URL /F (https://example.test/collect) >>",
    ]);
    let staged = staged_methods();
    let java_refs: Vec<_> = staged
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect();
    let class = deep::java(&java_refs, &[]);
    let loaders = loading_methods();
    let dex_refs: Vec<_> = loaders
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect();
    let dex = deep::dex(&dex_refs, &[]);
    let manifest = android_manifest(&[
        vigor_scanner::masked!([
            59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 8, 31,
            27, 30, 5, 9, 23, 9
        ]),
        vigor_scanner::masked!([
            59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 24, 19,
            20, 30, 5, 27, 25, 25, 31, 9, 9, 19, 24, 19, 22, 19, 14, 3, 5, 9, 31, 8, 12, 19, 25,
            31
        ]),
    ]);
    let apk = zip(&[
        ZipEntry::stored("AndroidManifest.xml", manifest.as_bytes()),
        ZipEntry::deflated("classes.dex", &dex),
    ]);
    let mut pe = fixture::pe_minimal();
    pe[0x200..].fill(vigor_scanner::masked_bytes!([153])[0]);
    let code = vigor_scanner::masked::decode(&[
        177, 90, 177, 90, 177, 90, 177, 90, 62, 251, 106, 90, 90, 90, 153,
    ]);
    pe[0x200..0x200 + code.len()].copy_from_slice(&code);
    let decoder = xor(&[47, 52, 63, 41, 57, 59, 42, 63]);
    let js = format!(
        "<< /S /JavaScript /JS ({decoder}('{}')) >>",
        "%u4141".repeat(40)
    );
    let mut cases = vec![
        ("form.bin", form, "pdf.credential_submission"),
        ("spray.pdf", deep::pdf(&[js.as_bytes()]), "pdf.javascript_encoded_spray"),
        ("staged.class", class.clone(), "java.encoded_class_loading"),
        ("staged.jar", zip(&[ZipEntry::deflated("fixture/Probe.class", &class)]), "java.encoded_class_loading"),
        ("object.docx", ooxml("word/_rels/document.xml.rels", vigor_scanner::masked!([102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 46, 63, 41, 46, 117, 53, 54, 63, 21, 56, 48, 63, 57, 46, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 53, 56, 48, 63, 57, 46, 125, 117, 100])), "office.remote_ole_relationship"),
        ("template.docx", ooxml("word/_rels/settings.xml.rels", vigor_scanner::masked!([102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 46, 63, 41, 46, 117, 59, 46, 46, 59, 57, 50, 63, 62, 14, 63, 55, 42, 54, 59, 46, 63, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 46, 63, 55, 42, 54, 59, 46, 63, 125, 117, 100])), "office.external_template"),
        ("loader.dex", dex, "dex.api.dynamic_loader"),
        ("intercept.apk", apk, "dex.apk.credential_interception"),
        ("jump.exe", pe, "disasm.obfuscated_flow"),
        ("link.eml", b"From: team@example.test\r\nSubject: verification\r\n\r\n<a href='https://other.test'>https://example.test</a>".to_vec(), "office.eml.display_uri_mismatch"),
    ];
    let deserialize = xor(&[
        48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9, 46, 40,
        63, 59, 55,
    ]);
    let read_object = xor(&[40, 63, 59, 62, 21, 56, 48, 63, 57, 46]);
    let templates = xor(&[
        57, 53, 55, 117, 41, 47, 52, 117, 53, 40, 61, 117, 59, 42, 59, 57, 50, 63, 117, 34, 59, 54,
        59, 52, 117, 51, 52, 46, 63, 40, 52, 59, 54, 117, 34, 41, 54, 46, 57, 117, 46, 40, 59, 34,
        117, 14, 63, 55, 42, 54, 59, 46, 63, 41, 19, 55, 42, 54,
    ]);
    let transform = xor(&[52, 63, 45, 14, 40, 59, 52, 41, 60, 53, 40, 55, 63, 40]);
    cases.push((
        "gadget.class",
        deep::java(
            &[(&deserialize, &read_object), (&templates, &transform)],
            &[],
        ),
        "java.deserialization_transform_chain",
    ));
    let execution_chain = [
        (
            xor(&[
                48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9,
                46, 40, 63, 59, 55,
            ]),
            xor(&[40, 63, 59, 62, 21, 56, 48, 63, 57, 46]),
        ),
        (
            xor(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63,
            ]),
            xor(&[63, 34, 63, 57]),
        ),
        (
            xor(&[
                48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 25, 54, 59, 41, 41, 22, 53, 59,
                62, 63, 40,
            ]),
            xor(&[102, 51, 52, 51, 46, 100]),
        ),
    ];
    let execution_methods: Vec<_> = execution_chain
        .iter()
        .map(|(owner, method)| (owner.as_str(), method.as_str()))
        .collect();
    cases.push((
        "exec-gadget.class",
        deep::java(&execution_methods, &[]),
        "java.deserialization_execution_chain",
    ));
    let search_ms = xor(&[41, 63, 59, 40, 57, 50, 119, 55, 41, 96]);
    let relationship = format!(
        "{0}{search_ms}{1}",
        vigor_scanner::masked!([
            102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47,
            40, 52, 96, 46, 63, 41, 46, 117, 50, 35, 42, 63, 40, 54, 51, 52, 49, 125, 122, 14, 59,
            40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14,
            59, 40, 61, 63, 46, 103, 125
        ]),
        vigor_scanner::masked!([
            43, 47, 63, 40, 35, 103, 43, 47, 59, 40, 46, 63, 40, 54, 35, 125, 117, 100
        ])
    );
    cases.push((
        "search-handler.docx",
        ooxml("word/_rels/document.xml.rels", &relationship),
        "office.external_handler",
    ));
    let mut opaque_pe = fixture::pe_minimal();
    opaque_pe[0x200..].fill(vigor_scanner::masked_bytes!([153])[0]);
    opaque_pe[0x200..0x20b].copy_from_slice(vigor_scanner::masked_bytes!([
        99, 154, 47, 91, 202, 99, 154, 46, 91, 202, 153
    ]));
    cases.push(("opaque-predicate.exe", opaque_pe, "disasm.opaque_predicate"));
    let scanner = scanner();
    for (name, bytes, expected_rule) in &cases {
        corpus::assert_detection(&scanner, &dir, name, bytes, expected_rule);
    }
    println!(
        "deep threat corpus: {} files, every expected detector matched",
        cases.len()
    );
}

#[test]
fn mail_signature_needs_authentication_and_lure_evidence_in_addition_to_normal_headers() {
    let rules = builtin_rules();
    let atoms = [
        "From: team@example.test",
        "Reply-To: desk@other.test",
        "dmarc=fail",
        vigor_scanner::masked!([
            44, 63, 40, 51, 60, 35, 122, 35, 53, 47, 40, 122, 59, 57, 57, 53, 47, 52, 46
        ]),
    ];
    for missing in 0..=atoms.len() {
        let text = atoms
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, value)| *value)
            .collect::<Vec<_>>()
            .join("\r\n");
        for bytes in [text.as_bytes().to_vec(), text.to_uppercase().into_bytes()] {
            let matches = rules.scan(&bytes);
            assert_eq!(
                matches
                    .iter()
                    .any(|m| m.rule == "vigor_email_reply_to_sender_mismatch"),
                missing == atoms.len()
            );
        }
    }
}
