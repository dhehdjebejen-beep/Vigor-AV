use super::*;
use crate::parsers::test_support::{ZipEntry, deep::xor, zip};

fn package(name: &str, xml: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::stored(name, xml.as_bytes()),
    ])
}

#[test]
fn ooxml_external_entity_findings_ignore_comments_and_plain_text_mentions() {
    let declaration = xor(&[
        102, 123, 30, 21, 25, 14, 3, 10, 31, 122, 40, 122, 1, 102, 123, 31, 20, 14, 19, 14, 3, 122,
        34, 122, 9, 3, 9, 14, 31, 23, 122, 120, 60, 51, 54, 63, 96, 117, 117, 117, 41, 35, 52, 46,
        50, 63, 46, 51, 57, 120, 100, 7, 100, 102, 40, 100, 124, 34, 97, 102, 117, 40, 100,
    ]);
    let result = OfficeAnalyzer::analyze(&package("word/document.xml", &declaration)).unwrap();
    let mut direct = super::empty(OfficeFormat::Ooxml);
    super::intelligence::inspect_xml("word/document.xml", &declaration, &mut direct);
    assert!(
        direct
            .findings
            .iter()
            .any(|finding| finding.rule_id == "office.xml_external_entity"),
        "{declaration:?}"
    );
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "office.xml_external_entity")
    );

    let comment = xor(&[
        102, 123, 119, 119, 122, 102, 123, 30, 21, 25, 14, 3, 10, 31, 122, 40, 122, 9, 3, 9, 14,
        31, 23, 122, 120, 60, 51, 54, 63, 96, 117, 117, 117, 41, 35, 52, 46, 50, 63, 46, 51, 57,
        120, 100, 122, 119, 119, 100, 102, 40, 117, 100,
    ]);
    let clean = OfficeAnalyzer::analyze(&package("word/document.xml", &comment)).unwrap();
    assert_eq!(clean.score, 0);
    assert!(clean.findings.is_empty());
}

#[test]
fn phishing_ip_classification_covers_legacy_numeric_hosts_and_ipv6() {
    for host in [
        crate::masked!([104, 107, 105, 106, 109, 106, 108, 110, 105, 105]),
        crate::masked!([106, 34, 109, 60, 106, 106, 106, 106, 106]),
        crate::masked!([106, 107, 109, 109, 116, 106, 116, 106, 116, 107]),
        crate::masked!([1, 104, 106, 106, 107, 96, 62, 56, 98, 96, 96, 107, 7]),
    ] {
        assert!(suspicious_url(&format!("https://{host}/verify")), "{host}");
    }
    let benign_host = crate::masked!([
        47, 42, 62, 59, 46, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46
    ]);
    assert!(!suspicious_url(&format!("https://{benign_host}/guide")));
}

#[test]
fn numeric_destination_is_only_scored_when_the_message_has_a_credential_lure() {
    let benign = crate::masked_bytes!([
        28, 40, 53, 55, 96, 122, 46, 63, 59, 55, 26, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41,
        46, 80, 9, 47, 56, 48, 63, 57, 46, 96, 122, 40, 63, 54, 63, 59, 41, 63, 122, 41, 46, 59,
        46, 47, 41, 80, 80, 19, 52, 60, 53, 96, 122, 50, 46, 46, 42, 41, 96, 117, 117, 104, 107,
        105, 106, 109, 106, 108, 110, 105, 105, 117, 55, 53, 52, 51, 46, 53, 40, 80
    ]);
    let result = OfficeAnalyzer::analyze(benign).unwrap();
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());

    let lured = crate::masked_bytes!([
        28, 40, 53, 55, 96, 122, 46, 63, 59, 55, 26, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41,
        46, 80, 9, 47, 56, 48, 63, 57, 46, 96, 122, 47, 40, 61, 63, 52, 46, 122, 51, 52, 44, 53,
        51, 57, 63, 80, 80, 12, 63, 40, 51, 60, 35, 122, 35, 53, 47, 40, 122, 59, 57, 57, 53, 47,
        52, 46, 96, 122, 50, 46, 46, 42, 41, 96, 117, 117, 104, 107, 105, 106, 109, 106, 108, 110,
        105, 105, 117, 54, 53, 61, 51, 52, 80
    ]);
    let result = OfficeAnalyzer::analyze(lured).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|finding| { finding.rule_id == "office.eml.suspicious_url" })
    );
}

#[test]
fn external_relationships_use_decoded_attributes_and_ignore_comments_and_internal_links() {
    let xml = crate::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100, 102, 123, 119, 119, 122, 102,
        8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40, 52,
        96, 46, 63, 41, 46, 117, 53, 54, 63, 21, 56, 48, 63, 57, 46, 125, 122, 14, 59, 40, 61, 63,
        46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63,
        46, 103, 125, 34, 125, 117, 100, 122, 119, 119, 100, 102, 8, 63, 54, 59, 46, 51, 53, 52,
        41, 50, 51, 42, 122, 14, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117,
        63, 34, 59, 55, 42, 54, 63, 124, 121, 110, 108, 97, 46, 63, 41, 46, 117, 46, 63, 55, 42,
        54, 59, 46, 63, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 63, 2, 46, 63,
        8, 20, 59, 54, 125, 122, 14, 35, 42, 63, 103, 125, 47, 40, 52, 96, 46, 63, 41, 46, 117, 59,
        46, 46, 59, 57, 50, 63, 62, 14, 63, 55, 42, 54, 59, 46, 63, 125, 117, 100, 102, 117, 8, 63,
        54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 41, 100
    ]);
    let a = OfficeAnalyzer::analyze(&package("word/_rels/settings.xml.rels", xml)).unwrap();
    assert!(a.has_external_template);
    assert!(a.urls.contains(&"https://example.test/template".to_owned()));
    assert!(
        !a.findings
            .iter()
            .any(|f| f.rule_id == "office.remote_ole_relationship")
    );
    for xml in [
        crate::masked!([
            102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47,
            40, 52, 96, 46, 63, 41, 46, 117, 59, 46, 46, 59, 57, 50, 63, 62, 14, 63, 55, 42, 54,
            59, 46, 63, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 19, 52, 46, 63,
            40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 46, 63, 55, 42, 54, 59, 46,
            63, 116, 62, 53, 46, 34, 125, 117, 100
        ]),
        crate::masked!([
            102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47,
            40, 52, 96, 46, 63, 41, 46, 117, 50, 35, 42, 63, 40, 54, 51, 52, 49, 125, 122, 14, 59,
            40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14,
            59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54,
            63, 116, 46, 63, 41, 46, 117, 61, 47, 51, 62, 63, 125, 117, 100
        ]),
        crate::masked!([
            102, 123, 119, 119, 122, 102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14,
            35, 42, 63, 103, 125, 47, 40, 52, 96, 46, 63, 41, 46, 117, 59, 46, 46, 59, 57, 50, 63,
            62, 14, 63, 55, 42, 54, 59, 46, 63, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63,
            103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125,
            34, 125, 117, 100, 122, 119, 119, 100
        ]),
    ] {
        let a = OfficeAnalyzer::analyze(&package("word/_rels/document.xml.rels", xml)).unwrap();
        assert_eq!(a.score, 0);
        assert!(a.findings.is_empty());
    }
}

#[test]
fn remote_embedded_object_requires_external_mode_and_a_real_relationship() {
    for mode in ["External", "Internal"] {
        let xml = format!(
            "{0}{mode}{1}",
            crate::masked!([
                102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125,
                47, 40, 52, 96, 46, 63, 41, 46, 117, 53, 54, 63, 21, 56, 48, 63, 57, 46, 125, 122,
                14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125
            ]),
            crate::masked!([
                125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63,
                34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 53, 56, 48, 63, 57, 46, 125, 117,
                100
            ])
        );
        let a = OfficeAnalyzer::analyze(&package("word/_rels/document.xml.rels", &xml)).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "office.remote_ole_relationship"),
            mode == "External"
        );
    }
    let handler = xor(&[55, 50, 46, 55, 54, 96]);
    let xml = format!(
        "{0}{handler}{1}",
        crate::masked!([
            102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47,
            40, 52, 96, 46, 63, 41, 46, 117, 53, 54, 63, 21, 56, 48, 63, 57, 46, 125, 122, 14, 59,
            40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14,
            59, 40, 61, 63, 46, 103, 125
        ]),
        crate::masked!([
            50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117,
            51, 46, 63, 55, 123, 53, 56, 48, 63, 57, 46, 125, 117, 100
        ])
    );
    let a = OfficeAnalyzer::analyze(&package("word/_rels/document.xml.rels", &xml)).unwrap();
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "office.external_handler")
    );
}

#[test]
fn remote_macro_template_chain_requires_both_vba_and_external_template_roles() {
    let relationship = crate::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40,
        52, 96, 46, 63, 41, 46, 117, 59, 46, 46, 59, 57, 50, 63, 62, 14, 63, 55, 42, 54, 59, 46,
        63, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59,
        54, 125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34,
        59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 46, 63, 55, 42, 54, 59, 46, 63, 116, 62, 53,
        46, 55, 125, 117, 100
    ]);
    let cases = [
        (
            vec![
                ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
                ZipEntry::stored("word/_rels/settings.xml.rels", relationship.as_bytes()),
                ZipEntry::stored("word/vbaProject.bin", b"inert synthetic macro container"),
            ],
            true,
        ),
        (
            vec![
                ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
                ZipEntry::stored("word/_rels/settings.xml.rels", relationship.as_bytes()),
            ],
            false,
        ),
        (
            vec![
                ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
                ZipEntry::stored("word/vbaProject.bin", b"inert synthetic macro container"),
            ],
            false,
        ),
    ];
    for (entries, expected) in cases {
        let analysis = OfficeAnalyzer::analyze(&zip(&entries)).unwrap();
        assert_eq!(
            analysis
                .findings
                .iter()
                .any(|finding| finding.rule_id == "office.remote_macro_template"),
            expected
        );
    }
}

#[test]
fn remote_alternate_format_chunks_require_an_external_relationship() {
    for (mode, expected) in [("External", true), ("Internal", false)] {
        let xml = format!(
            "{0}{mode}{1}",
            crate::masked!([
                102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125,
                47, 40, 52, 96, 46, 63, 41, 46, 117, 59, 28, 25, 50, 47, 52, 49, 125, 122, 14, 59,
                40, 61, 63, 46, 23, 53, 62, 63, 103, 125
            ]),
            crate::masked!([
                125, 122, 14, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63,
                34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 51, 55, 42, 53, 40, 46, 116, 62,
                53, 57, 34, 125, 117, 100
            ])
        );
        let result =
            OfficeAnalyzer::analyze(&package("word/_rels/document.xml.rels", &xml)).unwrap();
        assert_eq!(
            result
                .findings
                .iter()
                .any(|finding| finding.rule_id == "office.remote_altchunk"),
            expected
        );
    }
    let ordinary = crate::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40,
        52, 96, 46, 63, 41, 46, 117, 50, 35, 42, 63, 40, 54, 51, 52, 49, 125, 122, 14, 59, 40, 61,
        63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61,
        63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46,
        63, 41, 46, 117, 61, 47, 51, 62, 63, 125, 117, 100
    ]);
    let result =
        OfficeAnalyzer::analyze(&package("word/_rels/document.xml.rels", ordinary)).unwrap();
    assert!(
        !result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "office.remote_altchunk")
    );
}

#[test]
fn external_search_protocol_is_reported_without_treating_web_links_as_handlers() {
    let search = xor(&[41, 63, 59, 40, 57, 50, 119, 55, 41, 96]);
    let target = format!("{search}query=quarterly");
    let relationship = format!(
        "{0}{target}{1}",
        crate::masked!([
            102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47,
            40, 52, 96, 46, 63, 41, 46, 117, 50, 35, 42, 63, 40, 54, 51, 52, 49, 125, 122, 14, 59,
            40, 61, 63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14,
            59, 40, 61, 63, 46, 103, 125
        ]),
        crate::masked!([125, 117, 100])
    );
    let result =
        OfficeAnalyzer::analyze(&package("word/_rels/document.xml.rels", &relationship)).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "office.external_handler")
    );

    let ordinary = crate::masked!([
        102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103, 125, 47, 40,
        52, 96, 46, 63, 41, 46, 117, 50, 35, 42, 63, 40, 54, 51, 52, 49, 125, 122, 14, 59, 40, 61,
        63, 46, 23, 53, 62, 63, 103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61,
        63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46,
        63, 41, 46, 117, 61, 47, 51, 62, 63, 125, 117, 100
    ]);
    let result =
        OfficeAnalyzer::analyze(&package("word/_rels/document.xml.rels", ordinary)).unwrap();
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn execution_terms_in_prose_stay_clean_but_field_and_formula_instructions_detect() {
    let dde = xor(&[30, 30, 31, 27, 15, 14, 21]);
    let exec = xor(&[31, 2, 31, 25, 114]);
    let prose = format!(
        "{0}{dde}{1}{exec}{2}",
        crate::masked!([
            102, 45, 96, 62, 53, 57, 47, 55, 63, 52, 46, 100, 102, 45, 96, 46, 100, 14, 40, 59, 51,
            52, 51, 52, 61, 122, 59, 56, 53, 47, 46, 122, 59, 46, 46, 59, 57, 50, 63, 62, 14, 63,
            55, 42, 54, 59, 46, 63, 122
        ]),
        crate::masked!([122]),
        crate::masked!([
            122, 59, 52, 62, 122, 57, 53, 55, 55, 59, 52, 62, 122, 41, 50, 63, 54, 54, 41, 102,
            117, 45, 96, 46, 100, 102, 117, 45, 96, 62, 53, 57, 47, 55, 63, 52, 46, 100
        ])
    );
    let a = OfficeAnalyzer::analyze(&package("word/document.xml", &prose)).unwrap();
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
    let field = format!("<w:instrText>{dde} test</w:instrText>");
    let a = OfficeAnalyzer::analyze(&package("word/document.xml", &field)).unwrap();
    assert!(a.has_dde);
    let formula = format!("<worksheet><f>=&#69;{}1)</f></worksheet>", &exec[1..]);
    let a = OfficeAnalyzer::analyze(&package("xl/worksheets/sheet1.xml", &formula)).unwrap();
    assert!(a.has_formula_execution);
}

#[test]
fn crlf_mail_uses_only_unfolded_top_level_sender_headers() {
    let positive = crate::masked_bytes!([
        28, 40, 53, 55, 96, 122, 46, 63, 59, 55, 26, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41,
        46, 87, 80, 8, 63, 42, 54, 35, 119, 14, 53, 96, 87, 80, 122, 50, 63, 54, 42, 26, 53, 46,
        50, 63, 40, 116, 46, 63, 41, 46, 87, 80, 9, 47, 56, 48, 63, 57, 46, 96, 122, 47, 40, 61,
        63, 52, 46, 122, 44, 63, 40, 51, 60, 51, 57, 59, 46, 51, 53, 52, 87, 80, 27, 47, 46, 50,
        63, 52, 46, 51, 57, 59, 46, 51, 53, 52, 119, 8, 63, 41, 47, 54, 46, 41, 96, 122, 55, 34,
        116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 97, 122, 62, 55, 59, 40, 57, 103, 60,
        59, 51, 54, 87, 80, 87, 80, 12, 63, 40, 51, 60, 35, 122, 35, 53, 47, 40, 122, 59, 57, 57,
        53, 47, 52, 46, 122, 59, 46, 122, 50, 46, 46, 42, 41, 96, 117, 117, 56, 51, 46, 116, 54,
        35, 117, 51, 52, 63, 40, 46
    ]);
    let a = OfficeAnalyzer::analyze_path(positive, "notice.eml").unwrap();
    for id in [
        "office.eml.reply_to_mismatch",
        "office.eml.authentication_failure",
        "office.eml.phishing_lure",
    ] {
        assert!(a.findings.iter().any(|f| f.rule_id == id), "{id}");
    }
    let negative = b"From: team@example.test\r\nSubject: urgent team schedule\r\n\r\nReply-To: forged@other.test\r\nPlease review https://example.test/guide";
    let a = OfficeAnalyzer::analyze_path(negative, "notice.eml").unwrap();
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
}

#[test]
fn mail_link_targets_and_attachment_offsets_are_correlated() {
    let mail = crate::masked!([
        28, 40, 53, 55, 96, 122, 46, 63, 59, 55, 26, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41,
        46, 87, 80, 9, 47, 56, 48, 63, 57, 46, 96, 122, 44, 63, 40, 51, 60, 35, 122, 35, 53, 47,
        40, 122, 59, 57, 57, 53, 47, 52, 46, 87, 80, 87, 80, 102, 59, 122, 50, 40, 63, 60, 103,
        125, 50, 46, 46, 42, 41, 96, 117, 117, 53, 46, 50, 63, 40, 116, 46, 63, 41, 46, 125, 100,
        50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 102,
        117, 59, 100, 87, 80, 25, 53, 52, 46, 63, 52, 46, 119, 30, 51, 41, 42, 53, 41, 51, 46, 51,
        53, 52, 96, 122, 59, 46, 46, 59, 57, 50, 55, 63, 52, 46, 97, 87, 80, 122, 60, 51, 54, 63,
        52, 59, 55, 63, 103, 40, 63, 42, 53, 40, 46, 116, 42, 62, 60, 116, 63, 34, 63, 87, 80
    ]);
    let a = OfficeAnalyzer::analyze_path(mail.as_bytes(), "notice.eml").unwrap();
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "office.eml.display_uri_mismatch")
    );
    assert_eq!(
        a.attachments[0].offset,
        mail.find("Content-Disposition:").unwrap() as u64
    );
    let benign = mail
        .replace("https://other.test", "https://example.test")
        .replace("report.pdf.exe", "report.pdf");
    let a = OfficeAnalyzer::analyze_path(benign.as_bytes(), "notice.eml").unwrap();
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
}

#[test]
fn routine_invoices_password_instructions_and_external_helpdesks_stay_clean() {
    for body in [
        "From: billing@example.test\nSubject: invoice\n\nYour invoice: https://example.test/receipt",
        "From: team@example.test\nReply-To: desk@service.test\nSubject: ticket update\n\nRead https://docs.example.test/",
        "From: team@example.test\nSubject: password guidance\n\nUse a unique password.",
        "From: team@example.test\nContent-Transfer-Encoding: base64\n\nSGVsbG8=",
    ] {
        let a = OfficeAnalyzer::analyze_path(body.as_bytes(), "benign.eml").unwrap();
        assert_eq!(a.score, 0);
        assert!(a.findings.is_empty(), "{:?}", a.findings);
    }
}

#[test]
fn package_size_and_ratio_guards_precede_decompression() {
    let original = package("word/document.xml", "<doc/>");
    let mut ratio = original.clone();
    ratio[22..26].copy_from_slice(&1_000_000u32.to_le_bytes());
    assert_eq!(
        OfficeAnalyzer::analyze(&ratio).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    let mut mismatch = original;
    mismatch[22..26].copy_from_slice(&7u32.to_le_bytes());
    assert_eq!(
        OfficeAnalyzer::analyze(&mismatch).unwrap_err().kind,
        AnalysisErrorKind::Malformed
    );

    let mut bad_crc = package("word/document.xml", "<doc/>");
    bad_crc[14] ^= 1;
    assert_eq!(
        OfficeAnalyzer::analyze(&bad_crc).unwrap_err().kind,
        AnalysisErrorKind::Malformed
    );
}

#[test]
fn office_zip_bombs_and_deep_xml_are_bounded_without_threat_scores() {
    let mut bomb = zip(&[
        ZipEntry::stored("[Content_Types].xml", b"<Types/>"),
        ZipEntry::deflated("word/document.xml", &vec![b'x'; 4096]),
    ]);
    let second_local_header = 30 + b"[Content_Types].xml".len() + b"<Types/>".len();
    bomb[second_local_header + 22..second_local_header + 26]
        .copy_from_slice(&1_000_000u32.to_le_bytes());
    assert_eq!(
        OfficeAnalyzer::analyze(&bomb).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );

    let nested = format!("{}payload{}", "<a>".repeat(65), "</a>".repeat(65));
    let analysis = OfficeAnalyzer::analyze(&package("word/document.xml", &nested)).unwrap();
    assert!(!analysis.complete);
    assert_eq!(analysis.score, 0);
    assert_eq!(analysis.findings.len(), 1);
    assert_eq!(analysis.findings[0].rule_id, "office.xml_nesting_limit");
}

#[test]
fn office_mutations_and_truncations_are_bounded_and_panic_free() {
    let original = package(
        "word/document.xml",
        "<w:document><w:t>Quarterly report</w:t></w:document>",
    );
    for end in 0..original.len() {
        let _ = OfficeAnalyzer::analyze(&original[..end]);
    }
    for at in 0..original.len() {
        let mut b = original.clone();
        b[at] ^= 0xff;
        let _ = OfficeAnalyzer::analyze(&b);
    }
}

#[test]
fn word_split_and_simple_fields_detect_decoded_instructions_without_scoring_prose() {
    let command = crate::masked!([30, 30, 31, 27, 15, 14, 21]);
    for split in 1..command.len() {
        let xml = format!(
            "<w:document><w:fldChar w:fldCharType='begin'/><w:instrText>{}</w:instrText><w:instrText>{} inert</w:instrText><w:fldChar w:fldCharType='separate'/><w:t>result</w:t><w:fldChar w:fldCharType='end'/></w:document>",
            &command[..split],
            &command[split..]
        );
        let result = OfficeAnalyzer::analyze(&package("word/document.xml", &xml)).unwrap();
        assert!(result.has_dde, "split {split}");
        assert_eq!(
            result
                .findings
                .iter()
                .filter(|f| f.rule_id == "office.dde")
                .count(),
            1
        );
        assert_eq!(result.findings[0].offset, None);
    }
    let xml = "<w:fldSimple w:instr='D&#68;E inert'/></w:fldSimple>";
    assert!(
        OfficeAnalyzer::analyze(&package("word/document.xml", xml))
            .unwrap()
            .has_dde
    );
    for xml in [
        format!("<w:t>{command} inert</w:t>"),
        format!("<!-- <w:fldSimple w:instr='{command} inert'/> -->"),
        format!("<w:fldSimple w:instr='QUOTE {command}'/>"),
        format!("<w:fldSimple w:instr='{command}X inert'/>"),
        "<w:fldChar w:fldCharType='begin'/><w:instrText>D</w:instrText><w:fldSimple w:instr='PAGE'/><w:instrText>DEAUTO inert</w:instrText><w:fldChar w:fldCharType='end'/>".to_owned(),
        "<w:fldChar w:fldCharType='begin'/><w:instrText>D</w:instrText><w:fldChar w:fldCharType='end'/><w:fldChar w:fldCharType='begin'/><w:instrText>DEAUTO inert</w:instrText><w:fldChar w:fldCharType='end'/>".to_owned(),
        "<w:fldChar w:fldCharType='begin'/><w:instrText>D</w:instrText><w:fldChar w:fldCharType='begin'/><w:instrText>PAGE</w:instrText><w:fldChar w:fldCharType='end'/><w:instrText>DEAUTO inert</w:instrText><w:fldChar w:fldCharType='end'/>".to_owned(),
    ] {
        let result = OfficeAnalyzer::analyze(&package("word/document.xml", &xml)).unwrap();
        assert_eq!(result.score, 0, "{xml}");
        assert!(result.findings.is_empty());
    }
}

#[test]
fn split_word_fields_enforce_instruction_and_depth_bounds() {
    for xml in [
        format!(
            "<w:fldChar w:fldCharType='begin'/><w:instrText>{}</w:instrText><w:instrText>AUTO inert</w:instrText><w:fldChar w:fldCharType='end'/>",
            "D".repeat(4097)
        ),
        format!(
            "{1}{0}{2}",
            crate::masked!([
                102, 45, 96, 51, 52, 41, 46, 40, 14, 63, 34, 46, 100, 30, 102, 117, 45, 96, 51, 52,
                41, 46, 40, 14, 63, 34, 46, 100, 102, 45, 96, 51, 52, 41, 46, 40, 14, 63, 34, 46,
                100, 30, 31, 27, 15, 14, 21, 122, 51, 52, 63, 40, 46, 102, 117, 45, 96, 51, 52, 41,
                46, 40, 14, 63, 34, 46, 100
            ]),
            "<w:fldChar w:fldCharType='begin'/>".repeat(40),
            "<w:fldChar w:fldCharType='end'/>".repeat(40)
        ),
        format!(
            "{}<w:instrText>D</w:instrText><w:fldChar w:fldCharType='begin'/><w:fldChar w:fldCharType='end'/><w:instrText>DEAUTO inert</w:instrText>{}",
            "<w:fldChar w:fldCharType='begin'/>".repeat(32),
            "<w:fldChar w:fldCharType='end'/>".repeat(32)
        ),
        crate::masked!([
            102, 45, 96, 60, 54, 62, 25, 50, 59, 40, 122, 45, 96, 60, 54, 62, 25, 50, 59, 40, 14,
            35, 42, 63, 103, 125, 56, 63, 61, 51, 52, 125, 117, 100, 102, 45, 96, 51, 52, 41, 46,
            40, 14, 63, 34, 46, 100, 30, 102, 117, 45, 96, 51, 52, 41, 46, 40, 14, 63, 34, 46, 100,
            102, 45, 96, 51, 52, 41, 46, 40, 14, 63, 34, 46, 100, 30, 31, 27, 15, 14, 21, 122, 51,
            52, 63, 40, 46, 102, 117, 45, 96, 51, 52, 41, 46, 40, 14, 63, 34, 46, 100
        ])
        .to_owned(),
    ] {
        let result = OfficeAnalyzer::analyze(&package("word/document.xml", &xml)).unwrap();
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }
}
