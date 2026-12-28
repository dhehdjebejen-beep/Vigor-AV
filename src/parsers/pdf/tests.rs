use super::*;

#[test]
fn phishing_ip_classification_covers_legacy_numeric_ipv4_forms() {
    for host in [
        crate::masked!([104, 107, 105, 106, 109, 106, 108, 110, 105, 105]),
        crate::masked!([106, 34, 109, 60, 106, 106, 106, 106, 106]),
        crate::masked!([106, 107, 109, 109, 116, 106, 116, 106, 116, 107]),
    ] {
        assert!(is_ip_literal(host), "{host}");
    }
    let benign_host = crate::masked!([
        47, 42, 62, 59, 46, 63, 41, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46
    ]);
    assert!(!is_ip_literal(benign_host));

    let object = crate::masked_bytes!([
        102, 102, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 96, 117, 117, 104, 107, 105, 106,
        109, 106, 108, 110, 105, 105, 117, 115, 122, 100, 100
    ]);
    let document = crate::parsers::test_support::deep::pdf(&[object]);
    let result = PdfAnalyzer::analyze(&document).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.ip_url")
    );
}

#[test]
fn stream_dictionary_name_values_null_filters_and_nested_predictors_stay_inert() {
    for object in [
        crate::masked_bytes!([
            102, 102, 122, 117, 22, 63, 52, 61, 46, 50, 122, 110, 122, 117, 22, 59, 56, 63, 54,
            122, 117, 28, 51, 54, 46, 63, 40, 122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80, 46,
            63, 34, 46, 80, 63, 52, 62, 41, 46, 40, 63, 59, 55
        ]),
        crate::masked_bytes!([
            102, 102, 122, 117, 22, 63, 52, 61, 46, 50, 122, 110, 122, 117, 28, 51, 54, 46, 63, 40,
            122, 52, 47, 54, 54, 122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80, 46, 63, 34, 46, 80,
            63, 52, 62, 41, 46, 40, 63, 59, 55
        ]),
        crate::masked_bytes!([
            102, 102, 122, 117, 22, 63, 52, 61, 46, 50, 122, 110, 122, 117, 23, 63, 46, 59, 62, 59,
            46, 59, 122, 102, 102, 122, 117, 10, 40, 63, 62, 51, 57, 46, 53, 40, 122, 107, 104,
            122, 100, 100, 122, 117, 30, 63, 57, 53, 62, 63, 10, 59, 40, 55, 41, 122, 52, 47, 54,
            54, 122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80, 46, 63, 34, 46, 80, 63, 52, 62, 41,
            46, 40, 63, 59, 55
        ]),
    ] {
        let bytes = crate::parsers::test_support::deep::pdf(&[object]);
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete, "{:?}", result.issues);
        assert!(result.objects[0].decoded_stream);
        assert_eq!(result.score, 0);
    }
}

#[test]
fn deeply_nested_pdf_stream_filters_stop_at_the_parser_depth_limit() {
    let token = |value| Token { offset: 0, value };
    let mut tokens = vec![
        token(Value::DictionaryStart),
        token(Value::Name("Filter".into())),
    ];
    tokens.extend((0..65).map(|_| token(Value::ArrayStart)));
    tokens.extend((0..65).map(|_| token(Value::ArrayEnd)));
    tokens.push(token(Value::DictionaryEnd));

    assert_eq!(
        stream_filters(&tokens).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn ascii_stream_decoders_accept_independent_vectors_and_pdf_tail_rules() {
    for (input, expected, base85) in [
        (
            crate::masked_bytes!([
                98, 109, 57, 15, 8, 30, 5, 112, 121, 14, 30, 60, 14, 0, 115, 113, 14, 36, 100
            ]),
            crate::masked_bytes!([18, 63, 54, 54, 53, 118, 122, 45, 53, 40, 54, 62, 123]),
            true,
        ),
        (crate::masked_bytes!([32, 36, 100]), &[0u8; 4][..], true),
        (
            crate::masked_bytes!([98, 118, 36, 100]),
            crate::masked_bytes!([18]),
            true,
        ),
        (
            crate::masked_bytes!([
                110, 98, 108, 111, 108, 57, 108, 57, 108, 60, 104, 57, 104, 106, 109, 109, 108, 60,
                109, 104, 108, 57, 108, 110, 104, 107, 100
            ]),
            crate::masked_bytes!([18, 63, 54, 54, 53, 118, 122, 45, 53, 40, 54, 62, 123]),
            false,
        ),
        (
            crate::masked_bytes!([108, 107, 104, 100]),
            &[0x61, 0x20][..],
            false,
        ),
    ] {
        assert_eq!(
            decode_ascii(input, base85, expected.len(), &|| false).unwrap(),
            expected
        );
    }
}

#[test]
fn ascii_stream_errors_limits_and_cancellation_are_explicit() {
    for (input, base85) in [
        (crate::masked_bytes!([47, 47, 47, 47, 47, 36, 100]), true),
        (crate::masked_bytes!([123, 36, 100]), true),
        (crate::masked_bytes!([123, 32, 36, 100]), true),
        (crate::masked_bytes!([106, 61, 100]), false),
        (crate::masked_bytes!([108, 107, 100, 34]), false),
        (crate::masked_bytes!([98, 109, 57, 15, 8]), true),
        (crate::masked_bytes!([98, 109, 57, 15, 8, 36, 34]), true),
    ] {
        assert!(decode_ascii(input, base85, 128, &|| false).is_err());
    }
    assert_eq!(
        decode_ascii(crate::masked_bytes!([32, 36, 100]), true, 3, &|| false)
            .unwrap_err()
            .kind,
        AnalysisErrorKind::LimitExceeded
    );
    assert_eq!(
        decode_ascii(
            crate::masked_bytes!([
                98, 109, 57, 15, 8, 30, 5, 112, 121, 14, 30, 60, 14, 0, 115, 113, 14, 36, 100
            ]),
            true,
            100,
            &|| true
        )
        .unwrap_err()
        .kind,
        AnalysisErrorKind::Cancelled
    );
}

#[test]
fn stream_pipeline_charges_intermediate_and_failed_outputs_to_one_budget() {
    let tokens = |filters: &[&str]| {
        let mut tokens = vec![
            Token {
                offset: 0,
                value: Value::DictionaryStart,
            },
            Token {
                offset: 0,
                value: Value::Name("Filter".into()),
            },
            Token {
                offset: 0,
                value: Value::ArrayStart,
            },
        ];
        tokens.extend(filters.iter().map(|name| Token {
            offset: 0,
            value: Value::Name((*name).into()),
        }));
        tokens.push(Token {
            offset: 0,
            value: Value::ArrayEnd,
        });
        tokens.push(Token {
            offset: 0,
            value: Value::DictionaryEnd,
        });
        tokens
    };
    let mut used = MAX_TOTAL_DECODED - 3;
    let error = decode_stream(
        crate::masked_bytes!([105, 108, 105, 107, 105, 63, 100]),
        &tokens(&["AHx", "AHx"]),
        &mut used,
        &|| false,
    )
    .unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
    assert_eq!(used, MAX_TOTAL_DECODED);
    used = 0;
    for _ in 0..2 {
        assert!(
            decode_stream(
                crate::masked_bytes!([106, 61, 100]),
                &tokens(&["AHx"]),
                &mut used,
                &|| false
            )
            .is_err()
        );
    }
    assert_eq!(
        used, MAX_TOTAL_DECODED,
        "failed output cannot repeatedly bypass the budget"
    );
    assert!(
        decode_stream(
            crate::masked_bytes!([32, 36, 100]),
            &tokens(&["A85"; 5]),
            &mut 0,
            &|| false
        )
        .is_err()
    );
}

#[test]
fn stream_filter_lookup_excludes_nested_dictionary_keys() {
    let bytes = crate::parsers::test_support::deep::pdf(&[crate::masked_bytes!([
        102, 102, 122, 117, 22, 63, 52, 61, 46, 50, 122, 110, 122, 117, 23, 63, 46, 59, 62, 59, 46,
        59, 122, 102, 102, 122, 117, 28, 51, 54, 46, 63, 40, 122, 117, 27, 18, 34, 122, 100, 100,
        122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80, 46, 63, 34, 46, 80, 63, 52, 62, 41, 46, 40,
        63, 59, 55
    ])]);
    let analysis = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(analysis.complete, "{:?}", analysis.issues);
    assert!(analysis.objects[0].decoded_stream);
    assert_eq!(analysis.score, 0);
}

fn pdf(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut offsets = vec![0usize];
    for (index, object) in objects.iter().enumerate() {
        offsets.push(bytes.len());
        bytes.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        bytes.extend_from_slice(object);
        bytes.extend_from_slice(b"\nendobj\n");
    }
    let xref = bytes.len();
    bytes.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in offsets.iter().skip(1) {
        bytes.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    bytes.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    bytes
}

fn stored_zlib(input: &[u8]) -> Vec<u8> {
    let mut encoded = vec![0x78, 0x01, 0x01];
    let len = input.len() as u16;
    encoded.extend_from_slice(&len.to_le_bytes());
    encoded.extend_from_slice(&(!len).to_le_bytes());
    encoded.extend_from_slice(input);
    encoded.extend_from_slice(&adler32(input).to_be_bytes());
    encoded
}

fn stream_object(input: &[u8]) -> Vec<u8> {
    let compressed = stored_zlib(input);
    let mut object = format!(
        "<< /Length {} /Filter /FlateDecode >>\nstream\n",
        compressed.len()
    )
    .into_bytes();
    object.extend_from_slice(&compressed);
    object.extend_from_slice(b"\nendstream");
    object
}

#[test]
fn benign_document_and_ordinary_link_stay_clean() {
    let bytes = pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 10, 59, 40, 63,
            52, 46, 122, 107, 122, 106, 122, 8, 122, 117, 25, 53, 52, 46, 63, 52, 46, 41, 122, 114,
            13, 63, 54, 57, 53, 55, 63, 122, 46, 53, 122, 46, 50, 63, 122, 59, 52, 52, 47, 59, 54,
            122, 40, 63, 42, 53, 40, 46, 115, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41,
            96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 57, 53, 55, 117, 61, 47, 51, 62, 63,
            115, 122, 100, 100
        ])
        .to_vec(),
    ]);
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(result.complete, "{:?}", result.issues);
    assert!(result.has_xref);
    assert_eq!(result.objects.len(), 2);
    assert_eq!(result.urls.len(), 1);
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn pdf_iocs_normalize_defanged_urls_and_preserve_container_offsets() {
    let bytes = pdf(&[b"<< /Type /Catalog /URI (HXXPS[://]bank[.]invalid/verify) >>".to_vec()]);
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    let url = result
        .urls
        .iter()
        .find(|url| url.value == "https://bank.invalid/verify")
        .unwrap();
    assert!(url.offset < bytes.len() as u64);
}

#[test]
fn phishing_link_correlates_displayed_host_lure_and_indirect_uri_action() {
    let bytes = pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Page /Parent 1 0 R /Annots [3 0 R] >>".to_vec(),
        b"<< /Type /Annot /Subtype /Link /Contents (Urgent: verify your bank account at https://paypal.com) /A 4 0 R >>".to_vec(),
        crate::masked_bytes!([102, 102, 122, 117, 9, 122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 42, 59, 35, 42, 59, 107, 116, 57, 53, 55, 117, 41, 63, 41, 41, 51, 53, 52, 115, 122, 100, 100]).to_vec(),
    ]);
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(result.complete, "{:?}", result.issues);
    assert!(
        result
            .urls
            .iter()
            .any(|url| url.value == "https://paypa1.com/session")
    );
    for id in [
        "pdf.credential_lure",
        "pdf.lookalike_url",
        "pdf.display_uri_mismatch",
    ] {
        assert!(
            result.findings.iter().any(|finding| finding.rule_id == id),
            "missing {id}: {:?}",
            result.findings
        );
    }
    assert!(result.score >= 50);
}

#[test]
fn shortener_and_ip_urls_are_reported_without_fetching_destinations() {
    let bytes = pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 10, 59, 61, 63, 122, 117, 10, 59, 40, 63,
            52, 46, 122, 107, 122, 106, 122, 8, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 96,
            117, 117, 107, 99, 104, 116, 106, 116, 104, 116, 110, 111, 117, 54, 53, 61, 51, 52,
            115, 122, 117, 25, 53, 52, 46, 63, 52, 46, 41, 122, 114, 50, 46, 46, 42, 41, 96, 117,
            117, 56, 51, 46, 116, 54, 35, 117, 63, 34, 59, 55, 42, 54, 63, 115, 122, 100, 100
        ])
        .to_vec(),
    ]);
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.ip_url")
    );
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.shortener_url")
    );
}

#[test]
fn bracketed_ipv6_destinations_are_classified_as_ip_links() {
    let bytes = pdf(&[crate::masked_bytes!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 15, 8,
        19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 1, 104, 106, 106, 107, 96, 62, 56, 98, 96,
        96, 109, 7, 96, 98, 110, 110, 105, 117, 44, 63, 40, 51, 60, 35, 115, 122, 100, 100
    ])
    .to_vec()]);
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(result.complete, "{:?}", result.issues);
    assert!(
        result
            .urls
            .iter()
            .any(|url| { url.value == "https://[2001:db8::7]:8443/verify" })
    );
    assert!(result.findings.iter().any(|finding| {
        finding.rule_id == "pdf.ip_url" && finding.explanation.contains("IPv4 or IPv6")
    }));
}

#[test]
fn active_uri_schemes_embedded_userinfo_and_zero_area_links_are_reported() {
    let active_scheme = crate::masked!([48, 59, 44, 59, 41, 57, 40, 51, 42, 46, 96]);
    let active = pdf(&[format!(
        "<< /Type /Annot /Subtype /Link /A << /S /URI /URI ({active_scheme}alert) >> >>"
    )
    .into_bytes()]);
    let analysis = PdfAnalyzer::analyze(&active).unwrap();
    assert!(
        analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.active_uri")
    );
    assert!(
        analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.javascript_uri")
    );

    let userinfo = pdf(&[crate::masked_bytes!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 27, 52, 52, 53, 46, 122, 117, 9, 47, 56, 46,
        35, 42, 63, 122, 117, 22, 51, 52, 49, 122, 117, 27, 122, 102, 102, 122, 117, 9, 122, 117,
        15, 8, 19, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 46, 40, 47, 41,
        46, 63, 62, 116, 63, 34, 59, 55, 42, 54, 63, 26, 107, 99, 104, 116, 106, 116, 104, 116, 99,
        117, 54, 53, 61, 51, 52, 115, 122, 100, 100, 122, 100, 100
    ])
    .to_vec()]);
    let analysis = PdfAnalyzer::analyze(&userinfo).unwrap();
    assert!(
        analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.url_userinfo")
    );
    assert!(
        analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.ip_url")
    );

    let hidden = pdf(&[crate::masked_bytes!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 27, 52, 52, 53, 46, 122, 117, 9, 47, 56, 46,
        35, 42, 63, 122, 117, 22, 51, 52, 49, 122, 117, 8, 63, 57, 46, 122, 1, 106, 122, 106, 122,
        106, 122, 106, 7, 122, 117, 27, 122, 102, 102, 122, 117, 9, 122, 117, 15, 8, 19, 122, 117,
        15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46,
        63, 41, 46, 117, 115, 122, 100, 100, 122, 100, 100
    ])
    .to_vec()]);
    let analysis = PdfAnalyzer::analyze(&hidden).unwrap();
    assert!(
        analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.hidden_link")
    );
}

#[test]
fn non_ascii_uri_hostnames_are_flagged_but_normal_idn_text_stays_non_scoring() {
    let spoof = pdf(&[crate::masked!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 27, 52, 52, 53, 46, 122, 117, 9, 47, 56, 46,
        35, 42, 63, 122, 117, 22, 51, 52, 49, 122, 117, 27, 122, 102, 102, 122, 117, 9, 122, 117,
        15, 8, 19, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 139, 218, 138,
        234, 35, 42, 59, 54, 116, 63, 34, 59, 55, 42, 54, 63, 117, 41, 63, 41, 41, 51, 53, 52, 115,
        122, 100, 100, 122, 100, 100
    ])
    .as_bytes()
    .to_vec()]);
    let analysis = PdfAnalyzer::analyze(&spoof).unwrap();
    assert!(
        analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.homograph_url")
    );

    let ordinary_text = pdf(&[crate::masked!([
        102, 102, 122, 117, 25, 53, 52, 46, 63, 52, 46, 41, 122, 114, 21, 47, 40, 122, 57, 59, 60,
        153, 243, 122, 50, 59, 41, 122, 13, 51, 119, 28, 51, 115, 122, 117, 15, 8, 19, 122, 114,
        50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 61,
        47, 51, 62, 63, 115, 122, 100, 100
    ])
    .as_bytes()
    .to_vec()]);
    let analysis = PdfAnalyzer::analyze(&ordinary_text).unwrap();
    assert_eq!(analysis.score, 0);
    assert!(analysis.findings.is_empty());
}

#[test]
fn escaped_names_and_flate_streams_reveal_static_actions_and_lures() {
    let content = crate::masked_bytes!([
        24, 14, 122, 114, 15, 40, 61, 63, 52, 46, 122, 44, 63, 40, 51, 60, 35, 122, 56, 59, 52, 49,
        122, 59, 57, 57, 53, 47, 52, 46, 115, 122, 14, 48, 122, 31, 14, 122, 117, 15, 8, 19, 122,
        114, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54,
        51, 62, 117, 54, 53, 61, 51, 52, 115, 122, 117, 16, 6, 107, 110, 107, 44, 59, 9, 57, 40,
        51, 42, 46, 122, 117, 21, 42, 121, 108, 111, 52, 27, 57, 46, 51, 53, 52, 122, 117, 22, 59,
        47, 52, 57, 50
    ]);
    let bytes = pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        stream_object(content),
    ]);
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(result.complete, "{:?}", result.issues);
    assert!(result.objects[1].has_stream);
    assert!(result.objects[1].decoded_stream);
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.javascript")
    );
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.open_action")
    );
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.launch_action")
    );
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "pdf.credential_lure")
    );
}

#[test]
fn malformed_stream_checksum_is_explicit_and_does_not_panic() {
    let mut object = stream_object(b"/JavaScript");
    let endstream = object
        .windows(9)
        .position(|window| window == b"endstream")
        .unwrap();
    object[endstream - 6] ^= 1;
    let bytes = pdf(&[b"<< /Type /Catalog >>".to_vec(), object]);
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(!result.complete);
    assert!(
        result
            .issues
            .iter()
            .any(|issue| issue.message.contains("Adler-32"))
    );
}

#[test]
fn malformed_and_non_pdf_inputs_are_distinguished() {
    assert_eq!(
        PdfAnalyzer::analyze(b"ordinary text").unwrap_err().kind,
        AnalysisErrorKind::NotFormat
    );
    assert_eq!(
        PdfAnalyzer::analyze(b"%PDF-1.7\nno objects")
            .unwrap_err()
            .kind,
        AnalysisErrorKind::Malformed
    );
    let mut bad = pdf(&[b"<< /Type /Catalog >>".to_vec()]);
    let start = bad
        .windows(9)
        .rposition(|window| window == b"startxref")
        .unwrap()
        + 9;
    bad[start..].fill(b'9');
    let result = PdfAnalyzer::analyze(&bad).unwrap();
    assert!(!result.has_xref);
    assert!(!result.complete);
}

#[test]
fn pdf_length_overflow_and_excessive_literal_nesting_fail_closed() {
    let overflow = pdf(&[b"<< /Length 18446744073709551616 >>\nstream\nx\nendstream".to_vec()]);
    assert_eq!(
        PdfAnalyzer::analyze(&overflow).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );

    let too_deep = format!("{}x{}", "(".repeat(65), ")".repeat(65));
    let input = pdf(&[too_deep.into_bytes()]);
    assert_eq!(
        PdfAnalyzer::analyze(&input).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );

    let at_limit = format!("{}x{}", "(".repeat(64), ")".repeat(64));
    let input = pdf(&[at_limit.into_bytes()]);
    assert!(PdfAnalyzer::analyze(&input).is_ok());
}

#[test]
fn cancellation_and_input_limits_are_explicit() {
    assert_eq!(
        PdfAnalyzer::analyze_reader_with(&mut Cursor::new(b"%PDF-1.7"), 8, &|| true)
            .unwrap_err()
            .kind,
        AnalysisErrorKind::Cancelled
    );
    let mut oversized = vec![0; MAX_PDF_BYTES + 1];
    oversized[..8].copy_from_slice(b"%PDF-1.7");
    assert_eq!(
        PdfAnalyzer::analyze(&oversized).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn deterministic_mutations_never_panic() {
    let original = pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Page /Parent 1 0 R /JavaScript (app.alert) >>".to_vec(),
    ]);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..512 {
        let mut mutated = original.clone();
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let at = (state >> 32) as usize % mutated.len();
        mutated[at] ^= state as u8;
        let _ = PdfAnalyzer::analyze(&mutated);
    }
}

#[test]
fn password_fields_follow_indirect_submit_destinations_and_reject_unrelated_links() {
    let objects = [
        b"<< /Type /Catalog /AcroForm << /Fields [2 0 R] >> >>".to_vec(),
        crate::masked_bytes!([
            102, 102, 122, 117, 28, 14, 122, 117, 14, 34, 122, 117, 28, 60, 122, 98, 107, 99, 104,
            122, 117, 14, 122, 114, 27, 57, 57, 63, 41, 41, 122, 57, 53, 62, 63, 115, 122, 117, 27,
            27, 122, 102, 102, 122, 117, 17, 122, 105, 122, 106, 122, 8, 122, 100, 100, 122, 100,
            100
        ])
        .to_vec(),
        b"<< /S /Sub#6ditForm /F 4 0 R /Next 3 0 R >>".to_vec(),
        b"<< /Type /Filespec /FS /URL /F (https://example.test/collect) >>".to_vec(),
    ];
    let a = PdfAnalyzer::analyze(&pdf(&objects)).unwrap();
    assert!(a.complete, "{:?}", a.issues);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "pdf.credential_submission")
    );
    for replacement in [
        crate::masked_bytes!([
            102, 102, 122, 117, 28, 14, 122, 117, 14, 34, 122, 117, 28, 60, 122, 106, 122, 117, 27,
            27, 122, 102, 102, 122, 117, 17, 122, 105, 122, 106, 122, 8, 122, 100, 100, 122, 100,
            100
        ])
        .to_vec(),
        b"<< /FT /Tx /Ff 8192 >>".to_vec(),
    ] {
        let mut negative = objects.clone();
        negative[1] = replacement;
        let a = PdfAnalyzer::analyze(&pdf(&negative)).unwrap();
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "pdf.credential_submission")
        );
    }
    let mut local = objects.clone();
    local[3] = b"<< /F (local-form.fdf) >>".to_vec();
    assert!(
        !PdfAnalyzer::analyze(&pdf(&local))
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.credential_submission")
    );
}

#[test]
fn open_action_traverses_next_edges_without_associating_detached_launches() {
    let objects = [
        crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21,
            42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 104, 122, 106, 122, 8, 122, 117, 10, 59, 61,
            63, 41, 122, 105, 122, 106, 122, 8, 122, 100, 100
        ])
        .to_vec(),
        b"<< /S /Named /N /Print /Next 3 0 R >>".to_vec(),
        b"<< /S /Launch /F (inert.bin) /Next 2 0 R >>".to_vec(),
    ];
    let a = PdfAnalyzer::analyze(&pdf(&objects)).unwrap();
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_launch")
    );
    let mut detached = objects;
    detached[1] = b"<< /S /Named /N /Print >>".to_vec();
    let a = PdfAnalyzer::analyze(&pdf(&detached)).unwrap();
    assert!(
        !a.findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_launch")
    );
}

#[test]
fn additional_action_dictionary_is_followed_to_launch_but_detached_launches_stay_clean() {
    let linked = [
        crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 27,
            27, 122, 102, 102, 122, 117, 21, 122, 104, 122, 106, 122, 8, 122, 100, 100, 122, 117,
            10, 59, 61, 63, 41, 122, 105, 122, 106, 122, 8, 122, 100, 100
        ])
        .to_vec(),
        b"<< /S /Launch /F (inert.bin) >>".to_vec(),
        b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec(),
    ];
    let result = PdfAnalyzer::analyze(&pdf(&linked)).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_launch")
    );

    let detached = [
        crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 27,
            27, 122, 102, 102, 122, 117, 21, 122, 110, 122, 106, 122, 8, 122, 100, 100, 122, 117,
            10, 59, 61, 63, 41, 122, 104, 122, 106, 122, 8, 122, 100, 100
        ])
        .to_vec(),
        b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec(),
        b"<< /S /Launch /F (unreferenced.bin) >>".to_vec(),
        b"<< /S /Named /N /Print >>".to_vec(),
    ];
    let result = PdfAnalyzer::analyze(&pdf(&detached)).unwrap();
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.automatic_launch")
    );
}

#[test]
fn encoded_word_spray_needs_both_a_decoder_and_a_javascript_action() {
    let decoder: String = [47, 52, 63, 41, 57, 59, 42, 63]
        .iter()
        .map(|b| char::from(b ^ 0x5a))
        .collect();
    let script = format!("{decoder}('{}')", "%u4141".repeat(40));
    let js = format!("<< /S /JavaScript /JS ({script}) >>").into_bytes();
    let a = PdfAnalyzer::analyze(&pdf(&[js])).unwrap();
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "pdf.javascript_encoded_spray")
    );
    for object in [
        format!("<< /Contents ({script}) >>"),
        format!("<< /S /JavaScript /JS ('{}') >>", "%u4141".repeat(40)),
        format!("<< /S /JavaScript /JS ({decoder}('%u4141')) >>"),
    ] {
        let a = PdfAnalyzer::analyze(&pdf(&[object.into_bytes()])).unwrap();
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "pdf.javascript_encoded_spray")
        );
    }
    let compressed = stream_object(script.as_bytes());
    let a = PdfAnalyzer::analyze(&pdf(&[
        b"<< /S /JavaScript /JS 2 0 R >>".to_vec(),
        compressed,
    ]))
    .unwrap();
    let finding = a
        .findings
        .iter()
        .find(|f| f.rule_id == "pdf.javascript_encoded_spray")
        .unwrap();
    assert_eq!(finding.offset, None);
}

#[test]
fn ordinary_password_widget_has_no_score_or_findings() {
    let a =
        PdfAnalyzer::analyze(&pdf(&[b"<< /FT /Tx /Ff 8192 /T (Access code) >>".to_vec()])).unwrap();
    assert!(a.complete);
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
}

#[test]
fn repeated_action_graph_walks_share_a_hard_work_budget() {
    let mut objects = vec![
        crate::masked_bytes!([
            102, 102, 122, 117, 28, 14, 122, 117, 14, 34, 122, 117, 28, 60, 122, 98, 107, 99, 104,
            122, 117, 27, 27, 122, 104, 108, 107, 122, 106, 122, 8, 122, 100, 100
        ])
        .to_vec();
        260
    ];
    for number in 261..521 {
        objects.push(if number == 520 {
            b"<< /S /Named /N /Print >>".to_vec()
        } else {
            format!("<< /S /Named /Next {} 0 R >>", number + 1).into_bytes()
        });
    }
    let a = PdfAnalyzer::analyze(&pdf(&objects)).unwrap();
    assert!(!a.complete);
    assert!(
        a.issues
            .iter()
            .any(|i| i.kind == AnalysisErrorKind::LimitExceeded
                && i.message.contains("action-graph"))
    );
}

#[test]
fn xfa_password_submission_is_scoped_to_referenced_template_packets() {
    use crate::parsers::test_support::deep::xfa_pdf;
    let xml = crate::masked!([
        102, 34, 60, 59, 96, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 60, 51, 63, 54, 62, 100,
        102, 47, 51, 100, 102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62, 51, 46, 117, 100, 102, 117,
        47, 51, 100, 102, 117, 60, 51, 63, 54, 62, 100, 102, 63, 44, 63, 52, 46, 100, 102, 41, 47,
        56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117,
        63, 34, 59, 55, 42, 54, 63, 124, 121, 110, 108, 97, 46, 63, 41, 46, 117, 57, 53, 54, 54,
        63, 57, 46, 125, 117, 100, 102, 117, 63, 44, 63, 52, 46, 100, 102, 117, 34, 60, 59, 96, 46,
        63, 55, 42, 54, 59, 46, 63, 100
    ]);
    let result = PdfAnalyzer::analyze(&xfa_pdf(xml)).unwrap();
    assert!(result.complete, "{:?}", result.issues);
    assert_eq!(
        result
            .findings
            .iter()
            .find(|f| f.rule_id == "pdf.xfa_credential_submission")
            .unwrap()
            .offset,
        None
    );
    let packet = stream_object(xml.as_bytes());
    let root = b"<< /Type /Catalog /AcroForm << /X#46A [(template) 2 0 R] >> >>".to_vec();
    let result = PdfAnalyzer::analyze(&pdf(&[root, packet.clone()])).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.xfa_credential_submission")
    );
    for root in [
        b"<< /Type /Catalog >>".to_vec(),
        b"<< /AcroForm << /XFA [(datasets) 2 0 R] >> >>".to_vec(),
        b"<< /XFA [(template) 99 0 R] >>".to_vec(),
    ] {
        let result = PdfAnalyzer::analyze(&pdf(&[root, packet.clone()])).unwrap();
        assert_eq!(result.score, 0, "{:?}", result.findings);
        assert!(result.findings.is_empty());
    }
    for xml in [
        xml.replace("passwordEdit", "textEdit"),
        xml.replace("https://example&#46;test/collect", "local.xdp"),
        crate::masked!([
            102, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62,
            51, 46, 117, 100, 102, 117, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 46, 63, 55, 42,
            54, 59, 46, 63, 100, 102, 41, 47, 56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103,
            125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46,
            117, 57, 53, 54, 54, 63, 57, 46, 125, 117, 100, 102, 117, 46, 63, 55, 42, 54, 59, 46,
            63, 100
        ])
        .to_owned(),
        crate::masked!([
            102, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 123, 119, 119, 122, 102, 42, 59, 41, 41,
            45, 53, 40, 62, 31, 62, 51, 46, 117, 100, 122, 119, 119, 100, 102, 41, 47, 56, 55, 51,
            46, 122, 46, 59, 40, 61, 63, 46, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34,
            59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 57, 53, 54, 54, 63, 57, 46, 125, 117,
            100, 102, 117, 46, 63, 55, 42, 54, 59, 46, 63, 100
        ])
        .to_owned(),
        crate::masked!([
            102, 62, 59, 46, 59, 41, 63, 46, 41, 100, 102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62,
            51, 46, 117, 100, 102, 41, 47, 56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103, 125,
            50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117,
            57, 53, 54, 54, 63, 57, 46, 125, 117, 100, 102, 117, 62, 59, 46, 59, 41, 63, 46, 41,
            100
        ])
        .to_owned(),
        crate::masked!([
            102, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62,
            51, 46, 117, 100, 102, 41, 47, 56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103, 125,
            50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117,
            57, 53, 54, 54, 63, 57, 46, 125, 117, 100
        ])
        .to_owned(),
    ] {
        let result = PdfAnalyzer::analyze(&xfa_pdf(&xml)).unwrap();
        assert_eq!(result.score, 0, "{xml}: {:?}", result.findings);
        assert!(result.findings.is_empty());
    }
}

#[test]
fn wave3_ascii_chains_expand_object_actions_and_urls() {
    fn ascii85(bytes: &[u8]) -> String {
        let mut out = String::new();
        for part in bytes.chunks(4) {
            let mut word = [0; 4];
            word[..part.len()].copy_from_slice(part);
            let mut n = u32::from_be_bytes(word);
            let mut buf = [0; 5];
            for digit in buf.iter_mut().rev() {
                *digit = (n % 85) as u8 + 33;
                n /= 85;
            }
            out.push_str(std::str::from_utf8(&buf[..part.len() + 1]).unwrap());
        }
        out + "~>"
    }
    let data = crate::masked!([
        109, 122, 106, 122, 102, 102, 122, 117, 21, 42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 102,
        102, 122, 117, 9, 122, 117, 16, 59, 44, 59, 9, 57, 40, 51, 42, 46, 122, 100, 100, 122, 117,
        20, 63, 34, 46, 122, 102, 102, 122, 117, 9, 122, 117, 22, 59, 47, 52, 57, 50, 122, 100,
        100, 122, 117, 14, 35, 42, 63, 122, 117, 31, 55, 56, 63, 62, 62, 63, 62, 28, 51, 54, 63,
        122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 40, 63, 42, 53, 40, 46,
        116, 51, 52, 44, 59, 54, 51, 62, 117, 60, 51, 54, 63, 115, 122, 100, 100
    ]);
    let compressed = stored_zlib(data.as_bytes());
    let hex = compressed
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<String>()
        + ">";
    for (name, encoded) in [
        ("ASCIIHexDecode", hex),
        ("ASCII85Decode", ascii85(&compressed)),
    ] {
        let dict = crate::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 21, 56, 48, 9, 46, 55, 122, 117, 28, 51,
            40, 41, 46, 122, 110, 122, 117, 20, 122, 107, 122, 117, 22, 63, 52, 61, 46, 50
        ]);
        let obj = format!(
            "{dict} {} /Filter [/{name} /FlateDecode] >>\nstream\n{encoded}\nendstream",
            encoded.len()
        );
        let report = PdfAnalyzer::analyze(&pdf(&[obj.into_bytes()])).unwrap();
        assert!(report.complete, "{:?}", report.issues);
        assert!(report.objects.iter().any(|o| o.number == 7));
        for id in [
            "pdf.open_action",
            "pdf.javascript",
            "pdf.launch_action",
            "pdf.active_attachment",
        ] {
            assert!(
                report.findings.iter().any(|f| f.rule_id == id),
                "{id} {report:?}"
            );
        }
        assert!(
            report
                .urls
                .iter()
                .any(|u| u.value == "https://report.invalid/file")
        );
    }
}

#[test]
fn wave3_object_stream_literal_names_are_inert() {
    let data = crate::masked!([
        109, 122, 106, 122, 102, 102, 122, 117, 14, 51, 46, 54, 63, 122, 114, 27, 56, 53, 47, 46,
        122, 117, 22, 59, 47, 52, 57, 50, 122, 59, 52, 62, 122, 117, 16, 59, 44, 59, 9, 57, 40, 51,
        42, 46, 115, 122, 100, 100
    ]);
    let header = crate::masked!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 21, 56, 48, 9, 46, 55, 122, 117, 28, 51, 40,
        41, 46, 122, 110, 122, 117, 20, 122, 107, 122, 117, 22, 63, 52, 61, 46, 50
    ]);
    let obj = format!("{header} {} >>\nstream\n{data}\nendstream", data.len());
    let report = PdfAnalyzer::analyze(&pdf(&[obj.into_bytes()])).unwrap();
    assert!(report.complete && report.score == 0, "{report:?}");
}
