use super::*;

#[test]
fn iteration56_name_octal_escapes_keep_the_low_byte_without_overflow() {
    use crate::parsers::test_support::deep;
    use std::io::Cursor;

    for value in 0..512u16 {
        let name = format!("N\\{value:03o}");
        let expected = [b'N', value as u8];
        assert_eq!(
            decode_name(name.as_bytes()),
            String::from_utf8_lossy(&expected)
        );

        // Exercise both the object tokenizer and the decoded-stream name scan.
        let object = format!("<< /Type /Catalog /Note /{name} >>");
        let stream = format!("<<>>\nstream\n/{name}\nendstream");
        let bytes = deep::pdf(&[object.as_bytes(), stream.as_bytes()]);
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete, "{value}: {:?}", result.issues);
        assert_eq!(result.score, 0);
        assert_eq!(
            result,
            PdfAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap()
        );
    }
}

#[test]
fn iteration56_typed_pdf_urls_preserve_path_and_fragment_punctuation() {
    use crate::parsers::test_support::deep;

    for value in [
        "https://docs.invalid/a(b)",
        "https://docs.invalid/authors'",
        "https://docs.invalid/a?",
        "https://docs.invalid/a#section(2)",
    ] {
        let hex: String = value.bytes().map(|byte| format!("{byte:02x}")).collect();
        for key in ["URI", "F", "UF"] {
            let object = format!("<< /Type /Catalog /{key} <{hex}> >>");
            let result = PdfAnalyzer::analyze(&deep::pdf(&[object.as_bytes()])).unwrap();
            assert!(result.complete);
            assert_eq!(result.score, 0);
            assert_eq!(result.urls.len(), 1, "{key}: {value}");
            assert_eq!(result.urls[0].value, value, "{key}: {value}");
        }
    }
}

fn dictionary(source: &str) -> Vec<Token> {
    let mut parser = Parser::new(source.as_bytes(), &|| false);
    let mut tokens = Vec::new();
    while let Some(token) = parser.next_token().unwrap() {
        tokens.push(token);
    }
    tokens
}

#[test]
fn iteration56_xref_stream_headers_reject_invalid_ambiguous_and_overflowing_fields() {
    let stream = [0; 14];
    for fields in [
        "/Size 1 /W [1 4 2] /Index [0 invalid]",
        "/Size 1 /W [1 4 2] /Index null",
        "/Size 1 /W [1 4 2] /Index [0 1] /Index [0 1]",
        "/Size 1 /W [1 4 2] /Index [1 1]",
        "/Size 2 /W [1 4 2] /Index [0 1 0 1]",
        "/Size 2 /W [1 4 2] /Index [1 1 0 1]",
        "/Size 1 /W [1 4 2] /Index [18446744073709551615 2]",
        "/Size 1 /W [1 4 2] /Index [0 18446744073709551616]",
        "/Size 18446744073709551615 /W [1 4 2]",
        "/Size 0 /W [1 4 2]",
        "/Size 1 /W [1 4 18446744073709551615]",
        "/Size 1 /Nested << /W [1 4 2] >>",
        "/W [1 4 2] /Nested << /Size 1 >>",
        "/Size 1 /Size 2 /W [1 4 2]",
    ] {
        let tokens = dictionary(&format!("<< {fields} >>"));
        let error = parse_xref_stream(&tokens, &stream, 0).unwrap_err();
        assert_eq!(
            error.kind,
            AnalysisErrorKind::Malformed,
            "{fields}: {error}"
        );
    }
    for fields in [
        "/Size 1 /W [1 4 2]",
        "/Size 2 /W [1 4 2] /Index [0 1 1 1]",
        "/Size 1 /W [1 4 2] /Nested << /Index [0 invalid] >>",
    ] {
        assert!(
            parse_xref_stream(&dictionary(&format!("<< {fields} >>")), &stream, 0).is_ok(),
            "{fields}"
        );
    }
}

#[test]
fn iteration56_object_stream_counts_use_only_unique_own_dictionary_fields() {
    let data = b"5 0 <<>>";
    for fields in [
        "/N 1 /N 1 /First 4",
        "/N 1 /First 4 /First 4",
        "/Nested << /N 1 >> /First 4",
        "/N 1 /Nested << /First 4 >>",
        "/N 18446744073709551616 /First 4",
        "/N 1 /First 18446744073709551615",
    ] {
        let stream = format!(
            "<< /Type /ObjStm {fields} /Length {} >>\nstream\n5 0 <<>>\nendstream",
            data.len()
        );
        let bytes =
            crate::parsers::test_support::deep::pdf(&[b"<< /Type /Catalog >>", stream.as_bytes()]);
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(!result.complete, "{fields}");
        assert!(
            !result.objects.iter().any(|object| object.number == 5),
            "{fields}"
        );
    }
}

#[test]
fn iteration56_failed_pdf_decodes_cannot_reuse_the_shared_output_budget() {
    let filters = dictionary("<< /Filter /FlateDecode >>");
    let mut used = MAX_TOTAL_DECODED - 3;
    for _ in 0..10 {
        assert!(decode_stream(b"bad", &filters, &mut used, &|| false).is_err());
        assert_eq!(used, MAX_TOTAL_DECODED);
    }
    let error = decode_stream(b"x", &dictionary("<<>>"), &mut used, &|| false).unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
    assert_eq!(used, MAX_TOTAL_DECODED);
}

#[test]
fn iteration56_classic_xref_integer_extremes_fail_without_looping_or_overflow() {
    for source in [
        "xref\n18446744073709551615 1\n0 0 f\ntrailer",
        "xref\n0 18446744073709551616\ntrailer",
        "xref\n4294967295 2\n0 0 f\n0 0 f\ntrailer",
        "xref\n0 1\n0 65536 f\ntrailer",
    ] {
        assert_eq!(
            parse_classic_xref(source.as_bytes(), 0).unwrap_err().kind,
            AnalysisErrorKind::Malformed
        );
    }
}

#[test]
fn iteration56_multiple_streams_cannot_reuse_decoded_content() {
    use crate::parsers::test_support::deep;
    use std::io::Cursor;

    let xml = crate::masked!([
        102, 46, 63, 55, 42, 54, 59, 46, 63, 100, 102, 42, 59, 41, 41, 45, 53, 40, 62, 31, 62, 51,
        46, 117, 100, 102, 41, 47, 56, 55, 51, 46, 122, 46, 59, 40, 61, 63, 46, 103, 125, 50, 46,
        46, 42, 41, 96, 117, 117, 60, 53, 40, 55, 41, 116, 51, 52, 44, 59, 54, 51, 62, 117, 42, 53,
        41, 46, 125, 117, 100, 102, 117, 46, 63, 55, 42, 54, 59, 46, 63, 100
    ]);
    for second in [xml, "ordinary note", ""] {
        let object = format!("<<>>\nstream\n{xml}\nendstream\nstream\n{second}\nendstream");
        let bytes = deep::pdf(&[
            b"<< /Type /Catalog /AcroForm << /XFA 2 0 R >> >>",
            object.as_bytes(),
        ]);
        let error = PdfAnalyzer::analyze(&bytes).unwrap_err();
        assert_eq!(error.kind, AnalysisErrorKind::Malformed);
        assert!(error.message.contains("stream"));
        assert_eq!(
            error,
            PdfAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap_err()
        );
    }
    let valid = PdfAnalyzer::analyze(&deep::xfa_pdf(xml)).unwrap();
    assert!(valid.complete);
    assert!(
        valid
            .findings
            .iter()
            .any(|finding| { finding.rule_id == "pdf.xfa_credential_submission" })
    );
}
