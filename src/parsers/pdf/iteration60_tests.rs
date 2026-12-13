//! Malformed stream metadata must never supply decoded indicator evidence.
use super::*;
use crate::parsers::test_support::deep;
use std::io::Cursor;

fn dictionary(source: &str) -> Vec<Token> {
    let mut parser = Parser::new(source.as_bytes(), &|| false);
    let mut tokens = Vec::new();
    while let Some(token) = parser.next_token().unwrap() {
        tokens.push(token);
    }
    tokens
}

#[test]
fn iteration60_stream_length_values_require_integers_or_valid_references() {
    for value in [
        "null",
        "true",
        "false",
        "(8)",
        "/Eight",
        "[]",
        "[8]",
        "<<>>",
        "-1",
        "+",
        "+-1",
        "1.5",
        "word 0 R",
        "1 word R",
        "4294967296 0 R",
        "1 65536 R",
        "1 -1 R",
        "0 0 R",
    ] {
        let tokens = dictionary(&format!("<< /Length {value} >>"));
        let error = direct_stream_length(&tokens).unwrap_err();
        assert_eq!(error.kind, AnalysisErrorKind::Malformed, "{value}");
    }
    for value in ["0", "1", "1024", "+0", "+4", "0004"] {
        let tokens = dictionary(&format!("<< /Length {value} >>"));
        assert_eq!(direct_stream_length(&tokens).unwrap(), value.parse().ok());
    }
    assert_eq!(
        direct_stream_length(&dictionary("<< /Length 1 0 R >>")).unwrap(),
        None
    );
    assert_eq!(direct_stream_length(&dictionary("<<>>")).unwrap(), None);
    for value in ["18446744073709551616", "999999999999999999999999999999"] {
        let error =
            direct_stream_length(&dictionary(&format!("<< /Length {value} >>"))).unwrap_err();
        assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
    }
}

#[test]
fn iteration60_valid_signed_stream_lengths_preserve_benign_documents() {
    for length in ["4", "+4", "0004"] {
        let stream = format!("<< /Length {length} >>\nstream\nnote\nendstream");
        let bytes = deep::pdf(&[b"<< /Type /Catalog >>", stream.as_bytes()]);
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
        assert!(result.urls.is_empty());
        assert_eq!(
            result,
            PdfAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap()
        );
    }
}

#[test]
fn iteration60_declared_stream_boundaries_do_not_fall_back_or_accept_keyword_prefixes() {
    for bytes in [
        b"note\nendstream".as_slice(),
        b"note\nendstreamSuffix",
        b"note\nendstream123",
    ] {
        for declared in [0, 1, 3, 6, usize::MAX] {
            assert!(
                stream_bounds(bytes, 0, Some(declared)).is_err(),
                "{bytes:?}, {declared}"
            );
        }
    }
    for suffix in ["", "\n", "\r\n", " ", "/Name", "% comment"] {
        let bytes = format!("note\nendstream{suffix}");
        assert_eq!(
            stream_bounds(bytes.as_bytes(), 0, Some(4)).unwrap(),
            (4, 14)
        );
    }
    for bytes in [b"endstreamSuffix".as_slice(), b"endstream123"] {
        assert!(stream_bounds(bytes, 0, Some(0)).is_err());
    }
    assert!(stream_bounds(b"note\nendstream", usize::MAX, Some(1)).is_err());
}

#[test]
fn iteration60_invalid_stream_metadata_cannot_produce_urls_or_findings() {
    let payload = "https://docs.invalid/note";
    for length in ["null", "[]", "(1)", "0", "1", "word 0 R", "1 65536 R"] {
        let stream = format!("<< /Length {length} >>\nstream\n{payload}\nendstream");
        let bytes = deep::pdf(&[b"<< /Type /Catalog >>", stream.as_bytes()]);
        let before = bytes.clone();
        let error = PdfAnalyzer::analyze(&bytes).unwrap_err();
        assert_eq!(error.kind, AnalysisErrorKind::Malformed, "{length}");
        assert_eq!(
            error,
            PdfAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap_err()
        );
        assert_eq!(bytes, before);
    }
}

#[test]
fn iteration60_stream_dictionary_nesting_is_bounded_before_decoding() {
    for depth in [64, 65, 256, 4096] {
        let stream = format!(
            "<< /Metadata {}0{} /Length 4 >>\nstream\nnote\nendstream",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let bytes = deep::pdf(&[stream.as_bytes()]);
        let result = PdfAnalyzer::analyze(&bytes);
        assert_eq!(
            result,
            PdfAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64)
        );
        if depth == 64 {
            let result = result.unwrap();
            assert!(result.complete, "{:?}", result.issues);
            assert_eq!(result.score, 0);
            assert!(result.findings.is_empty());
        } else {
            assert_eq!(result.unwrap_err().kind, AnalysisErrorKind::LimitExceeded);
        }
    }
}

#[test]
fn iteration60_filter_layers_share_intermediate_budgets_and_keep_failed_outputs_inert() {
    let payload = b"https://docs.invalid/guide";
    let mut encoded = payload.to_vec();
    let mut cost = 0;
    for stages in 1..=4 {
        cost += encoded.len();
        encoded = encoded
            .iter()
            .flat_map(|byte| format!("{byte:02x}").into_bytes())
            .chain([b'>'])
            .collect();
        let tokens = dictionary(&format!(
            "<< /Filter [{}] >>",
            "/ASCIIHexDecode ".repeat(stages)
        ));
        let mut used = MAX_TOTAL_DECODED - cost;
        assert_eq!(
            decode_stream(&encoded, &tokens, &mut used, &|| false).unwrap(),
            payload
        );
        assert_eq!(used, MAX_TOTAL_DECODED);
        let mut used = MAX_TOTAL_DECODED - cost + 1;
        assert_eq!(
            decode_stream(&encoded, &tokens, &mut used, &|| false)
                .unwrap_err()
                .kind,
            AnalysisErrorKind::LimitExceeded
        );
        assert_eq!(used, MAX_TOTAL_DECODED);
    }
    for stages in [5, 64, 4096] {
        let filters = "/ASCIIHexDecode ".repeat(stages);
        let tokens = dictionary(&format!("<< /Filter [{filters}] >>"));
        let mut used = 0;
        assert_eq!(
            decode_stream(&encoded, &tokens, &mut used, &|| false)
                .unwrap_err()
                .kind,
            AnalysisErrorKind::Unsupported
        );
        assert_eq!(used, 0);
    }
}
