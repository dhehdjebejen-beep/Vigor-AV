//! Aliased PDF link evidence borrows objects and shares hard work/output limits.
use super::*;
use crate::parsers::test_support::deep;
use std::cell::Cell;

fn parsed(bytes: &[u8]) -> Vec<Object> {
    Parser::new(bytes, &|| false).parse_objects().unwrap()
}

fn signals(objects: &[Object]) -> Indicators<'_> {
    let mut indicators = Indicators::default();
    for object in objects {
        collect_object_signals(object, &mut indicators, &mut Vec::new(), &mut String::new());
    }
    indicators
}

#[test]
fn iteration57_pdf_display_and_reference_evidence_borrows_original_storage() {
    let bytes = deep::pdf(&[
        b"<< /Contents (https://shown.invalid/) /A 2 0 R >>",
        crate::masked_bytes!([
            102, 102, 122, 117, 9, 122, 117, 15, 8, 19, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46,
            42, 41, 96, 117, 117, 46, 59, 40, 61, 63, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117,
            115, 122, 100, 100
        ]),
    ]);
    let objects = parsed(&bytes);
    let mut indicators = signals(&objects);
    let display = objects[0]
        .tokens
        .iter()
        .find_map(|token| match &token.value {
            Value::Text(value) => Some(value.as_str()),
            _ => None,
        })
        .unwrap();
    assert_eq!(indicators.displays[0].2.as_ptr(), display.as_ptr());
    assert_eq!(
        indicators.displays[0].3.as_ptr(),
        objects[0].references.as_ptr()
    );
    correlate_links(&objects, &mut indicators, &|| false).unwrap();
    assert_eq!(
        indicators.correlated_displays,
        [(display, "https://target.invalid/")]
    );
    assert_eq!(
        indicators.correlated_displays[0].0.as_ptr(),
        display.as_ptr()
    );
    let result = PdfAnalyzer::analyze(&bytes).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.display_uri_mismatch")
    );
}

#[test]
fn iteration57_pdf_link_pair_text_and_reference_work_limits_are_shared() {
    // Many pairs from a small source must not create their Cartesian product.
    let displays = format!(
        "<< {} /A 2 0 R >>",
        "/Contents (https://same.invalid/) ".repeat(65)
    );
    let targets = format!(
        "<< {} >>",
        crate::masked!([
            117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 41, 59, 55, 63, 116, 51,
            52, 44, 59, 54, 51, 62, 117, 115, 122
        ])
        .repeat(65)
    );
    let bytes = deep::pdf(&[displays.as_bytes(), targets.as_bytes()]);
    let objects = parsed(&bytes);
    let mut indicators = signals(&objects);
    let error = correlate_links(&objects, &mut indicators, &|| false).unwrap_err();
    assert!(error.message.contains("count"));
    assert_eq!(indicators.correlated_displays.len(), MAX_URLS);

    let display = format!("<< /Contents ({}) /A 2 0 R >>", "a".repeat(64 * 1024));
    let targets = format!(
        "<< {} >>",
        crate::masked!([
            117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 41, 59, 55, 63, 116, 51,
            52, 44, 59, 54, 51, 62, 117, 115, 122
        ])
        .repeat(129)
    );
    let bytes = deep::pdf(&[display.as_bytes(), targets.as_bytes()]);
    let objects = parsed(&bytes);
    let mut indicators = signals(&objects);
    let error = correlate_links(&objects, &mut indicators, &|| false).unwrap_err();
    assert!(error.message.contains("text"));
    assert!(indicators.correlated_displays.len() < 129);

    let references = (2..=MAX_OBJECTS)
        .map(|n| format!("{n} 0 R "))
        .collect::<String>();
    let display = format!(
        "<< {} /References [{references}] >>",
        "/Contents (guide) ".repeat(65)
    );
    let bytes = deep::pdf(&[display.as_bytes()]);
    let objects = parsed(&bytes);
    let mut indicators = signals(&objects);
    let error = correlate_links(&objects, &mut indicators, &|| false).unwrap_err();
    assert!(error.message.contains("work"));
    assert!(indicators.correlated_displays.is_empty());
    for bytes in [bytes, deep::pdf(&[displays.as_bytes(), targets.as_bytes()])] {
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(!result.complete);
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.kind == AnalysisErrorKind::LimitExceeded)
        );
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }
}

#[test]
fn iteration57_pdf_ambiguous_identities_do_not_invent_display_mismatches() {
    for duplicate in [1, 2] {
        let mut bytes = deep::pdf(&[
            b"<< /Contents (https://shown.invalid/) /A 2 0 R >>",
            crate::masked_bytes!([
                102, 102, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 46, 59,
                40, 61, 63, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 115, 122, 100, 100
            ]),
        ]);
        bytes.extend_from_slice(format!("\n{duplicate} 0 obj\n<< >>\nendobj\n").as_bytes());
        let result = PdfAnalyzer::analyze(&bytes).unwrap();
        assert!(
            !result
                .findings
                .iter()
                .any(|f| f.rule_id == "pdf.display_uri_mismatch")
        );
        assert_eq!(result.score, 0);
    }
}

#[test]
fn iteration57_pdf_rectangles_have_constant_lookahead_and_exact_arity() {
    for rect in [
        "0 0 0 0",
        "[0 0 0 0 1]",
        "[0 0 0]",
        "[0 0 /Name 0 0]",
        "[0 0 0 1]",
    ] {
        let object = format!(
            "{0}{rect}{1}",
            crate::masked!([
                102, 102, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 61, 47,
                51, 62, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 115, 122, 117, 8, 63, 57, 46,
                122
            ]),
            crate::masked!([122, 100, 100])
        );
        let result = PdfAnalyzer::analyze(&deep::pdf(&[object.as_bytes()])).unwrap();
        assert_eq!(result.score, 0, "{rect}: {result:?}");
    }
    let bytes = deep::pdf(&[crate::masked_bytes!([
        102, 102, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 61, 47, 51, 62,
        63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 115, 122, 117, 8, 63, 57, 46, 122, 1, 106, 122,
        119, 106, 122, 106, 116, 106, 122, 106, 7, 122, 100, 100
    ])]);
    assert!(
        PdfAnalyzer::analyze(&bytes)
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "pdf.hidden_link")
    );
    let object = format!(
        "{0}{2}{1}",
        crate::masked!([
            102, 102, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 61, 47, 51,
            62, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 115, 122
        ]),
        crate::masked!([122, 100, 100]),
        "/Rect ".repeat(20_000)
    );
    let objects = parsed(&deep::pdf(&[object.as_bytes()]));
    assert!(!object_has_hidden_link(&objects[0].tokens));
}

#[test]
fn iteration57_pdf_link_walk_can_be_cancelled_during_indexing_and_correlation() {
    let bytes = deep::pdf(&[
        b"<< /Contents (guide) /A 2 0 R >>",
        crate::masked_bytes!([
            102, 102, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 61, 47, 51,
            62, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 115, 122, 100, 100
        ]),
    ]);
    let objects = parsed(&bytes);
    for stop in [1, 5, 12] {
        let polls = Cell::new(0);
        let mut indicators = signals(&objects);
        let result = correlate_links(&objects, &mut indicators, &|| {
            polls.set(polls.get() + 1);
            polls.get() >= stop
        });
        assert_eq!(result.unwrap_err().kind, AnalysisErrorKind::Cancelled);
    }
}
