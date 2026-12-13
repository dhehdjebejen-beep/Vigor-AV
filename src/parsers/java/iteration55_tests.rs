//! Compact, inert metadata-alias fixtures; no JVM code is executed.
use super::*;

fn aliased_class(references: u16, methods: u16, text_length: usize) -> Vec<u8> {
    let mut bytes = crate::masked_bytes!([144, 164, 224, 228, 90, 90, 90, 103]).to_vec();
    bytes.extend_from_slice(&(6 + references).to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&(text_length as u16).to_be_bytes());
    bytes.extend(std::iter::repeat_n(b'Q', text_length));
    bytes.extend_from_slice(crate::masked_bytes!([93, 90, 91, 91, 90, 95]));
    bytes.extend_from_slice(crate::masked_bytes!([44, 51, 41, 51, 46]));
    bytes.extend_from_slice(crate::masked_bytes!([91, 90, 89]));
    bytes.extend_from_slice(crate::masked_bytes!([114, 115, 12]));
    bytes.extend_from_slice(crate::masked_bytes!([86, 90, 89, 90, 94]));
    for _ in 0..references {
        bytes.extend_from_slice(crate::masked_bytes!([80, 90, 88, 90, 95]));
    }
    for value in [0x21u16, 2, 0, 0, 0, methods] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    for _ in 0..methods {
        for value in [0x0401u16, 1, 4, 0] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
    }
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes
}

#[test]
fn iteration55_java_reference_and_method_aliases_share_a_resolved_text_budget() {
    for (references, methods) in [(2050, 0), (0, 2050), (1025, 1025)] {
        let bytes = aliased_class(references, methods, 4096);
        assert!(bytes.len() < 32 * 1024);
        let error = JavaAnalyzer::analyze(&bytes).unwrap_err();
        assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
        assert!(error.message.contains("resolved text"));
        let reader_error =
            JavaAnalyzer::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap_err();
        assert_eq!(reader_error.kind, error.kind);
    }
}

#[test]
fn iteration55_java_small_aliases_remain_clean_and_budget_is_inclusive() {
    let bytes = aliased_class(64, 64, 1024);
    let result = JavaAnalyzer::analyze(&bytes).unwrap();
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
    assert_eq!(result.methods.len(), 64);
    let mut used = MAX_RESOLVED_TEXT_BYTES - 3;
    charge_resolved_text(&mut used, &["abc", ""], 17).unwrap();
    assert_eq!(used, MAX_RESOLVED_TEXT_BYTES);
    let error = charge_resolved_text(&mut used, &["x"], 17).unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
    assert_eq!(used, MAX_RESOLVED_TEXT_BYTES);
}
