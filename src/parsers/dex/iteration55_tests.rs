//! Inert class-data records and ZIP metadata; targets are never executed.
use super::*;
use crate::parsers::test_support::{ZipEntry, deep, zip};

fn aliased_strings() -> Vec<u8> {
    let text = "Q".repeat(4096);
    let mut bytes = deep::dex(&[], &[&text]);
    let aliases = 512usize;
    let original_count = u32le(&bytes, 56) as usize;
    let table_end = 112 + original_count * 4;
    let delta = aliases * 4;
    bytes.splice(table_end..table_end, std::iter::repeat_n(0, delta));
    for offset in [68, 76, 92, 108] {
        let relocated = u32le(&bytes, offset) + delta as u32;
        bytes[offset..offset + 4].copy_from_slice(&relocated.to_le_bytes());
    }
    for index in 0..original_count {
        let offset = 112 + index * 4;
        let relocated = u32le(&bytes, offset) + delta as u32;
        bytes[offset..offset + 4].copy_from_slice(&relocated.to_le_bytes());
    }
    let alias = u32le(&bytes, 116);
    for index in original_count..original_count + aliases {
        let offset = 112 + index * 4;
        bytes[offset..offset + 4].copy_from_slice(&alias.to_le_bytes());
    }
    bytes[56..60].copy_from_slice(&((original_count + aliases) as u32).to_le_bytes());
    let length = bytes.len() as u32;
    bytes[32..36].copy_from_slice(&length.to_le_bytes());
    bytes
}

fn multidex_package(count: usize) -> Vec<u8> {
    let dex = aliased_strings();
    let mut entries = vec![ZipEntry::stored(
        crate::masked_bytes!([
            27, 52, 62, 40, 53, 51, 62, 23, 59, 52, 51, 60, 63, 41, 46, 116, 34, 55, 54
        ]),
        crate::masked_bytes!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]),
    )];
    for index in 0..count {
        entries.push(ZipEntry::stored(format!("classes{index}.dex"), &dex));
    }
    zip(&entries)
}

#[test]
fn iteration55_apk_aliased_metadata_shares_one_package_budget() {
    let dex = aliased_strings();
    assert!(dex.len() < 8192);
    let result = DexAnalyzer::analyze(&dex).unwrap();
    assert!(result.complete);
    assert_eq!(result.score, 0);
    let small = DexAnalyzer::analyze(&multidex_package(2)).unwrap();
    assert!(small.complete);
    assert_eq!(small.strings.len(), 1028);
    assert_eq!(small.score, 0);
    assert!(small.findings.is_empty());

    let package = multidex_package(9);
    assert!(package.len() < 128 * 1024);
    let error = DexAnalyzer::analyze(&package).unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
    assert!(error.message.contains("retained text"));
    let reader_error =
        DexAnalyzer::analyze_reader(&mut std::io::Cursor::new(&package), package.len() as u64)
            .unwrap_err();
    assert_eq!(reader_error, error);
}

#[test]
fn iteration55_apk_text_limit_is_inclusive_and_overflow_fails_closed() {
    let mut used = MAX_APK_TEXT_BYTES - 1;
    charge_apk_text(&mut used, 1).unwrap();
    assert_eq!(used, MAX_APK_TEXT_BYTES);
    assert_eq!(
        charge_apk_text(&mut used, 1).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    assert_eq!(
        charge_apk_text(&mut used, usize::MAX).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    assert_eq!(used, MAX_APK_TEXT_BYTES);
}
fn records(parts: &[&[u8]], shared: bool) -> (Vec<u8>, CodeItemContext) {
    let data_start = parts.len() * 32;
    let mut bytes = vec![0; data_start];
    for (index, part) in parts.iter().enumerate() {
        let offset = if shared { data_start } else { bytes.len() };
        bytes[index * 32 + 24..index * 32 + 28].copy_from_slice(&(offset as u32).to_le_bytes());
        bytes.extend_from_slice(part);
    }
    let context = CodeItemContext {
        method_count: 2,
        data_start,
        data_end: bytes.len(),
        version: 35,
    };
    (bytes, context)
}

#[test]
fn iteration55_dex_shared_class_data_is_rejected_before_repeated_traversal() {
    let record = crate::masked_bytes!([90, 90, 91, 90, 90, 91, 90]);
    let (bytes, context) = records(&[record, record], true);
    let error = collect_invoked_methods(&bytes, 0, 2, 0, context, &|| false).unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::Malformed);
    assert!(error.message.contains("share a class-data"));
}

#[test]
fn iteration55_dex_distinct_records_share_aggregate_field_and_method_budgets() {
    let field = crate::masked_bytes!([91, 90, 90, 90, 90, 91]);
    let method = crate::masked_bytes!([90, 90, 91, 90, 90, 91, 90]);
    for (record, field_count, method_count, message) in [
        (field, 1, 0, "aggregate field"),
        (method, 0, 1, "aggregate method"),
    ] {
        let (bytes, mut context) = records(&[record, record], false);
        context.method_count = method_count;
        let error =
            collect_invoked_methods(&bytes, 0, 2, field_count, context, &|| false).unwrap_err();
        assert_eq!(error.kind, AnalysisErrorKind::Malformed);
        assert!(error.message.contains(message), "{error:?}");
    }
}

#[test]
fn iteration55_dex_distinct_methods_and_empty_records_remain_valid() {
    let first = crate::masked_bytes!([90, 90, 91, 90, 90, 91, 90]);
    let second = crate::masked_bytes!([90, 90, 91, 90, 91, 91, 90]);
    let empty = crate::masked_bytes!([90, 90, 90, 90]);
    for parts in [[first, second], [empty, empty]] {
        let (bytes, context) = records(&parts, false);
        assert!(
            collect_invoked_methods(&bytes, 0, 2, 0, context, &|| false)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn iteration55_apk_crc_and_actual_expanded_length_are_validated() {
    let name = crate::masked_bytes!([
        27, 52, 62, 40, 53, 51, 62, 23, 59, 52, 51, 60, 63, 41, 46, 116, 34, 55, 54
    ]);
    let manifest = crate::masked_bytes!([102, 55, 59, 52, 51, 60, 63, 41, 46, 117, 100]);
    for deflated in [false, true] {
        let entry = if deflated {
            ZipEntry::deflated(name, manifest)
        } else {
            ZipEntry::stored(name, manifest)
        };
        let dex = deep::dex(&[], &[]);
        let bytes = zip(&[
            entry,
            ZipEntry::stored(
                crate::masked_bytes!([57, 54, 59, 41, 41, 63, 41, 116, 62, 63, 34]),
                &dex,
            ),
        ]);
        let result = DexAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());

        for position in [14, 30 + name.len() + if deflated { 5 } else { 0 }] {
            let mut corrupt = bytes.clone();
            corrupt[position] ^= 1;
            let error = DexAnalyzer::analyze(&corrupt).unwrap_err();
            assert_eq!(error.kind, AnalysisErrorKind::Malformed);
            assert!(error.message.contains("CRC"));
        }
        if deflated {
            let mut corrupt = bytes.clone();
            corrupt[22..26].copy_from_slice(&((manifest.len() + 1) as u32).to_le_bytes());
            let error = DexAnalyzer::analyze(&corrupt).unwrap_err();
            assert_eq!(error.kind, AnalysisErrorKind::Malformed);
            assert!(error.message.contains("size"));
        }
    }
}
