use super::*;
use crate::parsers::test_support::{self as fixtures, ZipEntry, zip};

fn alias_entry(legacy: &str, alias: &str, data: &[u8]) -> ZipEntry {
    let mut entry = ZipEntry::stored(legacy, data);
    let mut field = vec![1];
    field.extend_from_slice(&fixtures::crc32(&entry.name).to_le_bytes());
    field.extend_from_slice(alias.as_bytes());
    entry
        .central_extra
        .extend_from_slice(&0x7075u16.to_le_bytes());
    entry
        .central_extra
        .extend_from_slice(&(field.len() as u16).to_le_bytes());
    entry.central_extra.extend(field);
    entry
}

fn inspect_both(bytes: &[u8]) -> ArchiveAnalysis {
    let result = ArchiveInspector::analyze(bytes).unwrap();
    assert_eq!(
        result,
        ArchiveInspector::analyze_reader(&mut Cursor::new(bytes), bytes.len() as u64).unwrap()
    );
    result
}

#[test]
fn unicode_and_legacy_alias_conflicts_are_visible_in_either_directory_order() {
    for reverse in [false, true] {
        for other in ["legacy.txt", "DISPLAY.TXT. "] {
            let mut entries = vec![
                alias_entry("legacy.txt", "display.txt", b"first inert content"),
                ZipEntry::stored(other, b"second inert content"),
            ];
            if reverse {
                entries.reverse();
            }
            let bytes = zip(&[ZipEntry::stored("nested.zip", &zip(&entries))]);
            let result = inspect_both(&bytes);
            assert!(result.complete, "{:?}", result.issues);
            assert!(result.entries.iter().all(|entry| entry.inspected));
            let conflicts: Vec<_> = result
                .findings
                .iter()
                .filter(|f| f.rule_id == "archive.conflicting_name")
                .collect();
            assert_eq!(conflicts.len(), 1);
            assert!(conflicts[0].offset.is_none());
            assert!(conflicts[0].explanation.contains("nested.zip!/"));
        }
    }
    let result = inspect_both(&zip(&[
        alias_entry("same.txt", "first.txt", b"first"),
        alias_entry("same.txt", "second.txt", b"second"),
    ]));
    assert_eq!(
        result
            .findings
            .iter()
            .filter(|f| f.rule_id == "archive.conflicting_name")
            .count(),
        1
    );
}

#[test]
fn identical_aliases_and_different_nested_namespaces_remain_unscored() {
    let inner = zip(&[alias_entry("legacy.txt", "display.txt", b"same")]);
    let result = inspect_both(&zip(&[
        alias_entry("legacy.txt", "display.txt", b"same"),
        ZipEntry::stored("legacy.txt", b"same"),
        ZipEntry::stored("display.txt", b"same"),
        ZipEntry::stored("other.zip", &inner),
    ]));
    assert!(result.complete);
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn local_only_metadata_shares_nested_budget_even_after_member_failures() {
    for malformed in [false, true] {
        let entries: Vec<_> = (0..17)
            .map(|i| {
                let mut entry = ZipEntry::stored(format!("empty{i}.txt"), b"");
                entry
                    .local_extra
                    .extend_from_slice(&0xcafeu16.to_le_bytes());
                entry.local_extra.extend_from_slice(&65528u16.to_le_bytes());
                entry.local_extra.resize(65532, 0);
                if malformed {
                    // The length overclaims by one; failed validation still consumes work.
                    entry.local_extra[2..4].copy_from_slice(&65529u16.to_le_bytes());
                }
                entry
            })
            .collect();
        let bytes = zip(&[
            ZipEntry::stored("nested.zip", &zip(&entries)),
            ZipEntry::stored("safe.txt", b"ordinary note"),
        ]);
        let result = inspect_both(&bytes);
        assert!(!result.complete);
        assert!(!result.entries[0].inspected);
        assert!(result.entries.last().unwrap().inspected);
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.error.kind == AnalysisErrorKind::LimitExceeded
                    && issue.error.message.contains("name/extra-field budget"))
        );
        if !malformed {
            assert_eq!(result.score, 0);
        }
    }
}

#[test]
fn local_metadata_budget_is_inclusive_and_checked_before_reading_excess() {
    // Sixteen equal names contribute 160 directory bytes. Fill the remaining
    // budget with well-formed local-only metadata; no expanded data is needed.
    let entries: Vec<_> = (0..16)
        .map(|i| {
            let mut entry = ZipEntry::stored(format!("file{i:02}.txt"), b"");
            let size = if i == 15 { 65436 } else { 65532 };
            entry
                .local_extra
                .extend_from_slice(&0xcafeu16.to_le_bytes());
            entry
                .local_extra
                .extend_from_slice(&((size - 4) as u16).to_le_bytes());
            entry.local_extra.resize(size, 0);
            entry
        })
        .collect();
    assert_eq!(
        entries
            .iter()
            .map(|e| e.name.len() + e.local_extra.len())
            .sum::<usize>(),
        MAX_METADATA_BYTES
    );
    let bytes = zip(&entries);
    let result = inspect_both(&bytes);
    assert!(result.complete, "{:?}", result.issues);
    assert_eq!(result.score, 0);
    let mut entries = entries;
    entries[15].local_extra.push(0);
    let result = inspect_both(&zip(&entries));
    assert!(!result.complete);
    assert!(
        result
            .issues
            .iter()
            .any(|issue| issue.error.kind == AnalysisErrorKind::LimitExceeded)
    );
}
