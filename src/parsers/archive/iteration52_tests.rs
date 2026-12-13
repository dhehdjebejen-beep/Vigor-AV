use super::*;
use crate::parsers::test_support::{self as fixtures, ZipEntry, zip};

fn inspect_both(bytes: &[u8], limits: &ArchiveLimits) -> ArchiveAnalysis {
    let before = bytes.to_vec();
    let analysis = ArchiveInspector::analyze_with_limits(bytes, limits).unwrap();
    assert_eq!(
        analysis,
        ArchiveInspector::analyze_reader_with_limits(
            &mut Cursor::new(bytes),
            bytes.len() as u64,
            limits
        )
        .unwrap()
    );
    assert_eq!(bytes, before);
    analysis
}

#[test]
fn file_directory_and_parent_collisions_survive_nesting_aliases_and_entry_order() {
    for reverse in [false, true] {
        for names in [
            ["Folder", "folder/child.txt"],
            ["folder/", "FOLDER. "],
            ["folder\\child.txt", "folder/child.txt/"],
            ["folder. ", "FOLDER\\child.txt"],
        ] {
            let mut entries: Vec<_> = names
                .iter()
                .map(|name| ZipEntry::stored(name, b""))
                .collect();
            if reverse {
                entries.reverse();
            }
            let bytes = zip(&[ZipEntry::stored("nested.zip", &zip(&entries))]);
            let a = inspect_both(&bytes, &ArchiveLimits::default());
            assert!(a.complete, "{:?}", a.issues);
            assert!(a.entries.iter().all(|e| e.inspected));
            let hits: Vec<_> = a
                .findings
                .iter()
                .filter(|f| f.rule_id == "archive.path_conflict")
                .collect();
            assert_eq!(hits.len(), 1, "{names:?}");
            assert!(hits[0].offset.is_none());
            assert!(hits[0].explanation.contains("nested.zip!/"));
        }
    }
}

#[test]
fn relative_symlink_parents_are_reported_but_independent_links_and_directories_are_clean() {
    for reverse in [false, true] {
        let mut entries = vec![
            ZipEntry::stored("link", b"ordinary"),
            ZipEntry::stored("link/note.txt", b"note"),
        ];
        if reverse {
            entries.reverse();
        }
        let mut inner = zip(&entries);
        let central = Endian::Little.u32(&inner, inner.len() - 6) as usize;
        let link = central
            + if reverse {
                46 + entries[0].name.len()
            } else {
                0
            };
        inner[link + 5] = 3;
        fixtures::put32(&mut inner, link + 38, 0xa1ff0000, false);
        let a = inspect_both(
            &zip(&[ZipEntry::stored("nested.zip", &inner)]),
            &ArchiveLimits::default(),
        );
        assert!(a.complete);
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "archive.path_conflict")
        );
    }
    let mut link = zip(&[ZipEntry::stored("link", b"ordinary")]);
    let central = Endian::Little.u32(&link, link.len() - 6) as usize;
    link[central + 5] = 3;
    fixtures::put32(&mut link, central + 38, 0xa1ff0000, false);
    let bytes = zip(&[
        ZipEntry::stored("folder/note.txt", b"note"),
        ZipEntry::stored("folder/", b""),
        ZipEntry::stored("folder\\", b""),
        ZipEntry::stored("other.zip", &link),
        ZipEntry::stored("link/note.txt", b"different namespace"),
    ]);
    let a = inspect_both(&bytes, &ArchiveLimits::default());
    assert!(a.complete);
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
}

#[test]
fn unicode_alias_cannot_hide_data_under_a_directory_name() {
    for (legacy, alias) in [("folder/", "note.txt"), ("note.txt", "folder/")] {
        let mut entry = ZipEntry::deflated(legacy, b"ordinary content");
        let mut extra = vec![1];
        extra.extend_from_slice(&fixtures::crc32(&entry.name).to_le_bytes());
        extra.extend_from_slice(alias.as_bytes());
        entry
            .central_extra
            .extend_from_slice(&0x7075u16.to_le_bytes());
        entry
            .central_extra
            .extend_from_slice(&(extra.len() as u16).to_le_bytes());
        entry.central_extra.extend(extra);
        let inner = zip(&[entry, ZipEntry::stored("safe.txt", b"")]);
        let a = inspect_both(
            &zip(&[ZipEntry::stored("nested.zip", &inner)]),
            &ArchiveLimits::default(),
        );
        assert!(!a.complete);
        assert!(!a.entries[0].inspected);
        assert!(!a.entries[1].inspected);
        assert!(a.entries[2].inspected);
        assert_eq!(a.expanded_bytes, inner.len() as u64);
        assert!(
            a.issues
                .iter()
                .any(|i| i.error.message.contains("directory member contains data"))
        );
    }
}

#[test]
fn failed_nested_crc_consumes_expansion_budget_and_safe_siblings_still_run() {
    let data = [b'x'; 32];
    let mut corrupt = ZipEntry::deflated("corrupt.txt", &data);
    corrupt.compressed = fixtures::stored_deflate(&[b'y'; 32]);
    let inner = zip(&[
        corrupt,
        ZipEntry::deflated("valid.txt", &data),
        ZipEntry::deflated("over.txt", &data),
    ]);
    let bytes = zip(&[
        ZipEntry::stored("nested.zip", &inner),
        ZipEntry::stored("safe.txt", b""),
    ]);
    for allowance in [32, 64] {
        let limits = ArchiveLimits {
            max_total_size: inner.len() as u64 + allowance,
            ..Default::default()
        };
        let a = inspect_both(&bytes, &limits);
        assert!(!a.complete);
        assert_eq!(a.expanded_bytes, limits.max_total_size);
        assert!(!a.entries[0].inspected);
        assert!(!a.entries[1].inspected);
        assert_eq!(a.entries[2].inspected, allowance == 64);
        assert!(!a.entries[3].inspected);
        assert!(a.entries[4].inspected);
        assert!(
            a.issues
                .iter()
                .any(|i| i.error.message.contains("CRC-32 mismatch"))
        );
        assert!(
            a.issues
                .iter()
                .any(|i| i.error.kind == AnalysisErrorKind::LimitExceeded
                    && i.error.message.contains("expanded-byte"))
        );
    }
}

#[test]
fn archive_path_checks_remain_bounded_under_every_prefix_and_mutated_header() {
    let bytes = zip(&[
        ZipEntry::stored("folder", b""),
        ZipEntry::stored("folder/note.txt", b"note"),
    ]);
    for end in 4..=bytes.len() {
        let a = ArchiveInspector::analyze(&bytes[..end]).unwrap();
        assert!(a.entries.len() <= ArchiveLimits::default().max_entries);
    }
    for seed in 0..512usize {
        let mut mutated = bytes.clone();
        let at = 4 + seed % (mutated.len() - 4);
        mutated[at] ^= (seed / mutated.len() + 1) as u8;
        let a = ArchiveInspector::analyze(&mutated).unwrap();
        assert!(a.expanded_bytes <= ArchiveLimits::default().max_total_size);
    }
}
