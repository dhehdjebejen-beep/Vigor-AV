//! DEX table walks and APK expansion honor the caller's cancellation token.
use super::*;
use crate::parsers::test_support::{ZipEntry, deep, zip};
use std::{cell::Cell, io::Cursor};

#[test]
fn iteration57_dex_cancelled_readers_do_not_seek_allocate_or_read() {
    for length in [0, 8, u64::MAX] {
        let mut reader = Cursor::new(vec![0; 16]);
        reader.set_position(7);
        let result = DexAnalyzer::analyze_reader_with(&mut reader, length, &|| true);
        assert_eq!(result.unwrap_err().kind, AnalysisErrorKind::Cancelled);
        assert_eq!(reader.position(), 7);
    }
}

#[test]
fn iteration57_apk_cancellation_reaches_stored_deflate_crc_and_member_analysis() {
    let payload = deep::dex(&[], &["guide"]);
    let manifest = vec![b' '; 256 * 1024];
    for entry in [
        ZipEntry::stored("AndroidManifest.xml", &manifest),
        ZipEntry::deflated("AndroidManifest.xml", &manifest),
    ] {
        let bytes = zip(&[entry, ZipEntry::stored("classes.dex", &payload)]);
        let polls = Cell::new(0usize);
        let members = apk_members(&bytes, &|| {
            polls.set(polls.get() + 1);
            false
        })
        .unwrap();
        assert_eq!(members[0].1, manifest);
        assert_eq!(members[1].1, payload);
        let total_polls = polls.get();
        assert!(total_polls > 16);
        for stop in [1, 2, 3, total_polls - 1, total_polls] {
            polls.set(0);
            let error = apk_members(&bytes, &|| {
                polls.set(polls.get() + 1);
                polls.get() >= stop
            })
            .unwrap_err();
            assert_eq!(error.kind, AnalysisErrorKind::Cancelled, "{stop}");
            assert_eq!(polls.get(), stop);
        }
        polls.set(0);
        let result = DexAnalyzer::analyze_with(&bytes, &|| {
            polls.set(polls.get() + 1);
            polls.get() >= total_polls + 2
        });
        assert_eq!(result.unwrap_err().kind, AnalysisErrorKind::Cancelled);
        assert_eq!(DexAnalyzer::analyze(&bytes).unwrap().score, 0);
    }
}

#[test]
fn iteration57_dex_table_and_code_item_walks_remain_cancellable() {
    let bytes = deep::dex(&[("Lfixture/Type;", "inspect")], &["guide"]);
    let polls = Cell::new(0);
    parse_dex(&bytes, DexFormat::Dex, &|| {
        polls.set(polls.get() + 1);
        false
    })
    .unwrap();
    let total = polls.get();
    for stop in 1..=total {
        polls.set(0);
        let result = parse_dex(&bytes, DexFormat::Dex, &|| {
            polls.set(polls.get() + 1);
            polls.get() >= stop
        });
        assert_eq!(
            result.unwrap_err().kind,
            AnalysisErrorKind::Cancelled,
            "{stop}"
        );
    }
    let mut code = vec![0; 16 + 256 * 2];
    code[12..16].copy_from_slice(&256u32.to_le_bytes());
    let context = CodeItemContext {
        method_count: 0,
        data_start: 0,
        data_end: code.len(),
        version: 35,
    };
    for stop in [1, 2, 128, 257] {
        polls.set(0);
        let result = collect_code_item_invocations(
            &code,
            0,
            context,
            &mut 0,
            &mut Default::default(),
            &|| {
                polls.set(polls.get() + 1);
                polls.get() >= stop
            },
        );
        assert_eq!(result.unwrap_err().kind, AnalysisErrorKind::Cancelled);
    }
}

#[test]
fn iteration57_apk_sizes_crc_and_expansion_limits_remain_mandatory() {
    let payload = deep::dex(&[], &[]);
    let original = zip(&[ZipEntry::deflated("classes.dex", &payload)]);
    for (offset, value) in [(14, 1u32), (18, u32::MAX), (22, u32::MAX)] {
        let mut bytes = original.clone();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(DexAnalyzer::analyze(&bytes).is_err());
    }
    let mut bytes = original;
    bytes[22..26].copy_from_slice(&(16_000_000u32).to_le_bytes());
    let error = DexAnalyzer::analyze(&bytes).unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
}
