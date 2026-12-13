//! Cancellation stays live through package expansion and CRC verification.
use super::*;
use crate::parsers::test_support::{ZipEntry, zip};
use std::{cell::Cell, io::Cursor};

#[test]
fn iteration57_office_cancelled_readers_do_not_seek_allocate_or_read() {
    for length in [0, 8, u64::MAX] {
        let mut reader = Cursor::new(vec![0; 16]);
        reader.set_position(7);
        let result =
            OfficeAnalyzer::analyze_reader_with(&mut reader, length, "probe.docx", &|| true);
        assert_eq!(result.unwrap_err().kind, AnalysisErrorKind::Cancelled);
        assert_eq!(reader.position(), 7);
    }
}

#[test]
fn iteration57_office_package_cancellation_reaches_stored_deflate_and_crc_work() {
    let payload = vec![b' '; 256 * 1024];
    for entry in [
        ZipEntry::stored("word/document.xml", &payload),
        ZipEntry::deflated("word/document.xml", &payload),
    ] {
        let bytes = zip(&[entry]);
        let polls = Cell::new(0usize);
        let entries = zip_entries(&bytes, &|| {
            polls.set(polls.get() + 1);
            false
        })
        .unwrap();
        assert_eq!(entries[0].1, payload);
        let total_polls = polls.get();
        assert!(total_polls > 16);
        for stop in [1, 2, 3, total_polls - 1, total_polls] {
            polls.set(0);
            let error = zip_entries(&bytes, &|| {
                polls.set(polls.get() + 1);
                polls.get() >= stop
            })
            .unwrap_err();
            assert_eq!(error.kind, AnalysisErrorKind::Cancelled, "{stop}");
            assert_eq!(polls.get(), stop);
        }
        polls.set(0);
        let result = OfficeAnalyzer::analyze_path_with(&bytes, "probe.docx", &|| {
            polls.set(polls.get() + 1);
            polls.get() >= 5
        });
        assert_eq!(result.unwrap_err().kind, AnalysisErrorKind::Cancelled);
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }
}

#[test]
fn iteration57_office_zip_sizes_crc_and_expansion_limits_remain_mandatory() {
    let original = zip(&[ZipEntry::deflated("word/document.xml", b"<document/>")]);
    for (offset, value) in [(14, 1), (18, u32::MAX), (22, u32::MAX)] {
        let mut bytes = original.clone();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(OfficeAnalyzer::analyze(&bytes).is_err());
    }
    let mut bytes = original;
    bytes[22..26].copy_from_slice(&(2_000_000u32).to_le_bytes());
    let error = OfficeAnalyzer::analyze(&bytes).unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
}
