use super::*;
use crate::parsers::test_support as fixtures;
use fixtures::*;

fn central(b: &[u8]) -> usize {
    Endian::Little.u32(b, b.len() - 6) as usize
}
fn inspect(b: &[u8]) -> ArchiveAnalysis {
    ArchiveInspector::analyze(b).unwrap()
}
fn has_issue(a: &ArchiveAnalysis, kind: AnalysisErrorKind, message: &str) -> bool {
    a.issues
        .iter()
        .any(|i| i.error.kind == kind && i.error.message.contains(message))
}

#[test]
fn nested_empty_deflate_members_share_compressed_work_even_after_decode_failures() {
    for malformed in [false, true] {
        let mut blocks = Vec::new();
        let count = if malformed { 4097 } else { 4096 };
        for index in 0..count {
            blocks.extend_from_slice(&[u8::from(index + 1 == count), 0, 0, 255, 255]);
        }
        let inner = zip(&(0..6)
            .map(|index| {
                let mut entry = ZipEntry::deflated(format!("empty{index}.txt"), b"");
                entry.compressed = blocks.clone();
                entry
            })
            .collect::<Vec<_>>());
        let bytes = zip(&[
            ZipEntry::stored("nested.zip", &inner),
            ZipEntry::stored("safe.txt", b""),
        ]);
        let limits = ArchiveLimits {
            max_total_size: inner.len() as u64,
            ..Default::default()
        };
        let result = ArchiveInspector::analyze_with_limits(&bytes, &limits).unwrap();
        assert!(!result.complete);
        assert_eq!(result.expanded_bytes, inner.len() as u64);
        assert!(has_issue(
            &result,
            AnalysisErrorKind::LimitExceeded,
            "compressed-work"
        ));
        assert!(
            result.entries.last().unwrap().inspected,
            "safe siblings must still be inspected"
        );
        assert!(!result.entries[0].inspected);
        if malformed {
            assert!(has_issue(
                &result,
                AnalysisErrorKind::LimitExceeded,
                "block-count"
            ));
        }
        assert_eq!(result.score, 0);
        assert_eq!(
            result,
            ArchiveInspector::analyze_reader_with_limits(
                &mut Cursor::new(&bytes),
                bytes.len() as u64,
                &limits
            )
            .unwrap()
        );
    }
}

#[test]
fn script_inspection_survives_unicode_aliases_trailing_dots_and_stream_suffixes() {
    let payload = crate::masked_bytes!([
        30, 53, 45, 52, 54, 53, 59, 62, 9, 46, 40, 51, 52, 61, 122, 19, 52, 44, 53, 49, 63, 119,
        31, 34, 42, 40, 63, 41, 41, 51, 53, 52
    ]);
    let expected = ScriptAnalyzer::analyze(payload, ScriptLanguage::PowerShell);
    assert!(expected.score > 0);
    for name in [
        "folder/payload.ps1. ",
        "folder\\payload.ps1:metadata",
        "payload.ps1 ",
    ] {
        let bytes = zip(&[ZipEntry::stored(name, payload)]);
        let result = inspect(&bytes);
        assert!(result.complete, "{:?}", result.issues);
        for finding in &expected.findings {
            assert_eq!(
                result
                    .findings
                    .iter()
                    .filter(|hit| hit.rule_id == finding.rule_id)
                    .count(),
                1
            );
        }
        assert!(
            result
                .findings
                .iter()
                .all(|finding| finding.offset.is_none())
        );
        assert_eq!(
            result,
            ArchiveInspector::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap()
        );
    }
    for (legacy, unicode) in [
        ("payload.ps1", "manual.txt"),
        ("manual.txt", "payload.ps1"),
        ("payload.ps1", "alias.ps1"),
    ] {
        let mut entry = ZipEntry::stored(legacy, payload);
        let mut field = vec![1];
        field.extend_from_slice(&fixtures::crc32(&entry.name).to_le_bytes());
        field.extend_from_slice(unicode.as_bytes());
        entry
            .central_extra
            .extend_from_slice(&0x7075u16.to_le_bytes());
        entry
            .central_extra
            .extend_from_slice(&(field.len() as u16).to_le_bytes());
        entry.central_extra.extend(field);
        let result = inspect(&zip(&[entry]));
        assert!(result.complete, "{:?}", result.issues);
        assert_eq!(result.score, expected.score);
        assert_eq!(result.findings.len(), expected.findings.len());
    }
    for name in ["manual.txt", "payload.ps1. ", "payload.ps1:metadata"] {
        let result = inspect(&zip(&[ZipEntry::stored(
            name,
            b"Write-Output 'ordinary synthetic note'",
        )]));
        assert!(result.complete);
        assert!(
            result
                .findings
                .iter()
                .all(|finding| finding.engine != "script")
        );
    }
}

#[test]
fn nested_member_profile_preserves_reader_parity_and_shared_limits() {
    use std::{hint::black_box, time::Instant};
    for deflated in [false, true] {
        let payload = vec![b'x'; 4 * 1024 * 1024];
        let make_entry = |name: &str, data: &[u8]| {
            if deflated {
                ZipEntry::deflated(name, data)
            } else {
                ZipEntry::stored(name, data)
            }
        };
        let mut bytes = zip(&[make_entry("manual.txt", &payload)]);
        let mut expanded = payload.len() as u64;
        for _ in 0..3 {
            expanded += bytes.len() as u64;
            bytes = zip(&[make_entry("nested.zip", &bytes)]);
        }
        let expected =
            ArchiveInspector::analyze_reader(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap();
        assert!(expected.complete, "{:?}", expected.issues);
        assert_eq!(expected.expanded_bytes, expanded);
        assert_eq!(expected.entries.len(), 4);
        assert!(expected.findings.is_empty());
        let started = Instant::now();
        for _ in 0..4 {
            assert_eq!(
                ArchiveInspector::analyze(black_box(&bytes)).unwrap(),
                expected
            );
        }
        println!(
            "nested {} members: {:.2} expanded MiB/s",
            if deflated { "deflate" } else { "stored" },
            expanded as f64 * 4.0 / (1024.0 * 1024.0) / started.elapsed().as_secs_f64()
        );
        let limited = ArchiveInspector::analyze_with_limits(
            &bytes,
            &ArchiveLimits {
                max_total_size: expanded - 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!limited.complete);
        assert!(limited.expanded_bytes < expanded);
        assert!(has_issue(
            &limited,
            AnalysisErrorKind::LimitExceeded,
            "expanded-byte"
        ));
    }
}

#[test]
fn borrowed_nested_members_match_owned_reads_through_truncation_and_corruption() {
    let inner = zip(&[
        ZipEntry::stored("empty.txt", b""),
        ZipEntry::deflated("notes.txt", b"synthetic manual"),
    ]);
    let bytes = zip(&[ZipEntry::stored("nested.zip", &inner)]);
    let compare = |input: &[u8]| {
        let reader = ArchiveInspector::analyze_reader(&mut Cursor::new(input), input.len() as u64);
        assert_eq!(ArchiveInspector::analyze(input), reader);
    };
    for end in 0..=bytes.len() {
        compare(&bytes[..end]);
    }
    let mut state = 127u64;
    for _ in 0..256 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut mutated = bytes.clone();
        let index = (state >> 32) as usize % mutated.len();
        mutated[index] ^= (state as u8) | 1;
        compare(&mutated);
    }
    assert!(inspect(&bytes).complete);
}

#[test]
fn nested_self_extracting_zip_is_reported_instead_of_falling_through_as_opaque_data() {
    let mut nested = zip(&[ZipEntry::stored("payload.txt", b"ordinary synthetic text")]);
    let prefix = b"MZ synthetic stub";
    nested.splice(0..0, prefix.iter().copied());
    assert!(is_prefixed_zip(&nested));

    let mut adjusted = zip(&[ZipEntry::stored("payload.txt", b"ordinary synthetic text")]);
    let original_directory = Endian::Little.u32(&adjusted, adjusted.len() - 6) as usize;
    adjusted.splice(0..0, prefix.iter().copied());
    let adjusted_directory = original_directory + prefix.len();
    let local_offset_field = adjusted_directory + 42;
    adjusted[local_offset_field..local_offset_field + 4]
        .copy_from_slice(&(prefix.len() as u32).to_le_bytes());
    let end_offset_field = adjusted.len() - 6;
    adjusted[end_offset_field..end_offset_field + 4]
        .copy_from_slice(&(adjusted_directory as u32).to_le_bytes());
    assert!(is_prefixed_zip(&adjusted));

    let outer = zip(&[ZipEntry::stored("nested.exe", &nested)]);
    let result = inspect(&outer);
    assert!(!result.complete);
    assert!(has_issue(
        &result,
        AnalysisErrorKind::Unsupported,
        "self-extracting ZIP prefix"
    ));
    assert!(result.entries.iter().any(|entry| !entry.inspected));
}

#[test]
fn stored_member_borrows_original_bytes_and_still_reserves_expansion_work() {
    let entry = ZipEntry::stored("manual.txt", b"ordinary synthetic manual");
    let bytes = zip(&[entry]);
    let central = central(&bytes) as u64;
    let member = Member {
        raw_name: b"manual.txt".to_vec(),
        name: "manual.txt".into(),
        flags: 0x800,
        method: 0,
        crc: fixtures::crc32(b"ordinary synthetic manual"),
        compressed: 25,
        expanded: 25,
        local: 0,
        symlink: false,
    };
    let mut reader = Cursor::new(&bytes);
    let mut source = Source::new(&mut reader, bytes.len() as u64, &|| false);
    let limits = ArchiveLimits::default();
    let mut state = State {
        limits: &limits,
        entries: 0,
        names: 0,
        compressed_bytes: 0,
        finding_text_bytes: 0,
        result: ArchiveAnalysis::default(),
    };
    let mut occupied = BTreeMap::new();
    let borrowed = state
        .member(&mut source, &member, central, &mut occupied, Some(&bytes))
        .unwrap();
    assert!(matches!(borrowed, Cow::Borrowed(_)));
    assert_eq!(borrowed.as_ptr(), bytes[40..].as_ptr());
    assert_eq!(state.result.expanded_bytes, 25);
    occupied.clear();
    let owned = state
        .member(&mut source, &member, central, &mut occupied, None)
        .unwrap();
    assert!(matches!(owned, Cow::Owned(_)));
    assert_eq!(owned, borrowed);
    assert_eq!(state.result.expanded_bytes, 50);
    let mut corrupt = bytes.clone();
    corrupt[40] ^= 1;
    let mut reader = Cursor::new(&corrupt);
    let mut source = Source::new(&mut reader, corrupt.len() as u64, &|| false);
    occupied.clear();
    assert!(
        state
            .member(&mut source, &member, central, &mut occupied, Some(&corrupt))
            .unwrap_err()
            .message
            .contains("CRC-32")
    );
    assert_eq!(
        state.result.expanded_bytes, 75,
        "failed verification retains its budget charge"
    );
}

#[test]
fn stored_deflated_empty_and_directory_members_are_verified() {
    let b = zip(&[
        ZipEntry::stored("readme.txt", b"hello"),
        ZipEntry::deflated("notes.txt", b"world"),
        ZipEntry::stored("folder/", b""),
        ZipEntry::stored("empty", b""),
    ]);
    let a = inspect(&b);
    assert!(a.complete, "{:?}", a.issues);
    assert_eq!(a.entries.len(), 4);
    assert!(a.entries.iter().all(|e| e.inspected));
    assert_eq!(a.expanded_bytes, 10);
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
    assert!(inspect(&zip(&[])).complete);
}

#[test]
fn nested_deflate_shares_exact_output_and_entry_budgets_at_every_depth() {
    let mut bytes = zip(&[ZipEntry::deflated("data.txt", &vec![b'x'; 256 * 1024])]);
    let mut expanded = 256 * 1024;
    for _ in 0..3 {
        expanded += bytes.len() as u64;
        bytes = zip(&[ZipEntry::deflated("nested.zip", &bytes)]);
    }
    let limits = ArchiveLimits {
        max_total_size: expanded,
        max_entries: 4,
        ..Default::default()
    };
    let analysis = ArchiveInspector::analyze_with_limits(&bytes, &limits).unwrap();
    assert!(analysis.complete, "{:?}", analysis.issues);
    assert!(analysis.entries.iter().all(|entry| entry.inspected));
    assert_eq!(analysis.entries.len(), 4);
    assert_eq!(analysis.expanded_bytes, expanded);
    assert_eq!(analysis.score, 0);
    assert!(analysis.findings.is_empty());
    for limited in [
        ArchiveLimits {
            max_total_size: expanded - 1,
            ..limits.clone()
        },
        ArchiveLimits {
            max_entries: 3,
            ..limits.clone()
        },
        ArchiveLimits {
            max_depth: 2,
            ..limits.clone()
        },
    ] {
        let analysis = ArchiveInspector::analyze_with_limits(&bytes, &limited).unwrap();
        assert!(!analysis.complete);
        assert!(analysis.expanded_bytes <= limited.max_total_size);
        assert!(analysis.entries.len() <= limited.max_entries);
        assert!(analysis.entries.iter().any(|entry| !entry.inspected));
        assert!(
            analysis
                .issues
                .iter()
                .any(|issue| issue.error.kind == AnalysisErrorKind::LimitExceeded)
        );
        assert_eq!(analysis.score, 0);
        assert!(
            analysis
                .findings
                .iter()
                .all(|finding| finding.offset.is_none())
        );
    }
}

#[test]
fn independent_fixed_and_dynamic_deflate_streams_decode_correctly() {
    assert_eq!(
        inflate(FIXED, 18, &|| false).unwrap(),
        b"hello hello hello!"
    );
    let data = dynamic_data();
    assert_eq!(inflate(DYNAMIC, data.len(), &|| false).unwrap(), data);
    let mut fixed = ZipEntry::deflated("fixed.txt", b"hello hello hello!");
    fixed.compressed = FIXED.into();
    let mut dynamic = ZipEntry::deflated("dynamic.txt", &data);
    dynamic.compressed = DYNAMIC.into();
    let a = inspect(&zip(&[fixed, dynamic]));
    assert!(a.complete, "{:?}", a.issues);
    assert_eq!(a.score, 0);
}

#[test]
fn multiple_deflate_blocks_and_empty_stream_work() {
    let data = vec![123; 131073];
    let compressed = stored_deflate(&data);
    assert_eq!(inflate(&compressed, data.len(), &|| false).unwrap(), data);
    assert!(inflate(&[3, 0], 0, &|| false).unwrap().is_empty());
    assert!(
        inflate(&stored_deflate(b""), 0, &|| false)
            .unwrap()
            .is_empty()
    );
    assert_eq!(deflate::crc32(b"123456789"), 0xcbf43926);
}

#[test]
fn signed_and_unsigned_data_descriptors_are_validated() {
    for signed in [false, true] {
        let mut entry = ZipEntry::deflated("data.txt", b"descriptor");
        entry.descriptor = Some(signed);
        let mut b = zip(&[entry]);
        assert!(inspect(&b).complete);
        let pos = central(&b) - if signed { 16 } else { 12 };
        b[pos + if signed { 4 } else { 0 }] ^= 1;
        assert!(has_issue(
            &inspect(&b),
            AnalysisErrorKind::Malformed,
            "descriptor"
        ));
    }
}

#[test]
fn nested_members_receive_content_and_filename_analysis() {
    let mut elf = elf(true, false);
    put32(&mut elf, 68, 7, false);
    let inner = zip(&[
        ZipEntry::deflated("photo.JPG.EXE", &elf),
        ZipEntry::stored("invoice\u{202e}fdp.scr", b"inert"),
    ]);
    let outer = zip(&[ZipEntry::deflated("nested.bin", &inner)]);
    let a = inspect(&outer);
    assert!(a.complete, "{:?}", a.issues);
    assert_eq!(a.entries.len(), 3);
    for id in [
        "filename.double_extension",
        "filename.unicode_rlo",
        "elf.segment.wx",
    ] {
        assert!(a.findings.iter().any(|f| f.rule_id == id), "{id}");
    }
    assert!(a.findings.iter().all(|f| f.offset.is_none()));
    assert!(
        a.findings
            .iter()
            .any(|f| f.explanation.contains("nested.bin!/photo.JPG.EXE"))
    );
    assert_eq!(a.entries[1].depth, 1);
}

#[test]
fn nested_script_iocs_keep_member_paths_normalized_values_and_offsets() {
    let source = "review HXXPS[://]User@Host[.]invalid/path, 203.0.113.9 and ops@example.invalid";
    let inner = zip(&[ZipEntry::stored("scripts/check.ps1", source.as_bytes())]);
    let outer = zip(&[ZipEntry::deflated("bundle.zip", &inner)]);
    let analysis = inspect(&outer);

    assert!(analysis.complete, "{:?}", analysis.issues);
    for (kind, value, spelling) in [
        (IocKind::Url, "https://User@Host.invalid/path", "HXXPS"),
        (IocKind::Domain, "host.invalid", "Host"),
        (IocKind::Ipv4, "203.0.113.9", "203.0.113.9"),
        (IocKind::Email, "ops@example.invalid", "ops@example.invalid"),
    ] {
        let ioc = analysis
            .iocs
            .iter()
            .find(|ioc| ioc.kind == kind && ioc.value == value)
            .unwrap_or_else(|| panic!("missing {value}: {:?}", analysis.iocs));
        assert_eq!(ioc.entry_path, "bundle.zip!/scripts/check.ps1");
        assert_eq!(ioc.offset, Some(source.find(spelling).unwrap() as u64));
    }
}

#[test]
fn opaque_text_members_with_unknown_extensions_are_checked_for_iocs() {
    let source = "cached endpoint: https://mirror.invalid/update";
    let inner = zip(&[ZipEntry::stored("cache/payload.data", source.as_bytes())]);
    let outer = zip(&[ZipEntry::stored("bundle.zip", &inner)]);
    let analysis = inspect(&outer);
    let url = analysis
        .iocs
        .iter()
        .find(|ioc| ioc.kind == IocKind::Url && ioc.value == "https://mirror.invalid/update")
        .unwrap_or_else(|| panic!("missing nested URL IOC: {:?}", analysis.iocs));

    assert!(analysis.complete, "{:?}", analysis.issues);
    assert_eq!(url.entry_path, "bundle.zip!/cache/payload.data");
    assert_eq!(url.offset, Some(source.find("https://").unwrap() as u64));
}

#[test]
fn nested_script_ioc_output_has_a_shared_archive_limit() {
    let entries: Vec<_> = (0..17)
        .map(|file| {
            let text = (0..256)
                .map(|ioc| format!("host-{file}-{ioc}.invalid\n"))
                .collect::<String>();
            ZipEntry::stored(format!("script-{file}.ps1"), text.as_bytes())
        })
        .collect();
    let analysis = inspect(&zip(&entries));
    assert!(!analysis.complete);
    assert_eq!(analysis.iocs.len(), MAX_ARCHIVE_IOCS);
    assert!(has_issue(
        &analysis,
        AnalysisErrorKind::LimitExceeded,
        "archive IOC count limit"
    ));
    assert!(
        analysis
            .iocs
            .iter()
            .all(|ioc| ioc.entry_path.contains(".ps1"))
    );
}

#[test]
fn nested_macho_and_malformed_pe_are_inspected() {
    let mut mach = macho(true, false);
    put32(&mut mach, 32 + 56, 7, false);
    put32(&mut mach, 32 + 60, 7, false);
    let b = zip(&[
        ZipEntry::stored("image", &mach),
        ZipEntry::stored("broken", b"MZ"),
    ]);
    let a = inspect(&b);
    assert!(!a.complete);
    assert!(a.entries[0].inspected);
    assert!(!a.entries[1].inspected);
    assert!(a.findings.iter().any(|f| f.rule_id == "macho.segment.wx"));
}

#[test]
fn ratio_and_individual_sizes_are_checked_before_decompression() {
    let mut entry = ZipEntry::deflated("bomb", &vec![0; 4096]);
    entry.compressed = vec![3, 0];
    let a = inspect(&zip(&[entry]));
    assert!(has_issue(
        &a,
        AnalysisErrorKind::LimitExceeded,
        "compression-ratio"
    ));
    assert_eq!(a.expanded_bytes, 0);
    assert!(!a.complete);
    let b = zip(&[ZipEntry::stored("four", b"1234")]);
    let a = ArchiveInspector::analyze_with_limits(
        &b,
        &ArchiveLimits {
            max_entry_size: 3,
            ..ArchiveLimits::default()
        },
    )
    .unwrap();
    assert!(has_issue(
        &a,
        AnalysisErrorKind::LimitExceeded,
        "member size"
    ));
    assert_eq!(a.expanded_bytes, 0);
}

#[test]
fn actual_deflate_output_cannot_exceed_a_forged_declared_length() {
    let mut entry = ZipEntry::deflated("lie", b"");
    entry.compressed = FIXED.into();
    let a = inspect(&zip(&[entry]));
    assert!(has_issue(
        &a,
        AnalysisErrorKind::LimitExceeded,
        "declared output"
    ));
    assert!(!a.complete);
    assert_eq!(
        inflate(FIXED, 17, &|| false).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    assert!(inflate(FIXED, 19, &|| false).is_err());
}

#[test]
fn depth_count_and_total_expansion_budgets_are_shared() {
    let inner = zip(&[ZipEntry::stored("payload", b"hello")]);
    let outer = zip(&[
        ZipEntry::stored("first", &inner),
        ZipEntry::stored("second", &inner),
    ]);
    let a = ArchiveInspector::analyze_with_limits(
        &outer,
        &ArchiveLimits {
            max_depth: 0,
            ..ArchiveLimits::default()
        },
    )
    .unwrap();
    assert!(has_issue(&a, AnalysisErrorKind::LimitExceeded, "depth"));
    assert!(!a.complete);
    let a = ArchiveInspector::analyze_with_limits(
        &outer,
        &ArchiveLimits {
            max_entries: 3,
            ..ArchiveLimits::default()
        },
    )
    .unwrap();
    assert!(has_issue(
        &a,
        AnalysisErrorKind::LimitExceeded,
        "entry-count"
    ));
    assert_eq!(a.entries.len(), 3);
    let a = ArchiveInspector::analyze_with_limits(
        &outer,
        &ArchiveLimits {
            max_total_size: inner.len() as u64 + 4,
            ..ArchiveLimits::default()
        },
    )
    .unwrap();
    assert!(has_issue(
        &a,
        AnalysisErrorKind::LimitExceeded,
        "expanded-byte"
    ));
    assert!(a.expanded_bytes <= inner.len() as u64 + 4);
}

#[test]
fn inclusive_resource_limits_and_zero_only_limits_work() {
    let b = zip(&[ZipEntry::stored("file", b"1234")]);
    let limits = ArchiveLimits {
        max_depth: 0,
        max_entries: 1,
        max_entry_size: 4,
        max_total_size: 4,
        max_compression_ratio: 1,
    };
    assert!(
        ArchiveInspector::analyze_with_limits(&b, &limits)
            .unwrap()
            .complete
    );
    let limits = ArchiveLimits {
        max_entries: 0,
        max_entry_size: 0,
        max_total_size: 0,
        ..limits
    };
    assert!(
        ArchiveInspector::analyze_with_limits(&zip(&[]), &limits)
            .unwrap()
            .complete
    );
    assert!(
        !ArchiveInspector::analyze_with_limits(&b, &limits)
            .unwrap()
            .complete
    );
    assert!(
        ArchiveLimits {
            max_depth: 9,
            ..ArchiveLimits::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        ArchiveLimits {
            max_compression_ratio: 0,
            ..ArchiveLimits::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        ArchiveLimits {
            max_entry_size: u64::MAX,
            ..ArchiveLimits::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn crc_size_name_and_local_header_inconsistencies_are_not_clean() {
    let b = zip(&[ZipEntry::stored("data", b"hello")]);
    for offset in [6, 8, 14, 18, 22, 30, 34] {
        let mut data = b.clone();
        data[offset] ^= 1;
        assert!(!inspect(&data).complete, "offset {offset}");
    }
    let mut b = b;
    let p = central(&b);
    put32(&mut b, p + 42, u32::MAX, false);
    assert!(!inspect(&b).complete);
}

#[test]
fn forged_empty_eocd_and_unreferenced_member_records_cannot_hide_content() {
    let mut b = zip(&[ZipEntry::stored("bad.pdf.exe", b"inert")]);
    let offset = b.len();
    let mut fake = zip(&[]);
    put32(&mut fake, 16, offset as u32, false);
    b.extend(fake);
    assert!(!inspect(&b).complete);
    let mut b = zip(&[ZipEntry::stored("a", b"a"), ZipEntry::stored("b", b"b")]);
    let p = central(&b);
    put32(&mut b, p + 42, 32, false);
    assert!(!inspect(&b).complete);
}

#[test]
fn overlapping_member_records_are_rejected() {
    let mut b = zip(&[
        ZipEntry::stored("same", b"x"),
        ZipEntry::stored("same", b"x"),
    ]);
    let second = central(&b) + 50;
    put32(&mut b, second + 42, 0, false);
    let a = inspect(&b);
    assert!(has_issue(&a, AnalysisErrorKind::Malformed, "overlapping"));
}

#[test]
fn unsupported_members_are_explicit_and_siblings_still_inspect() {
    for (method, flags) in [(12, 0x800), (0, 0x801), (0, 0x840)] {
        let mut entry = ZipEntry::stored("unsupported", b"data");
        entry.method = method;
        entry.flags = flags;
        let a = inspect(&zip(&[entry, ZipEntry::stored("report.pdf.exe", b"inert")]));
        assert!(!a.complete);
        assert!(a.entries[1].inspected);
        assert!(has_issue(&a, AnalysisErrorKind::Unsupported, "ZIP"));
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "filename.double_extension")
        );
    }
}

#[test]
fn zip64_multidisk_truncated_and_bad_directory_sizes_are_explicit() {
    let b = zip(&[ZipEntry::stored("file", b"hello")]);
    for (field, value, kind) in [
        (4, 1, AnalysisErrorKind::Unsupported),
        (10, 65535, AnalysisErrorKind::Unsupported),
        (12, u32::MAX, AnalysisErrorKind::Unsupported),
        (16, u32::MAX, AnalysisErrorKind::Unsupported),
    ] {
        let mut data = b.clone();
        let p = data.len() - 22;
        if field < 12 {
            put16(&mut data, p + field, value as u16, false);
            if field == 10 {
                put16(&mut data, p + 8, value as u16, false);
            }
        } else {
            put32(&mut data, p + field, value, false);
        }
        assert!(inspect(&data).issues.iter().any(|i| i.error.kind == kind));
    }
    for n in 4..b.len() {
        let a = inspect(&b[..n]);
        assert!(!a.complete, "length {n}");
    }
    assert_eq!(
        ArchiveInspector::analyze(b"plain").unwrap_err().kind,
        AnalysisErrorKind::NotFormat
    );
}

#[test]
fn comments_and_safe_cp437_names_are_supported() {
    let mut entry = ZipEntry::stored([b'c', b'a', b'f', 0x82, b'.', b't', b'x', b't'], b"hello");
    entry.flags = 0;
    let mut b = zip(&[entry]);
    let p = b.len() - 2;
    put16(&mut b, p, 7, false);
    b.extend_from_slice(b"comment");
    let a = inspect(&b);
    assert!(a.complete, "{:?}", a.issues);
    assert_eq!(a.entries[0].path, "café.txt");
    assert_eq!(a.score, 0);
}

#[test]
fn unicode_path_extras_expose_spoofing_and_invalid_names_fail_closed() {
    let mut e = ZipEntry::stored("legacy.txt", b"inert");
    let mut field = vec![1];
    field.extend_from_slice(&fixtures::crc32(&e.name).to_le_bytes());
    field.extend_from_slice("invoice\u{202e}fdp.exe".as_bytes());
    e.central_extra.extend_from_slice(&0x7075u16.to_le_bytes());
    e.central_extra
        .extend_from_slice(&(field.len() as u16).to_le_bytes());
    e.central_extra.extend(field);
    let a = inspect(&zip(&[e]));
    assert!(a.complete);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "filename.unicode_rlo")
    );
    for name in [vec![0xff], b"bad\0name".to_vec()] {
        assert!(!inspect(&zip(&[ZipEntry::stored(name, b"")])).complete);
    }
    let mut e = ZipEntry::stored("extra", b"");
    e.central_extra = vec![1, 0, 0];
    assert!(!inspect(&zip(&[e])).complete);
    let mut e = ZipEntry::stored("extra", b"");
    e.central_extra = vec![1, 0, 0, 0];
    assert!(has_issue(
        &inspect(&zip(&[e])),
        AnalysisErrorKind::Unsupported,
        "ZIP64"
    ));
}

#[test]
fn traversal_names_are_reported_without_creating_any_files() {
    let b = zip(&[
        ZipEntry::stored("../../escape.txt", b"inert"),
        ZipEntry::stored("C:\\escape", b"inert"),
        ZipEntry::stored("/absolute", b"inert"),
    ]);
    let a = inspect(&b);
    assert!(a.complete);
    assert_eq!(
        a.findings
            .iter()
            .filter(|f| f.rule_id == "archive.path_traversal")
            .count(),
        3
    );
}

#[test]
fn malformed_deflate_streams_and_cancellation_fail_explicitly() {
    for input in [&[][..], &[7][..], &[1, 1, 0, 0, 0][..], &[255, 255][..]] {
        assert!(inflate(input, 10, &|| false).is_err());
    }
    for n in 0..FIXED.len() {
        assert!(inflate(&FIXED[..n], 18, &|| false).is_err());
    }
    let mut trailing = FIXED.to_vec();
    trailing.push(0);
    assert!(inflate(&trailing, 18, &|| false).is_err());
    assert_eq!(
        inflate(DYNAMIC, 9216, &|| true).unwrap_err().kind,
        AnalysisErrorKind::Cancelled
    );
    let b = zip(&[ZipEntry::stored("file", b"data")]);
    assert_eq!(
        ArchiveInspector::analyze_reader_with(
            &mut Cursor::new(&b),
            b.len() as u64,
            &ArchiveLimits::default(),
            &|| true
        )
        .unwrap_err()
        .kind,
        AnalysisErrorKind::Cancelled
    );
}

#[test]
fn malformed_inputs_and_deterministic_deflate_mutations_never_panic() {
    let b = zip(&[ZipEntry::deflated("note", b"synthetic data")]);
    let mut state = 808u64;
    for _ in 0..2048 {
        let mut data = b.clone();
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let i = (state >> 32) as usize % data.len();
        data[i] ^= state as u8;
        let _ = ArchiveInspector::analyze(&data);
        let mut compressed = DYNAMIC.to_vec();
        let i = (state >> 32) as usize % compressed.len();
        compressed[i] ^= state as u8;
        let _ = inflate(&compressed, 9216, &|| false);
    }
}

#[test]
fn empty_block_streams_have_a_cpu_work_limit() {
    let mut data = Vec::new();
    for _ in 0..4096 {
        data.extend_from_slice(&[0, 0, 0, 255, 255]);
    }
    data.extend_from_slice(&[1, 0, 0, 255, 255]);
    assert_eq!(
        inflate(&data, 0, &|| false).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn recursive_analysis_cannot_amplify_unbounded_finding_output() {
    let mut b = elf(true, false);
    b.resize(0x400 + 4096 * 64, 0);
    b[0x400..].fill(0);
    put16(&mut b, 60, 4096, false);
    put16(&mut b, 62, 0, false);
    put32(&mut b, 68, 7, false);
    for i in 1..4096 {
        put32(&mut b, 0x400 + i * 64 + 4, 8, false);
        put64(&mut b, 0x400 + i * 64 + 8, 7, false);
    }
    let a = inspect(&zip(&[ZipEntry::stored("image", &b)]));
    assert!(!a.complete);
    assert!(has_issue(&a, AnalysisErrorKind::LimitExceeded, "finding"));
    assert!(a.findings.len() <= 4097);
    let path = format!("{}.bin", "x".repeat(4000));
    let a = inspect(&zip(&[ZipEntry::stored(path, &b)]));
    assert!(!a.complete);
    assert!(has_issue(&a, AnalysisErrorKind::LimitExceeded, "finding"));
    assert!(
        a.findings
            .iter()
            .map(|f| f.explanation.len())
            .sum::<usize>()
            < 4 * 1024 * 1024 + 16 * 1024
    );
}
#[test]
fn conflicting_normalized_names_are_reported_and_every_member_is_inspected() {
    for second in ["readme.txt", "README.TXT", ".\\readme.txt. "] {
        let a = inspect(&zip(&[
            ZipEntry::stored("readme.txt", b"original note"),
            ZipEntry::stored(second, b"different note"),
        ]));
        assert!(a.complete);
        assert!(a.entries.iter().all(|entry| entry.inspected));
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "archive.conflicting_name"),
            "{second}"
        );
    }
    let a = inspect(&zip(&[
        ZipEntry::stored("readme.txt", b"identical note"),
        ZipEntry::stored("readme.txt", b"identical note"),
        ZipEntry::stored("nested/readme.txt", b"different namespace"),
    ]));
    assert!(a.complete);
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());

    // These benign equal-length strings intentionally collide under CRC-32.
    // ZIP metadata alone must not make their distinct contents look identical.
    assert_eq!(fixtures::crc32(b"plumless"), fixtures::crc32(b"buckeroo"));
    let collision = inspect(&zip(&[
        ZipEntry::stored("manual.txt", b"plumless"),
        ZipEntry::stored("MANUAL.TXT. ", b"buckeroo"),
    ]));
    assert!(collision.complete, "{:?}", collision.issues);
    assert!(collision.entries.iter().all(|entry| entry.inspected));
    assert!(
        collision
            .findings
            .iter()
            .any(|finding| finding.rule_id == "archive.conflicting_name")
    );
}

#[test]
fn alternate_streams_and_space_suffixed_parent_traversal_are_visible() {
    let a = inspect(&zip(&[
        ZipEntry::stored("notes.txt:payload.ps1", b"inert"),
        ZipEntry::stored(".. /escape.txt", b"inert"),
        ZipEntry::stored("normal/folder/notes.txt", b"inert"),
    ]));
    assert!(a.complete);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "archive.alternate_stream")
    );
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "archive.path_traversal")
    );
    assert!(a.findings.iter().all(|f| f.offset.is_none()));
}

#[test]
fn unix_symlink_escape_targets_are_detected_but_relative_links_are_not_scored() {
    for (target, expected) in [
        ("../../outside", true),
        ("/etc/example", true),
        ("notes.txt", false),
    ] {
        let mut bytes = zip(&[ZipEntry::stored("link", target.as_bytes())]);
        let central = Endian::Little.u32(&bytes, bytes.len() - 6) as usize;
        bytes[central + 5] = 3; // Unix creator.
        put32(&mut bytes, central + 38, 0xa1ff_0000, false);
        let a = inspect(&bytes);
        assert!(a.complete, "{:?}", a.issues);
        assert!(a.entries[0].inspected);
        assert_eq!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "archive.symlink_escape"),
            expected
        );
        if !expected {
            assert_eq!(a.score, 0);
        }
    }
}

#[test]
fn macho_content_takes_precedence_over_misleading_script_extension() {
    let mut image = macho(true, false);
    put32(&mut image, 32 + 56, 7, false);
    put32(&mut image, 32 + 60, 7, false);
    let a = inspect(&zip(&[ZipEntry::stored("apparently.js", &image)]));
    assert!(a.complete);
    assert!(a.findings.iter().any(|f| f.rule_id == "macho.segment.wx"));
}

#[test]
fn validated_executables_with_document_names_are_flagged_without_scoring_safe_files() {
    let pe = pe_minimal();
    let a = inspect(&zip(&[ZipEntry::stored("invoice.PDF", &pe)]));
    assert!(a.complete, "{:?}", a.issues);
    assert!(
        a.findings
            .iter()
            .any(|finding| { finding.rule_id == "archive.executable_extension_mismatch" })
    );
    assert!(a.score >= 25);

    let elf_image = elf(true, false);
    let a = inspect(&zip(&[ZipEntry::stored("photo.jpg", &elf_image)]));
    assert!(
        a.findings
            .iter()
            .any(|finding| { finding.rule_id == "archive.executable_extension_mismatch" })
    );

    for (name, bytes) in [
        ("invoice.pdf", b"ordinary document text".as_slice()),
        ("program.exe", &pe[..]),
        ("notes.txt", b"MZ malformed content".as_slice()),
    ] {
        let a = inspect(&zip(&[ZipEntry::stored(name, bytes)]));
        assert!(
            !a.findings
                .iter()
                .any(|finding| { finding.rule_id == "archive.executable_extension_mismatch" })
        );
    }
}

#[test]
fn local_unicode_override_cannot_hide_a_different_extraction_name() {
    let mut entry = ZipEntry::stored("readme.txt", b"inert");
    let mut data = vec![1];
    data.extend_from_slice(&fixtures::crc32(&entry.name).to_le_bytes());
    data.extend_from_slice(b"../../outside.txt");
    entry
        .local_extra
        .extend_from_slice(&0x7075u16.to_le_bytes());
    entry
        .local_extra
        .extend_from_slice(&(data.len() as u16).to_le_bytes());
    entry.local_extra.extend_from_slice(&data);
    let a = inspect(&zip(&[entry]));
    assert!(!a.complete);
    assert!(!a.entries[0].inspected);
    assert!(has_issue(
        &a,
        AnalysisErrorKind::Malformed,
        "Unicode ZIP names disagree"
    ));
}

#[test]
fn unicode_override_cannot_hide_legacy_parent_traversal() {
    let mut entry = ZipEntry::stored("../outside.txt", b"inert");
    let mut data = vec![1];
    data.extend_from_slice(&fixtures::crc32(&entry.name).to_le_bytes());
    data.extend_from_slice(b"notes.txt");
    entry
        .central_extra
        .extend_from_slice(&0x7075u16.to_le_bytes());
    entry
        .central_extra
        .extend_from_slice(&(data.len() as u16).to_le_bytes());
    entry.central_extra.extend_from_slice(&data);
    let a = inspect(&zip(&[entry]));
    assert!(a.complete);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "archive.path_traversal")
    );
}

#[test]
fn member_script_limits_mark_the_archive_incomplete_without_malicious_score() {
    let bytes = vec![b' '; super::super::script::MAX_SCRIPT_BYTES + 1];
    let a = inspect(&zip(&[ZipEntry::stored("large.ps1", &bytes)]));
    assert!(!a.complete);
    assert!(!a.entries[0].inspected);
    assert_eq!(a.score, 0);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.analysis.limit")
    );
}
