use super::*;
use crate::parsers::test_support::{DYNAMIC, FIXED, dynamic_data, stored_deflate};
use std::{cell::Cell, hint::black_box, time::Instant};

#[test]
fn crc_profile_and_independent_vectors_cover_chunk_boundaries() {
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    let mut state = 42u64;
    let data: Vec<_> = (0..1024 * 1024)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 32) as u8
        })
        .collect();
    for offset in 0..16 {
        for size in (0..80).chain([255, 256, 257, 16_383, 16_384, 16_385]) {
            let bytes = &data[offset..offset + size];
            assert_eq!(crc32(bytes), crate::parsers::test_support::crc32(bytes));
        }
    }
    let expected = crate::parsers::test_support::crc32(&data);
    let started = Instant::now();
    for _ in 0..32 {
        assert_eq!(crc32(black_box(&data)), expected);
    }
    println!(
        "CRC verification: {:.2} MiB/s",
        32.0 / started.elapsed().as_secs_f64()
    );
}

#[test]
fn crc_verification_polls_even_on_borrowed_members_and_empty_input() {
    for size in [0, 1, 7, 8, 9, 16_383, 16_384, 16_385, 100_000] {
        let bytes = vec![0xa3; size];
        assert_eq!(crc32_with(&bytes, &|| false).unwrap(), crc32(&bytes));
        assert_eq!(
            crc32_with(&bytes, &|| true).unwrap_err().kind,
            AnalysisErrorKind::Cancelled
        );
    }
    let checks = Cell::new(0);
    let error = crc32_with(&vec![0; 1024 * 1024], &|| {
        checks.set(checks.get() + 1);
        checks.get() == 3
    })
    .unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::Cancelled);
    assert_eq!(checks.get(), 3);
}

#[test]
fn decoder_profile_reports_stored_fixed_and_dynamic_throughput() {
    let stored = vec![b'x'; 1024 * 1024];
    let stored_stream = stored_deflate(&stored);
    let dynamic = dynamic_data();
    for (name, compressed, expected, repetitions) in [
        ("stored", stored_stream.as_slice(), stored.as_slice(), 8),
        ("fixed", FIXED, b"hello hello hello!".as_slice(), 4096),
        ("dynamic", DYNAMIC, dynamic.as_slice(), 128),
    ] {
        let start = Instant::now();
        for _ in 0..repetitions {
            let result = inflate(black_box(compressed), expected.len(), &|| false).unwrap();
            assert_eq!(result, expected);
        }
        let rate = (expected.len() * repetitions) as f64
            / (1024.0 * 1024.0)
            / start.elapsed().as_secs_f64();
        println!("DEFLATE {name}: {rate:.2} MiB/s ({repetitions} decodes)");
        assert!(rate.is_finite() && rate > 0.0);
    }
}

#[test]
fn reserved_and_truncated_streams_fail_even_with_unbounded_caller_size() {
    for input in [&[7][..], &[1, 1, 0, 0, 0], &[3], &[]] {
        assert_eq!(
            inflate_prefix(input, usize::MAX, &|| false)
                .unwrap_err()
                .kind,
            AnalysisErrorKind::Malformed
        );
    }
}

#[test]
fn fixed_and_dynamic_streams_preserve_exact_prefix_boundaries() {
    for (data, size) in [(FIXED, 18), (DYNAMIC, dynamic_data().len())] {
        let padded = [data, &[0; 256]].concat();
        assert_eq!(
            inflate_prefix(&padded, size, &|| false).unwrap().1,
            data.len()
        );
        assert!(inflate(&padded, size, &|| false).is_err());
    }
}

#[test]
fn independent_streams_reject_all_truncations_and_preserve_output_ceilings() {
    let dynamic = dynamic_data();
    for (input, expected) in [
        (FIXED, b"hello hello hello!".as_slice()),
        (DYNAMIC, dynamic.as_slice()),
    ] {
        for length in 0..input.len() {
            assert!(inflate(&input[..length], expected.len(), &|| false).is_err());
        }
        for ceiling in 0..expected.len() {
            assert_eq!(
                inflate(input, ceiling, &|| false).unwrap_err().kind,
                AnalysisErrorKind::LimitExceeded
            );
        }
    }
}

#[test]
fn stored_blocks_preserve_bounds_trailers_and_mid_block_cancellation() {
    for size in [0, 1, 4095, 4096, 4097, 65_535, 65_536, 131_073] {
        let input: Vec<_> = (0..=255).cycle().take(size).collect();
        let stream = stored_deflate(&input);
        assert_eq!(inflate(&stream, size, &|| false).unwrap(), input);
        let mut container = stream.clone();
        container.extend_from_slice(b"trailer");
        assert_eq!(
            inflate_prefix(&container, size, &|| false).unwrap(),
            (input, stream.len())
        );
        assert!(inflate(&container, size, &|| false).is_err());
        assert!(inflate(&stream[..stream.len() - 1], size, &|| false).is_err());
        if size != 0 {
            assert_eq!(
                inflate(&stream, size - 1, &|| false).unwrap_err().kind,
                AnalysisErrorKind::LimitExceeded
            );
        }
    }
    let calls = Cell::new(0);
    let stream = stored_deflate(&vec![b'x'; 65_535]);
    let err = inflate(&stream, 65_535, &|| {
        calls.set(calls.get() + 1);
        calls.get() == 5
    })
    .unwrap_err();
    assert_eq!(err.kind, AnalysisErrorKind::Cancelled);
    assert_eq!(calls.get(), 5);
}

#[test]
fn actual_consumption_bounds_bombs_even_with_padding_and_forged_sizes() {
    use crate::parsers::{
        archive::{ArchiveInspector, ArchiveLimits},
        test_support::{ZipEntry, zip},
    };
    // Independent zlib level 9 encoding of 32 KiB of zeros.
    let zlib: &[u8] = &[
        120, 218, 237, 193, 1, 1, 0, 0, 0, 128, 144, 254, 175, 238, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 24, 128, 0, 0, 1,
    ];
    let raw = &zlib[2..zlib.len() - 4];
    for cap in [0, 1024, 32768, usize::MAX] {
        assert_eq!(
            inflate_prefix(raw, cap, &|| false).unwrap_err().kind,
            AnalysisErrorKind::LimitExceeded
        );
        assert_eq!(
            decode_zlib(zlib, cap, &|| false).unwrap_err().kind,
            AnalysisErrorKind::LimitExceeded
        );
    }
    let padded = [raw, &[0; 4096]].concat();
    assert_eq!(
        inflate_prefix(&padded, 32768, &|| false).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    let mut entry = ZipEntry::deflated("note", &[0; 32768]);
    entry.compressed = raw.to_vec();
    let limits = ArchiveLimits {
        max_compression_ratio: 1000,
        ..ArchiveLimits::default()
    };
    let analysis = ArchiveInspector::analyze_with_limits(&zip(&[entry]), &limits).unwrap();
    assert!(!analysis.complete);
    assert!(
        analysis
            .issues
            .iter()
            .any(|i| i.error.kind == AnalysisErrorKind::LimitExceeded)
    );
}
