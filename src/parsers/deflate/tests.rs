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
fn bit_reads_match_a_bitwise_oracle_at_every_alignment_and_tail() {
    let input = [0x96, 0xab, 0xf0, 0x31, 0x08];
    for length in 0..=input.len() {
        for start in 0..=length * 8 {
            for width in 0..=16 {
                let mut bits = Bits {
                    bytes: &input[..length],
                    bit: start,
                };
                let actual = bits.take(width);
                if width > length * 8 - start {
                    assert!(actual.is_err());
                    assert_eq!(bits.bit, start);
                } else {
                    let expected = (0..width).fold(0, |value, index| {
                        value
                            | (u32::from((input[(start + index) / 8] >> ((start + index) % 8)) & 1)
                                << index)
                    });
                    assert_eq!(actual.unwrap(), expected);
                    assert_eq!(bits.bit, start + width);
                }
            }
        }
    }
}

#[test]
fn prefix_lookup_matches_canonical_decoding_for_long_codes_and_short_tails() {
    fn canonical(tree: &Huffman, bits: &mut Bits<'_>) -> Result<usize, AnalysisError> {
        let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
        for length in 1..=15 {
            code |= bits.take(1)? as usize;
            let count = tree.counts[length];
            if code >= first && code - first < count {
                return Ok(tree.symbols[index + code - first]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(bad("invalid Huffman symbol"))
    }
    let long: Vec<_> = (1..=15).chain([15]).collect();
    let trees = [
        &fixed_trees().0,
        &Huffman::new(&long, false).unwrap(),
        &Huffman::new(&[1, 2, 2], false).unwrap(),
        &Huffman::new(&[1], false).unwrap(),
        &Huffman::new(&[0; 32], true).unwrap(),
    ];
    for tree in trees {
        for value in 0..=u16::MAX {
            let bytes = value.to_le_bytes();
            for start in [0, 3, 8, 12, 15, 16] {
                let mut fast = Bits {
                    bytes: &bytes,
                    bit: start,
                };
                let mut slow = Bits {
                    bytes: &bytes,
                    bit: start,
                };
                assert_eq!(tree.decode(&mut fast), canonical(tree, &mut slow));
                assert_eq!(fast.bit, slow.bit);
            }
        }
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
