use super::*;

#[test]
fn sprint90_candidate_distances_preserve_mixed_lanes_limits_and_maximum_penalties() {
    let mut state = 0x5eed_u64;
    for _ in 0..16_384 {
        let mut make = || {
            std::array::from_fn(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
        };
        let left = TlshHash {
            checksum: 0,
            length: 0,
            ratios: 0,
            code: make(),
        };
        let right = TlshHash {
            code: make(),
            ..left
        };
        let expected = scalar_body_distance(&left, &right);
        assert_eq!(left.distance(&right, false), expected);
        assert_eq!(right.distance(&left, false), expected);
        assert_eq!(
            left.distance_with_limit(&right, true, expected),
            Some(expected)
        );
        assert_eq!(left.distance_with_limit(&right, true, expected - 1), None);
    }
    let zero = [0; 8];
    let extremes = [0xff; 8];
    assert_eq!(body_distance(&zero, &extremes), 32 * 6);
    assert_eq!(body_distance(&extremes, &zero), 32 * 6);
}

#[test]
fn padding_word_search_matches_scalar_at_every_byte_alignment_and_tail() {
    for byte in 0..=255 {
        let mut bytes = vec![byte; 2049];
        for start in 0..16 {
            for length in [0, 1, 4, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1024, 2049 - start] {
                let input = &bytes[start..start + length];
                assert_eq!(repeated_prefix(input, byte), length);
                for end in [0, length / 2, length.saturating_sub(1)] {
                    if end >= length {
                        continue;
                    }
                    bytes[start + end] ^= 1;
                    let input = &bytes[start..start + length];
                    assert_eq!(
                        repeated_prefix(input, byte),
                        input.iter().position(|&value| value != byte).unwrap(),
                        "{byte}/{start}/{length}/{end}"
                    );
                    bytes[start + end] ^= 1;
                }
            }
        }
    }
}

#[test]
fn packed_salted_lookups_match_the_scalar_mapping_for_all_input_pairs() {
    for byte in 0..=255u8 {
        let packed = SALTED[usize::from(byte)];
        assert_eq!(packed >> 56, 0);
        for (lane, salt) in [1, 49, 12, 178, 166, 84, 230].into_iter().enumerate() {
            let first = (packed >> (lane * 8)) as u8;
            for second in 0..=255u8 {
                for third in [0, 255, byte ^ second] {
                    assert_eq!(
                        finish_mapping(first, second, third),
                        mapping(salt, byte, second, third),
                        "{lane}/{byte}/{second}/{third}"
                    );
                }
            }
        }
    }
}

fn hash(bytes: &[u8]) -> Option<TlshHash> {
    let mut hasher = TlshHasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

#[test]
fn chunked_update_api_matches_single_pass_for_empty_and_irregular_chunks() {
    let bytes: Vec<_> = (0..=255).cycle().take(32 * 1024 + 17).collect();
    let mut direct = TlshHasher::new();
    direct.update(&bytes);

    let mut chunked = TlshHasher::new();
    chunked.update_chunks([&[][..], &bytes[..1], &bytes[1..63], &bytes[63..64]]);
    chunked.update_chunks(bytes[64..].chunks(37));
    chunked.update_chunks(std::iter::empty::<&[u8]>());
    assert_eq!(chunked.finalize(), direct.finalize());
}

#[test]
fn repeated_windows_match_scalar_mappings_for_every_byte_and_checksum() {
    let mut permutation = PEARSON;
    permutation.sort_unstable();
    assert_eq!(permutation, std::array::from_fn(|i| i as u8));
    for byte in 0..=255u8 {
        for initial in 0..=255u8 {
            let count = 257 + usize::from(initial % 7);
            let mut expected_checksum = initial;
            for _ in 0..count {
                expected_checksum = mapping(1, byte, byte, expected_checksum);
            }
            let mut expected = [0u64; 256];
            for salt in [49, 12, 178, 166, 84, 230] {
                expected[usize::from(mapping(salt, byte, byte, byte))] += count as u64;
            }
            let mut actual = [0u64; 256];
            assert_eq!(
                accumulate_repeated(&mut actual, initial, byte, count),
                expected_checksum,
                "{byte}/{initial}"
            );
            assert_eq!(actual, expected, "{byte}/{initial}");
        }
    }
}

#[test]
fn padded_streams_preserve_histograms_checksums_windows_and_chunk_boundaries() {
    for byte in [0, 0x5a, 0xff] {
        for length in [0, 1, 3, 4, 5, 31, 32, 33, 255, 256, 257, 4099] {
            let mut bytes: Vec<_> = (0..=255).collect();
            bytes.extend(std::iter::repeat_n(byte, length));
            bytes.extend((0..=255).rev());
            // One-byte updates cannot take the repeated-window shortcut.
            let mut expected = TlshHasher::new();
            for byte in &bytes {
                expected.update(std::slice::from_ref(byte));
            }
            for width in [3, 4, 5, 31, 32, 33, 64, 257, bytes.len()] {
                let mut actual = TlshHasher::new();
                for chunk in bytes.chunks(width) {
                    actual.update(chunk);
                    actual.update(&[]);
                }
                assert_eq!(actual.length, expected.length);
                assert_eq!(actual.window, expected.window, "{byte}/{length}/{width}");
                assert_eq!(
                    actual.checksum, expected.checksum,
                    "{byte}/{length}/{width}"
                );
                assert_eq!(actual.buckets, expected.buckets, "{byte}/{length}/{width}");
                assert_eq!(actual.finalize(), expected.clone().finalize());
            }
        }
    }
}

#[test]
fn short_padding_runs_match_independent_windows_for_all_bytes_and_chunk_sizes() {
    for byte in 0..=255u8 {
        for length in [3, 4, 5, 7, 8, 15, 16, 31, 32, 33, 63] {
            let mut bytes: Vec<_> = (0..=255).collect();
            bytes.extend(std::iter::repeat_n(byte, length));
            bytes.extend((0..=255).rev());
            let mut expected = TlshHasher::new();
            expected.length = bytes.len() as u64;
            for window in bytes.windows(5) {
                expected.checksum = mapping(1, window[4], window[3], expected.checksum);
                for (salt, left, right) in [
                    (49, 3, 2),
                    (12, 3, 1),
                    (178, 2, 1),
                    (166, 2, 0),
                    (84, 3, 0),
                    (230, 1, 0),
                ] {
                    let index = mapping(salt, window[4], window[left], window[right]);
                    expected.buckets[usize::from(index)] += 1;
                }
            }
            expected.window.copy_from_slice(&bytes[bytes.len() - 4..]);
            for width in [4, 7, 8, 16, 31, 32, bytes.len()] {
                let mut actual = TlshHasher::new();
                actual.update_chunks(bytes.chunks(width));
                assert_eq!(actual.window, expected.window, "{byte}/{length}/{width}");
                assert_eq!(
                    actual.checksum, expected.checksum,
                    "{byte}/{length}/{width}"
                );
                assert_eq!(actual.buckets, expected.buckets, "{byte}/{length}/{width}");
                assert_eq!(actual.finalize(), expected.clone().finalize());
            }
        }
    }
}

#[test]
fn sprint72_profile_padded_tlsh() {
    use std::{hint::black_box, time::Instant};
    let mut bytes: Vec<_> = (0..=255).collect();
    bytes.resize(256 * 1024, 0);
    let expected = hash(&bytes);
    let iterations = if cfg!(debug_assertions) { 1 } else { 32 };
    for width in [4, bytes.len()] {
        let start = Instant::now();
        for _ in 0..iterations {
            let mut digest = TlshHasher::new();
            for chunk in black_box(&bytes).chunks(width) {
                digest.update(chunk);
            }
            assert_eq!(black_box(digest.finalize()), expected);
        }
        eprintln!(
            "TLSH padding (chunk={width}): {:.2} MiB/s",
            iterations as f64 * 0.25 / start.elapsed().as_secs_f64()
        );
    }
}

#[test]
fn upstream_vectors_match_in_every_stream_partition() {
    // Trend Micro's inert small.txt/small2.txt and published 128.1.len.out
    // vectors at the commit recorded in tlsh_tables.rs (BSD notice retained).
    for (text, expected) in [
        (
            "bfghjdbkfdj376t4en, i7e2w 8o\tq22we ,9wq12q ,32qTE$#!#$%^I&*\n",
            "T1F8A0220C0F8C0023CB880800CA33E88B8F0C022AB302C2008A030300300E8A00C83AAC",
        ),
        (
            "'Type \"copyright\", \"credits\" or \"license\" for more information.’\n",
            "T1C6A022A2E0008CC320C083A3E20AA888022A00000A0AB0088828022A0008A00022F22A",
        ),
    ] {
        let digest = hash(text.as_bytes()).unwrap();
        assert_eq!(digest.to_hex(), expected);
        assert_eq!(expected.parse(), Ok(digest));
        assert_eq!(expected[2..].to_lowercase().parse(), Ok(digest));
        assert_eq!(digest.distance(&digest, true), 0);
        for split in 0..=text.len() {
            let mut hasher = TlshHasher::new();
            hasher.update(&text.as_bytes()[..split]);
            hasher.update(&[]);
            hasher.update(&text.as_bytes()[split..]);
            assert_eq!(hasher.finalize(), Some(digest));
        }
    }
}

#[test]
fn short_uniform_and_unsupported_length_inputs_have_no_digest() {
    for byte in [0, b'a', 255] {
        assert_eq!(hash(&vec![byte; 8192]), None);
    }
    assert_eq!(hash(&(0..49).collect::<Vec<_>>()), None);
    let mut hasher = TlshHasher {
        length: u64::from(u32::MAX),
        ..TlshHasher::new()
    };
    hasher.update(b"one byte too many");
    assert_eq!(hasher.finalize(), None);
    assert!(std::mem::size_of::<TlshHasher>() < 3 * 1024);
}

#[test]
fn selected_quartiles_match_sorted_sparse_tied_and_diverse_histograms() {
    let mut state = 0x5eed_u32;
    for nonzero in 0..=128 {
        for tied in [false, true] {
            let mut hasher = TlshHasher {
                length: 1_000_000,
                ..TlshHasher::new()
            };
            for count in &mut hasher.buckets[..nonzero] {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *count = if tied { 7 } else { u64::from(state % 1024) + 1 };
            }
            let mut sorted: Vec<_> = hasher.buckets[..128].to_vec();
            sorted.sort_unstable();
            let digest = hasher.clone().finalize();
            if nonzero <= 64 {
                assert_eq!(digest, None);
                continue;
            }
            let (q1, q2, q3) = (sorted[31], sorted[63], sorted[95]);
            let mut code = [0; 32];
            for (index, &count) in hasher.buckets[..128].iter().enumerate() {
                let quartile = if count > q3 {
                    3
                } else if count > q2 {
                    2
                } else if count > q1 {
                    1
                } else {
                    0
                };
                code[index / 4] |= quartile << ((index % 4) * 2);
            }
            let digest = digest.unwrap();
            assert_eq!(digest.code, code, "{nonzero}/{tied}");
            assert_eq!(
                digest.ratios,
                ((q1 * 100 / q3 % 16) | ((q2 * 100 / q3 % 16) << 4)) as u8
            );
        }
    }
}

#[test]
fn streaming_windows_match_a_direct_window_oracle_after_every_short_prefix() {
    let mut state = 0x5eed_u32;
    let input: Vec<_> = (0..257)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    for end in 0..=input.len() {
        let bytes = &input[..end];
        let mut expected = TlshHasher::new();
        expected.length = end as u64;
        for window in bytes.windows(5) {
            expected.checksum = mapping(1, window[4], window[3], expected.checksum);
            for (salt, left, right) in [
                (49, 3, 2),
                (12, 3, 1),
                (178, 2, 1),
                (166, 2, 0),
                (84, 3, 0),
                (230, 1, 0),
            ] {
                expected.buckets
                    [usize::from(mapping(salt, window[4], window[left], window[right]))] += 1;
            }
        }
        for width in [1, 2, 3, 4, 5, 17, 64] {
            let mut actual = TlshHasher::new();
            for chunk in bytes.chunks(width) {
                actual.update(&[]);
                actual.update(chunk);
            }
            assert_eq!(actual.buckets, expected.buckets, "{end}/{width}");
            assert_eq!(actual.checksum, expected.checksum, "{end}/{width}");
            assert_eq!(
                actual.finalize(),
                expected.clone().finalize(),
                "{end}/{width}"
            );
        }
    }
}

#[test]
fn generated_long_stream_vector_and_published_distance_are_interoperable() {
    // Independently calculated from a generated 0..255 repeating stream with
    // a Python reference; the small-file pair's 221 distance is published in
    // Trend Micro's example_data.128.1.len.xref.scores_EXP at the pinned commit.
    let bytes: Vec<_> = (0..=255).cycle().take(32_768).collect();
    let expected = "T15AE29524E6514D7D1F175ADCD04E44DF554FCDE302C5002517F186D1C510294440ED1D";
    assert_eq!(hash(&bytes).unwrap().to_hex(), expected);
    for width in [1, 2, 3, 4, 5, 7, 63, 64, 65, 1023, 8191] {
        let mut hasher = TlshHasher::new();
        for chunk in bytes.chunks(width) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.finalize().unwrap().to_hex(), expected);
    }
    let left: TlshHash = "T1F8A0220C0F8C0023CB880800CA33E88B8F0C022AB302C2008A030300300E8A00C83AAC"
        .parse()
        .unwrap();
    let right: TlshHash =
        "T1C6A022A2E0008CC320C083A3E20AA888022A00000A0AB0088828022A0008A00022F22A"
            .parse()
            .unwrap();
    assert_eq!(left.distance(&right, true), 221);
    assert_eq!(right.distance(&left, true), 221);
}

#[test]
fn serialized_digests_reject_other_variants_and_non_hex_without_panics() {
    for text in ["", "TNULL", "T2", "T1é", "T1GG", "T1\n"] {
        assert!(text.parse::<TlshHash>().is_err());
    }
    for size in [69, 71, 74, 134, 138, 100_000] {
        assert!("0".repeat(size).parse::<TlshHash>().is_err());
    }
    assert!(
        format!("T1{}é", "0".repeat(68))
            .parse::<TlshHash>()
            .is_err()
    );
}

#[test]
fn serialized_digest_validation_checks_every_ascii_byte_in_every_position() {
    let encoded = hash(&(0..=255).cycle().take(4096).collect::<Vec<_>>())
        .unwrap()
        .to_hex();
    for index in 2..encoded.len() {
        for byte in 0..=127u8 {
            let mut candidate = encoded.as_bytes().to_vec();
            candidate[index] = byte;
            let candidate = std::str::from_utf8(&candidate).unwrap();
            let parsed = candidate.parse::<TlshHash>();
            assert_eq!(parsed.is_ok(), byte.is_ascii_hexdigit(), "{index}/{byte}");
            if let Ok(digest) = parsed {
                assert_eq!(digest.to_hex(), candidate.to_ascii_uppercase());
                assert_eq!(candidate[2..].parse(), Ok(digest));
            }
        }
    }
}

#[test]
fn stack_formatting_preserves_every_digest_byte_and_propagates_writer_failures() {
    use std::fmt::Write;
    struct Refuse;
    impl Write for Refuse {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }
    let mut output = String::with_capacity(72);
    for seed in 0..=255u8 {
        let digest = TlshHash {
            checksum: seed,
            length: seed.wrapping_add(1),
            ratios: seed.wrapping_add(2),
            code: std::array::from_fn(|index| seed.wrapping_add(index as u8)),
        };
        let expected = format!(
            "T1{:02X}{:02X}{:02X}{}",
            seed.rotate_left(4),
            seed.wrapping_add(1).rotate_left(4),
            seed.wrapping_add(2).rotate_left(4),
            digest
                .code
                .iter()
                .rev()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
        );
        output.clear();
        write!(&mut output, "{digest}").unwrap();
        assert_eq!(output, expected);
        assert_eq!(digest.to_hex(), expected);
        assert_eq!(expected.parse::<TlshHash>(), Ok(digest));
        assert!(write!(&mut Refuse, "{digest}").is_err());
    }
}

#[test]
fn distance_respects_circular_lengths_ratios_and_histogram_penalties() {
    let zero = TlshHash {
        checksum: 0,
        length: 0,
        ratios: 0,
        code: [0; 32],
    };
    let changed = TlshHash {
        checksum: 1,
        length: 255,
        ratios: 0xff,
        code: [0xff; 32],
    };
    assert_eq!(zero.distance(&changed, true), 1 + 1 + 2 + 128 * 6);
    assert_eq!(zero.distance(&changed, false), 1 + 2 + 128 * 6);
    assert_eq!(zero.distance(&changed, true), changed.distance(&zero, true));
    let far = TlshHash {
        length: 128,
        ratios: 0x88,
        ..zero
    };
    assert_eq!(zero.distance(&far, true), 128 * 12 + 2 * 7 * 12);
}

fn scalar_body_distance(left: &TlshHash, right: &TlshHash) -> u32 {
    left.code
        .iter()
        .zip(right.code)
        .map(|(&left, right)| {
            [0, 2, 4, 6]
                .into_iter()
                .map(|shift| {
                    let delta = ((left >> shift) & 3).abs_diff((right >> shift) & 3);
                    if delta == 3 { 6 } else { u32::from(delta) }
                })
                .sum::<u32>()
        })
        .sum()
}

#[test]
fn limited_distance_keeps_exact_inclusive_results_for_headers_and_every_body_word() {
    let base = TlshHash {
        checksum: 0,
        length: 0,
        ratios: 0,
        code: [0; 32],
    };
    for seed in 0..=255u8 {
        for word in 0..4 {
            let mut right = TlshHash {
                checksum: seed,
                length: seed.wrapping_add(1),
                ratios: seed.rotate_left(3),
                ..base
            };
            right.code[word * 8..word * 8 + 8].fill(seed);
            for include_length in [false, true] {
                // Compute each header penalty independently of the fast path.
                let circular = |a: u8, b: u8, range: u32| {
                    let delta = u32::from(a.abs_diff(b));
                    delta.min(range - delta)
                };
                let mut expected = u32::from(base.checksum != right.checksum)
                    + scalar_body_distance(&base, &right);
                if include_length {
                    let delta = circular(base.length, right.length, 256);
                    expected += if delta <= 1 { delta } else { delta * 12 };
                }
                for shift in [0, 4] {
                    let delta = circular(0, (right.ratios >> shift) & 15, 16);
                    expected += if delta <= 1 { delta } else { (delta - 1) * 12 };
                }
                assert_eq!(base.distance(&right, include_length), expected);
                for limit in [
                    0,
                    1,
                    40,
                    expected.saturating_sub(1),
                    expected,
                    expected + 1,
                    u32::MAX,
                ] {
                    let answer = (expected <= limit).then_some(expected);
                    assert_eq!(
                        base.distance_with_limit(&right, include_length, limit),
                        answer
                    );
                    assert_eq!(
                        right.distance_with_limit(&base, include_length, limit),
                        answer
                    );
                }
            }
        }
    }
    assert_eq!(base.distance_with_limit(&base, true, 0), Some(0));
}

#[test]
fn sprint70_profile_limited_tlsh_search() {
    use std::{hint::black_box, time::Instant};
    let hashes: Vec<_> = (0..256u32)
        .map(|seed| TlshHash {
            checksum: seed as u8,
            length: seed as u8,
            ratios: seed as u8,
            code: std::array::from_fn(|i| {
                seed.wrapping_mul(i as u32 + 17).rotate_left(i as u32) as u8
            }),
        })
        .collect();
    let iterations = if cfg!(debug_assertions) { 1 } else { 4096 };
    for include_length in [false, true] {
        let expected: Vec<_> = hashes
            .iter()
            .filter_map(|hash| {
                let distance = hashes[0].distance(hash, include_length);
                (distance <= 40).then_some(distance)
            })
            .collect();
        for limited in [false, true] {
            let start = Instant::now();
            let mut retained = 0;
            for _ in 0..iterations {
                for hash in &hashes {
                    let (left, right) = black_box((&hashes[0], hash));
                    let result = if limited {
                        left.distance_with_limit(right, include_length, black_box(40))
                    } else {
                        let distance = left.distance(right, include_length);
                        (distance <= black_box(40)).then_some(distance)
                    };
                    retained += usize::from(black_box(result).is_some());
                }
            }
            assert_eq!(retained, iterations * expected.len());
            eprintln!(
                "TLSH search (limited={limited}, length={include_length}): {:.2} million pairs/s",
                iterations as f64 * hashes.len() as f64 / start.elapsed().as_secs_f64() / 1e6
            );
        }
    }
}

#[test]
fn packed_distance_matches_all_byte_pairs_and_mixed_quartile_positions() {
    let base = TlshHash {
        checksum: 0,
        length: 0,
        ratios: 0,
        code: [0; 32],
    };
    for left in 0..=255 {
        for right in 0..=255 {
            let left = TlshHash {
                code: [left; 32],
                ..base
            };
            let right = TlshHash {
                code: [right; 32],
                ..base
            };
            assert_eq!(
                left.distance(&right, true),
                scalar_body_distance(&left, &right)
            );
        }
    }
    for seed in 0..=255u8 {
        let left = TlshHash {
            code: std::array::from_fn(|i| seed.wrapping_add(i as u8 * 7)),
            ..base
        };
        let right = TlshHash {
            code: std::array::from_fn(|i| seed.rotate_left((i % 8) as u32)),
            ..base
        };
        assert_eq!(
            left.distance(&right, false),
            scalar_body_distance(&left, &right)
        );
    }
}

#[test]
fn sprint62_profile_tlsh_distance() {
    use std::{hint::black_box, time::Instant};
    let hashes: Vec<_> = (0..256u32)
        .map(|seed| TlshHash {
            checksum: 0,
            length: 0,
            ratios: 0,
            code: std::array::from_fn(|i| {
                seed.wrapping_mul(17 + i as u32).rotate_left(i as u32) as u8
            }),
        })
        .collect();
    let iterations = if cfg!(debug_assertions) { 1 } else { 1024 };
    for scalar in [true, false] {
        let start = Instant::now();
        for _ in 0..iterations {
            for pair in hashes.windows(2) {
                let pair = black_box(pair);
                black_box(if scalar {
                    scalar_body_distance(&pair[0], &pair[1])
                } else {
                    pair[0].distance(&pair[1], false)
                });
            }
        }
        eprintln!(
            "TLSH distance {}: {:.2} million pairs/s",
            if scalar { "scalar" } else { "packed" },
            iterations as f64 * (hashes.len() - 1) as f64 / start.elapsed().as_secs_f64() / 1e6
        );
    }
}

#[test]
fn length_capture_covers_every_published_boundary_without_floating_roundoff() {
    assert!(LENGTH_TOP.windows(2).all(|w| w[0] < w[1]));
    for (index, &top) in LENGTH_TOP.iter().enumerate() {
        assert_eq!(LENGTH_TOP.partition_point(|&limit| limit < top), index);
        if index + 1 < LENGTH_TOP.len() {
            assert_eq!(
                LENGTH_TOP.partition_point(|&limit| limit < top + 1),
                index + 1
            );
        }
    }
}

#[test]
fn sprint60_profile_tlsh() {
    use std::{hint::black_box, time::Instant};
    let bytes: Vec<_> = (0..=255).cycle().take(256 * 1024).collect();
    let iterations = if cfg!(debug_assertions) { 1 } else { 32 };
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(hash(black_box(&bytes)).unwrap());
    }
    eprintln!(
        "TLSH: {:.2} MiB/s",
        iterations as f64 * 0.25 / start.elapsed().as_secs_f64()
    );
}
