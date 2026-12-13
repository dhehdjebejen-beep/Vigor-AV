//! Shannon entropy in bits per byte (0..=8).

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    from_counts(&counts)
}

pub(crate) fn from_counts(counts: &[u64; 256]) -> f64 {
    // Histogram callers need a finite result even when their aggregate count
    // exceeds u64 (for example, merged streamed histograms).
    let length = counts.iter().map(|&count| u128::from(count)).sum::<u128>() as f64;
    if length == 0.0 {
        return 0.0;
    }
    counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let probability = count as f64 / length;
            -probability * probability.log2()
        })
        .sum::<f64>()
        .clamp(0.0, 8.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_distributions() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[7; 1024]), 0.0);
        assert_eq!(shannon_entropy(&[0, 1, 0, 1]), 1.0);
        assert_eq!(shannon_entropy(&(0..=255).collect::<Vec<u8>>()), 8.0);
    }

    #[test]
    fn histogram_totals_cannot_overflow_or_escape_the_entropy_range() {
        assert_eq!(from_counts(&[u64::MAX; 256]), 8.0);
        let mut counts = [0; 256];
        counts[0] = u64::MAX;
        counts[255] = u64::MAX;
        assert_eq!(from_counts(&counts), 1.0);
        counts[1] = 1;
        let value = from_counts(&counts);
        assert!(value.is_finite() && (0.0..=8.0).contains(&value));
    }

    #[test]
    fn large_histograms_and_tail_lengths_agree_with_an_independent_oracle() {
        let mut state = 0x5eed_u32;
        let bytes: Vec<_> = (0..16_389)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        for length in [0, 1, 511, 512, 4095, 4096, 4097, 4098, 4099, 16_389] {
            let input = &bytes[..length];
            let mut counts = [0usize; 256];
            for &byte in input {
                counts[usize::from(byte)] += 1;
            }
            let expected = if length == 0 {
                0.0
            } else {
                (length as f64).log2()
                    - counts
                        .iter()
                        .filter(|&&n| n != 0)
                        .map(|&n| n as f64 * (n as f64).log2())
                        .sum::<f64>()
                        / length as f64
            };
            let actual = shannon_entropy(input);
            assert!((actual - expected).abs() < 1e-12, "length {length}");
            assert!((0.0..=8.0).contains(&actual));
        }
        assert_eq!(shannon_entropy(&vec![0; 16_389]), 0.0);
        assert_eq!(
            shannon_entropy(&(0..=255).cycle().take(16_384).collect::<Vec<_>>()),
            8.0
        );
    }

    #[test]
    fn xor_keys_preserve_entropy_for_short_skewed_and_uniform_distributions() {
        for pattern in [vec![0; 16], vec![0, 1], (0..=255).collect()] {
            let bytes: Vec<_> = pattern.into_iter().cycle().take(8192 + 16).collect();
            for alignment in 0..16 {
                for length in [0, 1, 255, 1020, 1023, 1024, 1025, 1026, 1027, 4096, 8192] {
                    let input = &bytes[alignment..alignment + length];
                    let expected = shannon_entropy(input);
                    for key in [0, 1, 0x5a, 0xa7, 0xff] {
                        let transformed: Vec<_> = input.iter().map(|byte| byte ^ key).collect();
                        assert!((shannon_entropy(&transformed) - expected).abs() < 1e-12);
                    }
                }
            }
        }
    }

    #[test]
    fn sprint63_entropy_profile() {
        use std::{hint::black_box, time::Instant};
        let mut state = 0x5eed_u32;
        let random: Vec<_> = (0..256 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        for (name, bytes) in [
            ("padding", vec![0; random.len()]),
            (
                "two-values",
                (0..random.len()).map(|n| (n & 1) as u8).collect(),
            ),
            ("random", random),
        ] {
            let iterations = if cfg!(debug_assertions) { 1 } else { 128 };
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(shannon_entropy(black_box(&bytes)));
            }
            eprintln!(
                "entropy {name}: {:.2} MiB/s",
                iterations as f64 * 0.25 / start.elapsed().as_secs_f64()
            );
        }
    }
}
