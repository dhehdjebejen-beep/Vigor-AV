//! A bounded-memory, context-triggered piecewise fingerprint.
//!
//! This is a similarity aid, not a cryptographic hash or a TLSH implementation.
//! Rolling context creates variable-sized chunks; the fingerprint stores the 64
//! lowest stable chunk digests, which makes it robust to insertions while keeping
//! memory use constant for arbitrarily large streams.

use std::{fmt, str::FromStr};

const MIN_CHUNK: usize = 32;
const MAX_CHUNK: usize = 256;
const BOUNDARY_MASK: u32 = 0x1f;
const BOUNDARY_VALUE: u32 = 0x12;
const WINDOW: usize = 7;
const SAMPLE_LIMIT: usize = 64;
const SERIALIZED_HEADER: usize = 16;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FuzzyHash {
    length: u64,
    chunks: u32,
    sample_count: u8,
    samples: [u32; SAMPLE_LIMIT],
}

impl FuzzyHash {
    pub fn length(&self) -> u64 {
        self.length
    }

    pub fn chunk_count(&self) -> u32 {
        self.chunks
    }

    pub(crate) fn samples(&self) -> &[u32] {
        &self.samples[..usize::from(self.sample_count)]
    }

    /// Similarity in `0..=100`. Repeated chunk digests receive less influence
    /// than diverse shared chunks, reducing matches dominated by common padding.
    /// Short inputs are comparable, but callers should require several chunks
    /// before using a similarity match as threat evidence. Equal fingerprints
    /// still describe similarity, not exact identity or authenticity.
    pub fn similarity(&self, other: &Self) -> u8 {
        if self == other {
            return 100;
        }
        if self.sample_count == 0 || other.sample_count == 0 {
            return 0;
        }

        let mut left = 0usize;
        let mut right = 0usize;
        let mut common = 0usize;
        let mut distinct_common = 0usize;
        let mut previous_common = None;
        while left < usize::from(self.sample_count) && right < usize::from(other.sample_count) {
            match self.samples[left].cmp(&other.samples[right]) {
                std::cmp::Ordering::Less => left += 1,
                std::cmp::Ordering::Greater => right += 1,
                std::cmp::Ordering::Equal => {
                    common += 1;
                    if previous_common != Some(self.samples[left]) {
                        distinct_common += 1;
                        previous_common = Some(self.samples[left]);
                    }
                    left += 1;
                    right += 1;
                }
            }
        }

        let sample_total = usize::from(self.sample_count.max(other.sample_count));
        let chunk_similarity = common.saturating_mul(100) / sample_total;
        let distinct = |samples: &[u32]| {
            usize::from(!samples.is_empty())
                + samples.windows(2).filter(|pair| pair[0] != pair[1]).count()
        };
        let distinct_total = distinct(self.samples()).max(distinct(other.samples()));
        let distinct_similarity = distinct_common * 100 / distinct_total;
        let length_similarity = if self.length.max(other.length) == 0 {
            100
        } else {
            (u128::from(self.length.min(other.length)) * 100
                / u128::from(self.length.max(other.length))) as usize
        };
        ((chunk_similarity * 70 + distinct_similarity * 20 + length_similarity * 10) / 100) as u8
    }

    /// Compact binary representation used by the hash database.
    pub fn to_bytes(self) -> Vec<u8> {
        let count = usize::from(self.sample_count);
        let mut result = Vec::with_capacity(SERIALIZED_HEADER + count * 4);
        result.extend_from_slice(&self.length.to_le_bytes());
        result.extend_from_slice(&self.chunks.to_le_bytes());
        result.push(self.sample_count);
        result.extend_from_slice(&[0; 3]);
        for sample in &self.samples[..count] {
            result.extend_from_slice(&sample.to_le_bytes());
        }
        result
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FuzzyHashError> {
        if bytes.len() < SERIALIZED_HEADER {
            return Err(FuzzyHashError::Malformed);
        }
        let length = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let chunks = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let sample_count = bytes[12];
        let maximum_chunks = length / MIN_CHUNK as u64 + u64::from(length % MIN_CHUNK as u64 != 0);
        if bytes[13..16] != [0; 3]
            || (length == 0) != (chunks == 0)
            || u64::from(chunks) < length.div_ceil(MAX_CHUNK as u64).min(u64::from(u32::MAX))
            || usize::from(sample_count) > SAMPLE_LIMIT
            || usize::from(sample_count)
                != usize::try_from(chunks)
                    .unwrap_or(usize::MAX)
                    .min(SAMPLE_LIMIT)
            || u64::from(chunks) > maximum_chunks
            || bytes.len() != SERIALIZED_HEADER + usize::from(sample_count) * 4
        {
            return Err(FuzzyHashError::Malformed);
        }
        let mut samples = [0u32; SAMPLE_LIMIT];
        let mut previous = None;
        for (index, sample) in samples[..usize::from(sample_count)].iter_mut().enumerate() {
            let start = SERIALIZED_HEADER + index * 4;
            *sample = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
            if previous.is_some_and(|value| value > *sample) {
                return Err(FuzzyHashError::Malformed);
            }
            previous = Some(*sample);
        }
        Ok(Self {
            length,
            chunks,
            sample_count,
            samples,
        })
    }

    pub fn to_hex(self) -> String {
        let count = usize::from(self.sample_count);
        let mut result = String::with_capacity(3 + (SERIALIZED_HEADER + count * 4) * 2);
        result.push_str("v1:");
        let header = self
            .length
            .to_le_bytes()
            .into_iter()
            .chain(self.chunks.to_le_bytes())
            .chain([self.sample_count, 0, 0, 0]);
        let samples = self.samples[..count]
            .iter()
            .flat_map(|sample| sample.to_le_bytes());
        for byte in header.chain(samples) {
            result.push(hex_digit(byte >> 4));
            result.push(hex_digit(byte & 0x0f));
        }
        result
    }
}

impl fmt::Display for FuzzyHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl FromStr for FuzzyHash {
    type Err = FuzzyHashError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let encoded = value.strip_prefix("v1:").ok_or(FuzzyHashError::Version)?;
        if encoded.len() % 2 != 0
            || !(SERIALIZED_HEADER * 2..=(SERIALIZED_HEADER + SAMPLE_LIMIT * 4) * 2)
                .contains(&encoded.len())
        {
            return Err(FuzzyHashError::Malformed);
        }
        let mut bytes = [0; SERIALIZED_HEADER + SAMPLE_LIMIT * 4];
        let decoded = &mut bytes[..encoded.len() / 2];
        for (byte, pair) in decoded.iter_mut().zip(encoded.as_bytes().chunks_exact(2)) {
            *byte = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
        }
        Self::from_bytes(decoded)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzyHashError {
    Version,
    Malformed,
}

impl fmt::Display for FuzzyHashError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version => formatter.write_str("unsupported fuzzy-hash version"),
            Self::Malformed => formatter.write_str("malformed fuzzy hash"),
        }
    }
}

impl std::error::Error for FuzzyHashError {}

#[derive(Clone, Debug)]
pub struct FuzzyHasher {
    length: u64,
    chunks: u32,
    samples: [u32; SAMPLE_LIMIT],
    sample_count: usize,
    rolling: u32,
    window: [u8; WINDOW],
    window_len: usize,
    window_cursor: usize,
    chunk_hash: u32,
    chunk_len: usize,
}

impl Default for FuzzyHasher {
    fn default() -> Self {
        Self {
            length: 0,
            chunks: 0,
            samples: [0; SAMPLE_LIMIT],
            sample_count: 0,
            rolling: 0,
            window: [0; WINDOW],
            window_len: 0,
            window_cursor: 0,
            chunk_hash: 0x811c_9dc5,
            chunk_len: 0,
        }
    }
}

impl FuzzyHasher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.length = self.length.saturating_add(bytes.len() as u64);
        for &byte in bytes {
            self.update_context(byte);
            self.chunk_hash ^= u32::from(byte);
            self.chunk_hash = self.chunk_hash.wrapping_mul(0x0100_0193);
            self.chunk_len += 1;
            if self.chunk_len >= MIN_CHUNK
                && (self.rolling & BOUNDARY_MASK == BOUNDARY_VALUE || self.chunk_len >= MAX_CHUNK)
            {
                self.finish_chunk();
            }
        }
    }

    pub fn finalize(mut self) -> FuzzyHash {
        if self.chunk_len > 0 {
            self.finish_chunk();
        }
        FuzzyHash {
            length: self.length,
            chunks: self.chunks,
            sample_count: self.sample_count as u8,
            samples: self.samples,
        }
    }

    fn update_context(&mut self, byte: u8) {
        self.rolling = self.rolling.rotate_left(1) ^ byte_hash(byte);
        if self.window_len < WINDOW {
            self.window[self.window_len] = byte;
            self.window_len += 1;
        } else {
            let oldest = self.window[self.window_cursor];
            self.window[self.window_cursor] = byte;
            self.window_cursor += 1;
            if self.window_cursor == WINDOW {
                self.window_cursor = 0;
            }
            self.rolling ^= byte_hash(oldest).rotate_left(WINDOW as u32);
        }
    }

    fn finish_chunk(&mut self) {
        let mixed = avalanche(self.chunk_hash ^ (self.chunk_len as u32).wrapping_mul(0x9e37_79b9));
        self.insert_sample(mixed);
        self.chunks = self.chunks.saturating_add(1);
        self.chunk_hash = 0x811c_9dc5;
        self.chunk_len = 0;
    }

    fn insert_sample(&mut self, value: u32) {
        if self.sample_count == SAMPLE_LIMIT && value >= self.samples[SAMPLE_LIMIT - 1] {
            return;
        }
        let position =
            self.samples[..self.sample_count].partition_point(|candidate| *candidate <= value);
        if self.sample_count < SAMPLE_LIMIT {
            self.samples
                .copy_within(position..self.sample_count, position + 1);
            self.samples[position] = value;
            self.sample_count += 1;
        } else {
            self.samples
                .copy_within(position..SAMPLE_LIMIT - 1, position + 1);
            self.samples[position] = value;
        }
    }
}

// The rolling window mixes two bytes per input byte. Precompute the 256
// possible values so the primary read does not repeat four multiplications
// and their avalanche shifts for every byte of every scanned file.
const BYTE_HASHES: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < table.len() {
        table[byte] = avalanche((byte as u32).wrapping_add(0x6d2b_79f5));
        byte += 1;
    }
    table
};

fn byte_hash(byte: u8) -> u32 {
    BYTE_HASHES[usize::from(byte)]
}

const fn avalanche(mut value: u32) -> u32 {
    value ^= value >> 16;
    value = value.wrapping_mul(0x7feb_352d);
    value ^= value >> 15;
    value = value.wrapping_mul(0x846c_a68b);
    value ^ (value >> 16)
}

fn hex_digit(value: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(value)])
}

fn hex_value(value: u8) -> Result<u8, FuzzyHashError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(FuzzyHashError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_fingerprints_remain_compatible_with_existing_feed_records() {
        // SHA-256s of serialized fingerprints produced by the previous release,
        // independently pinned before replacing the byte mixer with a table.
        for (length, expected) in [
            (
                31,
                "e88ed1e381e9a2500ea44d4c665ae098a35c061ae81ee1772e6f4c64071b13bd",
            ),
            (
                32,
                "eef2ddf330299de8161f7f19ada3c249a5b2f5e0bc37483d4f5f173472d1814b",
            ),
            (
                255,
                "51afa0baee3ce3c431528ccdd32a30c959f50e9bd13cbc552998f18e61195f19",
            ),
            (
                256,
                "249e5c0dfe9d22382cf5cdc3fc53dcee8213e011bf7d99012a2259325370f257",
            ),
            (
                4097,
                "2ff0ad2ae665f6a55cc4eb1f07f1bec106b14e93c317b3cb4b31c9016a236622",
            ),
            (
                8193,
                "78ef7bdadfb32b8b003866917983ed65d410c6ea8e7465fe0f6f770d9b1c9197",
            ),
        ] {
            let bytes: Vec<_> = (0..length)
                .map(|i| ((i * 37 + i / 256) % 256) as u8)
                .collect();
            for chunk_size in [1, 7, 64, 1024] {
                let mut hash = FuzzyHasher::new();
                for chunk in bytes.chunks(chunk_size) {
                    hash.update(chunk);
                }
                let mut digest = crate::hashes::Sha256::new();
                digest.update(&hash.finalize().to_bytes());
                assert_eq!(
                    crate::hashes::hex(&digest.finalize()),
                    expected,
                    "length {length}, chunk {chunk_size}"
                );
            }
        }
    }

    #[test]
    fn malformed_lengths_and_excessive_text_encodings_are_rejected() {
        let empty = FuzzyHasher::new().finalize();
        let mut bytes = empty.to_bytes();
        bytes[..8].copy_from_slice(&100u64.to_le_bytes());
        assert!(FuzzyHash::from_bytes(&bytes).is_err());
        let mut hasher = FuzzyHasher::new();
        hasher.update(b"some synthetic text");
        let mut bytes = hasher.finalize().to_bytes();
        bytes[..8].copy_from_slice(&100_000u64.to_le_bytes());
        assert!(FuzzyHash::from_bytes(&bytes).is_err());
        assert!(
            format!("v1:{}", "00".repeat(100_000))
                .parse::<FuzzyHash>()
                .is_err()
        );
    }

    #[test]
    fn huge_serialized_lengths_do_not_distort_similarity_through_overflow() {
        let a = FuzzyHash {
            length: u64::MAX,
            chunks: u32::MAX,
            sample_count: SAMPLE_LIMIT as u8,
            samples: std::array::from_fn(|i| i as u32),
        };
        let mut b = a;
        b.samples[SAMPLE_LIMIT - 1] += 1;
        assert_eq!(FuzzyHash::from_bytes(&a.to_bytes()).unwrap(), a);
        assert_eq!(a.similarity(&b), 98);
    }

    fn hash(data: &[u8]) -> FuzzyHash {
        let mut hasher = FuzzyHasher::new();
        hasher.update(data);
        hasher.finalize()
    }

    #[test]
    fn chunked_updates_and_serialization_are_stable() {
        let bytes: Vec<u8> = (0..=255).cycle().take(32_000).collect();
        let expected = hash(&bytes);
        let mut streamed = FuzzyHasher::new();
        for chunk in bytes.chunks(113) {
            streamed.update(chunk);
        }
        assert_eq!(streamed.finalize(), expected);
        assert_eq!(expected.to_hex().parse::<FuzzyHash>().unwrap(), expected);
        assert_eq!(
            FuzzyHash::from_bytes(&expected.to_bytes()).unwrap(),
            expected
        );
    }

    #[test]
    fn insertions_preserve_piecewise_similarity_and_unrelated_inputs_do_not() {
        let mut state = 0x5eed_u32;
        let source: Vec<u8> = (0..24_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let mut inserted = source.clone();
        inserted.splice(8_000..8_000, (0..96).map(|value| value as u8));
        let unrelated: Vec<u8> = (0..24_000).map(|value| (value * 37 + 11) as u8).collect();
        let original = hash(&source);
        let changed = hash(&inserted);
        let other = hash(&unrelated);
        assert!(original.similarity(&changed) >= 85);
        assert!(original.similarity(&other) < 50);
        assert_eq!(original.similarity(&original), 100);
    }

    #[test]
    fn periodic_insertions_remain_similar_with_a_penalty_for_low_diversity() {
        let source: Vec<u8> = (0..=255).cycle().take(24_000).collect();
        let mut changed = source.clone();
        changed.splice(8_000..8_000, (0..96).map(|value| value as u8));
        let similarity = hash(&source).similarity(&hash(&changed));
        assert!((80..90).contains(&similarity));
    }

    #[test]
    fn empty_and_malformed_hashes_have_defined_results() {
        let empty = hash(b"");
        assert_eq!(empty.chunk_count(), 0);
        assert_eq!(empty.similarity(&empty), 100);
        assert!(FuzzyHash::from_bytes(&[0; 16]).is_ok());
        assert_eq!("v2:00".parse::<FuzzyHash>(), Err(FuzzyHashError::Version));
        assert_eq!("v1:0".parse::<FuzzyHash>(), Err(FuzzyHashError::Malformed));
        assert!(FuzzyHash::from_bytes(&[0; 15]).is_err());
    }

    #[test]
    fn v1_fingerprints_preserve_the_published_rolling_context_and_chunk_digests() {
        let fixture: Vec<_> = b"inert fingerprint fixture"
            .iter()
            .copied()
            .chain(0..=255)
            .cycle()
            .take(600)
            .collect();
        let expected = "v1:58020000000000000700000007000000fad8ca23e5fc50461cb61994838d20b0838d20b0db3f15e7db3f15e7";
        assert_eq!(hash(&fixture).to_hex(), expected);
        for width in [1, 7, 31, 32, 255, 256, 599] {
            let mut hasher = FuzzyHasher::new();
            for chunk in fixture.chunks(width) {
                hasher.update(chunk);
            }
            assert_eq!(hasher.finalize().to_hex(), expected);
        }
    }

    #[test]
    fn shared_padding_cannot_dominate_distinct_payloads() {
        let original = vec![0; 24_000];
        let mut changed = original.clone();
        let mut state = 0x5eed_u32;
        for byte in &mut changed[20_000..20_500] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        let a = hash(&original);
        let b = hash(&changed);
        // Old multiset scoring gave 93 solely from repeated padding chunks.
        assert!(a.similarity(&b) < 80);
        assert_eq!(a.similarity(&b), b.similarity(&a));
        assert_eq!(a.to_hex().parse::<FuzzyHash>().unwrap(), a);
    }
}
