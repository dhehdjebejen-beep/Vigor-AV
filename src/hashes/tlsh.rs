//! Streaming TLSH with 128 buckets, a one-byte checksum and a five-byte window.
//! Compatible with the standard `T1` representation. Similarity is evidence for
//! candidate lookup, never identity, authenticity, or a threat verdict.
use super::{
    UPPER_HEX_PAIRS,
    tlsh_tables::{LENGTH_TOP, PEARSON},
};
use std::{fmt, str::FromStr};

// The seven mappings share the newest input byte. Pack their first Pearson
// lookups into one cache-local word instead of loading the permutation seven
// times. The remaining two rounds still use the original 256-byte table.
const SALTED: [u64; 256] = {
    let salts = [1, 49, 12, 178, 166, 84, 230];
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < table.len() {
        let mut lane = 0;
        while lane < salts.len() {
            table[byte] |= (PEARSON[byte ^ salts[lane]] as u64) << (lane * 8);
            lane += 1;
        }
        byte += 1;
    }
    table
};

// Digest feeds are parsed repeatedly during candidate lookup. A fixed table
// classifies both hex cases and rejects every other byte without three range
// branches for each nibble. It contains no decoded indicator data.
const HEX_NIBBLES: [u8; 256] = {
    let mut table = [u8::MAX; 256];
    let mut digit = 0;
    while digit < 16 {
        if digit < 10 {
            table[b'0' as usize + digit] = digit as u8;
        } else {
            table[b'a' as usize + digit - 10] = digit as u8;
            table[b'A' as usize + digit - 10] = digit as u8;
        }
        digit += 1;
    }
    table
};

/// The standard TLSH digest; no original bytes are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct TlshHash {
    checksum: u8,
    length: u8,
    ratios: u8,
    code: [u8; 32],
}

impl TlshHash {
    /// Standard distance (lower is closer). Length may be excluded for searches
    /// across files with appended content. No universal detection cutoff exists.
    pub fn distance(&self, other: &Self, include_length: bool) -> u32 {
        let mut distance = self.header_distance(other, include_length);
        for (left, right) in self.code.chunks_exact(8).zip(other.code.chunks_exact(8)) {
            distance += body_distance(left, right);
        }
        distance
    }

    /// Exact distance when it is at most `limit`, otherwise `None`. Candidate
    /// searches can stop after the header or a body word exceeds their budget.
    /// The limit is inclusive and never supplies a threat score or trust claim.
    pub fn distance_with_limit(
        &self,
        other: &Self,
        include_length: bool,
        limit: u32,
    ) -> Option<u32> {
        let mut distance = self.header_distance(other, include_length);
        if distance > limit {
            return None;
        }
        for (left, right) in self.code.chunks_exact(8).zip(other.code.chunks_exact(8)) {
            distance += body_distance(left, right);
            if distance > limit {
                return None;
            }
        }
        Some(distance)
    }

    fn header_distance(&self, other: &Self, include_length: bool) -> u32 {
        let mut distance = u32::from(self.checksum != other.checksum);
        if include_length {
            let delta = circular_distance(self.length, other.length, 256);
            distance += if delta <= 1 { delta } else { delta * 12 };
        }
        for shift in [0, 4] {
            let delta = circular_distance(
                (self.ratios >> shift) & 15,
                (other.ratios >> shift) & 15,
                16,
            );
            distance += if delta <= 1 { delta } else { (delta - 1) * 12 };
        }
        distance
    }

    /// Uppercase, versioned digest in the interoperable 72-character form.
    pub fn to_hex(self) -> String {
        std::str::from_utf8(&self.encoded())
            .expect("ASCII TLSH digest")
            .to_owned()
    }

    fn encoded(&self) -> [u8; 72] {
        let mut text = [0; 72];
        text[..2].copy_from_slice(b"T1");
        // Header bytes reverse their nibbles; the body reverses byte order.
        // Separate fixed loops avoid dispatching a chained iterator per byte.
        for (pair, value) in
            text[2..8]
                .chunks_exact_mut(2)
                .zip([self.checksum, self.length, self.ratios])
        {
            pair.copy_from_slice(&UPPER_HEX_PAIRS[usize::from(value.rotate_left(4))]);
        }
        for (pair, &value) in text[8..].chunks_exact_mut(2).zip(self.code.iter().rev()) {
            pair.copy_from_slice(&UPPER_HEX_PAIRS[usize::from(value)]);
        }
        text
    }
}

#[inline]
fn body_distance(left: &[u8], right: &[u8]) -> u32 {
    let left = u64::from_le_bytes(left.try_into().unwrap());
    let right = u64::from_le_bytes(right.try_into().unwrap());
    // Compare 32 two-bit quartiles at once. A low-bit difference contributes
    // one, a high-only difference two, and opposite extremes (0/3) six.
    const LOW: u64 = 0x5555_5555_5555_5555;
    let low_diff = (left ^ right) & LOW;
    let high_diff = ((left ^ right) >> 1) & LOW;
    let extremes = low_diff & high_diff & !(left ^ (left >> 1));
    // Two quartiles cost at most twelve, so their sum fits in a nibble.
    // Reduce those nibbles together instead of performing three independent
    // population counts (which require software expansion on baseline x64).
    // Every intermediate lane fits, including the eight-byte total of 192.
    const NIBBLES: u64 = 0x1111_1111_1111_1111;
    const BYTES: u64 = 0x0f0f_0f0f_0f0f_0f0f;
    let pairs = |bits: u64| (bits & NIBBLES) + ((bits >> 2) & NIBBLES);
    let costs = pairs(low_diff) + 2 * pairs(high_diff & !low_diff) + 5 * pairs(extremes);
    let bytes = (costs & BYTES) + ((costs >> 4) & BYTES);
    (bytes.wrapping_mul(0x0101_0101_0101_0101) >> 56) as u32
}

impl fmt::Display for TlshHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Formatting into an existing report/search buffer needs no temporary
        // heap string. The same stack encoder also serves owned serialization.
        formatter.write_str(std::str::from_utf8(&self.encoded()).expect("ASCII TLSH digest"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlshHashError;

impl fmt::Display for TlshHashError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("expected a 128-bucket TLSH digest with one-byte checksum")
    }
}
impl std::error::Error for TlshHashError {}

impl FromStr for TlshHash {
    type Err = TlshHashError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.strip_prefix("T1").unwrap_or(text);
        if text.len() != 70 {
            return Err(TlshHashError);
        }
        let text = text.as_bytes();
        let mut header = [0; 3];
        let mut code = [0; 32];
        let mut invalid = 0u8;
        // Decode into final digest order. The header reverses nibbles and the
        // body reverses bytes; no intermediate 35-byte digest or second body
        // copy is needed for every candidate in a feed.
        for (value, pair) in header.iter_mut().zip(text[..6].chunks_exact(2)) {
            let high = HEX_NIBBLES[usize::from(pair[0])];
            let low = HEX_NIBBLES[usize::from(pair[1])];
            invalid |= high | low;
            *value = (low << 4) | high;
        }
        for (value, pair) in code.iter_mut().rev().zip(text[6..].chunks_exact(2)) {
            let high = HEX_NIBBLES[usize::from(pair[0])];
            let low = HEX_NIBBLES[usize::from(pair[1])];
            invalid |= high | low;
            *value = (high << 4) | low;
        }
        // Aggregate validation avoids a return branch per digest byte while
        // rejecting every invalid byte before any hash can be published.
        if invalid > 15 {
            return Err(TlshHashError);
        }
        Ok(Self {
            checksum: header[0],
            length: header[1],
            ratios: header[2],
            code,
        })
    }
}

/// Fixed working storage (under 3 KiB), independent of chunk size. Lengths beyond
/// the standard's u32 range are rejected rather than wrapping to another hash.
#[derive(Clone, Debug)]
pub struct TlshHasher {
    buckets: [u64; 256],
    window: [u8; 4],
    checksum: u8,
    length: u64,
}

impl Default for TlshHasher {
    fn default() -> Self {
        Self {
            buckets: [0; 256],
            window: [0; 4],
            checksum: 0,
            length: 0,
        }
    }
}

impl TlshHasher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed an arbitrary sequence of borrowed chunks as one byte stream.
    /// Chunk boundaries are intentionally invisible to TLSH; this helper keeps
    /// callers from having to concatenate bounded reader buffers or duplicate
    /// parity logic in each scanner path.
    pub fn update_chunks<I, B>(&mut self, chunks: I)
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        for chunk in chunks {
            self.update(chunk.as_ref());
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        let previous_length = self.length;
        self.length = self.length.saturating_add(bytes.len() as u64);
        if self.length > u64::from(u32::MAX) {
            return;
        }
        // Seed the first window separately. Once four bytes are available,
        // every subsequent byte contributes; the hot loop needs neither an
        // input-position counter nor a per-byte length test.
        let warmup = (4 - previous_length.min(4) as usize).min(bytes.len());
        for &byte in &bytes[..warmup] {
            let [_, third, second, last] = self.window;
            self.window = [third, second, last, byte];
        }
        let mut checksum = self.checksum;
        let mut window = self.window;
        let mut input = &bytes[warmup..];
        // Four explicit windows expose independent bucket work and avoid
        // shifting/storing the rolling window after every individual byte.
        while input.len() >= 4 {
            let [a, b, c, d] = <[u8; 4]>::try_from(&input[..4]).unwrap();
            if a == b && a == c && a == d && window == [a; 4] {
                let count = repeated_prefix(input, a);
                // Even four identical windows share all six bucket updates.
                // Small reader chunks need the same shortcut as whole images;
                // the checksum cycle is bounded by min(count, 256).
                checksum = accumulate_repeated(&mut self.buckets, checksum, a, count);
                input = &input[count..];
                continue;
            }
            let [_, third, second, last] = window;
            checksum = accumulate(&mut self.buckets, checksum, window, a);
            checksum = accumulate(&mut self.buckets, checksum, [third, second, last, a], b);
            checksum = accumulate(&mut self.buckets, checksum, [second, last, a, b], c);
            checksum = accumulate(&mut self.buckets, checksum, [last, a, b, c], d);
            window = [a, b, c, d];
            input = &input[4..];
        }
        for &byte in input {
            checksum = accumulate(&mut self.buckets, checksum, window, byte);
            window = [window[1], window[2], window[3], byte];
        }
        self.checksum = checksum;
        self.window = window;
    }

    /// `None` for inputs under 50 bytes, insufficient bucket diversity, or an
    /// unsupported length. Padding and short strings cannot become matches.
    pub fn finalize(self) -> Option<TlshHash> {
        if self.length < 50 || self.length > u64::from(u32::MAX) {
            return None;
        }
        let mut sorted: [u64; 128] = self.buckets[..128].try_into().unwrap();
        // Only the three quartiles are needed, not a fully sorted histogram.
        // q2 > 0 also proves that more than 64 buckets are nonzero.
        let (lower, q2, upper) = sorted.select_nth_unstable(63);
        let q2 = *q2;
        if q2 == 0 {
            return None;
        }
        let q1 = *lower.select_nth_unstable(31).1;
        let q3 = *upper.select_nth_unstable(31).1;
        let mut code = [0; 32];
        for (value, counts) in code.iter_mut().zip(self.buckets[..128].chunks_exact(4)) {
            for (at, &count) in counts.iter().enumerate() {
                let quartile = u8::from(count > q1) + u8::from(count > q2) + u8::from(count > q3);
                *value |= quartile << (at * 2);
            }
        }
        Some(TlshHash {
            checksum: self.checksum,
            length: LENGTH_TOP.partition_point(|&top| u64::from(top) < self.length) as u8,
            ratios: ((q1 * 100 / q3 % 16) | ((q2 * 100 / q3 % 16) << 4)) as u8,
            code,
        })
    }
}

/// Compare padding a word at a time using safe, unaligned slice copies. The
/// first differing word is checked bytewise, so no non-padding byte is skipped
/// and reader alignment/chunk boundaries cannot change the rolling window.
fn repeated_prefix(bytes: &[u8], byte: u8) -> usize {
    let repeated = u64::from_ne_bytes([byte; 8]);
    let mut at = 0;
    while let Some(word) = bytes.get(at..at + 8) {
        if u64::from_ne_bytes(word.try_into().unwrap()) != repeated {
            break;
        }
        at += 8;
    }
    at + bytes[at..]
        .iter()
        .position(|&value| value != byte)
        .unwrap_or(bytes.len() - at)
}

/// Identical windows contribute the same six bucket updates. The checksum's
/// transition is a permutation of 256 states, so one cycle proves the result
/// for an arbitrarily long padding run without a per-byte hash loop.
fn accumulate_repeated(buckets: &mut [u64; 256], mut checksum: u8, byte: u8, count: usize) -> u8 {
    let salted = SALTED[usize::from(byte)];
    for shift in [8, 16, 24, 32, 40, 48] {
        let bucket = finish_mapping((salted >> shift) as u8, byte, byte);
        buckets[usize::from(bucket)] += count as u64;
    }
    let first = PEARSON[usize::from((salted as u8) ^ byte)];
    let initial = checksum;
    let mut steps = 0;
    loop {
        checksum = PEARSON[usize::from(first ^ checksum)];
        steps += 1;
        if steps == count {
            return checksum;
        }
        if checksum == initial {
            for _ in 0..(count % steps) {
                checksum = PEARSON[usize::from(first ^ checksum)];
            }
            return checksum;
        }
    }
}

#[inline]
fn accumulate(buckets: &mut [u64; 256], checksum: u8, window: [u8; 4], byte: u8) -> u8 {
    let [oldest, third, second, last] = window;
    let salted = SALTED[usize::from(byte)];
    // All 256 buckets avoid unpredictable per-byte filtering;
    // only the first 128 are quantized, as in standard TLSH.
    for (shift, left, right) in [
        (8, last, second),
        (16, last, third),
        (24, second, third),
        (32, second, oldest),
        (40, last, oldest),
        (48, third, oldest),
    ] {
        buckets[usize::from(finish_mapping((salted >> shift) as u8, left, right))] += 1;
    }
    finish_mapping(salted as u8, last, checksum)
}

#[inline]
fn finish_mapping(first: u8, second: u8, third: u8) -> u8 {
    PEARSON[usize::from(PEARSON[usize::from(first ^ second)] ^ third)]
}

#[cfg(test)]
fn mapping(salt: u8, first: u8, second: u8, third: u8) -> u8 {
    PEARSON[usize::from(PEARSON[usize::from(PEARSON[usize::from(salt ^ first)] ^ second)] ^ third)]
}

fn circular_distance(left: u8, right: u8, range: u32) -> u32 {
    let difference = u32::from(left.abs_diff(right));
    difference.min(range - difference)
}

#[cfg(test)]
#[path = "tlsh_tests.rs"]
mod tests;
