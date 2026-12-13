//! RFC 1951 raw DEFLATE decoder with a caller-supplied hard output limit.
//! No speculative overreads, unbounded tables, or allocation from stream lengths.
use super::{AnalysisError, AnalysisErrorKind};

#[cfg(test)]
mod tests;

struct Bits<'a> {
    bytes: &'a [u8],
    bit: usize,
}
impl Bits<'_> {
    /// Read at most three checked bytes for the decoder's <=16-bit fields.
    /// Peeking never consumes input, including at a short final Huffman code.
    fn peek(&self, n: usize) -> Option<u32> {
        debug_assert!(n <= 16);
        if n > self.bytes.len().saturating_mul(8).saturating_sub(self.bit) {
            return None;
        }
        if n == 0 {
            return Some(0);
        }
        let mut value = 0;
        for (index, &byte) in self.bytes[self.bit / 8..(self.bit + n).div_ceil(8)]
            .iter()
            .enumerate()
        {
            value |= u32::from(byte) << (index * 8);
        }
        Some((value >> (self.bit % 8)) & ((1 << n) - 1))
    }
    fn take(&mut self, n: usize) -> Result<u32, AnalysisError> {
        let v = self
            .peek(n)
            .ok_or_else(|| bad("truncated DEFLATE stream"))?;
        self.bit += n;
        Ok(v)
    }
    fn align(&mut self) {
        self.bit = self.bit.div_ceil(8) * 8;
    }
}

struct Huffman {
    counts: [usize; 16],
    symbols: Vec<usize>,
    /// Nine-bit prefixes cover common codes in 1 KiB, independent of input.
    /// Low four bits hold code length; zero is an unfilled (long/invalid) code.
    prefixes: [u16; 512],
}
impl Huffman {
    fn new(lengths: &[u8], allow_empty: bool) -> Result<Self, AnalysisError> {
        let mut counts = [0usize; 16];
        for &len in lengths {
            if len > 15 {
                return Err(bad("invalid Huffman code length"));
            }
            counts[usize::from(len)] += 1;
        }
        let symbols_count = lengths.len() - counts[0];
        if symbols_count == 0 && !allow_empty {
            return Err(bad("empty Huffman tree"));
        }
        let mut left = 1i32;
        for &count in &counts[1..] {
            left = (left << 1) - count as i32;
            if left < 0 {
                return Err(bad("oversubscribed Huffman tree"));
            }
        }
        if left != 0 && symbols_count != 0 && !(symbols_count == 1 && counts[1] == 1) {
            return Err(bad("incomplete Huffman tree"));
        }
        let mut symbols = Vec::with_capacity(symbols_count);
        for len in 1..=15 {
            for (symbol, &n) in lengths.iter().enumerate() {
                if usize::from(n) == len {
                    symbols.push(symbol);
                }
            }
        }
        let mut prefixes = [0; 512];
        let (mut first, mut index) = (0usize, 0usize);
        for (len, &count) in counts.iter().enumerate().take(10).skip(1) {
            for rank in 0..count {
                let reversed = ((first + rank) as u16).reverse_bits() >> (16 - len);
                let entry = ((symbols[index + rank] as u16) << 4) | len as u16;
                for slot in (usize::from(reversed)..512).step_by(1 << len) {
                    prefixes[slot] = entry;
                }
            }
            index += count;
            first = (first + count) << 1;
        }
        Ok(Self {
            counts,
            symbols,
            prefixes,
        })
    }
    fn decode(&self, bits: &mut Bits<'_>) -> Result<usize, AnalysisError> {
        if let Some(prefix) = bits.peek(9) {
            let entry = self.prefixes[prefix as usize];
            let length = usize::from(entry & 15);
            if length != 0 {
                bits.bit += length;
                return Ok(usize::from(entry >> 4));
            }
        }
        // Long codes and short tails retain the checked canonical decoder.
        let (mut code, mut first, mut index) = (0, 0, 0);
        for len in 1..=15 {
            code |= bits.take(1)? as usize;
            let count = self.counts[len];
            if code >= first && code - first < count {
                return Ok(self.symbols[index + code - first]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(bad("invalid Huffman symbol"))
    }
}

fn fixed_trees() -> &'static (Huffman, Huffman) {
    static FIXED: std::sync::OnceLock<(Huffman, Huffman)> = std::sync::OnceLock::new();
    FIXED.get_or_init(|| {
        let mut lengths = [8; 288];
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        (
            Huffman::new(&lengths, false).expect("valid fixed literal tree"),
            Huffman::new(&[5; 32], false).expect("valid fixed distance tree"),
        )
    })
}

fn bad(message: &str) -> AnalysisError {
    AnalysisError::malformed(0, message)
}
fn check(cancelled: &dyn Fn() -> bool) -> Result<(), AnalysisError> {
    if cancelled() {
        Err(AnalysisError::new(
            0,
            AnalysisErrorKind::Cancelled,
            "DEFLATE cancelled",
        ))
    } else {
        Ok(())
    }
}

fn dynamic(bits: &mut Bits<'_>) -> Result<(Huffman, Huffman), AnalysisError> {
    let nl = bits.take(5)? as usize + 257;
    let nd = bits.take(5)? as usize + 1;
    let nc = bits.take(4)? as usize + 4;
    if nl > 286 {
        return Err(bad("reserved DEFLATE literal count"));
    }
    let order = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut code_lengths = [0; 19];
    for &index in &order[..nc] {
        code_lengths[index] = bits.take(3)? as u8;
    }
    let tree = Huffman::new(&code_lengths, false)?;
    // Code-length alphabets must form a complete tree (RFC 1951).
    if tree.symbols.len() == 1 {
        return Err(bad("incomplete code-length alphabet"));
    }
    let mut lengths = Vec::with_capacity(nl + nd);
    while lengths.len() < nl + nd {
        let symbol = tree.decode(bits)?;
        let (value, count) = match symbol {
            0..=15 => (symbol as u8, 1),
            16 => (
                *lengths
                    .last()
                    .ok_or_else(|| bad("repeat has no preceding length"))?,
                bits.take(2)? as usize + 3,
            ),
            17 => (0, bits.take(3)? as usize + 3),
            18 => (0, bits.take(7)? as usize + 11),
            _ => return Err(bad("invalid code-length symbol")),
        };
        if count > nl + nd - lengths.len() {
            return Err(bad("code-length repeat overflow"));
        }
        lengths.resize(lengths.len() + count, value);
    }
    if lengths[256] == 0 {
        return Err(bad("missing end-of-block symbol"));
    }
    Ok((
        Huffman::new(&lengths[..nl], false)?,
        Huffman::new(&lengths[nl..], true)?,
    ))
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [usize; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [usize; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

pub(super) fn inflate(
    input: &[u8],
    expected: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, AnalysisError> {
    let (out, consumed) = inflate_prefix(input, expected, cancelled)?;
    if consumed != input.len() {
        return Err(bad("trailing bytes after DEFLATE stream"));
    }
    if out.len() != expected {
        return Err(bad("DEFLATE size differs from ZIP directory"));
    }
    Ok(out)
}

/// Decode one stream, enforcing an output ceiling before every append. Return
/// bytes consumed so a container can validate its own trailer/member boundary.
pub(super) fn inflate_prefix(
    input: &[u8],
    expected: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Vec<u8>, usize), AnalysisError> {
    let mut bits = Bits {
        bytes: input,
        bit: 0,
    };
    let mut out = Vec::with_capacity(expected.min(64 * 1024));
    let mut blocks = 0;
    loop {
        check(cancelled)?;
        blocks += 1;
        if blocks > 4096 {
            return Err(AnalysisError::limit(0, "DEFLATE block-count limit"));
        }
        let last = bits.take(1)? != 0;
        let kind = bits.take(2)?;
        if kind == 0 {
            bits.align();
            let n = bits.take(16)? as usize;
            if n ^ bits.take(16)? as usize != 0xffff {
                return Err(bad("invalid stored-block length complement"));
            }
            if n > expected.saturating_sub(out.len()) {
                return Err(AnalysisError::limit(
                    0,
                    "DEFLATE exceeds declared output size",
                ));
            }
            let start = bits.bit / 8;
            let stored = input
                .get(start..start + n)
                .ok_or_else(|| bad("truncated DEFLATE stored block"))?;
            for chunk in stored.chunks(4096) {
                check(cancelled)?;
                out.extend_from_slice(chunk);
            }
            bits.bit += n * 8;
        } else if kind <= 2 {
            let dynamic_trees;
            let (literal, distance) = if kind == 1 {
                let fixed = fixed_trees();
                (&fixed.0, &fixed.1)
            } else {
                dynamic_trees = dynamic(&mut bits)?;
                (&dynamic_trees.0, &dynamic_trees.1)
            };
            let mut operations = 0;
            loop {
                if operations % 1024 == 0 {
                    check(cancelled)?;
                }
                operations += 1;
                let symbol = literal.decode(&mut bits)?;
                match symbol {
                    0..=255 => {
                        if out.len() == expected {
                            return Err(AnalysisError::limit(
                                0,
                                "DEFLATE exceeds declared output size",
                            ));
                        }
                        out.push(symbol as u8);
                    }
                    256 => break,
                    257..=285 => {
                        let index = symbol - 257;
                        let length = LENGTH_BASE[index] + bits.take(LENGTH_EXTRA[index])? as usize;
                        let d = distance.decode(&mut bits)?;
                        if d >= 30 {
                            return Err(bad("reserved DEFLATE distance"));
                        }
                        let back = DISTANCE_BASE[d] + bits.take(DISTANCE_EXTRA[d])? as usize;
                        if back > out.len() {
                            return Err(bad("DEFLATE distance precedes output"));
                        }
                        if length > expected.saturating_sub(out.len()) {
                            return Err(AnalysisError::limit(
                                0,
                                "DEFLATE exceeds declared output size",
                            ));
                        }
                        // Copy the available history, then double the copied
                        // run for overlapping matches (including distance one).
                        let mut remaining = length;
                        let start = out.len() - back;
                        while remaining != 0 {
                            let count = remaining.min(out.len() - start);
                            out.extend_from_within(start..start + count);
                            remaining -= count;
                        }
                    }
                    _ => return Err(bad("reserved DEFLATE literal")),
                }
            }
        } else {
            return Err(bad("reserved DEFLATE block type"));
        }
        if last {
            break;
        }
    }
    check(cancelled)?;
    Ok((out, bits.bit.div_ceil(8)))
}

pub(super) fn crc32(bytes: &[u8]) -> u32 {
    !crc_update(!0, bytes)
}

/// Archive verification polls between bounded chunks, including borrowed data.
pub(super) fn crc32_with(bytes: &[u8], cancelled: &dyn Fn() -> bool) -> Result<u32, AnalysisError> {
    let mut crc = !0;
    check(cancelled)?;
    for chunk in bytes.chunks(16 * 1024) {
        crc = crc_update(crc, chunk);
        check(cancelled)?;
    }
    Ok(!crc)
}

fn crc_update(mut crc: u32, bytes: &[u8]) -> u32 {
    // Slicing-by-eight uses a constant 8 KiB table and independent lookups.
    // Explicit little-endian loads work on unaligned slices and all hosts.
    const TABLE: [[u32; 256]; 8] = {
        let mut t = [[0; 256]; 8];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut j = 0;
            while j < 8 {
                c = (c >> 1) ^ (0xedb8_8320u32 & (0u32.wrapping_sub(c & 1)));
                j += 1;
            }
            t[0][i] = c;
            i += 1;
        }
        let mut slice = 1;
        while slice < 8 {
            i = 0;
            while i < 256 {
                let c = t[slice - 1][i];
                t[slice][i] = (c >> 8) ^ t[0][(c & 255) as usize];
                i += 1;
            }
            slice += 1;
        }
        t
    };
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let low = crc ^ u32::from_le_bytes(chunk[..4].try_into().expect("four-byte CRC word"));
        crc = TABLE[7][(low & 255) as usize]
            ^ TABLE[6][((low >> 8) & 255) as usize]
            ^ TABLE[5][((low >> 16) & 255) as usize]
            ^ TABLE[4][(low >> 24) as usize]
            ^ TABLE[3][usize::from(chunk[4])]
            ^ TABLE[2][usize::from(chunk[5])]
            ^ TABLE[1][usize::from(chunk[6])]
            ^ TABLE[0][usize::from(chunk[7])];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ TABLE[0][((crc ^ u32::from(b)) & 255) as usize];
    }
    crc
}
