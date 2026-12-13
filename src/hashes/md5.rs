//! MD5 for the interoperable PE import fingerprint only; never for file integrity.

/// Hash an import-name sequence with the legacy MD5 algorithm used by imphash.
pub(crate) fn md5(input: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(input);
    super::hex(&hasher.finalize())
}

/// Fixed-storage streaming MD5 lets import names be hashed without joining them.
pub(super) struct Md5 {
    state: [u32; 4],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
}

impl Md5 {
    pub(super) fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buffer: [0; 64],
            buffered: 0,
            length: 0,
        }
    }

    pub(super) fn update(&mut self, mut bytes: &[u8]) {
        self.length = self.length.wrapping_add(bytes.len() as u64);
        if self.buffered != 0 {
            let count = (64 - self.buffered).min(bytes.len());
            self.buffer[self.buffered..self.buffered + count].copy_from_slice(&bytes[..count]);
            self.buffered += count;
            bytes = &bytes[count..];
            if self.buffered < 64 {
                return;
            }
            compress(&mut self.state, &self.buffer);
            self.buffered = 0;
        }
        let mut blocks = bytes.chunks_exact(64);
        for block in &mut blocks {
            compress(&mut self.state, block);
        }
        let tail = blocks.remainder();
        self.buffer[..tail.len()].copy_from_slice(tail);
        self.buffered = tail.len();
    }

    pub(super) fn finalize(mut self) -> [u8; 16] {
        self.buffer[self.buffered] = 0x80;
        self.buffer[self.buffered + 1..].fill(0);
        if self.buffered >= 56 {
            compress(&mut self.state, &self.buffer);
            self.buffer.fill(0);
        }
        self.buffer[56..].copy_from_slice(&self.length.wrapping_mul(8).to_le_bytes());
        compress(&mut self.state, &self.buffer);
        let mut digest = [0; 16];
        for (chunk, word) in digest.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        digest
    }

    pub(super) fn update_ascii_lowercase(&mut self, mut bytes: &[u8]) {
        self.length = self.length.wrapping_add(bytes.len() as u64);
        while !bytes.is_empty() {
            let count = (64 - self.buffered).min(bytes.len());
            let target = &mut self.buffer[self.buffered..self.buffered + count];
            target.copy_from_slice(&bytes[..count]);
            target.make_ascii_lowercase();
            self.buffered += count;
            bytes = &bytes[count..];
            if self.buffered == 64 {
                compress(&mut self.state, &self.buffer);
                self.buffered = 0;
            }
        }
    }
}

fn compress(state: &mut [u32; 4], block: &[u8]) {
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut words = [0u32; 16];
    for (word, bytes) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    let [mut a, mut b, mut c, mut d] = *state;
    // RFC 1321's four rounds have fixed word positions and rotations. Spell
    // those constants out so every block avoids round dispatch, schedule
    // arithmetic and variable rotations. Rotating the argument names also
    // avoids moving all four working words after each step.
    macro_rules! step {
        ($a:ident, $b:ident, $f:expr, $word:literal, $round:literal, $shift:literal) => {
            $a = $b.wrapping_add(
                $a.wrapping_add($f)
                    .wrapping_add(K[$round])
                    .wrapping_add(words[$word])
                    .rotate_left($shift),
            );
        };
    }
    step!(a, b, (b & c) | (!b & d), 0, 0, 7);
    step!(d, a, (a & b) | (!a & c), 1, 1, 12);
    step!(c, d, (d & a) | (!d & b), 2, 2, 17);
    step!(b, c, (c & d) | (!c & a), 3, 3, 22);
    step!(a, b, (b & c) | (!b & d), 4, 4, 7);
    step!(d, a, (a & b) | (!a & c), 5, 5, 12);
    step!(c, d, (d & a) | (!d & b), 6, 6, 17);
    step!(b, c, (c & d) | (!c & a), 7, 7, 22);
    step!(a, b, (b & c) | (!b & d), 8, 8, 7);
    step!(d, a, (a & b) | (!a & c), 9, 9, 12);
    step!(c, d, (d & a) | (!d & b), 10, 10, 17);
    step!(b, c, (c & d) | (!c & a), 11, 11, 22);
    step!(a, b, (b & c) | (!b & d), 12, 12, 7);
    step!(d, a, (a & b) | (!a & c), 13, 13, 12);
    step!(c, d, (d & a) | (!d & b), 14, 14, 17);
    step!(b, c, (c & d) | (!c & a), 15, 15, 22);

    step!(a, b, (d & b) | (!d & c), 1, 16, 5);
    step!(d, a, (c & a) | (!c & b), 6, 17, 9);
    step!(c, d, (b & d) | (!b & a), 11, 18, 14);
    step!(b, c, (a & c) | (!a & d), 0, 19, 20);
    step!(a, b, (d & b) | (!d & c), 5, 20, 5);
    step!(d, a, (c & a) | (!c & b), 10, 21, 9);
    step!(c, d, (b & d) | (!b & a), 15, 22, 14);
    step!(b, c, (a & c) | (!a & d), 4, 23, 20);
    step!(a, b, (d & b) | (!d & c), 9, 24, 5);
    step!(d, a, (c & a) | (!c & b), 14, 25, 9);
    step!(c, d, (b & d) | (!b & a), 3, 26, 14);
    step!(b, c, (a & c) | (!a & d), 8, 27, 20);
    step!(a, b, (d & b) | (!d & c), 13, 28, 5);
    step!(d, a, (c & a) | (!c & b), 2, 29, 9);
    step!(c, d, (b & d) | (!b & a), 7, 30, 14);
    step!(b, c, (a & c) | (!a & d), 12, 31, 20);

    step!(a, b, b ^ c ^ d, 5, 32, 4);
    step!(d, a, a ^ b ^ c, 8, 33, 11);
    step!(c, d, d ^ a ^ b, 11, 34, 16);
    step!(b, c, c ^ d ^ a, 14, 35, 23);
    step!(a, b, b ^ c ^ d, 1, 36, 4);
    step!(d, a, a ^ b ^ c, 4, 37, 11);
    step!(c, d, d ^ a ^ b, 7, 38, 16);
    step!(b, c, c ^ d ^ a, 10, 39, 23);
    step!(a, b, b ^ c ^ d, 13, 40, 4);
    step!(d, a, a ^ b ^ c, 0, 41, 11);
    step!(c, d, d ^ a ^ b, 3, 42, 16);
    step!(b, c, c ^ d ^ a, 6, 43, 23);
    step!(a, b, b ^ c ^ d, 9, 44, 4);
    step!(d, a, a ^ b ^ c, 12, 45, 11);
    step!(c, d, d ^ a ^ b, 15, 46, 16);
    step!(b, c, c ^ d ^ a, 2, 47, 23);

    step!(a, b, c ^ (b | !d), 0, 48, 6);
    step!(d, a, b ^ (a | !c), 7, 49, 10);
    step!(c, d, a ^ (d | !b), 14, 50, 15);
    step!(b, c, d ^ (c | !a), 5, 51, 21);
    step!(a, b, c ^ (b | !d), 12, 52, 6);
    step!(d, a, b ^ (a | !c), 3, 53, 10);
    step!(c, d, a ^ (d | !b), 10, 54, 15);
    step!(b, c, d ^ (c | !a), 1, 55, 21);
    step!(a, b, c ^ (b | !d), 8, 56, 6);
    step!(d, a, b ^ (a | !c), 15, 57, 10);
    step!(c, d, a ^ (d | !b), 6, 58, 15);
    step!(b, c, d ^ (c | !a), 13, 59, 21);
    step!(a, b, c ^ (b | !d), 4, 60, 6);
    step!(d, a, b ^ (a | !c), 11, 61, 10);
    step!(c, d, a ^ (d | !b), 2, 62, 15);
    step!(b, c, d ^ (c | !a), 9, 63, 21);
    for (word, value) in state.iter_mut().zip([a, b, c, d]) {
        *word = word.wrapping_add(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_binary_vectors_cover_padding_streaming_and_ascii_normalization() {
        // Generated independently with System.Security.Cryptography.MD5.
        for (length, expected, lowercase) in [
            (
                55,
                "9d9203edd104cf90b28d736a4bb7847a",
                "b56f5d4a72c449a95e1cba23a3647928",
            ),
            (
                56,
                "7efc0fed93fc958639b3380a0aa70d3a",
                "79487309a78d59c4fd27fdd9820d477e",
            ),
            (
                63,
                "50b7639f0dea50baf1de11bdfd7ac508",
                "c7715010242c46e9c3b57531f2d9823b",
            ),
            (
                64,
                "446b391126ca6576b9f4d3454b994b51",
                "55a992f6bd3cb090a3aed45135a75035",
            ),
            (
                65,
                "6ffe0e4b021557ed56e41b0baab9ddae",
                "020ed6c30f1db304ef17f81fc07cb8f7",
            ),
            (
                127,
                "8c1e7fdce3f09e4c65e00c142ff87ed7",
                "0c79d23050b9c7dd495a13f76f9d46df",
            ),
            (
                128,
                "c365ba99e4678b010ccf1950ef9c2cf5",
                "279b9485e3037f6596e43d64d4c4db44",
            ),
            (
                129,
                "59448e677ee97b94cc4585693595485f",
                "9e57cdd95156bbf041a7363572777581",
            ),
            (
                256,
                "7e165f2b81dbc9d059399a18d7bd1ec2",
                "0aff6222aa573eba546664f28b2d1617",
            ),
            (
                4097,
                "083ce569bf4169f40b4dcfc53f83454b",
                "cfb8c3643b23101fac0f2c2866afb0ba",
            ),
            (
                65537,
                "3df61ab48032a3f999c675d430ff4235",
                "5782d459306bd01312fe34fc706dce1e",
            ),
        ] {
            let input: Vec<_> = (0..length)
                .map(|i| ((i * 37 + i / 17) % 256) as u8)
                .collect();
            assert_eq!(md5(&input), expected, "length {length}");
            for width in [1, 7, 55, 56, 63, 64, 65, 127, 1024] {
                let mut raw = Md5::new();
                let mut lower = Md5::new();
                for chunk in input.chunks(width) {
                    raw.update(chunk);
                    raw.update(&[]);
                    lower.update_ascii_lowercase(chunk);
                    lower.update_ascii_lowercase(&[]);
                }
                assert_eq!(
                    crate::hashes::hex(&raw.finalize()),
                    expected,
                    "{length}/{width}"
                );
                assert_eq!(
                    crate::hashes::hex(&lower.finalize()),
                    lowercase,
                    "{length}/{width}"
                );
            }
        }
    }

    #[test]
    fn rfc_1321_vectors() {
        for (input, expected) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(md5(input.as_bytes()), expected);
        }
    }
}
