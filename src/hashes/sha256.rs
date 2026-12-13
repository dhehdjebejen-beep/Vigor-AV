/// An incremental SHA-256 implementation using only safe Rust.
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    length_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buffer: [0; 64],
            buffered: 0,
            length_bytes: 0,
        }
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, mut bytes: &[u8]) {
        self.length_bytes = self.length_bytes.wrapping_add(bytes.len() as u64);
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

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_length = self.length_bytes.wrapping_mul(8);
        self.buffer[self.buffered] = 0x80;
        self.buffered += 1;
        self.buffer[self.buffered..].fill(0);
        if self.buffered > 56 {
            compress(&mut self.state, &self.buffer);
            self.buffer.fill(0);
        }
        self.buffer[56..].copy_from_slice(&bit_length.to_be_bytes());
        compress(&mut self.state, &self.buffer);

        let mut digest = [0; 32];
        for (chunk, word) in digest.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }
}

fn compress(state: &mut [u32; 8], block: &[u8]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    // The recurrence only refers to words from the previous 16 positions, so a
    // circular schedule avoids clearing and maintaining 48 unused stack words
    // for every input block.
    let mut words = [0u32; 16];
    for (word, chunk) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    macro_rules! schedule {
        ($index:expr) => {{
            let word = schedule!(@word $index);
            words[$index & 15] = word;
            word
        }};
        (@word $index:expr) => {{
            let index = $index;
            let slot = index & 15;
            let x = words[(index - 15) & 15];
            let y = words[(index - 2) & 15];
            let small0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let small1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            words[slot]
                .wrapping_add(small0)
                .wrapping_add(words[(index - 7) & 15])
                .wrapping_add(small1)
        }};
    }
    // Eight rounds return the working words to the same named positions.
    // This removes per-round word shuffles and the initial/expanded-schedule
    // branch while retaining the fixed, 16-word schedule.
    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $word:expr, $index:expr) => {{
            let big1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
            let choose = ($e & $f) ^ (!$e & $g);
            let temp1 = $h
                .wrapping_add(big1)
                .wrapping_add(choose)
                .wrapping_add(K[$index])
                .wrapping_add($word);
            let big0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
            let majority = ($a & $b) ^ ($a & $c) ^ ($b & $c);
            $d = $d.wrapping_add(temp1);
            $h = temp1.wrapping_add(big0.wrapping_add(majority));
        }};
    }
    // Fixed round indices let the compiler resolve schedule slots, constants
    // and bounds at compile time, including modestly optimized scan builds.
    round!(a, b, c, d, e, f, g, h, words[0], 0);
    round!(h, a, b, c, d, e, f, g, words[1], 1);
    round!(g, h, a, b, c, d, e, f, words[2], 2);
    round!(f, g, h, a, b, c, d, e, words[3], 3);
    round!(e, f, g, h, a, b, c, d, words[4], 4);
    round!(d, e, f, g, h, a, b, c, words[5], 5);
    round!(c, d, e, f, g, h, a, b, words[6], 6);
    round!(b, c, d, e, f, g, h, a, words[7], 7);
    round!(a, b, c, d, e, f, g, h, words[8], 8);
    round!(h, a, b, c, d, e, f, g, words[9], 9);
    round!(g, h, a, b, c, d, e, f, words[10], 10);
    round!(f, g, h, a, b, c, d, e, words[11], 11);
    round!(e, f, g, h, a, b, c, d, words[12], 12);
    round!(d, e, f, g, h, a, b, c, words[13], 13);
    round!(c, d, e, f, g, h, a, b, words[14], 14);
    round!(b, c, d, e, f, g, h, a, words[15], 15);
    round!(a, b, c, d, e, f, g, h, schedule!(16), 16);
    round!(h, a, b, c, d, e, f, g, schedule!(17), 17);
    round!(g, h, a, b, c, d, e, f, schedule!(18), 18);
    round!(f, g, h, a, b, c, d, e, schedule!(19), 19);
    round!(e, f, g, h, a, b, c, d, schedule!(20), 20);
    round!(d, e, f, g, h, a, b, c, schedule!(21), 21);
    round!(c, d, e, f, g, h, a, b, schedule!(22), 22);
    round!(b, c, d, e, f, g, h, a, schedule!(23), 23);
    round!(a, b, c, d, e, f, g, h, schedule!(24), 24);
    round!(h, a, b, c, d, e, f, g, schedule!(25), 25);
    round!(g, h, a, b, c, d, e, f, schedule!(26), 26);
    round!(f, g, h, a, b, c, d, e, schedule!(27), 27);
    round!(e, f, g, h, a, b, c, d, schedule!(28), 28);
    round!(d, e, f, g, h, a, b, c, schedule!(29), 29);
    round!(c, d, e, f, g, h, a, b, schedule!(30), 30);
    round!(b, c, d, e, f, g, h, a, schedule!(31), 31);
    round!(a, b, c, d, e, f, g, h, schedule!(32), 32);
    round!(h, a, b, c, d, e, f, g, schedule!(33), 33);
    round!(g, h, a, b, c, d, e, f, schedule!(34), 34);
    round!(f, g, h, a, b, c, d, e, schedule!(35), 35);
    round!(e, f, g, h, a, b, c, d, schedule!(36), 36);
    round!(d, e, f, g, h, a, b, c, schedule!(37), 37);
    round!(c, d, e, f, g, h, a, b, schedule!(38), 38);
    round!(b, c, d, e, f, g, h, a, schedule!(39), 39);
    round!(a, b, c, d, e, f, g, h, schedule!(40), 40);
    round!(h, a, b, c, d, e, f, g, schedule!(41), 41);
    round!(g, h, a, b, c, d, e, f, schedule!(42), 42);
    round!(f, g, h, a, b, c, d, e, schedule!(43), 43);
    round!(e, f, g, h, a, b, c, d, schedule!(44), 44);
    round!(d, e, f, g, h, a, b, c, schedule!(45), 45);
    round!(c, d, e, f, g, h, a, b, schedule!(46), 46);
    round!(b, c, d, e, f, g, h, a, schedule!(47), 47);
    round!(a, b, c, d, e, f, g, h, schedule!(48), 48);
    round!(h, a, b, c, d, e, f, g, schedule!(49), 49);
    round!(g, h, a, b, c, d, e, f, schedule!(50), 50);
    round!(f, g, h, a, b, c, d, e, schedule!(51), 51);
    round!(e, f, g, h, a, b, c, d, schedule!(52), 52);
    round!(d, e, f, g, h, a, b, c, schedule!(53), 53);
    round!(c, d, e, f, g, h, a, b, schedule!(54), 54);
    round!(b, c, d, e, f, g, h, a, schedule!(55), 55);
    round!(a, b, c, d, e, f, g, h, schedule!(56), 56);
    round!(h, a, b, c, d, e, f, g, schedule!(57), 57);
    round!(g, h, a, b, c, d, e, f, schedule!(58), 58);
    round!(f, g, h, a, b, c, d, e, schedule!(59), 59);
    round!(e, f, g, h, a, b, c, d, schedule!(60), 60);
    round!(d, e, f, g, h, a, b, c, schedule!(61), 61);
    round!(c, d, e, f, g, h, a, b, schedule!(62), 62);
    // The last expanded word has no subsequent schedule consumer.
    round!(b, c, d, e, f, g, h, a, schedule!(@word 63), 63);
    for (word, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::hex;

    fn digest(input: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(input);
        hex(&hasher.finalize())
    }

    #[test]
    fn standard_vectors() {
        for (input, expected) in [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                &b"abc"[..],
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                &b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[..],
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(digest(input), expected);
        }
    }

    #[test]
    fn independent_multiblock_vectors_cover_unaligned_and_fragmented_input() {
        // Generated independently with System.Security.Cryptography.SHA256.
        for (length, expected) in [
            (
                256,
                "f0b148c4eb4fb39afb0dcb4c24a2f1fb8fb3d067ad4ea352fda74a9edc49bcf9",
            ),
            (
                4097,
                "6f1c46fede765699343e8995157cf877298ff1f49748f09c572ebd61226827ba",
            ),
            (
                65537,
                "f1070fe428d5540b1a32b14f4b293493e2876ec7d7926f1e7b0e4380c3c92f78",
            ),
        ] {
            let mut storage = vec![0xff; 3];
            storage.extend((0..length).map(|i| ((i * 37 + i / 17) % 256) as u8));
            let input = &storage[3..];
            assert_eq!(digest(input), expected);
            for width in [1, 7, 55, 56, 63, 64, 65, 127, 1024] {
                let mut hasher = Sha256::new();
                for chunk in input.chunks(width) {
                    hasher.update(&[]);
                    hasher.update(chunk);
                }
                assert_eq!(hex(&hasher.finalize()), expected, "{length}/{width}");
            }
        }
    }

    #[test]
    fn padding_and_block_boundary_vectors() {
        // Independently generated with System.Security.Cryptography.SHA256.
        for (length, expected) in [
            (
                55,
                "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59",
            ),
            (
                56,
                "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562",
            ),
            (
                63,
                "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488",
            ),
            (
                64,
                "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
            ),
            (
                65,
                "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781",
            ),
            (
                127,
                "92ca0fa6651ee2f97b884b7246a562fa71250fedefe5ebf270d31c546bfea976",
            ),
            (
                128,
                "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5",
            ),
            (
                129,
                "5099c6a56203f9687f7d33f4bfdf576d31dc91f6b695ecea38b2770c87631135",
            ),
        ] {
            let input: Vec<u8> = (0..=255).take(length).collect();
            assert_eq!(digest(&input), expected, "length {length}");
            for split in 0..=length {
                let mut hasher = Sha256::new();
                hasher.update(&input[..split]);
                hasher.update(&[]);
                hasher.update(&input[split..]);
                assert_eq!(
                    hex(&hasher.finalize()),
                    expected,
                    "length {length}, split {split}"
                );
            }
        }
    }

    #[test]
    fn million_a_vector_uses_incremental_input() {
        let mut hasher = Sha256::new();
        for _ in 0..1000 {
            hasher.update(&[b'a'; 1000]);
        }
        assert_eq!(
            hex(&hasher.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
}
