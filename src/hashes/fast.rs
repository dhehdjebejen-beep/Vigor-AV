/// Streaming 64-bit FNV-1a. This hash is non-cryptographic.
#[derive(Clone, Debug)]
pub struct FastHasher(u64);

impl Default for FastHasher {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl FastHasher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u64::from(byte);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }

    pub fn finalize(self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        for (input, expected) in [
            (&b""[..], 0xcbf2_9ce4_8422_2325),
            (&b"a"[..], 0xaf63_dc4c_8601_ec8c),
            (&b"foobar"[..], 0x8594_4171_f739_67e8),
            (&b"hello"[..], 0xa430_d846_80aa_bd0b),
        ] {
            let mut hasher = FastHasher::new();
            hasher.update(input);
            assert_eq!(hasher.finalize(), expected);
        }
    }

    #[test]
    fn chunk_boundaries_do_not_change_fingerprint() {
        let bytes: Vec<u8> = (0..=255).cycle().take(10_003).collect();
        let mut whole = FastHasher::new();
        whole.update(&bytes);
        let expected = whole.finalize();
        for chunk_size in [1, 7, 64, 1024] {
            let mut hasher = FastHasher::new();
            for chunk in bytes.chunks(chunk_size) {
                hasher.update(chunk);
                hasher.update(&[]);
            }
            assert_eq!(hasher.finalize(), expected);
        }
    }
}
