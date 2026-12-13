//! Incremental, dependency-free file hashes.
//!
//! SHA-256 is the content identifier. FNV-1a is a fast, non-cryptographic companion
//! fingerprint; the piecewise fingerprint supports similarity search. Neither
//! should be used alone as an authenticity decision.
//!
//! Optional [`TlshHasher`], [`imphash`] and [`authentihash`] APIs support local
//! candidate correlation without changing the streaming file-hash format or
//! adding threat points. TLSH uses the standard T1 variant (128 buckets, one
//! checksum byte); the existing v1 piecewise fingerprint remains distinct.
//! [`TlshHash::distance_with_limit`] skips candidates beyond a caller's search
//! budget while returning the exact distance for every retained candidate.
//! Import hashes retain IAT order and use `ordN` for unresolved ordinals.
//! Authenticode SHA-256 accepts canonical contiguous PE layouts up to 128 MiB;
//! it excludes certificate metadata and does not verify a signer.
//! Batch callers can reuse read storage with [`authentihash_reader_with_buffer`]
//! and compare [`imphash_bytes`] directly without hexadecimal allocations.
//! [`authentihash_bytes`] and [`authentihash_reader_bytes_with_buffer`] offer
//! the same allocation-free digest representation for image correlation.

mod authentihash;
mod fast;
mod fuzzy;
mod imphash;
mod md5;
mod sha256;
mod tlsh;
mod tlsh_tables;

#[cfg(test)]
mod profile_tests;

pub(crate) use md5::md5;

pub use authentihash::{
    AuthentihashError, authentihash, authentihash_bytes, authentihash_reader,
    authentihash_reader_bytes_with_buffer, authentihash_reader_with_buffer,
};
pub use fast::FastHasher;
pub use fuzzy::{FuzzyHash, FuzzyHashError, FuzzyHasher};
pub use imphash::{imphash, imphash_bytes};
pub use sha256::Sha256;
pub use tlsh::{TlshHash, TlshHashError, TlshHasher};

/// Lowercase hexadecimal digests of the same complete byte stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileHashes {
    pub sha256: String,
    /// 64-bit FNV-1a, encoded as 16 hexadecimal digits.
    pub fast_hash: String,
    /// Versioned piecewise fingerprint for similarity lookup, not exact identity.
    pub fuzzy_hash: FuzzyHash,
}

/// Updates all hashes in a single pass without retaining the input.
#[derive(Clone, Debug, Default)]
pub struct StreamingHasher {
    sha256: Sha256,
    fast: FastHasher,
    fuzzy: FuzzyHasher,
}

impl StreamingHasher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.sha256.update(bytes);
        self.fast.update(bytes);
        self.fuzzy.update(bytes);
    }

    pub fn finalize(self) -> FileHashes {
        FileHashes {
            sha256: hex(&self.sha256.finalize()),
            fast_hash: format!("{:016x}", self.fast.finalize()),
            fuzzy_hash: self.fuzzy.finalize(),
        }
    }
}

const fn hex_pairs(digits: &[u8; 16]) -> [[u8; 2]; 256] {
    let mut pairs = [[0; 2]; 256];
    let mut byte = 0;
    while byte < pairs.len() {
        pairs[byte] = [digits[byte >> 4], digits[byte & 15]];
        byte += 1;
    }
    pairs
}

const LOWER_HEX_PAIRS: [[u8; 2]; 256] = hex_pairs(b"0123456789abcdef");
const UPPER_HEX_PAIRS: [[u8; 2]; 256] = hex_pairs(b"0123456789ABCDEF");

fn hex(bytes: &[u8]) -> String {
    // Fill fixed pairs instead of repeatedly extending UTF-8 text and checking
    // capacity for each nibble. One validation preserves safe Rust throughout.
    let mut result = vec![0; bytes.len() * 2];
    if bytes.len() >= 32 {
        // Image/SHA-256 digests benefit from a single pair lookup per byte.
        // Short import digests retain the measured faster direct nibble path.
        for (pair, &byte) in result.chunks_exact_mut(2).zip(bytes) {
            pair.copy_from_slice(&LOWER_HEX_PAIRS[usize::from(byte)]);
        }
    } else {
        for (pair, &byte) in result.chunks_exact_mut(2).zip(bytes) {
            pair[0] = b"0123456789abcdef"[usize::from(byte >> 4)];
            pair[1] = b"0123456789abcdef"[usize::from(byte & 0x0f)];
        }
    }
    String::from_utf8(result).expect("ASCII digest")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_formatting_matches_standard_hex_for_every_byte_and_digest_width() {
        use std::fmt::Write;
        let bytes: Vec<_> = (0..=255).cycle().take(4097).collect();
        for length in [0, 1, 16, 20, 32, 35, 64, 255, 256, 4097] {
            let input = &bytes[..length];
            let mut expected = String::new();
            for byte in input {
                write!(expected, "{byte:02x}").unwrap();
            }
            assert_eq!(hex(input), expected, "{length}");
        }
    }

    #[test]
    fn combined_hashes_match_known_hello_vector() {
        let mut hasher = StreamingHasher::new();
        hasher.update(b"he");
        hasher.update(b"llo");
        let hashes = hasher.finalize();
        assert_eq!(hashes.fast_hash, "a430d84680aabd0b");
        assert_eq!(
            hashes.sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
