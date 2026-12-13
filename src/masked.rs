//! Runtime-only decoding for static indicators and inert test fixtures.
//! XOR is binary hygiene, not encryption or a trust/security boundary.

#[doc(hidden)]
#[inline(never)]
pub fn decode(bytes: &[u8]) -> Vec<u8> {
    // Exact-size collection writes each output byte once, without first
    // zeroing an input-sized allocation. Keep both optimizer barriers here:
    // even literal resources must be materialized only at runtime.
    let key = std::hint::black_box(0x5a_u8);
    std::hint::black_box(bytes)
        .iter()
        .map(|&byte| byte ^ key)
        .collect()
}

/// Decode an XOR-masked resource into caller-owned storage without allocating.
///
/// Returning `None` before touching the destination is useful for bounded
/// scanners: a malformed/oversized resource cannot leave a prefix that might
/// later be mistaken for a complete indicator. The key is deliberately kept in
/// this runtime-only routine; encoded bytes remain the only representation in
/// the compiled artifact.
#[doc(hidden)]
#[inline(never)]
pub fn decode_into(bytes: &[u8], destination: &mut [u8]) -> Option<usize> {
    if destination.len() < bytes.len() {
        return None;
    }
    // Keep optimized builds from folding the decoder back into plaintext.
    // One opaque key per call permits vectorized XOR without a per-byte
    // optimizer barrier; both the source and key remain runtime values.
    let key = std::hint::black_box(0x5a_u8);
    for (output, &byte) in destination[..bytes.len()]
        .iter_mut()
        .zip(std::hint::black_box(bytes))
    {
        *output = byte ^ key;
    }
    Some(bytes.len())
}

/// An XOR-encoded UTF-8 indicator, decoded once on first use.
#[macro_export]
macro_rules! masked {
    ($bytes:expr) => {{
        static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        TEXT.get_or_init(|| {
            String::from_utf8($crate::masked::decode(&$bytes)).expect("masked UTF-8 resource")
        })
        .as_str()
    }};
}

/// An XOR-encoded byte indicator, decoded once on first use.
#[macro_export]
macro_rules! masked_bytes {
    ($bytes:expr) => {{
        static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        BYTES
            .get_or_init(|| $crate::masked::decode(&$bytes))
            .as_slice()
    }};
}

/// A lazily initialized collection of static indicator fragments.
#[doc(hidden)]
#[macro_export]
macro_rules! masked_slice {
    ($($value:expr),* $(,)?) => {{
        static VALUES: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
        VALUES.get_or_init(|| vec![$($value),*]).as_slice()
    }};
}

#[cfg(test)]
mod tests {
    #[test]
    fn runtime_xor_roundtrips_all_bytes_and_empty_or_unaligned_inputs() {
        let bytes: Vec<_> = (0..=255).cycle().take(4099).collect();
        for length in [0, 1, 15, 16, 17, 31, 32, 33, 255, 256, 4099] {
            let source = &bytes[..length];
            let expected: Vec<_> = source.iter().map(|&byte| byte ^ 0x5a).collect();
            assert_eq!(super::decode(source), expected);
            assert_eq!(super::decode(&super::decode(source)), source);
        }
    }

    #[test]
    fn bounded_decode_writes_exactly_once_and_rejects_short_destinations() {
        let source: Vec<_> = (0..=255).cycle().take(4097).collect();
        let mut destination = vec![0xa5; source.len() + 7];
        assert_eq!(
            super::decode_into(&source, &mut destination),
            Some(source.len())
        );
        assert_eq!(
            &destination[..source.len()],
            super::decode(&source).as_slice()
        );
        assert!(destination[source.len()..].iter().all(|&byte| byte == 0xa5));

        let mut short = vec![0xa5; source.len() - 1];
        assert_eq!(super::decode_into(&source, &mut short), None);
        assert!(short.iter().all(|&byte| byte == 0xa5));
    }
}
