//! Streaming SHA-256 feeds with a Bloom prefilter and an exact sorted index.
//!
//! Hash and certificate namespaces are deliberately separate. No labels or hex
//! strings are retained per record. Construction, loading and writing avoid a
//! second copy of the index; even the maximum supported feeds use under 64 MiB.
use std::io::{self, BufRead, Read, Write};

use super::decode_digest;

const MAGIC: &[u8; 8] = b"VIGORFD1";
pub const MAX_FILE_HASHES: usize = 1_500_000;
pub const MAX_CERT_HASHES: usize = 16_384;
const MAX_LINE_BYTES: usize = 256;
const BLOOM_PROBES: u64 = 7;
const DIGEST_BATCH: usize = 256;
const WIDE_PREFIX_THRESHOLD: usize = 4096;

const HEX_NIBBLES: [u8; 256] = {
    let mut table = [0x80; 256];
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

/// Decode once with two tiny table reads per byte. Invalid nibbles carry a
/// sentinel bit through the entire fixed-size pass; no allocation or case copy.
fn decode_sha256(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut digest = [0; 32];
    let mut invalid = 0;
    for (out, pair) in digest.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        let high = HEX_NIBBLES[pair[0] as usize];
        let low = HEX_NIBBLES[pair[1] as usize];
        invalid |= high | low;
        *out = high << 4 | low;
    }
    (invalid & 0x80 == 0).then_some(digest)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DigestIndex {
    records: Vec<[u8; 32]>,
    bloom: Vec<u8>,
    // Derived only from the verified sorted records; never trusted from disk.
    // Large feeds use two digest bytes (256 KiB), small feeds one (1 KiB).
    // Counts fit u32 because both namespaces have strict construction limits.
    prefixes: Vec<u32>,
    // Skip the common leading bytes so clustered/ordered feeds also get useful
    // buckets. The offset is derived from the sorted endpoints, never disk data.
    prefix_offset: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeedDatabase {
    files: DigestIndex,
    certificates: DigestIndex,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

impl DigestIndex {
    fn from_text(mut reader: impl BufRead, limit: usize) -> io::Result<Self> {
        // One reservation avoids geometric growth or transient copies at the
        // million-record boundary. Sorting is in-place and uses no scratch Vec.
        let mut records = Vec::new();
        records.try_reserve_exact(limit).map_err(io::Error::other)?;
        let mut line = Vec::with_capacity(MAX_LINE_BYTES + 1);
        let mut line_number = 0;
        loop {
            line.clear();
            let count = reader
                .by_ref()
                .take((MAX_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line)?;
            if count == 0 {
                break;
            }
            line_number += 1;
            if line.len() > MAX_LINE_BYTES {
                return Err(invalid(format!(
                    "feed line {line_number} exceeds {MAX_LINE_BYTES} bytes"
                )));
            }
            let text = std::str::from_utf8(&line)
                .map_err(|_| invalid(format!("feed line {line_number} is not UTF-8")))?;
            let text = if line_number == 1 {
                text.trim_start_matches('\u{feff}')
            } else {
                text
            };
            let text = text.trim();
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            let digest = decode_sha256(text)
                .ok_or_else(|| invalid(format!("invalid SHA-256 on feed line {line_number}")))?;
            if records.len() == limit {
                return Err(invalid("feed record limit exceeded"));
            }
            records.push(digest);
        }
        records.sort_unstable();
        records.dedup();
        Ok(Self::new(records))
    }

    fn new(records: Vec<[u8; 32]>) -> Self {
        let prefix_offset = records
            .first()
            .zip(records.last())
            .map_or(0, |(first, last)| {
                first
                    .iter()
                    .zip(last)
                    .take_while(|(a, b)| a == b)
                    .count()
                    .min(31)
            });
        let mut result = Self {
            bloom: vec![0; Self::bloom_bytes(records.len())],
            prefixes: vec![
                0;
                if records.len() > WIDE_PREFIX_THRESHOLD && prefix_offset < 31 {
                    65537
                } else {
                    257
                }
            ],
            prefix_offset,
            records,
        };
        let mut at = 0;
        for prefix in 0..result.prefixes.len() - 1 {
            result.prefixes[prefix] = at as u32;
            while at < result.records.len() && result.prefix(&result.records[at]) == prefix {
                at += 1;
            }
        }
        *result.prefixes.last_mut().unwrap() = at as u32;
        for digest in &result.records {
            for bit in bloom_bits(digest, result.bloom.len()) {
                result.bloom[bit / 8] |= 1 << (bit % 8);
            }
        }
        result
    }

    fn bloom_bytes(count: usize) -> usize {
        (count * 10).div_ceil(8).max(1)
    }

    fn contains(&self, digest: &[u8; 32]) -> bool {
        if self.prefix_offset != 0
            && self
                .records
                .first()
                .is_none_or(|first| first[..self.prefix_offset] != digest[..self.prefix_offset])
        {
            return false;
        }
        let prefix = self.prefix(digest);
        let records =
            &self.records[self.prefixes[prefix] as usize..self.prefixes[prefix + 1] as usize];
        if records.is_empty() {
            return false;
        }
        // Equality on a handful of full digests avoids lexicographic binary
        // search overhead in the common one-record SHA-256 prefix buckets.
        if records.len() <= 4 {
            return records.contains(digest);
        }
        // A tiny range costs less to search directly than seven Bloom probes.
        (records.len() <= 16
            || bloom_bits(digest, self.bloom.len())
                .all(|bit| self.bloom[bit / 8] & (1 << (bit % 8)) != 0))
            && records.binary_search(digest).is_ok()
    }

    fn prefix(&self, digest: &[u8; 32]) -> usize {
        if self.prefixes.len() > 257 {
            u16::from_be_bytes([digest[self.prefix_offset], digest[self.prefix_offset + 1]])
                as usize
        } else {
            digest[self.prefix_offset] as usize
        }
    }

    fn write(&self, writer: &mut impl Write) -> io::Result<()> {
        let mut buffer = [0; DIGEST_BATCH * 32];
        for batch in self.records.chunks(DIGEST_BATCH) {
            for (slot, digest) in buffer.chunks_exact_mut(32).zip(batch) {
                slot.copy_from_slice(digest);
            }
            writer.write_all(&buffer[..batch.len() * 32])?;
        }
        writer.write_all(&self.bloom)
    }

    fn read(reader: &mut impl Read, count: usize, limit: usize) -> io::Result<Self> {
        if count > limit {
            return Err(invalid("binary feed record limit exceeded"));
        }
        let mut records = Vec::new();
        records.try_reserve_exact(count).map_err(io::Error::other)?;
        let mut buffer = [0; DIGEST_BATCH * 32];
        while records.len() < count {
            let size = (count - records.len()).min(DIGEST_BATCH) * 32;
            reader.read_exact(&mut buffer[..size])?;
            for bytes in buffer[..size].chunks_exact(32) {
                let digest = bytes.try_into().unwrap();
                if records.last().is_some_and(|previous| previous >= &digest) {
                    return Err(invalid("binary feed is not strictly sorted"));
                }
                records.push(digest);
            }
        }
        let result = Self::new(records);
        // Validate every Bloom byte rather than trusting attacker-controlled
        // bits (a cleared bit could otherwise silently suppress a known match).
        let mut buffer = [0; 8192];
        for expected in result.bloom.chunks(buffer.len()) {
            reader.read_exact(&mut buffer[..expected.len()])?;
            if &buffer[..expected.len()] != expected {
                return Err(invalid("binary feed Bloom checksum mismatch"));
            }
        }
        Ok(result)
    }
}

fn bloom_bits(digest: &[u8; 32], byte_count: usize) -> impl Iterator<Item = usize> {
    let first = u64::from_le_bytes(digest[..8].try_into().unwrap())
        ^ u64::from_le_bytes(digest[16..24].try_into().unwrap());
    let step = (u64::from_le_bytes(digest[8..16].try_into().unwrap())
        ^ u64::from_le_bytes(digest[24..].try_into().unwrap()))
        | 1;
    (0..BLOOM_PROBES)
        .map(move |probe| first.wrapping_add(probe.wrapping_mul(step)) as usize % (byte_count * 8))
}

impl FeedDatabase {
    pub fn from_text(hashes: impl BufRead, certificates: impl BufRead) -> io::Result<Self> {
        Ok(Self {
            files: DigestIndex::from_text(hashes, MAX_FILE_HASHES)?,
            certificates: DigestIndex::from_text(certificates, MAX_CERT_HASHES)?,
        })
    }

    pub fn file_count(&self) -> usize {
        self.files.records.len()
    }
    pub fn certificate_count(&self) -> usize {
        self.certificates.records.len()
    }

    /// Heap storage retained by the indexes, including reserved record capacity.
    /// Text construction has the same bound, plus two small line/read buffers.
    pub fn memory_bytes(&self) -> usize {
        (self.files.records.capacity() + self.certificates.records.capacity()) * 32
            + self.files.bloom.capacity()
            + self.certificates.bloom.capacity()
            + (self.files.prefixes.capacity() + self.certificates.prefixes.capacity())
                * std::mem::size_of::<u32>()
    }

    pub fn contains_file(&self, sha256: &str) -> bool {
        decode_sha256(sha256).is_some_and(|digest| self.files.contains(&digest))
    }

    pub fn contains_certificate(&self, sha256: &str) -> bool {
        decode_sha256(sha256).is_some_and(|digest| self.certificates.contains(&digest))
    }

    /// Versioned binary: 20-byte header, sorted SHA-256s and canonical Bloom
    /// bytes for each namespace. Integers are little endian; no native layouts.
    pub fn write_to(&self, mut writer: impl Write) -> io::Result<()> {
        writer.write_all(MAGIC)?;
        writer.write_all(&1u16.to_le_bytes())?;
        writer.write_all(&[0; 2])?;
        writer.write_all(&(self.file_count() as u32).to_le_bytes())?;
        writer.write_all(&(self.certificate_count() as u32).to_le_bytes())?;
        self.files.write(&mut writer)?;
        self.certificates.write(&mut writer)
    }

    pub fn read_from(mut reader: impl Read) -> io::Result<Self> {
        let mut header = [0; 20];
        reader.read_exact(&mut header)?;
        if &header[..8] != MAGIC || header[8..12] != [1, 0, 0, 0] {
            return Err(invalid(
                "invalid binary feed magic, version or reserved bits",
            ));
        }
        let files = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
        let certs = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        // Check both counts before reserving either array.
        if files > MAX_FILE_HASHES || certs > MAX_CERT_HASHES {
            return Err(invalid("binary feed record limit exceeded"));
        }
        let result = Self {
            files: DigestIndex::read(&mut reader, files, MAX_FILE_HASHES)?,
            certificates: DigestIndex::read(&mut reader, certs, MAX_CERT_HASHES)?,
        };
        if reader.read(&mut [0])? != 0 {
            return Err(invalid("trailing binary feed data"));
        }
        Ok(result)
    }
}

impl super::HashDatabase {
    /// The scanner needs only the label. Decode once for both indexes and
    /// borrow the result instead of cloning every field of a matching record.
    pub(crate) fn lookup_sha256_label(&self, value: &str) -> Option<&str> {
        let digest = decode_sha256(value)?;
        if self
            .feeds
            .as_ref()
            .is_some_and(|feed| feed.files.contains(&digest))
        {
            return Some("local SHA-256 feed");
        }
        self.records
            .binary_search_by_key(&digest, |record| record.sha256)
            .ok()
            .map(|index| self.records[index].label.as_str())
    }

    /// Preserve the first-record ordering of the public imphash lookup without
    /// building a Vec of records that the scanner immediately discards.
    pub(crate) fn lookup_imphash_label(&self, value: &str) -> Option<&str> {
        let digest = decode_digest::<16>(value).ok()?;
        let index = *self.imphash_index.get(&digest)?.first()?;
        Some(&self.records[index].label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    #[test]
    fn table_decoder_matches_reference_at_every_position_and_ascii_value() {
        for position in 0..64 {
            for byte in 0..=127 {
                let mut value = [b'a'; 64];
                value[position] = byte;
                let value = std::str::from_utf8(&value).unwrap();
                assert_eq!(decode_sha256(value), decode_digest::<32>(value).ok());
            }
        }
        for value in [
            "".to_owned(),
            "a".repeat(63),
            "a".repeat(65),
            "é".repeat(32),
            "０".repeat(64),
        ] {
            assert_eq!(decode_sha256(&value), None);
        }
        let value = "0123456789aBcDeF".repeat(4);
        assert_eq!(decode_sha256(&value), decode_digest::<32>(&value).ok());
    }

    #[test]
    fn sprint_perf_hex_feed_lookups_match_reference_decoder() {
        let records = (0u64..65_536)
            .map(|number| {
                let mut digest = [0xab; 32];
                digest[24..].copy_from_slice(&number.to_be_bytes());
                digest
            })
            .collect();
        let index = DigestIndex::new(records);
        let queries: Vec<_> = index
            .records
            .iter()
            .enumerate()
            .map(|(i, digest)| {
                let value = super::super::encode_digest(digest);
                if i % 2 == 0 {
                    value
                } else {
                    value.to_uppercase()
                }
            })
            .collect();
        let mut timings = [Vec::new(), Vec::new()];
        for _ in 0..5 {
            for (method, timing) in timings.iter_mut().enumerate() {
                let started = std::time::Instant::now();
                let mut hits = 0;
                for query in &queries {
                    let query = std::hint::black_box(query.as_str());
                    let digest = if method == 0 {
                        decode_digest::<32>(query).ok()
                    } else {
                        decode_sha256(query)
                    };
                    hits += usize::from(digest.is_some_and(|digest| index.contains(&digest)));
                }
                assert_eq!(hits, queries.len());
                timing.push(started.elapsed().as_secs_f64() * 1000.0);
            }
        }
        for timing in &mut timings {
            timing.sort_by(f64::total_cmp);
        }
        eprintln!(
            "65,536 hex feed lookups: reference {:.3} ms, table {:.3} ms",
            timings[0][2], timings[1][2]
        );
    }
    #[test]
    fn scanner_label_lookups_match_public_results_and_feed_precedence() {
        use super::super::{HashDatabase, IocRecord};
        let mut first = IocRecord::new("01".repeat(32), "first record");
        first.imphash = Some("ff".repeat(16));
        let mut second = IocRecord::new("02".repeat(32), "second record");
        second.imphash = first.imphash.clone();
        let db = HashDatabase::new([second, first])
            .unwrap()
            .with_feeds(FeedDatabase::from_text("01".repeat(32).as_bytes(), &b""[..]).unwrap());
        for value in [
            "01".repeat(32),
            "02".repeat(32),
            "03".repeat(32),
            "FF".repeat(32),
            "invalid".into(),
        ] {
            let public = db.lookup_sha256(&value);
            assert_eq!(
                db.lookup_sha256_label(&value),
                public.as_ref().map(|r| r.label.as_str())
            );
        }
        assert_eq!(
            db.lookup_sha256_label(&"01".repeat(32)),
            Some("local SHA-256 feed")
        );
        assert_eq!(
            db.lookup_imphash_label(&"FF".repeat(16)),
            Some("first record")
        );
        assert_eq!(db.lookup_imphash_label("invalid"), None);
        assert_eq!(db.lookup_imphash_label(&"00".repeat(16)), None);
    }

    #[test]
    fn batched_binary_io_is_bounded_and_validates_across_batch_boundaries() {
        struct CountingIo<T> {
            inner: T,
            calls: usize,
            largest: usize,
        }
        impl<T: Read> Read for CountingIo<T> {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                self.largest = self.largest.max(bytes.len());
                self.inner.read(bytes)
            }
        }
        impl<T: Write> Write for CountingIo<T> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                self.largest = self.largest.max(bytes.len());
                self.inner.write(bytes)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.inner.flush()
            }
        }
        for count in [0usize, 1, 255, 256, 257, 4096, 4097] {
            let records = (0..count)
                .map(|i| {
                    let mut digest = [0; 32];
                    digest[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    digest
                })
                .collect::<Vec<_>>();
            let index = DigestIndex::new(records);
            let mut writer = CountingIo {
                inner: Vec::new(),
                calls: 0,
                largest: 0,
            };
            index.write(&mut writer).unwrap();
            assert_eq!(writer.calls, count.div_ceil(DIGEST_BATCH) + 1);
            assert!(writer.largest <= DIGEST_BATCH * 32);
            let mut reader = CountingIo {
                inner: writer.inner.as_slice(),
                calls: 0,
                largest: 0,
            };
            assert_eq!(
                DigestIndex::read(&mut reader, count, MAX_FILE_HASHES).unwrap(),
                index
            );
            assert_eq!(reader.calls, writer.calls);
            assert!(reader.largest <= DIGEST_BATCH * 32);
            if count > 256 {
                writer.inner.copy_within(255 * 32..256 * 32, 256 * 32);
                assert!(
                    DigestIndex::read(&mut writer.inner.as_slice(), count, MAX_FILE_HASHES)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn sprint_perf_feed_hits_and_misses_remain_exact() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut records = Vec::with_capacity(65_536);
        for _ in 0..65_536 {
            let mut digest = [0; 32];
            for part in digest.chunks_exact_mut(8) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                part.copy_from_slice(&state.to_le_bytes());
            }
            records.push(digest);
        }
        records.sort_unstable();
        let index = DigestIndex::new(records);
        let mut timings = Vec::new();
        for _ in 0..3 {
            let started = std::time::Instant::now();
            let mut hits = 0;
            for digest in &index.records {
                hits += usize::from(index.contains(std::hint::black_box(digest)));
                let mut absent = *digest;
                absent[31] ^= 0xff;
                hits += usize::from(index.contains(std::hint::black_box(&absent)));
            }
            assert_eq!(hits, index.records.len());
            timings.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        timings.sort_by(f64::total_cmp);
        eprintln!("65,536 feed hits + misses, median {:.3} ms", timings[1]);
    }

    #[test]
    fn adaptive_buckets_match_exact_search_for_shared_prefixes_and_all_boundaries() {
        for shared in [0, 1, 16, 29, 30, 31] {
            for count in [0, 1, 4, 16, 17, 256, 4096, 4097] {
                if shared == 31 && count > 256 {
                    continue;
                }
                let mut records: Vec<[u8; 32]> = (0..count as u32)
                    .map(|number| {
                        let mut digest = [0xa5; 32];
                        digest[shared] = number as u8;
                        if shared < 31 {
                            digest[31] = (number >> 8) as u8;
                        }
                        digest
                    })
                    .collect();
                records.sort_unstable();
                records.dedup();
                let index = DigestIndex::new(records.clone());
                for digest in &records {
                    assert!(index.contains(digest));
                    for byte in [0, shared.min(31), 31] {
                        let mut absent = *digest;
                        absent[byte] ^= 0xff;
                        assert_eq!(
                            index.contains(&absent),
                            records.binary_search(&absent).is_ok()
                        );
                    }
                }
                let mut bytes = Vec::new();
                index.write(&mut bytes).unwrap();
                let parsed =
                    DigestIndex::read(&mut bytes.as_slice(), records.len(), MAX_FILE_HASHES)
                        .unwrap();
                assert_eq!(parsed, index);
            }
        }
    }

    #[test]
    fn sprint_perf_clustered_feed_lookups_match_full_binary_search() {
        let records = (0u64..65_536)
            .map(|number| {
                let mut digest = [0; 32];
                digest[24..].copy_from_slice(&number.to_be_bytes());
                digest
            })
            .collect();
        let index = DigestIndex::new(records);
        let mut timings = [Vec::new(), Vec::new()];
        for _ in 0..5 {
            for (method, timing) in timings.iter_mut().enumerate() {
                let started = std::time::Instant::now();
                let mut hits = 0;
                for digest in &index.records {
                    let digest = std::hint::black_box(digest);
                    hits += usize::from(if method == 0 {
                        index.records.binary_search(digest).is_ok()
                    } else {
                        index.contains(digest)
                    });
                }
                assert_eq!(hits, index.records.len());
                timing.push(started.elapsed().as_secs_f64() * 1000.0);
            }
        }
        for timing in &mut timings {
            timing.sort_by(f64::total_cmp);
        }
        eprintln!(
            "65,536 clustered feed hits: binary search {:.3} ms, adaptive {:.3} ms",
            timings[0][2], timings[1][2]
        );
    }

    #[test]
    fn text_feeds_deduplicate_separate_namespaces_and_roundtrip() {
        let hash = "ab".repeat(32);
        let cert = "cd".repeat(32);
        let source = format!("\u{feff}# source\r\n{hash}\n{}\n\n", hash.to_uppercase());
        let db = FeedDatabase::from_text(source.as_bytes(), cert.as_bytes()).unwrap();
        assert_eq!((db.file_count(), db.certificate_count()), (1, 1));
        assert!(db.contains_file(&hash.to_uppercase()));
        assert!(db.contains_certificate(&cert));
        assert!(!db.contains_file(&cert));
        assert!(!db.contains_certificate(&hash));
        assert!(!db.contains_file("bad"));
        assert!(db.memory_bytes() < 64 * 1024 * 1024);
        let mut bytes = Vec::new();
        db.write_to(&mut bytes).unwrap();
        let loaded = FeedDatabase::read_from(bytes.as_slice()).unwrap();
        assert_eq!(loaded.files.records, db.files.records);
        for end in 0..bytes.len() {
            assert!(FeedDatabase::read_from(&bytes[..end]).is_err());
        }
        for offset in [0, 8, 10, 12, 16, 52, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[offset] ^= 255;
            assert!(
                FeedDatabase::read_from(changed.as_slice()).is_err(),
                "{offset}"
            );
        }
        bytes.push(0);
        assert!(FeedDatabase::read_from(bytes.as_slice()).is_err());
    }

    #[test]
    fn bounded_lines_limits_and_bloom_false_positives_remain_exact() {
        for text in [vec![b'a'; 257], b"not-a-digest\n".to_vec(), vec![255]] {
            assert!(DigestIndex::from_text(text.as_slice(), 3).is_err());
        }
        let text = format!("{}\n{}", "00".repeat(32), "11".repeat(32));
        assert!(DigestIndex::from_text(text.as_bytes(), 1).is_err());
        let mut index = DigestIndex::new(vec![[0; 32]]);
        index.bloom.fill(255);
        assert!(!index.contains(&[1; 32]));
    }

    #[test]
    fn prefix_boundaries_and_bloom_collisions_match_an_independent_exact_set() {
        use std::collections::BTreeSet;
        let mut expected = BTreeSet::new();
        for prefix in [0u8, 1, 127, 128, 254, 255] {
            for suffix in 0u16..900 {
                let mut digest = [0; 32];
                digest[0] = prefix;
                digest[30..].copy_from_slice(&suffix.to_be_bytes());
                expected.insert(digest);
            }
        }
        let mut index = DigestIndex::new(expected.iter().copied().collect());
        // Force all prefilter probes to hit: exact range search must still
        // reject absent hashes, including empty prefixes and range endpoints.
        index.bloom.fill(255);
        for prefix in 0..=255 {
            for suffix in [0u16, 1, 15, 16, 899, 900, 901, 65535] {
                let mut digest = [0; 32];
                digest[0] = prefix;
                digest[30..].copy_from_slice(&suffix.to_be_bytes());
                assert_eq!(index.contains(&digest), expected.contains(&digest));
            }
        }
        assert!(!DigestIndex::new(Vec::new()).contains(&[0; 32]));
        for count in [1, 16, 17, 256] {
            let records = expected.iter().take(count).copied().collect::<Vec<_>>();
            let index = DigestIndex::new(records.clone());
            let mut bytes = Vec::new();
            index.write(&mut bytes).unwrap();
            let loaded = DigestIndex::read(&mut bytes.as_slice(), count, MAX_FILE_HASHES).unwrap();
            assert_eq!(index, loaded);
            for digest in records {
                assert!(loaded.contains(&digest));
            }
        }
    }

    #[test]
    fn binary_feed_layout_is_unchanged_and_untrusted_bloom_bits_are_rejected() {
        let file = [0x12; 32];
        let certificate = [0xfe; 32];
        let db = FeedDatabase {
            files: DigestIndex::new(vec![file]),
            certificates: DigestIndex::new(vec![certificate]),
        };
        let mut bytes = Vec::new();
        db.write_to(&mut bytes).unwrap();
        assert_eq!(&bytes[..20], b"VIGORFD1\x01\0\0\0\x01\0\0\0\x01\0\0\0");
        assert_eq!(&bytes[20..52], &file);
        assert_eq!(&bytes[54..86], &certificate);
        assert_eq!(bytes.len(), 88);
        // The new derived prefix index is never serialized. Every persisted
        // Bloom byte is still validated even for a tiny direct-search bucket.
        for offset in [52, 53, 86, 87] {
            let mut corrupt = bytes.clone();
            corrupt[offset] ^= 1;
            assert!(FeedDatabase::read_from(corrupt.as_slice()).is_err());
        }
    }

    struct MillionLines {
        next: usize,
        pending: Cursor<Vec<u8>>,
    }
    impl Read for MillionLines {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.pending.position() == self.pending.get_ref().len() as u64 {
                if self.next == 1_000_000 {
                    return Ok(0);
                }
                self.pending = Cursor::new(format!("{:064x}\n", self.next).into_bytes());
                self.next += 1;
            }
            self.pending.read(out)
        }
    }

    #[test]
    fn one_million_streamed_hashes_fit_memory_and_have_no_false_negatives() {
        let reader = MillionLines {
            next: 0,
            pending: Cursor::new(Vec::new()),
        };
        let db = FeedDatabase::from_text(BufReader::new(reader), &b""[..]).unwrap();
        assert_eq!(db.file_count(), 1_000_000);
        assert!(db.memory_bytes() < 64 * 1024 * 1024);
        for value in 0..1_000_000 {
            let mut digest = [0; 32];
            digest[24..].copy_from_slice(&(value as u64).to_be_bytes());
            assert!(db.files.contains(&digest));
        }
        assert!(!db.contains_file(&format!("{:064x}", 1_000_000)));
        // Streaming serialization never allocates a second million-record Vec.
        db.write_to(io::sink()).unwrap();
    }
}
