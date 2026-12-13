//! Compact, validated SHA-256, imphash, and fuzzy IOC database.
//!
//! The on-disk format is versioned and length-checked. Exact indexes use binary
//! search; fuzzy lookups use a bounded candidate index over chunk fingerprints.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap},
    sync::Arc,
};

use crate::hashes::FuzzyHash;

mod feeds;
pub use feeds::{FeedDatabase, MAX_CERT_HASHES, MAX_FILE_HASHES};

const MAGIC: &[u8; 8] = b"VIGORDB1";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 20;
const MAX_RECORDS: usize = 100_000;
const MAX_LABEL_BYTES: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IocRecord {
    /// Lowercase 64-character SHA-256 hexadecimal digest.
    pub sha256: String,
    /// Lowercase 32-character PE imphash hexadecimal digest.
    pub imphash: Option<String>,
    pub fuzzy_hash: Option<FuzzyHash>,
    /// Human-readable source or family. It is bounded and never interpreted.
    pub label: String,
}

impl IocRecord {
    pub fn new(sha256: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            sha256: sha256.into(),
            imphash: None,
            fuzzy_hash: None,
            label: label.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DatabaseError {
    BadMagic,
    UnsupportedVersion(u16),
    Truncated,
    MalformedRecord,
    InvalidDigest,
    DuplicateSha256,
    TooManyRecords,
    LabelTooLong,
}

impl std::fmt::Display for DatabaseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMagic => formatter.write_str("invalid IOC database magic"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported IOC database version {version}")
            }
            Self::Truncated => formatter.write_str("truncated IOC database"),
            Self::MalformedRecord => formatter.write_str("malformed IOC database record"),
            Self::InvalidDigest => formatter.write_str("invalid IOC digest"),
            Self::DuplicateSha256 => formatter.write_str("duplicate SHA-256 record"),
            Self::TooManyRecords => formatter.write_str("IOC database record limit exceeded"),
            Self::LabelTooLong => formatter.write_str("IOC label exceeds the size limit"),
        }
    }
}

impl std::error::Error for DatabaseError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HashDatabase {
    feeds: Option<Arc<FeedDatabase>>,
    records: Vec<EncodedRecord>,
    imphash_index: BTreeMap<[u8; 16], Vec<usize>>,
    fuzzy_index: BTreeMap<u32, Vec<usize>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EncodedRecord {
    sha256: [u8; 32],
    imphash: Option<[u8; 16]>,
    fuzzy_hash: Option<FuzzyHash>,
    label: String,
}

impl HashDatabase {
    pub fn new(records: impl IntoIterator<Item = IocRecord>) -> Result<Self, DatabaseError> {
        let mut encoded = Vec::new();
        for record in records {
            if record.label.len() > MAX_LABEL_BYTES {
                return Err(DatabaseError::LabelTooLong);
            }
            if encoded.len() >= MAX_RECORDS {
                return Err(DatabaseError::TooManyRecords);
            }
            let sha256 = decode_digest::<32>(&record.sha256)?;
            let imphash = record
                .imphash
                .as_deref()
                .map(decode_digest::<16>)
                .transpose()?;
            encoded.push(EncodedRecord {
                sha256,
                imphash,
                fuzzy_hash: record.fuzzy_hash,
                label: record.label,
            });
        }
        encoded.sort_by_key(|record| record.sha256);
        if encoded
            .windows(2)
            .any(|pair| pair[0].sha256 == pair[1].sha256)
        {
            return Err(DatabaseError::DuplicateSha256);
        }
        Ok(Self::from_encoded(encoded))
    }

    fn from_encoded(records: Vec<EncodedRecord>) -> Self {
        let mut imphash_index: BTreeMap<[u8; 16], Vec<usize>> = BTreeMap::new();
        let mut fuzzy_index: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (index, record) in records.iter().enumerate() {
            if let Some(imphash) = record.imphash {
                imphash_index.entry(imphash).or_default().push(index);
            }
            if let Some(fuzzy) = record.fuzzy_hash {
                for &sample in fuzzy.samples() {
                    fuzzy_index.entry(sample).or_default().push(index);
                }
            }
        }
        Self {
            feeds: None,
            records,
            imphash_index,
            fuzzy_index,
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
            + self
                .feeds
                .as_ref()
                .map_or(0, |feeds| feeds.file_count() + feeds.certificate_count())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn lookup_sha256(&self, digest: &str) -> Option<IocRecord> {
        if self
            .feeds
            .as_ref()
            .is_some_and(|feeds| feeds.contains_file(digest))
        {
            return Some(IocRecord::new(
                digest.to_ascii_lowercase(),
                "local SHA-256 feed",
            ));
        }
        let digest = decode_digest::<32>(digest).ok()?;
        let index = self
            .records
            .binary_search_by_key(&digest, |record| record.sha256)
            .ok()?;
        Some(self.records[index].to_public())
    }

    pub fn with_feeds(mut self, feeds: FeedDatabase) -> Self {
        self.feeds = Some(Arc::new(feeds));
        self
    }

    pub fn contains_certificate(&self, sha256: &str) -> bool {
        self.feeds
            .as_ref()
            .is_some_and(|feeds| feeds.contains_certificate(sha256))
    }

    pub fn lookup_imphash(&self, digest: &str) -> Vec<IocRecord> {
        let Ok(digest) = decode_digest::<16>(digest) else {
            return Vec::new();
        };
        self.imphash_index
            .get(&digest)
            .into_iter()
            .flatten()
            .map(|&index| self.records[index].to_public())
            .collect()
    }

    /// Find records with at least the requested similarity. A minimum of four
    /// chunks avoids treating short, generic files as meaningful fuzzy matches.
    pub fn lookup_fuzzy(&self, fuzzy_hash: &FuzzyHash, threshold: u8) -> Vec<(IocRecord, u8)> {
        if fuzzy_hash.chunk_count() < 4 || self.records.is_empty() {
            return Vec::new();
        }
        let mut matches = Vec::new();
        self.for_each_fuzzy_candidate(
            fuzzy_hash,
            |index| {
                let known = self.records[index].fuzzy_hash?;
                let similarity = fuzzy_hash.similarity(&known);
                (similarity >= threshold).then(|| (self.records[index].to_public(), similarity))
            },
            |value| matches.push(value),
        );
        matches.sort_by(|left, right| {
            right
                .1
                .cmp(&left.1)
                .then_with(|| left.0.sha256.cmp(&right.0.sha256))
        });
        matches
    }

    /// Return only the strongest fuzzy match without allocating results for every
    /// candidate. This is the preferred path for per-file scanning.
    pub fn lookup_fuzzy_best(
        &self,
        fuzzy_hash: &FuzzyHash,
        threshold: u8,
    ) -> Option<(IocRecord, u8)> {
        if fuzzy_hash.chunk_count() < 4 || self.records.is_empty() {
            return None;
        }
        let mut best = None;
        self.for_each_fuzzy_candidate(
            fuzzy_hash,
            |index| {
                let known = self.records[index].fuzzy_hash?;
                let similarity = fuzzy_hash.similarity(&known);
                (similarity >= threshold).then_some((index, similarity))
            },
            |candidate| {
                if best.is_none_or(|current: (usize, u8)| {
                    candidate.1 > current.1 || (candidate.1 == current.1 && candidate.0 < current.0)
                }) {
                    best = Some(candidate);
                }
            },
        );
        best.map(|(index, similarity)| (self.records[index].to_public(), similarity))
    }

    /// Merge the sorted per-sample record lists without building a tree node
    /// for every distinct candidate. Record indexes were appended while walking
    /// the SHA-256-sorted records, so each list is already ordered. The heap is
    /// bounded by the query's at-most-64 samples; duplicate record indexes are
    /// emitted only once even when several samples match.
    fn for_each_fuzzy_candidate<T>(
        &self,
        fuzzy_hash: &FuzzyHash,
        mut evaluate: impl FnMut(usize) -> Option<T>,
        mut visit: impl FnMut(T),
    ) {
        let samples = fuzzy_hash.samples();
        let mut cursors = BinaryHeap::with_capacity(samples.len());
        for (sample_index, sample) in samples.iter().enumerate() {
            if let Some(indexes) = self.fuzzy_index.get(sample)
                && !indexes.is_empty()
            {
                cursors.push(Reverse((indexes[0], sample_index, 0usize)));
            }
        }

        let mut previous = None;
        while let Some(Reverse((index, sample_index, position))) = cursors.pop() {
            let indexes = &self.fuzzy_index[&samples[sample_index]];
            let next = position + 1;
            if next < indexes.len() {
                cursors.push(Reverse((indexes[next], sample_index, next)));
            }
            if previous == Some(index) {
                continue;
            }
            previous = Some(index);
            if let Some(result) = evaluate(index) {
                visit(result);
            }
        }
    }

    /// Serialize a deterministic database, preserving attached feeds (version 2).
    /// For million-record feeds, prefer `FeedDatabase::write_to` to avoid the
    /// extra output allocation that this legacy Vec-returning API requires.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(MAGIC);
        result.extend_from_slice(&if self.feeds.is_some() { 2u16 } else { VERSION }.to_le_bytes());
        result.extend_from_slice(&[0; 2]);
        result.extend_from_slice(&(self.records.len() as u32).to_le_bytes());
        result.extend_from_slice(&[0; 4]);
        for record in &self.records {
            result.extend_from_slice(&record.sha256);
            result.extend_from_slice(&record.imphash.unwrap_or([0; 16]));
            result.push(u8::from(record.imphash.is_some()));
            if let Some(fuzzy) = record.fuzzy_hash {
                let bytes = fuzzy.to_bytes();
                result.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                result.extend_from_slice(&bytes);
            } else {
                result.extend_from_slice(&0u16.to_le_bytes());
            }
            result.extend_from_slice(&(record.label.len() as u16).to_le_bytes());
            result.extend_from_slice(record.label.as_bytes());
        }
        if let Some(feeds) = &self.feeds {
            feeds
                .write_to(&mut result)
                .expect("writing a Vec cannot return an I/O error");
        }
        result
    }

    /// Parse with strict count, digest, reserved-bit, UTF-8, and length checks.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DatabaseError> {
        if bytes.len() < HEADER_LEN {
            return Err(DatabaseError::Truncated);
        }
        if &bytes[..8] != MAGIC {
            return Err(DatabaseError::BadMagic);
        }
        let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
        if version != VERSION && version != 2 {
            return Err(DatabaseError::UnsupportedVersion(version));
        }
        if bytes[10..12] != [0; 2] || bytes[16..20] != [0; 4] {
            return Err(DatabaseError::MalformedRecord);
        }
        let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        if count > MAX_RECORDS {
            return Err(DatabaseError::TooManyRecords);
        }
        let mut cursor = HEADER_LEN;
        let mut records = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let sha256: [u8; 32] = take(bytes, &mut cursor, 32)?.try_into().unwrap();
            let raw_imphash: [u8; 16] = take(bytes, &mut cursor, 16)?.try_into().unwrap();
            let flags = take(bytes, &mut cursor, 1)?[0];
            if flags & !1 != 0 || (flags == 0 && raw_imphash != [0; 16]) {
                return Err(DatabaseError::MalformedRecord);
            }
            let imphash = (flags == 1).then_some(raw_imphash);
            let fuzzy_len = read_u16(bytes, &mut cursor)? as usize;
            let fuzzy_hash = if fuzzy_len == 0 {
                None
            } else {
                Some(
                    FuzzyHash::from_bytes(take(bytes, &mut cursor, fuzzy_len)?)
                        .map_err(|_| DatabaseError::MalformedRecord)?,
                )
            };
            let label_len = read_u16(bytes, &mut cursor)? as usize;
            if label_len > MAX_LABEL_BYTES {
                return Err(DatabaseError::LabelTooLong);
            }
            let label = std::str::from_utf8(take(bytes, &mut cursor, label_len)?)
                .map_err(|_| DatabaseError::MalformedRecord)?
                .to_owned();
            records.push(EncodedRecord {
                sha256,
                imphash,
                fuzzy_hash,
                label,
            });
        }
        if (version == VERSION && cursor != bytes.len())
            || records
                .windows(2)
                .any(|pair| pair[0].sha256 >= pair[1].sha256)
        {
            return Err(DatabaseError::MalformedRecord);
        }
        let mut result = Self::from_encoded(records);
        if version == 2 {
            result.feeds = Some(Arc::new(
                FeedDatabase::read_from(&bytes[cursor..])
                    .map_err(|_| DatabaseError::MalformedRecord)?,
            ));
        }
        Ok(result)
    }
}

impl EncodedRecord {
    fn to_public(&self) -> IocRecord {
        IocRecord {
            sha256: encode_digest(&self.sha256),
            imphash: self.imphash.as_ref().map(encode_digest),
            fuzzy_hash: self.fuzzy_hash,
            label: self.label.clone(),
        }
    }
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, size: usize) -> Result<&'a [u8], DatabaseError> {
    let end = cursor.checked_add(size).ok_or(DatabaseError::Truncated)?;
    let value = bytes.get(*cursor..end).ok_or(DatabaseError::Truncated)?;
    *cursor = end;
    Ok(value)
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, DatabaseError> {
    Ok(u16::from_le_bytes(
        take(bytes, cursor, 2)?.try_into().unwrap(),
    ))
}

fn decode_digest<const N: usize>(value: &str) -> Result<[u8; N], DatabaseError> {
    if value.len() != N * 2 {
        return Err(DatabaseError::InvalidDigest);
    }
    let mut digest = [0u8; N];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        digest[index] = (decode_hex(pair[0])? << 4) | decode_hex(pair[1])?;
    }
    Ok(digest)
}

fn encode_digest<const N: usize>(digest: &[u8; N]) -> String {
    let mut result = String::with_capacity(N * 2);
    for byte in digest {
        result.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        result.push(char::from(b"0123456789abcdef"[usize::from(byte & 0xf)]));
    }
    result
}

fn decode_hex(value: u8) -> Result<u8, DatabaseError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(DatabaseError::InvalidDigest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attached_feeds_survive_database_serialization_and_share_clone_storage() {
        let files = "ab".repeat(32);
        let certificates = "cd".repeat(32);
        let feeds = FeedDatabase::from_text(files.as_bytes(), certificates.as_bytes()).unwrap();
        let db = HashDatabase::new([IocRecord::new("ef".repeat(32), "labeled")])
            .unwrap()
            .with_feeds(feeds);
        assert_eq!(db.len(), 3);
        assert!(!db.is_empty());
        let clone = db.clone();
        assert!(Arc::ptr_eq(
            db.feeds.as_ref().unwrap(),
            clone.feeds.as_ref().unwrap()
        ));
        let bytes = db.to_bytes();
        assert_eq!(&bytes[8..10], &2u16.to_le_bytes());
        let parsed = HashDatabase::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, db);
        assert_eq!(parsed.to_bytes(), bytes);
        assert!(parsed.lookup_sha256(&files).is_some());
        assert!(parsed.contains_certificate(&certificates));
        assert!(!parsed.contains_certificate(&files));
        assert!(HashDatabase::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes;
        extra.push(0);
        assert!(HashDatabase::from_bytes(&extra).is_err());
    }

    #[test]
    fn truncated_and_mutated_database_records_never_panic_or_parse_partially() {
        let bytes = HashDatabase::new([IocRecord::new("ab".repeat(32), "synthetic")])
            .unwrap()
            .to_bytes();
        for end in 0..bytes.len() {
            assert!(HashDatabase::from_bytes(&bytes[..end]).is_err(), "{end}");
        }
        for seed in 0..1024usize {
            let mut mutated = bytes.clone();
            let at = seed.wrapping_mul(17) % mutated.len();
            mutated[at] = seed as u8;
            if let Ok(db) = HashDatabase::from_bytes(&mutated) {
                assert_eq!(db.to_bytes(), mutated);
            }
        }
    }
    use crate::hashes::FuzzyHasher;

    fn fuzzy(bytes: &[u8]) -> FuzzyHash {
        let mut hash = FuzzyHasher::new();
        hash.update(bytes);
        hash.finalize()
    }

    fn record(digest: &str, imphash: &str, data: &[u8]) -> IocRecord {
        IocRecord {
            sha256: digest.into(),
            imphash: Some(imphash.into()),
            fuzzy_hash: Some(fuzzy(data)),
            label: "synthetic fixture".into(),
        }
    }

    #[test]
    fn compact_database_roundtrips_and_indexes_exact_and_fuzzy_hashes() {
        let source: Vec<u8> = (0..=255).cycle().take(24_000).collect();
        let mut changed = source.clone();
        changed.splice(8000..8000, (0..96).map(|value| value as u8));
        let known = record("ab".repeat(32).as_str(), "cd".repeat(16).as_str(), &source);
        let db = HashDatabase::new([known]).unwrap();
        let bytes = db.to_bytes();
        assert!(bytes.len() < 1024);
        let loaded = HashDatabase::from_bytes(&bytes).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded.lookup_sha256(&"AB".repeat(32)).unwrap().label,
            "synthetic fixture"
        );
        assert_eq!(loaded.lookup_imphash(&"CD".repeat(16)).len(), 1);
        assert_eq!(loaded.lookup_fuzzy(&fuzzy(&changed), 80).len(), 1);
        assert!(loaded.lookup_fuzzy(&fuzzy(b"unrelated"), 80).is_empty());
        assert_eq!(HashDatabase::from_bytes(&bytes).unwrap().to_bytes(), bytes);
    }

    #[test]
    fn merged_fuzzy_candidates_match_reference_with_shared_and_duplicate_samples() {
        let base: Vec<u8> = (0..=255).cycle().take(24_000).collect();
        let records: Vec<_> = (0..96usize)
            .map(|index| {
                let mut bytes = base.clone();
                let at = (index * 173) % (bytes.len() - 32);
                bytes[at..at + 8].copy_from_slice(&(index as u64).to_le_bytes());
                let digest = format!("{index:064x}");
                let mut record = IocRecord::new(digest, format!("fixture {index}"));
                record.fuzzy_hash = Some(fuzzy(&bytes));
                record
            })
            .collect();
        let database = HashDatabase::new(records).unwrap();

        for query_index in (0..96usize).step_by(7) {
            let mut bytes = base.clone();
            let at = (query_index * 173) % (bytes.len() - 32);
            bytes[at..at + 8].copy_from_slice(&(query_index as u64).to_le_bytes());
            let query = fuzzy(&bytes);
            let threshold = 65;
            let mut expected: Vec<_> = database
                .records
                .iter()
                .filter_map(|record| {
                    let known = record.fuzzy_hash?;
                    let similarity = query.similarity(&known);
                    (similarity >= threshold).then(|| (record.to_public(), similarity))
                })
                .collect();
            expected.sort_by(|left, right| {
                right
                    .1
                    .cmp(&left.1)
                    .then_with(|| left.0.sha256.cmp(&right.0.sha256))
            });

            assert_eq!(database.lookup_fuzzy(&query, threshold), expected);
            assert_eq!(
                database.lookup_fuzzy_best(&query, threshold),
                expected.first().cloned()
            );
        }
    }

    #[test]
    fn rejects_duplicate_invalid_and_malformed_database_records() {
        let duplicate = IocRecord::new("00".repeat(32), "duplicate");
        assert_eq!(
            HashDatabase::new([duplicate.clone(), duplicate]),
            Err(DatabaseError::DuplicateSha256)
        );
        assert_eq!(
            HashDatabase::new([IocRecord::new("xyz", "bad")]),
            Err(DatabaseError::InvalidDigest)
        );
        assert_eq!(
            HashDatabase::from_bytes(b"bad"),
            Err(DatabaseError::Truncated)
        );
        let mut bytes = HashDatabase::new([]).unwrap().to_bytes();
        bytes[0] ^= 0xff;
        assert_eq!(
            HashDatabase::from_bytes(&bytes),
            Err(DatabaseError::BadMagic)
        );
    }
}
