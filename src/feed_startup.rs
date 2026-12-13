//! Load and authenticate the exact feed bytes consumed by the binary decoder.
//! The feed index stays bounded by its existing decoder; no second copy or
//! preliminary whole-file hashing pass is needed.

use std::{
    fs,
    io::{self, BufReader, Read},
    path::{Path, PathBuf},
};

use vigor_scanner::{
    db::FeedDatabase,
    hardening::{DatabaseManifestPin, open_read_only_regular},
    hashes::Sha256,
};

pub struct LoadedFeed {
    pub database: FeedDatabase,
    pub anchored: bool,
}

pub fn load(path: &Path, fallback_pin: Option<&str>) -> io::Result<LoadedFeed> {
    vigor_scanner::hardening::reject_link_ancestors(path)?;
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(".manifest");
    let sidecar = PathBuf::from(sidecar);
    // Keep the pin locked for the entire single-pass decode, just like the
    // general integrity verifier. A parsed pin must not outlive its identity.
    let mut manifest = match fs::symlink_metadata(&sidecar) {
        Ok(_) => Some(DatabaseManifestPin::open(&sidecar)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let expected = match manifest.as_ref() {
        Some(pin) => Some(pin.expected_sha256().to_owned()),
        None => fallback_pin.map(normalize_digest).transpose()?,
    };
    let mut file = open_read_only_regular(path)?;
    let before = file.metadata()?;
    let database = decode(
        BufReader::with_capacity(64 * 1024, &mut file),
        expected.as_deref(),
    )?;
    let after = file.metadata()?;
    if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "database changed while loading",
        ));
    }
    if let Some(manifest) = manifest.as_mut() {
        manifest.verify_unchanged()?;
    }
    Ok(LoadedFeed {
        database,
        anchored: expected.is_some(),
    })
}

fn decode(reader: impl Read, expected: Option<&str>) -> io::Result<FeedDatabase> {
    let mut reader = DigestReader {
        inner: reader,
        hash: expected.map(|_| Sha256::new()),
    };
    // The decoder checks all counts, canonical indexes and EOF before any
    // database can become visible to scan workers.
    let database = FeedDatabase::read_from(&mut reader)?;
    if let (Some(expected), Some(hash)) = (expected, reader.hash) {
        let actual: String = hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "database integrity check failed",
            ));
        }
    }
    Ok(database)
}

struct DigestReader<R> {
    inner: R,
    hash: Option<Sha256>,
}

impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(output)?;
        if let Some(hash) = self.hash.as_mut() {
            hash.update(&output[..count]);
        }
        Ok(count)
    }
}

fn normalize_digest(value: &str) -> io::Result<String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected SHA-256 must be 64 hexadecimal characters",
        ));
    }
    Ok(value.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn verified_decoder_reads_each_byte_once_and_preserves_both_namespaces() {
        let file = "01".repeat(32);
        let certificate = "ab".repeat(32);
        let database = FeedDatabase::from_text(file.as_bytes(), certificate.as_bytes()).unwrap();
        let mut bytes = Vec::new();
        database.write_to(&mut bytes).unwrap();
        let mut hash = Sha256::new();
        hash.update(&bytes);
        let pin: String = hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        for chunk_size in [1, 7, 64 * 1024] {
            struct ShortReader<'a> {
                input: &'a [u8],
                count: usize,
                chunk: usize,
            }
            impl Read for ShortReader<'_> {
                fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                    let limit = output.len().min(self.chunk);
                    let count = self.input.read(&mut output[..limit])?;
                    self.count += count;
                    Ok(count)
                }
            }
            let mut reader = ShortReader {
                input: &bytes,
                count: 0,
                chunk: chunk_size,
            };
            let loaded = decode(&mut reader, Some(&pin.to_uppercase())).unwrap();
            assert!(loaded.contains_file(&file));
            assert!(loaded.contains_certificate(&certificate));
            assert!(!loaded.contains_file(&certificate));
            assert_eq!(reader.count, bytes.len());
        }
        assert!(decode(Cursor::new(&bytes), Some(&"0".repeat(64))).is_err());
        bytes.push(0);
        assert!(decode(Cursor::new(&bytes), None).is_err());
    }
}
