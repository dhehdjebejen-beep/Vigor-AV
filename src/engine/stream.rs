use std::io::{self, Read};

use crate::hashes::{FileHashes, StreamingHasher};

use super::CancellationToken;

#[derive(Debug)]
pub(super) enum ReadFailure {
    TooLarge,
    Cancelled,
    Io(io::Error),
}

#[derive(Debug)]
pub(super) struct ReadResult {
    pub bytes_read: u64,
    pub hashes: Result<FileHashes, ReadFailure>,
}

/// Hash immutable in-memory input directly, avoiding a scratch-buffer allocation
/// and a second copy through `Cursor::read`. Cancellation is checked once per
/// chunk so large uploads remain responsive.
pub(super) fn hash_bytes(bytes: &[u8], cancellation: &CancellationToken) -> ReadResult {
    const CHUNK_SIZE: usize = 256 * 1024;

    let mut hasher = StreamingHasher::new();
    let mut bytes_read = 0u64;
    let mut offset = 0usize;
    let hashes = loop {
        if cancellation.is_cancelled() {
            break Err(ReadFailure::Cancelled);
        }
        let Some(rest) = bytes.get(offset..) else {
            break Ok(hasher.finalize());
        };
        if rest.is_empty() {
            break Ok(hasher.finalize());
        }
        let chunk = &rest[..rest.len().min(CHUNK_SIZE)];
        hasher.update(chunk);
        offset += chunk.len();
        bytes_read = offset as u64;
    };
    ReadResult { bytes_read, hashes }
}

/// At most `limit + 1` bytes are read, with the extra byte used only to detect
/// growth past the limit. Partial digests are never returned as complete hashes.
pub(super) fn hash_reader(
    reader: &mut impl Read,
    buffer: &mut [u8],
    limit: u64,
    cancellation: &CancellationToken,
) -> ReadResult {
    hash_reader_with_observer(reader, buffer, limit, cancellation, |_| {})
}

/// Hashes one bounded stream and forwards each accepted chunk to an optional
/// lightweight observer. The observer cannot retain or reread the source.
pub(super) fn hash_reader_with_observer(
    reader: &mut impl Read,
    buffer: &mut [u8],
    limit: u64,
    cancellation: &CancellationToken,
    mut observe: impl FnMut(&[u8]),
) -> ReadResult {
    debug_assert!(!buffer.is_empty());
    let mut hasher = StreamingHasher::new();
    let mut bytes_read = 0u64;
    let hashes = loop {
        if cancellation.is_cancelled() {
            break Err(ReadFailure::Cancelled);
        }
        let remaining = limit.saturating_sub(bytes_read);
        let count = if remaining < buffer.len() as u64 {
            remaining as usize + 1
        } else {
            buffer.len()
        };
        let read = match reader.read(&mut buffer[..count]) {
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => break Err(ReadFailure::Io(error)),
        };
        bytes_read = match bytes_read.checked_add(read as u64) {
            Some(total) => total,
            None => break Err(ReadFailure::TooLarge),
        };
        if cancellation.is_cancelled() {
            break Err(ReadFailure::Cancelled);
        }
        if bytes_read > limit {
            break Err(ReadFailure::TooLarge);
        }
        if read == 0 {
            break Ok(hasher.finalize());
        }
        observe(&buffer[..read]);
        hasher.update(&buffer[..read]);
    };
    ReadResult { bytes_read, hashes }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn empty_and_exact_limit_inputs_have_complete_hashes() {
        for data in [&b""[..], &b"abc"[..]] {
            for buffer_size in [1, 2, 64] {
                let result = hash_reader(
                    &mut Cursor::new(data),
                    &mut vec![0; buffer_size],
                    data.len() as u64,
                    &CancellationToken::new(),
                );
                let mut expected = StreamingHasher::new();
                expected.update(data);
                assert_eq!(result.hashes.unwrap(), expected.finalize());
                assert_eq!(result.bytes_read, data.len() as u64);
            }
        }
    }

    #[test]
    fn limit_checks_detect_growing_streams_and_read_only_one_probe_byte() {
        for (limit, expected) in [(0, 1), (2, 3), (5, 6)] {
            let result = hash_reader(
                &mut Cursor::new(b"abcdefghi"),
                &mut [0; 64],
                limit,
                &CancellationToken::new(),
            );
            assert!(matches!(result.hashes, Err(ReadFailure::TooLarge)));
            assert_eq!(result.bytes_read, expected);
        }
    }

    #[test]
    fn interrupted_and_short_reads_are_retried() {
        struct ShortReader {
            bytes: Cursor<&'static [u8]>,
            interrupted: bool,
        }
        impl Read for ShortReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.bytes.read(&mut buffer[..1])
            }
        }
        let mut reader = ShortReader {
            bytes: Cursor::new(b"abc"),
            interrupted: false,
        };
        let result = hash_reader(
            &mut reader,
            &mut [0; 16],
            u64::MAX,
            &CancellationToken::new(),
        );
        assert_eq!(result.bytes_read, 3);
        assert_eq!(
            result.hashes.unwrap().sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn read_errors_preserve_progress_without_returning_hashes() {
        struct BrokenReader(bool);
        impl Read for BrokenReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.0 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                self.0 = true;
                buffer[0] = b'x';
                Ok(1)
            }
        }
        let result = hash_reader(
            &mut BrokenReader(false),
            &mut [0; 8],
            10,
            &CancellationToken::new(),
        );
        assert_eq!(result.bytes_read, 1);
        assert!(matches!(result.hashes, Err(ReadFailure::Io(error))
            if error.kind() == io::ErrorKind::PermissionDenied));
    }

    #[test]
    fn cancellation_during_a_read_discards_partial_hashes() {
        struct CancellingReader(CancellationToken);
        impl Read for CancellingReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                buffer[0] = b'x';
                self.0.cancel();
                Ok(1)
            }
        }
        let token = CancellationToken::new();
        let result = hash_reader(
            &mut CancellingReader(token.clone()),
            &mut [0; 4],
            10,
            &token,
        );
        assert_eq!(result.bytes_read, 1);
        assert!(matches!(result.hashes, Err(ReadFailure::Cancelled)));
    }

    #[test]
    fn pre_cancelled_reader_is_never_read() {
        struct MustNotRead;
        impl Read for MustNotRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("unexpected read")
            }
        }
        let token = CancellationToken::new();
        token.cancel();
        let result = hash_reader(&mut MustNotRead, &mut [0; 1], 10, &token);
        assert_eq!(result.bytes_read, 0);
        assert!(matches!(result.hashes, Err(ReadFailure::Cancelled)));
    }

    #[test]
    fn memory_hashes_match_streaming_hashes_without_a_copy_buffer() {
        for length in [0, 1, 64, 256 * 1024, 256 * 1024 + 17, 1024 * 1024] {
            let bytes: Vec<u8> = (0..=255).cycle().take(length).collect();
            let result = hash_bytes(&bytes, &CancellationToken::new());
            let mut expected = StreamingHasher::new();
            expected.update(&bytes);
            assert_eq!(result.bytes_read, length as u64);
            assert_eq!(result.hashes.unwrap(), expected.finalize());
        }
    }

    #[test]
    fn memory_hashing_observes_cancellation_even_for_empty_input() {
        let token = CancellationToken::new();
        token.cancel();
        let result = hash_bytes(b"", &token);
        assert_eq!(result.bytes_read, 0);
        assert!(matches!(result.hashes, Err(ReadFailure::Cancelled)));
    }
}
