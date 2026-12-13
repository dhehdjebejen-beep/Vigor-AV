//! Lock-free read/completion counters for desktop telemetry. No paths or file bytes
//! are retained; a snapshot is observational, not a scan-completeness claim.
use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{FileStatus, FileVerdict};

#[derive(Debug, Default)]
pub struct ScanProgress {
    scanned: AtomicU64,
    skipped: AtomicU64,
    errors: AtomicU64,
    bytes: AtomicU64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProgressSnapshot {
    pub scanned: u64,
    pub skipped: u64,
    pub errors: u64,
    pub bytes: u64,
}

impl ScanProgress {
    pub fn snapshot(&self) -> ProgressSnapshot {
        ProgressSnapshot {
            scanned: self.scanned.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
        }
    }

    pub(super) fn record(&self, verdict: &FileVerdict) {
        let counter = match verdict.status {
            FileStatus::Scanned => &self.scanned,
            FileStatus::Skipped(_) => &self.skipped,
            FileStatus::Error(_) => &self.errors,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }
}

/// Counts only the primary streaming read, including limit probes and reads
/// followed by cancellation. Batch atomics so tiny read buffers do not contend
/// on every chunk; the final remainder is always published before the verdict.
pub(super) struct ProgressReader<'a, R> {
    inner: R,
    progress: &'a ScanProgress,
    pending: u64,
}

const BYTE_BATCH: u64 = 256 * 1024;

impl<'a, R> ProgressReader<'a, R> {
    pub fn new(inner: R, progress: &'a ScanProgress) -> Self {
        Self {
            inner,
            progress,
            pending: 0,
        }
    }

    fn flush(&mut self) {
        if self.pending != 0 {
            self.progress
                .bytes
                .fetch_add(self.pending, Ordering::Relaxed);
            self.pending = 0;
        }
    }
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.pending += read as u64;
        if self.pending >= BYTE_BATCH || read == 0 {
            self.flush();
        }
        Ok(read)
    }
}

impl<R> Drop for ProgressReader<'_, R> {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::engine::{CancellationToken, SkipReason, stream};

    #[test]
    fn primary_read_publishes_bytes_before_completion_without_double_counting() {
        let progress = ScanProgress::default();
        let bytes = vec![b'x'; BYTE_BATCH as usize + 7];
        let mut reader = ProgressReader::new(Cursor::new(&bytes), &progress);
        let mut live_bytes = false;
        let read = stream::hash_reader_with_observer(
            &mut reader,
            &mut [0; 4096],
            bytes.len() as u64,
            &CancellationToken::new(),
            |_| {
                let snapshot = progress.snapshot();
                live_bytes |= snapshot.bytes >= BYTE_BATCH;
                assert_eq!(snapshot.scanned, 0);
            },
        );
        assert!(live_bytes);
        assert!(read.hashes.is_ok());
        drop(reader);
        assert_eq!(progress.snapshot().bytes, read.bytes_read);
        let mut verdict =
            FileVerdict::new("inert.bin".into(), read.bytes_read, FileStatus::Scanned);
        verdict.bytes_scanned = read.bytes_read;
        progress.record(&verdict);
        assert_eq!(progress.snapshot().scanned, 1);
        assert_eq!(progress.snapshot().bytes, bytes.len() as u64);
    }

    #[test]
    fn limit_probe_and_cancellation_flush_remainders_without_complete_hashes() {
        let progress = ScanProgress::default();
        let mut reader = ProgressReader::new(Cursor::new(b"ordinary"), &progress);
        let read = stream::hash_reader(&mut reader, &mut [0; 64], 3, &CancellationToken::new());
        assert!(matches!(read.hashes, Err(stream::ReadFailure::TooLarge)));
        assert_eq!(read.bytes_read, 4);
        drop(reader);
        assert_eq!(progress.snapshot().bytes, 4);

        struct CancellingReader(CancellationToken);
        impl Read for CancellingReader {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                output[0] = b'x';
                self.0.cancel();
                Ok(1)
            }
        }
        let token = CancellationToken::new();
        let mut reader = ProgressReader::new(CancellingReader(token.clone()), &progress);
        let read = stream::hash_reader(&mut reader, &mut [0; 8], 8, &token);
        assert!(matches!(read.hashes, Err(stream::ReadFailure::Cancelled)));
        drop(reader);
        assert_eq!(progress.snapshot().bytes, 5);
        let mut verdict = FileVerdict::new(
            "cancelled.bin".into(),
            8,
            FileStatus::Skipped(SkipReason::Cancelled),
        );
        verdict.bytes_scanned = read.bytes_read;
        progress.record(&verdict);
        assert_eq!(progress.snapshot().bytes, 5);
        assert_eq!(progress.snapshot().skipped, 1);
    }

    #[test]
    fn interrupted_or_failed_reads_never_invent_or_lose_bytes() {
        struct BrokenReader(usize);
        impl Read for BrokenReader {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(io::ErrorKind::Interrupted.into()),
                    2 => {
                        output[..3].copy_from_slice(b"abc");
                        Ok(3)
                    }
                    _ => Err(io::ErrorKind::PermissionDenied.into()),
                }
            }
        }
        let progress = ScanProgress::default();
        let mut reader = ProgressReader::new(BrokenReader(0), &progress);
        let read = stream::hash_reader(&mut reader, &mut [0; 8], 8, &CancellationToken::new());
        assert_eq!(read.bytes_read, 3);
        assert!(matches!(read.hashes, Err(stream::ReadFailure::Io(_))));
        drop(reader);
        assert_eq!(progress.snapshot().bytes, 3);
        assert_eq!(progress.snapshot().scanned, 0);
    }

    #[test]
    fn parallel_short_reads_share_exact_cumulative_counters() {
        let progress = ScanProgress::default();
        std::thread::scope(|scope| {
            for _ in 0..2 {
                let progress = &progress;
                scope.spawn(move || {
                    for _ in 0..64 {
                        let mut reader =
                            ProgressReader::new(Cursor::new(b"ordinary text"), progress);
                        let read = stream::hash_reader(
                            &mut reader,
                            &mut [0; 3],
                            13,
                            &CancellationToken::new(),
                        );
                        assert!(read.hashes.is_ok());
                        drop(reader);
                        let mut verdict =
                            FileVerdict::new("inert.txt".into(), 13, FileStatus::Scanned);
                        verdict.bytes_scanned = read.bytes_read;
                        progress.record(&verdict);
                    }
                });
            }
        });
        assert_eq!(
            progress.snapshot(),
            ProgressSnapshot {
                scanned: 128,
                bytes: 128 * 13,
                ..Default::default()
            }
        );
    }
}
