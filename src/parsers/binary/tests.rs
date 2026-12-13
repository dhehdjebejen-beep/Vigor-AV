use super::*;
use crate::parsers::{
    archive::ArchiveInspector, elf::ElfAnalyzer, macho::MachOAnalyzer, test_support::*,
};
use std::cell::Cell;

#[test]
fn borrowed_ranges_use_no_io_and_cannot_bypass_bounds_budgets_or_cancellation() {
    use std::borrow::Cow;
    let data = [1, 2, 3, 4];
    let mut reader = io::Cursor::new(data);
    let mut source = Source::new(&mut reader, 4, &|| false);
    let bytes = source.view(1, 2, Some(&data)).unwrap();
    assert!(matches!(bytes, Cow::Borrowed(_)));
    assert_eq!(bytes.as_ref(), [2, 3]);
    assert_eq!(source.reader.position(), 0);
    assert_eq!(source.reads, 2);
    assert!(matches!(source.view(1, 2, None).unwrap(), Cow::Owned(_)));
    for (offset, size, backing) in [
        (u64::MAX, 1, &data[..]),
        (3, 2, &data[..]),
        (2, 2, &data[..3]),
    ] {
        assert_eq!(
            source.view(offset, size, Some(backing)).unwrap_err().kind,
            AnalysisErrorKind::Malformed
        );
    }
    source.reads = 128 * 1024 * 1024 - 1;
    source.view(0, 1, Some(&data)).unwrap();
    assert_eq!(
        source.view(0, 1, Some(&data)).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    assert_eq!(
        source
            .view(0, 32 * 1024 * 1024 + 1, Some(&data))
            .unwrap_err()
            .kind,
        AnalysisErrorKind::LimitExceeded
    );
    let mut cancelled = Source::new(&mut reader, 4, &|| true);
    assert_eq!(
        cancelled.view(0, 1, Some(&data)).unwrap_err().kind,
        AnalysisErrorKind::Cancelled
    );
}

#[test]
fn owned_reads_reject_exhausted_budgets_and_cancellation_before_io() {
    let mut reader = io::Cursor::new(vec![0; 64]);
    let mut source = Source::new(&mut reader, 64, &|| false);
    source.reads = 128 * 1024 * 1024 - 3;
    assert_eq!(
        source.bytes(0, 4).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    assert_eq!(source.reader.position(), 0);
    assert_eq!(source.bytes(0, 3).unwrap(), [0; 3]);
    assert_eq!(source.remaining_read_budget(), 0);
    assert_eq!(
        source.bytes(3, 1).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    let mut source = Source::new(&mut reader, 64, &|| true);
    assert_eq!(
        source.bytes(0, 32).unwrap_err().kind,
        AnalysisErrorKind::Cancelled
    );
    assert_eq!(source.reader.position(), 3);
}

struct ShortReader {
    data: io::Cursor<Vec<u8>>,
    interrupted: bool,
    max_request: usize,
}
impl Read for ShortReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(buffer.len() <= 16 * 1024);
        self.max_request = self.max_request.max(buffer.len());
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buffer.len().min(7);
        self.data.read(&mut buffer[..n])
    }
}
impl Seek for ShortReader {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.data.seek(position)
    }
}

#[test]
fn every_new_analyzer_handles_short_interrupted_and_bounded_reads() {
    for kind in 0..3 {
        let data = match kind {
            0 => elf(true, false),
            1 => macho(false, true),
            _ => zip(&[ZipEntry::stored("large.txt", &vec![b'x'; 100_000])]),
        };
        let size = data.len() as u64;
        let mut reader = ShortReader {
            data: io::Cursor::new(data),
            interrupted: false,
            max_request: 0,
        };
        match kind {
            0 => {
                ElfAnalyzer::analyze_reader(&mut reader, size).unwrap();
            }
            1 => {
                MachOAnalyzer::analyze_reader(&mut reader, size).unwrap();
            }
            _ => {
                assert!(
                    ArchiveInspector::analyze_reader(&mut reader, size)
                        .unwrap()
                        .complete
                );
            }
        }
        assert!(reader.interrupted);
        assert!(reader.max_request <= 16 * 1024);
    }
}

#[test]
fn io_errors_are_never_misreported_as_malformed() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    impl Seek for Broken {
        fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
            Ok(0)
        }
    }
    for error in [
        ElfAnalyzer::analyze_reader(&mut Broken, 100).unwrap_err(),
        MachOAnalyzer::analyze_reader(&mut Broken, 100).unwrap_err(),
        ArchiveInspector::analyze_reader(&mut Broken, 100).unwrap_err(),
    ] {
        assert_eq!(
            error.kind,
            AnalysisErrorKind::Io(io::ErrorKind::PermissionDenied)
        );
    }
}

#[test]
fn overflowing_ranges_and_cumulative_read_budgets_are_checked() {
    let mut data = io::Cursor::new(vec![0; 32]);
    let mut source = Source::new(&mut data, 32, &|| false);
    assert_eq!(
        source.range(u64::MAX, 1).unwrap_err().kind,
        AnalysisErrorKind::Malformed
    );
    assert_eq!(
        source.range(1, u64::MAX).unwrap_err().kind,
        AnalysisErrorKind::Malformed
    );
    source.reads = 128 * 1024 * 1024 - 1;
    source.read::<1>(0).unwrap();
    assert_eq!(
        source.read::<1>(0).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn cancellation_during_reading_and_inflation_is_cooperative() {
    let data = elf(true, false);
    let length = data.len() as u64;
    let checks = Cell::new(0);
    let cancel = || {
        checks.set(checks.get() + 1);
        checks.get() > 12
    };
    let error =
        ElfAnalyzer::analyze_reader_with(&mut io::Cursor::new(data), length, &cancel).unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::Cancelled);
    let data = zip(&[ZipEntry::deflated("large", &vec![1; 100_000])]);
    let length = data.len() as u64;
    let checks = Cell::new(0);
    let cancel = || {
        checks.set(checks.get() + 1);
        checks.get() > 30
    };
    let error = ArchiveInspector::analyze_reader_with(
        &mut io::Cursor::new(data),
        length,
        &Default::default(),
        &cancel,
    )
    .unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::Cancelled);
}
