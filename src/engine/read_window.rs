//! A bounded read-only window which preserves its cache across absolute seeks.
//! Parsers frequently revisit adjacent small fields; a normal buffered reader
//! invalidates its buffer on those seeks. Storage borrows the worker hash buffer.
use std::io::{self, Read, Seek, SeekFrom};

pub(super) struct ReadWindow<'a, R> {
    inner: &'a mut R,
    buffer: &'a mut [u8],
    position: u64,
    start: u64,
    filled: usize,
}

impl<'a, R> ReadWindow<'a, R> {
    pub fn new(inner: &'a mut R, buffer: &'a mut [u8]) -> Self {
        assert!(!buffer.is_empty());
        let size = buffer.len().min(16 * 1024);
        Self {
            inner,
            buffer: &mut buffer[..size],
            position: 0,
            start: 0,
            filled: 0,
        }
    }
}

impl<R: Read + Seek> Read for ReadWindow<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let relative = self.position.checked_sub(self.start);
        if let Some(relative) = relative.filter(|&n| n < self.filled as u64) {
            let offset = relative as usize;
            let count = output.len().min(self.filled - offset);
            output[..count].copy_from_slice(&self.buffer[offset..offset + count]);
            self.position += count as u64;
            return Ok(count);
        }
        self.inner.seek(SeekFrom::Start(self.position))?;
        // Large sequential requests already have caller-owned storage. Keep
        // any previous window for later backward seeks instead of copying twice.
        if output.len() >= self.buffer.len() {
            let count = self.inner.read(output)?;
            self.position += count as u64;
            return Ok(count);
        }
        self.filled = 0;
        self.start = self.position;
        self.filled = self.inner.read(self.buffer)?;
        let count = output.len().min(self.filled);
        output[..count].copy_from_slice(&self.buffer[..count]);
        self.position += count as u64;
        Ok(count)
    }
}

impl<R: Seek> Seek for ReadWindow<'_, R> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.position = match from {
            SeekFrom::Start(position) => position,
            SeekFrom::Current(delta) => self
                .position
                .checked_add_signed(delta)
                .ok_or(io::ErrorKind::InvalidInput)?,
            SeekFrom::End(delta) => self.inner.seek(SeekFrom::End(delta))?,
        };
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[derive(Default)]
    struct Counted {
        data: Cursor<Vec<u8>>,
        reads: usize,
        seeks: usize,
        interrupt: bool,
    }
    impl Read for Counted {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if std::mem::take(&mut self.interrupt) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.data.read(output)
        }
    }
    impl Seek for Counted {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            self.seeks += 1;
            self.data.seek(from)
        }
    }

    #[test]
    fn adjacent_and_backward_field_reads_share_one_io_window() {
        let mut source = Counted {
            data: Cursor::new((0..=255).cycle().take(65_536).collect()),
            ..Default::default()
        };
        let mut scratch = vec![0; 64 * 1024];
        let mut reader = ReadWindow::new(&mut source, &mut scratch);
        for offset in [0, 46, 12, 4096, 16_380, 0] {
            reader.seek(SeekFrom::Start(offset)).unwrap();
            let mut value = [0; 4];
            reader.read_exact(&mut value).unwrap();
            assert_eq!(value, std::array::from_fn(|i| (offset + i as u64) as u8));
        }
        assert_eq!(source.reads, 1);
        assert_eq!(source.seeks, 1);
    }

    #[test]
    fn reads_and_seeks_match_cursor_through_boundaries_eof_and_bypass() {
        for size in [1, 7, 64, 1024] {
            let data: Vec<_> = (0..=255).cycle().take(2049).collect();
            let mut source = Cursor::new(data.clone());
            let mut oracle = Cursor::new(data);
            let mut scratch = vec![0; size];
            let mut reader = ReadWindow::new(&mut source, &mut scratch);
            for position in [0, 5, 2048, 2049, 4096, 1, 1023, 1024, 0] {
                assert_eq!(
                    reader.seek(SeekFrom::Start(position)).unwrap(),
                    oracle.seek(SeekFrom::Start(position)).unwrap()
                );
                for count in [0, 1, 3, 100, 4096] {
                    let mut actual = vec![0; count];
                    let mut expected = vec![0; count];
                    // Read is permitted to return a short cache hit. Compare
                    // exactly the bytes it promises and the resulting cursor.
                    let n = reader.read(&mut actual).unwrap();
                    oracle.read_exact(&mut expected[..n]).unwrap();
                    assert_eq!(&actual[..n], &expected[..n]);
                    assert_eq!(reader.stream_position().unwrap(), oracle.position());
                }
            }
            assert_eq!(
                reader.seek(SeekFrom::End(-5)).unwrap(),
                oracle.seek(SeekFrom::End(-5)).unwrap()
            );
            assert_eq!(
                reader.seek(SeekFrom::Current(-2)).unwrap(),
                oracle.seek(SeekFrom::Current(-2)).unwrap()
            );
            assert!(reader.seek(SeekFrom::Current(-10_000)).is_err());
        }
    }

    #[test]
    fn interrupted_window_fill_retries_without_exposing_stale_bytes() {
        let mut source = Counted {
            data: Cursor::new(b"abcdefghijklmnop".to_vec()),
            interrupt: true,
            ..Default::default()
        };
        let mut scratch = [0; 8];
        let mut reader = ReadWindow::new(&mut source, &mut scratch);
        let mut output = [0; 4];
        reader.read_exact(&mut output).unwrap();
        assert_eq!(&output, b"abcd");
        reader.seek(SeekFrom::Start(12)).unwrap();
        reader.read_exact(&mut output).unwrap();
        assert_eq!(&output, b"mnop");
        assert_eq!(reader.read(&mut output).unwrap(), 0);
    }
}
