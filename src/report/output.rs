//! Fixed-size buffering, including borrowed fields larger than the buffer.
use std::io::{self, Write};

const BUFFER_BYTES: usize = 16 * 1024;

pub(super) fn buffered<W: Write + ?Sized>(
    out: &mut W,
    render: impl FnOnce(&mut io::BufWriter<BoundedWriter<'_, W>>) -> io::Result<()>,
) -> io::Result<()> {
    let mut buffer = io::BufWriter::with_capacity(BUFFER_BYTES, BoundedWriter { out });
    let result = render(&mut buffer).and_then(|()| buffer.flush());
    // BufWriter's destructor retries pending writes even after a write error or
    // a serializer failure. Discard that pending tail explicitly: only a fully
    // successful export may flush it, and the first error must stop all I/O.
    let _ = buffer.into_parts();
    result
}

pub(super) struct BoundedWriter<'a, W: Write + ?Sized> {
    out: &'a mut W,
}

impl<W: Write + ?Sized> Write for BoundedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // BufWriter passes large slices directly to its inner writer. Return
        // a bounded partial write so write_all also splits those borrowed fields
        // without allocating, copying, or requiring UTF-8 character boundaries.
        self.out.write(&bytes[..bytes.len().min(BUFFER_BYTES)])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
