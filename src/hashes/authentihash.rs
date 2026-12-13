//! Bounded SHA-256 Authenticode image hashing for PE32/PE32+ files.
//! The checksum, security-directory entry and trailing certificate table are
//! excluded. This is a content fingerprint, not signature validation or trust.
use super::{Sha256, hex};
use std::io::{self, Cursor, Read, Seek, SeekFrom};

const MAX_FILE: u64 = 128 * 1024 * 1024;
const MAX_SECTIONS: usize = 96;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthentihashError {
    NotPe,
    Malformed,
    LimitExceeded,
    /// Gapped/overlapping raw sections or a non-trailing certificate table have
    /// ambiguous image coverage; no normalized fingerprint is asserted.
    UnsupportedLayout,
    /// Caller-owned hashing storage must contain at least one byte.
    EmptyBuffer,
    Io(io::ErrorKind),
}

impl std::fmt::Display for AuthentihashError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotPe => "not a PE image",
            Self::Malformed => "malformed PE image hash layout",
            Self::LimitExceeded => "image hash exceeds the 128 MiB or 96-section limit",
            Self::UnsupportedLayout => {
                "image hash requires contiguous raw sections and a trailing certificate table"
            }
            Self::Io(_) => "could not read the complete image hash input",
            Self::EmptyBuffer => "image hashing requires a nonempty read buffer",
        })
    }
}
impl std::error::Error for AuthentihashError {}
impl From<io::Error> for AuthentihashError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Authenticode SHA-256 for a canonical file layout, up to 128 MiB. Neither a
/// certificate table nor equality of this digest establishes a valid signer.
pub fn authentihash(bytes: &[u8]) -> Result<String, AuthentihashError> {
    authentihash_bytes(bytes).map(|digest| hex(&digest))
}

/// The same bounded image fingerprint without allocating a hexadecimal string.
/// Digest equality does not validate a certificate or establish publisher trust.
pub fn authentihash_bytes(bytes: &[u8]) -> Result<[u8; 32], AuthentihashError> {
    let layout = image_layout(&mut Cursor::new(bytes), bytes.len() as u64)?;
    let mut digest = Sha256::new();
    for (start, end) in layout.ranges() {
        // Layout validation bounds every range by this slice's length. Hash
        // borrowed image bytes directly, without copying them through an I/O
        // buffer just because the in-memory API shares reader validation.
        digest.update(&bytes[start as usize..end as usize]);
    }
    Ok(digest.finalize())
}

/// Hash a seekable, read-only file with a 64 KiB buffer. The supplied length
/// must be the complete observed file length; callers should ensure stability.
/// Unusual layouts are rejected explicitly rather than silently hashing a
/// different set of bytes than the Authenticode image-hash algorithm.
pub fn authentihash_reader(
    reader: &mut (impl Read + Seek),
    length: u64,
) -> Result<String, AuthentihashError> {
    authentihash_reader_with_buffer(reader, length, &mut [0; 64 * 1024])
}

/// Reuse caller-owned storage when hashing multiple images. Any nonempty buffer
/// is supported; at most its first 64 KiB is used. Layout validation retains its
/// fixed storage and the same 128 MiB limit, independent of this buffer's size.
/// Errors never publish a partial digest. This does not validate a signer.
pub fn authentihash_reader_with_buffer(
    reader: &mut (impl Read + Seek),
    length: u64,
    buffer: &mut [u8],
) -> Result<String, AuthentihashError> {
    authentihash_reader_bytes_with_buffer(reader, length, buffer).map(|digest| hex(&digest))
}

/// Reuse read storage and return the raw digest for repeated candidate lookups.
/// The validation, read bounds and errors match [`authentihash_reader_with_buffer`].
/// No certificate contents are read by the hashing pass or treated as trusted.
pub fn authentihash_reader_bytes_with_buffer(
    reader: &mut (impl Read + Seek),
    length: u64,
    buffer: &mut [u8],
) -> Result<[u8; 32], AuthentihashError> {
    if buffer.is_empty() {
        return Err(AuthentihashError::EmptyBuffer);
    }
    let capacity = buffer.len().min(64 * 1024);
    let buffer = &mut buffer[..capacity];
    let layout = image_layout(reader, length)?;
    let mut digest = Sha256::new();
    let content_end = layout.content_end;
    let tail_start = layout.security.map_or(layout.checksum + 4, |at| at + 8);
    let ranges = layout.ranges();
    let mut range_index = 0;
    // Read the image once in ascending order. Skipping the two tiny excluded
    // header fields within each buffer avoids extra seeks and short reads;
    // certificate bytes are never read by the hashing pass.
    reader.seek(SeekFrom::Start(0))?;
    let mut position = 0;
    while position < content_end {
        let count = buffer.len().min((content_end - position) as usize);
        reader.read_exact(&mut buffer[..count])?;
        let chunk_end = position + count as u64;
        if position >= tail_start {
            // All remaining bytes belong to one hashed span. In particular,
            // tiny caller buffers need no per-byte header-range traversal.
            digest.update(&buffer[..count]);
            position = chunk_end;
            continue;
        }
        // Both reads and ranges move forward. Once an excluded header field
        // is behind us, small caller buffers never revisit it for every byte.
        while range_index < ranges.len() && ranges[range_index].1 <= position {
            range_index += 1;
        }
        for &(start, end) in &ranges[range_index..] {
            if start >= chunk_end {
                break;
            }
            let start = start.max(position);
            let end = end.min(chunk_end);
            if start < end {
                digest.update(&buffer[(start - position) as usize..(end - position) as usize]);
            }
        }
        position = chunk_end;
    }
    Ok(digest.finalize())
}

struct ImageLayout {
    checksum: u64,
    security: Option<u64>,
    content_end: u64,
}

impl ImageLayout {
    fn ranges(self) -> [(u64, u64); 3] {
        [
            (0, self.checksum),
            (self.checksum + 4, self.security.unwrap_or(self.content_end)),
            (
                self.security.map_or(self.content_end, |at| at + 8),
                self.content_end,
            ),
        ]
    }
}

fn image_layout(
    reader: &mut (impl Read + Seek),
    length: u64,
) -> Result<ImageLayout, AuthentihashError> {
    if length > MAX_FILE {
        return Err(AuthentihashError::LimitExceeded);
    }
    if length < 64 {
        return Err(AuthentihashError::NotPe);
    }
    let mut reader = LayoutReader {
        inner: reader,
        length,
        position: None,
    };
    let dos = reader.read_at::<64>(0)?;
    if &dos[..2] != b"MZ" {
        return Err(AuthentihashError::NotPe);
    }
    let pe = u64::from(u32_at(&dos, 60));
    if pe < 64 {
        return Err(AuthentihashError::Malformed);
    }
    let coff = reader.read_at::<24>(pe)?;
    if &coff[..4] != b"PE\0\0" {
        return Err(AuthentihashError::NotPe);
    }
    let sections = usize::from(u16_at(&coff, 6));
    if sections > MAX_SECTIONS {
        return Err(AuthentihashError::LimitExceeded);
    }
    if sections == 0 {
        return Err(AuthentihashError::Malformed);
    }
    let optional_size = u64::from(u16_at(&coff, 20));
    let optional = pe + 24;
    // The fields common to both optional-header variants end at byte 68.
    if optional_size < 68 {
        return Err(AuthentihashError::Malformed);
    }
    // Ordinary optional headers and even the maximum section table fit in
    // one bounded read. Reuse this storage for the table when an unusually
    // padded optional header needs the sparse-read fallback.
    let mut fields = [0; 240 + MAX_SECTIONS * 40];
    let combined = optional_size + sections as u64 * 40;
    let grouped = combined <= fields.len() as u64;
    let fields_size = if grouped {
        combined
    } else {
        optional_size.min(152)
    } as usize;
    reader.read_into_at(optional, &mut fields[..fields_size])?;
    let header = &fields[..optional_size.min(152) as usize];
    let directory_base = match u16_at(header, 0) {
        0x10b => 96,
        0x20b => 112,
        _ => return Err(AuthentihashError::Malformed),
    };
    if optional_size < directory_base {
        return Err(AuthentihashError::Malformed);
    }
    let count = u32_at(header, directory_base as usize - 4);
    if u64::from(count) > (optional_size - directory_base) / 8 {
        return Err(AuthentihashError::Malformed);
    }
    let headers = u64::from(u32_at(header, 60));
    let table = optional + optional_size;
    if table + sections as u64 * 40 > headers || headers > length {
        return Err(AuthentihashError::Malformed);
    }
    let checksum = optional + 64;
    let mut security = None;
    let mut content_end = length;
    if count > 4 {
        let at = optional + directory_base + 4 * 8;
        let entry = &header[directory_base as usize + 32..directory_base as usize + 40];
        let address = u64::from(u32_at(entry, 0));
        let size = u64::from(u32_at(entry, 4));
        if (address == 0) != (size == 0) {
            return Err(AuthentihashError::Malformed);
        }
        if size != 0 {
            if address < headers
                || size < 8
                || address + size > length
                || !address.is_multiple_of(8)
            {
                return Err(AuthentihashError::Malformed);
            }
            if address + size != length || !size.is_multiple_of(8) {
                return Err(AuthentihashError::UnsupportedLayout);
            }
            content_end = address;
        }
        security = Some(at);
    }
    let mut contiguous = true;
    let mut end = headers;
    let section_table = if grouped {
        &fields[optional_size as usize..fields_size]
    } else {
        let table_bytes = &mut fields[..sections * 40];
        reader.read_into_at(table, table_bytes)?;
        table_bytes
    };
    for entry in section_table.chunks_exact(40) {
        let size = u64::from(u32_at(entry, 16));
        if size != 0 {
            let start = u64::from(u32_at(entry, 20));
            if start + size > content_end {
                return Err(AuthentihashError::Malformed);
            }
            contiguous &= start == end;
            end = start + size;
        }
    }
    // Ordinary images already list contiguous sections in file order. Prove
    // that while reading the table; only reordered/ambiguous layouts need a
    // sort and a second walk. BSS entries still consume no file bytes.
    if !contiguous {
        // Source fields are u32, and the preceding walk bounded their ends by
        // the 128 MiB file limit. Compact ranges halve sorting scratch without
        // narrowing arithmetic used to validate hostile offsets and sizes.
        let mut ranges = [(0u32, 0u32); MAX_SECTIONS];
        let mut used = 0;
        for entry in section_table.chunks_exact(40) {
            let size = u32_at(entry, 16);
            if size != 0 {
                let start = u32_at(entry, 20);
                ranges[used] = (start, start + size);
                used += 1;
            }
        }
        ranges[..used].sort_unstable_by_key(|&(start, _)| start);
        let mut end = headers;
        for &(start, section_end) in &ranges[..used] {
            if u64::from(start) != end {
                return Err(AuthentihashError::UnsupportedLayout);
            }
            end = u64::from(section_end);
        }
    }
    Ok(ImageLayout {
        checksum,
        security,
        content_end,
    })
}

/// Track only successful validation reads. Adjacent header fields need no
/// filesystem seek; the caller's initial reader position is never assumed.
struct LayoutReader<'a, R> {
    inner: &'a mut R,
    length: u64,
    position: Option<u64>,
}

impl<R: Read + Seek> LayoutReader<'_, R> {
    fn read_at<const N: usize>(&mut self, at: u64) -> Result<[u8; N], AuthentihashError> {
        let mut bytes = [0; N];
        self.read_into_at(at, &mut bytes)?;
        Ok(bytes)
    }

    fn read_into_at(&mut self, at: u64, bytes: &mut [u8]) -> Result<(), AuthentihashError> {
        let end = at
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= self.length)
            .ok_or(AuthentihashError::Malformed)?;
        // Invalidate before I/O so even a partial failure cannot leave a
        // trusted cursor position if this helper is reused by a caller.
        let adjacent = self.position == Some(at);
        self.position = None;
        if !adjacent {
            self.inner.seek(SeekFrom::Start(at))?;
        }
        self.inner.read_exact(bytes)?;
        self.position = Some(end);
        Ok(())
    }
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[cfg(test)]
#[path = "authentihash_tests.rs"]
mod tests;
