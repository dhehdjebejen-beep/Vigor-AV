//! Bounded Rich/DanS decoding and the Microsoft linker checksum.
use super::*;

const MAX_STUB: usize = 64 * 1024;

pub(super) fn parse<R: Read + Seek>(
    source: &mut Source<'_, R>,
    pe_offset: u32,
) -> Result<Option<RichHeader>, PeError> {
    let size = pe_offset as usize;
    if size > MAX_STUB {
        return Err(PeError::limit(
            60,
            "DOS stub exceeds 64 KiB Rich-header analysis budget",
        ));
    }
    let mut stub = vec![0; size];
    for (index, chunk) in stub.chunks_mut(16 * 1024).enumerate() {
        source.read_into((index * 16 * 1024) as u64, chunk)?;
    }
    let Some(end) = (64..size.saturating_sub(7))
        .step_by(4)
        .rev()
        .find(|&at| &stub[at..at + 4] == b"Rich")
    else {
        return Ok(None);
    };
    let key = u32_at(&stub, end + 4);
    let start = (64..end)
        .step_by(4)
        .rev()
        .find(|&at| u32_at(&stub, at) ^ key == u32::from_le_bytes(*b"DanS"));
    let mut header = RichHeader {
        range: FileRange {
            offset: start.unwrap_or(end) as u64,
            size: (end + 8 - start.unwrap_or(end)) as u64,
        },
        xor_key: key,
        valid_structure: false,
        checksum_valid: false,
        entries: Vec::new(),
    };
    let Some(start) = start else {
        return Ok(Some(header));
    };
    if end < start + 16
        || !(end - start - 16).is_multiple_of(8)
        || (start + 4..start + 16)
            .step_by(4)
            .any(|at| u32_at(&stub, at) ^ key != 0)
    {
        return Ok(Some(header));
    }
    header.valid_structure = true;
    let mut checksum = start as u32;
    for (at, &byte) in stub[..start].iter().enumerate() {
        if !(60..64).contains(&at) {
            checksum = checksum.wrapping_add(u32::from(byte).rotate_left(at as u32));
        }
    }
    for at in (start + 16..end).step_by(8) {
        let id = u32_at(&stub, at) ^ key;
        let count = u32_at(&stub, at + 4) ^ key;
        checksum = checksum.wrapping_add(id.rotate_left(count));
        header.entries.push(RichEntry {
            product_id: (id >> 16) as u16,
            build: id as u16,
            count,
        });
    }
    header.checksum_valid = checksum == key;
    Ok(Some(header))
}
