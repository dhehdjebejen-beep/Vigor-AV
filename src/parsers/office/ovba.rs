//! MS-OVBA compressed containers. A token may refer only to bytes already
//! produced by its own 4 KiB chunk. Overlap is intentional for repeated runs.
use super::{AnalysisError, check_cancelled};
use std::collections::BTreeMap;

pub(super) const MAX_OUTPUT: usize = 4 * 1024 * 1024;
const CHUNK: usize = 4096;

pub(super) fn decode(
    input: &[u8],
    left: &mut usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, AnalysisError> {
    let invalid = || AnalysisError::malformed(0, "Malformed VBA compressed stream");
    let limit = || AnalysisError::limit(0, "VBA expansion budget exceeded");
    let mut data = input
        .strip_prefix(&[1])
        .filter(|d| !d.is_empty())
        .ok_or_else(invalid)?;
    let mut out = Vec::new();
    while !data.is_empty() {
        check_cancelled(cancelled)?;
        let header = u16::from_le_bytes(data.get(..2).ok_or_else(invalid)?.try_into().unwrap());
        if header & 0x7000 != 0x3000 {
            return Err(invalid());
        }
        let size = usize::from(header & 0xfff) + 3;
        let mut body = data.get(2..size).ok_or_else(invalid)?;
        data = &data[size..];
        let start = out.len();
        if header & 0x8000 == 0 {
            if body.len() != CHUNK {
                return Err(invalid());
            }
            *left = left.checked_sub(CHUNK).ok_or_else(limit)?;
            out.extend_from_slice(body);
            continue;
        }
        while let Some((&flags, rest)) = body.split_first() {
            body = rest;
            if body.is_empty() {
                return Err(invalid());
            }
            for bit in 0..8 {
                if body.is_empty() {
                    break;
                }
                let produced = out.len() - start;
                if produced >= CHUNK {
                    return Err(invalid());
                }
                if flags & (1 << bit) == 0 {
                    *left = left.checked_sub(1).ok_or_else(limit)?;
                    out.push(body[0]);
                    body = &body[1..];
                } else {
                    if produced == 0 || body.len() < 2 {
                        return Err(invalid());
                    }
                    let token = usize::from(u16::from_le_bytes([body[0], body[1]]));
                    body = &body[2..];
                    let offset_bits = (usize::BITS - (produced - 1).leading_zeros()).max(4);
                    let length_bits = 16 - offset_bits;
                    let distance = (token >> length_bits) + 1;
                    let length = (token & ((1 << length_bits) - 1)) + 3;
                    if distance > produced || length > CHUNK - produced {
                        return Err(invalid());
                    }
                    *left = left.checked_sub(length).ok_or_else(limit)?;
                    for _ in 0..length {
                        out.push(out[out.len() - distance]);
                    }
                }
            }
        }
        if !data.is_empty() && out.len() - start != CHUNK {
            return Err(invalid());
        }
    }
    Ok(out)
}

/// Read the consecutive MODULESTREAMNAME, MODULEDOCSTRING and MODULEOFFSET
/// records. The Unicode stream name avoids relying on the host ANSI codepage.
pub(super) fn offsets(dir: &[u8]) -> BTreeMap<String, usize> {
    fn record<'a>(data: &mut &'a [u8], id: u16) -> Option<&'a [u8]> {
        let body = data.strip_prefix(&id.to_le_bytes())?;
        let n = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
        let field = body.get(4..)?.get(..n)?;
        *data = &body[4 + n..];
        Some(field)
    }
    fn module(mut data: &[u8]) -> Option<(String, usize)> {
        let ansi = record(&mut data, 0x1a)?;
        let wide = record(&mut data, 0x32)?;
        if ansi.len() > 128 || wide.len() > 62 || !wide.len().is_multiple_of(2) {
            return None;
        }
        record(&mut data, 0x1c)?;
        record(&mut data, 0x48)?;
        let offset = u32::from_le_bytes(record(&mut data, 0x31)?.try_into().ok()?);
        let name = if wide.is_empty() {
            std::str::from_utf8(ansi).ok()?.to_owned()
        } else {
            String::from_utf16(
                &wide
                    .chunks_exact(2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .collect::<Vec<_>>(),
            )
            .ok()?
        };
        Some((name.to_ascii_lowercase(), offset as usize))
    }
    dir.windows(2)
        .enumerate()
        .filter(|(_, v)| *v == [0x1a, 0])
        .filter_map(|(i, _)| module(&dir[i..]))
        .take(1024)
        .collect()
}

#[cfg(test)]
pub(super) fn literals(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![1, 0, 0];
    for chunk in bytes.chunks(8) {
        out.push(0);
        out.extend_from_slice(chunk);
    }
    let header = 0xb000 | (out.len() - 4) as u16;
    out[1..3].copy_from_slice(&header.to_le_bytes());
    out
}

#[cfg(test)]
#[test]
fn overlap_raw_chunks_invalid_backrefs_and_budgets() {
    let mut left = CHUNK;
    let run = [1, 3, 0xb0, 2, b'A', 0xfc, 0x0f];
    assert_eq!(
        decode(&run, &mut left, &|| false).unwrap(),
        vec![b'A'; CHUNK]
    );
    assert_eq!(left, 0);
    assert!(decode(&run, &mut left, &|| false).is_err());
    let mut raw = vec![1, 255, 0x3f];
    raw.resize(CHUNK + 3, 32);
    raw.extend_from_slice(&run[1..]);
    left = CHUNK * 2;
    assert_eq!(decode(&raw, &mut left, &|| false).unwrap().len(), CHUNK * 2);
    for invalid in [
        &run[..6],
        &[1, 2, 0xb0, 1, 0, 0],
        &[1, 3, 0xb0, 2, 0, 255, 15],
        &[1, 1, 0x30, 1, 2],
    ] {
        let mut budget = MAX_OUTPUT;
        assert!(decode(invalid, &mut budget, &|| false).is_err());
    }
}
