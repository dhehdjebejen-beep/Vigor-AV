//! RFC 1952 framing with checked optional headers, trailers and concatenation.
use crate::parsers::{
    AnalysisError,
    deflate::{crc32, inflate_prefix},
};

pub(super) fn decode(input: &[u8], limit: usize) -> Result<Vec<u8>, AnalysisError> {
    let mut output = Vec::new();
    let mut at = 0;
    let mut members = 0;
    while at < input.len() {
        members += 1;
        if members > 16 {
            return Err(AnalysisError::limit(at as u64, "gzip member-count limit"));
        }
        let start = at;
        let header = input
            .get(at..at + 10)
            .ok_or_else(|| bad("truncated gzip header"))?;
        if header[..3] != [0x1f, 0x8b, 8] || header[3] & 0xe0 != 0 {
            return Err(bad("invalid gzip header/method/flags"));
        }
        let flags = header[3];
        at += 10;
        if flags & 4 != 0 {
            let length = word16(input, at)? as usize;
            at += 2;
            input
                .get(at..at + length)
                .ok_or_else(|| bad("truncated gzip extra field"))?;
            at += length;
        }
        for flag in [8, 16] {
            if flags & flag != 0 {
                let end = input[at..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or_else(|| bad("unterminated gzip name/comment"))?;
                at += end + 1;
            }
        }
        if flags & 2 != 0 {
            if word16(input, at)? != crc32(&input[start..at]) as u16 {
                return Err(bad("gzip header CRC mismatch"));
            }
            at += 2;
        }
        let remaining = limit.saturating_sub(output.len());
        let (decoded, consumed) = inflate_prefix(&input[at..], remaining, &|| false)?;
        at += consumed;
        let trailer = input
            .get(at..at + 8)
            .ok_or_else(|| bad("truncated gzip trailer"))?;
        let crc = u32::from_le_bytes(trailer[..4].try_into().unwrap());
        let size = u32::from_le_bytes(trailer[4..].try_into().unwrap());
        if crc32(&decoded) != crc || decoded.len() as u32 != size {
            return Err(bad("gzip CRC/size mismatch"));
        }
        output.extend_from_slice(&decoded);
        at += 8;
    }
    Ok(output)
}

fn bad(message: &str) -> AnalysisError {
    AnalysisError::malformed(0, message)
}
fn word16(input: &[u8], at: usize) -> Result<u16, AnalysisError> {
    let bytes = input
        .get(at..at + 2)
        .ok_or_else(|| bad("truncated gzip header"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}
