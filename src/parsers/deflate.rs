//! RFC 1950 zlib and RFC 1951 raw DEFLATE decoder with a caller-supplied hard output limit.
//! No speculative overreads, unbounded tables, or allocation from stream lengths.
use super::{AnalysisError, AnalysisErrorKind};

#[cfg(test)]
mod tests;

use miniz_oxide::inflate::{
    TINFLStatus,
    core::{DecompressorOxide, decompress, inflate_flags::*},
};

fn bad(message: &str) -> AnalysisError {
    AnalysisError::malformed(0, message)
}
fn check(cancelled: &dyn Fn() -> bool) -> Result<(), AnalysisError> {
    if cancelled() {
        Err(AnalysisError::new(
            0,
            AnalysisErrorKind::Cancelled,
            "DEFLATE cancelled",
        ))
    } else {
        Ok(())
    }
}

pub(super) fn inflate(
    input: &[u8],
    expected: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, AnalysisError> {
    let (out, consumed) = inflate_prefix(input, expected, cancelled)?;
    if consumed != input.len() {
        return Err(bad("trailing bytes after DEFLATE stream"));
    }
    if out.len() != expected {
        return Err(bad("DEFLATE size differs from ZIP directory"));
    }
    Ok(out)
}

/// Decode one stream, enforcing an output ceiling before every append. Return
/// bytes consumed so a container can validate its own trailer/member boundary.
pub(super) fn inflate_prefix(
    input: &[u8],
    expected: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Vec<u8>, usize), AnalysisError> {
    // Non-wrapping history rejects distances before the start of the output.
    // Limit each call as well as the whole stream, even with a forged ZIP size.
    const STEP: usize = 16 * 1024;
    const RATIO: usize = 256;
    let limit = expected
        .min(32 * 1024 * 1024)
        .min(input.len().saturating_mul(RATIO));
    let mut decoder = DecompressorOxide::new();
    let mut output = Vec::new();
    let (mut consumed, mut written, mut blocks) = (0, 0, 1);
    loop {
        check(cancelled)?;
        if output.len() == written && written < limit {
            let next = (written + STEP).min(limit);
            if output.capacity() < next {
                let capacity = output.capacity().saturating_mul(2).max(next).min(limit);
                output
                    .try_reserve_exact(capacity - written)
                    .map_err(|_| AnalysisError::limit(0, "DEFLATE allocation limit"))?;
            }
            output.resize(next, 0);
        }
        let (status, read, produced) = decompress(
            &mut decoder,
            &input[consumed..],
            &mut output,
            written,
            TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF | TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY,
        );
        consumed += read;
        written += produced;
        // Gzip input can include trailers and subsequent members. Charge only
        // bytes actually consumed, never padding or the next member.
        if written > consumed.saturating_mul(RATIO) {
            return Err(AnalysisError::limit(0, "DEFLATE compression-ratio limit"));
        }
        match status {
            TINFLStatus::Done => {
                check(cancelled)?;
                output.truncate(written);
                return Ok((output, consumed));
            }
            TINFLStatus::BlockBoundary => {
                blocks += 1;
                if blocks > 4096 {
                    return Err(AnalysisError::limit(0, "DEFLATE block-count limit"));
                }
            }
            TINFLStatus::HasMoreOutput if written >= limit => {
                return Err(AnalysisError::limit(
                    0,
                    if written == expected {
                        "DEFLATE exceeds declared output size"
                    } else {
                        "DEFLATE output or compression-ratio limit"
                    },
                ));
            }
            TINFLStatus::HasMoreOutput if produced > 0 => (),
            _ => return Err(bad("malformed or truncated DEFLATE stream")),
        }
    }
}

/// RFC 1950 framing around a single fully consumed raw stream. Reject preset
/// dictionaries and validate the Adler trailer before releasing any output.
pub(super) fn decode_zlib(
    input: &[u8],
    output_limit: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, AnalysisError> {
    if input.len() < 6 {
        return Err(AnalysisError::malformed(0, "truncated zlib stream"));
    }
    let cmf = input[0];
    let flg = input[1];
    if cmf & 0x0f != 8
        || cmf >> 4 > 7
        || (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0
        || flg & 0x20 != 0
    {
        return Err(AnalysisError::malformed(
            0,
            "invalid or unsupported zlib header",
        ));
    }
    let compressed = &input[2..input.len() - 4];
    let (output, consumed) = inflate_prefix(compressed, output_limit, cancelled)?;
    if consumed != compressed.len() {
        return Err(AnalysisError::malformed(
            consumed as u64 + 2,
            "trailing bytes in zlib stream",
        ));
    }
    let expected = u32::from_be_bytes(input[input.len() - 4..].try_into().unwrap_or([0; 4]));
    let mut checksum = miniz_oxide::MZ_ADLER32_INIT;
    for chunk in output.chunks(16 * 1024) {
        check(cancelled)?;
        checksum = miniz_oxide::mz_adler32_oxide(checksum, chunk);
    }
    if checksum != expected {
        return Err(AnalysisError::malformed(
            (input.len() - 4) as u64,
            "zlib Adler-32 checksum mismatch",
        ));
    }
    Ok(output)
}

pub(super) fn crc32(bytes: &[u8]) -> u32 {
    !crc_update(!0, bytes)
}

/// Archive verification polls between bounded chunks, including borrowed data.
pub(super) fn crc32_with(bytes: &[u8], cancelled: &dyn Fn() -> bool) -> Result<u32, AnalysisError> {
    let mut crc = !0;
    check(cancelled)?;
    for chunk in bytes.chunks(16 * 1024) {
        crc = crc_update(crc, chunk);
        check(cancelled)?;
    }
    Ok(!crc)
}

fn crc_update(mut crc: u32, bytes: &[u8]) -> u32 {
    // Slicing-by-eight uses a constant 8 KiB table and independent lookups.
    // Explicit little-endian loads work on unaligned slices and all hosts.
    const TABLE: [[u32; 256]; 8] = {
        let mut t = [[0; 256]; 8];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut j = 0;
            while j < 8 {
                c = (c >> 1) ^ (0xedb8_8320u32 & (0u32.wrapping_sub(c & 1)));
                j += 1;
            }
            t[0][i] = c;
            i += 1;
        }
        let mut slice = 1;
        while slice < 8 {
            i = 0;
            while i < 256 {
                let c = t[slice - 1][i];
                t[slice][i] = (c >> 8) ^ t[0][(c & 255) as usize];
                i += 1;
            }
            slice += 1;
        }
        t
    };
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let low = crc ^ u32::from_le_bytes(chunk[..4].try_into().expect("four-byte CRC word"));
        crc = TABLE[7][(low & 255) as usize]
            ^ TABLE[6][((low >> 8) & 255) as usize]
            ^ TABLE[5][((low >> 16) & 255) as usize]
            ^ TABLE[4][(low >> 24) as usize]
            ^ TABLE[3][usize::from(chunk[4])]
            ^ TABLE[2][usize::from(chunk[5])]
            ^ TABLE[1][usize::from(chunk[6])]
            ^ TABLE[0][usize::from(chunk[7])];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ TABLE[0][((crc ^ u32::from(b)) & 255) as usize];
    }
    crc
}
