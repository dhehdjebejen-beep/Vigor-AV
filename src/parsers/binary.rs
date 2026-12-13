use std::{
    error::Error,
    fmt,
    io::{self, Read, Seek, SeekFrom},
};

use crate::{engine::Finding, heuristics::entropy};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    pub(crate) fn u16(self, b: &[u8], p: usize) -> u16 {
        let v = [b[p], b[p + 1]];
        match self {
            Self::Little => u16::from_le_bytes(v),
            Self::Big => u16::from_be_bytes(v),
        }
    }
    pub(crate) fn u32(self, b: &[u8], p: usize) -> u32 {
        let v = [b[p], b[p + 1], b[p + 2], b[p + 3]];
        match self {
            Self::Little => u32::from_le_bytes(v),
            Self::Big => u32::from_be_bytes(v),
        }
    }
    pub(crate) fn u64(self, b: &[u8], p: usize) -> u64 {
        let v = [
            b[p],
            b[p + 1],
            b[p + 2],
            b[p + 3],
            b[p + 4],
            b[p + 5],
            b[p + 6],
            b[p + 7],
        ];
        match self {
            Self::Little => u64::from_le_bytes(v),
            Self::Big => u64::from_be_bytes(v),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnalysisErrorKind {
    NotFormat,
    Malformed,
    Unsupported,
    LimitExceeded,
    Cancelled,
    Io(io::ErrorKind),
}

/// An explicit incomplete-analysis error; never a clean verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnalysisError {
    pub offset: u64,
    pub kind: AnalysisErrorKind,
    pub message: String,
}

impl AnalysisError {
    pub(crate) fn new(offset: u64, kind: AnalysisErrorKind, message: impl Into<String>) -> Self {
        Self {
            offset,
            kind,
            message: message.into(),
        }
    }
    pub(crate) fn malformed(offset: u64, message: impl Into<String>) -> Self {
        Self::new(offset, AnalysisErrorKind::Malformed, message)
    }
    pub(crate) fn limit(offset: u64, message: impl Into<String>) -> Self {
        Self::new(offset, AnalysisErrorKind::LimitExceeded, message)
    }
    pub(crate) fn unsupported(offset: u64, message: impl Into<String>) -> Self {
        Self::new(offset, AnalysisErrorKind::Unsupported, message)
    }
}

impl fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at offset 0x{:x}", self.message, self.offset)
    }
}
impl Error for AnalysisError {}

/// Shared checked reader. No single OS read exceeds 16 KiB; overlapping ranges
/// still consume the 128 MiB read budget, bounding adversarial section tables.
pub(crate) struct Source<'a, R> {
    pub reader: &'a mut R,
    pub length: u64,
    pub cancelled: &'a dyn Fn() -> bool,
    reads: u64,
}

impl<'a, R: Read + Seek> Source<'a, R> {
    pub fn new(reader: &'a mut R, length: u64, cancelled: &'a dyn Fn() -> bool) -> Self {
        Self {
            reader,
            length,
            cancelled,
            reads: 0,
        }
    }
    pub fn check_cancelled(&self) -> Result<(), AnalysisError> {
        if (self.cancelled)() {
            Err(AnalysisError::new(
                0,
                AnalysisErrorKind::Cancelled,
                "analysis cancelled",
            ))
        } else {
            Ok(())
        }
    }
    pub fn remaining_read_budget(&self) -> u64 {
        (128 * 1024 * 1024u64).saturating_sub(self.reads)
    }
    pub fn range(&self, offset: u64, size: u64) -> Result<(), AnalysisError> {
        if offset > self.length || size > self.length - offset {
            Err(AnalysisError::malformed(
                offset,
                "range extends beyond file",
            ))
        } else {
            Ok(())
        }
    }
    fn charge_read(&mut self, offset: u64, size: usize) -> Result<(), AnalysisError> {
        self.check_cancelled()?;
        self.range(offset, size as u64)?;
        if size as u64 > self.remaining_read_budget() {
            return Err(AnalysisError::limit(
                offset,
                "analysis read budget exceeded",
            ));
        }
        self.reads += size as u64;
        Ok(())
    }
    /// Borrow an immutable member range when available, charging the same read
    /// and allocation ceilings as an owned read. Reader-backed callers copy.
    pub fn view<'b>(
        &mut self,
        offset: u64,
        size: usize,
        backing: Option<&'b [u8]>,
    ) -> Result<std::borrow::Cow<'b, [u8]>, AnalysisError> {
        let Some(backing) = backing else {
            return self.bytes(offset, size).map(std::borrow::Cow::Owned);
        };
        if size > 32 * 1024 * 1024 {
            return Err(AnalysisError::limit(offset, "allocation limit"));
        }
        self.charge_read(offset, size)?;
        let start = usize::try_from(offset)
            .map_err(|_| AnalysisError::malformed(offset, "invalid borrowed range"))?;
        let bytes = backing
            .get(start..)
            .and_then(|tail| tail.get(..size))
            .ok_or_else(|| AnalysisError::malformed(offset, "invalid borrowed range"))?;
        Ok(std::borrow::Cow::Borrowed(bytes))
    }
    pub fn read_into(&mut self, offset: u64, bytes: &mut [u8]) -> Result<(), AnalysisError> {
        self.charge_read(offset, bytes.len())?;
        let io_error = |e: io::Error| {
            AnalysisError::new(offset, AnalysisErrorKind::Io(e.kind()), e.to_string())
        };
        self.reader
            .seek(SeekFrom::Start(offset))
            .map_err(io_error)?;
        let mut filled = 0;
        while filled < bytes.len() {
            self.check_cancelled()?;
            let end = bytes.len().min(filled + 16 * 1024);
            match self.reader.read(&mut bytes[filled..end]) {
                Ok(0) => return Err(io_error(io::ErrorKind::UnexpectedEof.into())),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error(e)),
            }
        }
        self.check_cancelled()
    }
    pub fn read<const N: usize>(&mut self, offset: u64) -> Result<[u8; N], AnalysisError> {
        let mut bytes = [0; N];
        self.read_into(offset, &mut bytes)?;
        Ok(bytes)
    }
    pub fn bytes(&mut self, offset: u64, size: usize) -> Result<Vec<u8>, AnalysisError> {
        self.check_cancelled()?;
        self.range(offset, size as u64)?;
        // All callers impose tighter format-specific limits before allocation.
        if size > 32 * 1024 * 1024 {
            return Err(AnalysisError::limit(offset, "allocation limit"));
        }
        if size as u64 > self.remaining_read_budget() {
            return Err(AnalysisError::limit(
                offset,
                "analysis read budget exceeded",
            ));
        }
        let mut bytes = vec![0; size];
        self.read_into(offset, &mut bytes)?;
        Ok(bytes)
    }
    pub fn entropy(&mut self, offset: u64, size: u64) -> Result<f64, AnalysisError> {
        self.range(offset, size)?;
        let mut counts = [0; 256];
        let mut buffer = [0; 16 * 1024];
        let mut done = 0;
        while done < size {
            let n = (size - done).min(buffer.len() as u64) as usize;
            self.read_into(offset + done, &mut buffer[..n])?;
            for &b in &buffer[..n] {
                counts[usize::from(b)] += 1;
            }
            done += n as u64;
        }
        Ok(entropy::from_counts(&counts))
    }
}

pub(crate) fn add(
    findings: &mut Vec<Finding>,
    score: &mut u8,
    engine: &str,
    id: &str,
    weight: u8,
    offset: u64,
    explanation: impl Into<String>,
) {
    *score = score.saturating_add(weight).min(100);
    findings.push(Finding {
        engine: engine.into(),
        rule_id: format!("{engine}.{id}"),
        offset: Some(offset),
        explanation: explanation.into(),
    });
}

pub(crate) fn fixed_name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())])
        .into_owned()
}

#[cfg(test)]
mod tests;
