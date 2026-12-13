use std::{error::Error, fmt, io};

use crate::engine::{Finding, Severity};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeKind {
    Pe32,
    Pe32Plus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DosHeader {
    pub pe_offset: u32,
    pub bytes_in_last_page: u16,
    pub pages: u16,
    pub relocation_count: u16,
    pub header_paragraphs: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoffHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub timestamp: u32,
    pub symbol_table_offset: u32,
    pub number_of_symbols: u32,
    pub optional_header_size: u16,
    pub characteristics: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataDirectory {
    /// RVA except for the security directory, which uses a file offset.
    pub address: u32,
    pub size: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OptionalHeader {
    pub kind: PeKind,
    pub entry_point: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub image_size: u32,
    pub headers_size: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub directories: Vec<DataDirectory>,
}

impl OptionalHeader {
    pub fn directory(&self, index: usize) -> Option<DataDirectory> {
        self.directories
            .get(index)
            .copied()
            .filter(|d| d.address != 0 && d.size != 0)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
    /// File offset of the section header, used for reproducible findings.
    pub table_offset: u64,
    pub entropy: f64,
}

impl PeSection {
    /// None for a section without file-backed bytes (for example BSS).
    pub fn virtual_to_raw_ratio(&self) -> Option<f64> {
        (self.raw_size != 0).then(|| f64::from(self.virtual_size) / f64::from(self.raw_size))
    }
    pub fn executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }
    pub fn writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }
    pub fn readable(&self) -> bool {
        self.characteristics & 0x4000_0000 != 0
    }
    pub fn contains_rva(&self, rva: u32) -> bool {
        rva >= self.virtual_address
            && rva - self.virtual_address < self.virtual_size.max(self.raw_size)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImportName {
    Name(String),
    Ordinal(u16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportSymbol {
    pub name: ImportName,
    pub hint: Option<u16>,
    pub thunk_rva: u32,
    pub thunk_offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportModule {
    pub name: String,
    pub symbols: Vec<ImportSymbol>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportSymbol {
    pub ordinal: u32,
    /// All aliases, in name-table order; empty for ordinal-only exports.
    pub names: Vec<String>,
    pub rva: u32,
    pub forwarder: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportTable {
    pub dll_name: String,
    pub timestamp: u32,
    pub ordinal_base: u32,
    pub symbols: Vec<ExportSymbol>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileRange {
    pub offset: u64,
    pub size: u64,
}

/// Decoded Microsoft linker provenance, not a signature or a trust decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RichEntry {
    pub product_id: u16,
    pub build: u16,
    pub count: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RichHeader {
    pub range: FileRange,
    pub xor_key: u32,
    pub valid_structure: bool,
    pub checksum_valid: bool,
    pub entries: Vec<RichEntry>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeAnalysis {
    pub dos: DosHeader,
    /// Absent headers are normal for non-Microsoft toolchains and add no score.
    pub rich_header: Option<RichHeader>,
    pub coff: CoffHeader,
    pub optional: OptionalHeader,
    pub sections: Vec<PeSection>,
    /// Static x86/x64 decoding for executable and suspicious code sections.
    pub code_analysis: Vec<crate::disasm::CodeAnalysis>,
    pub imports: Vec<ImportModule>,
    pub exports: Option<ExportTable>,
    /// IMAGE_DEBUG_TYPE_REPRO marker: COFF timestamps may be content hashes.
    pub reproducible_build: bool,
    pub imphash: Option<String>,
    /// Certificate table presence only, NOT a verified Authenticode signature.
    pub certificate: Option<FileRange>,
    /// DER X.509 fingerprints extracted from PKCS#7 certificate sets.
    /// Presence is not proof that a certificate signed the image.
    pub certificate_fingerprints: Vec<super::CertificateFingerprint>,
    /// All bytes after section/header data, including a certificate if present.
    pub overlay: Option<FileRange>,
    pub score: u8,
    pub findings: Vec<Finding>,
}

impl PeAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeErrorKind {
    NotPe,
    Malformed,
    LimitExceeded,
    Cancelled,
    Io(io::ErrorKind),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeError {
    /// File offset, or the offending RVA when no file mapping exists.
    pub offset: u64,
    pub kind: PeErrorKind,
    pub message: String,
}

impl PeError {
    pub(super) fn new(offset: u64, kind: PeErrorKind, message: impl Into<String>) -> Self {
        Self {
            offset,
            kind,
            message: message.into(),
        }
    }
    pub(super) fn malformed(offset: u64, message: &str) -> Self {
        Self::new(offset, PeErrorKind::Malformed, message)
    }
    pub(super) fn limit(offset: u64, message: &str) -> Self {
        Self::new(offset, PeErrorKind::LimitExceeded, message)
    }
    pub(super) fn io(offset: u64, error: io::Error) -> Self {
        Self::new(offset, PeErrorKind::Io(error.kind()), error.to_string())
    }
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PE {:?} at 0x{:x}: {}",
            self.kind, self.offset, self.message
        )
    }
}
impl Error for PeError {}
