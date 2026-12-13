//! Bounded PE32/PE32+ analysis using checked file offsets, never loaded images.
//!
//! Limits: 96 sections, 1,024 import modules, 65,536 import/export symbols,
//! 4 KiB per name, 4 MiB of names, 1,024 debug/certificate entries each,
//! and 128 MiB of reads per analysis. Limit
//! failures are explicit; incomplete analysis is never returned as complete.

mod analysis;
mod certificates;
pub use certificates::CertificateFingerprint;
mod rich;
mod tables;
mod types;

pub use types::*;

use std::{
    io::{Cursor, Read, Seek, SeekFrom},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    disasm::{self, Architecture, CodeAnalysis, MAX_CODE_BYTES},
    hashes::md5,
    heuristics::entropy,
};

const MAX_SECTIONS: usize = 96;
const MAX_MODULES: usize = 1024;
const MAX_SYMBOLS: usize = 65_536;
const MAX_NAME: usize = 4096;
const MAX_NAMES: usize = 4 * 1024 * 1024;
const MAX_READS: u64 = 128 * 1024 * 1024;
const MAX_DISASSEMBLY_BYTES: usize = 4 * 1024 * 1024;

/// Stateless analyzer; all input remains read-only and no input code is executed.
pub struct PeAnalyzer;

impl PeAnalyzer {
    pub fn analyze(bytes: &[u8]) -> Result<PeAnalysis, PeError> {
        Self::analyze_at(bytes, current_timestamp())
    }

    /// A supplied reference time makes future-timestamp analysis reproducible.
    pub fn analyze_at(bytes: &[u8], timestamp: u64) -> Result<PeAnalysis, PeError> {
        Self::analyze_reader_with(
            &mut Cursor::new(bytes),
            bytes.len() as u64,
            timestamp,
            &|| false,
        )
    }

    /// Analyze a seekable file without retaining its contents. `length` is the
    /// observed file length; the caller must verify stability if it can change.
    pub fn analyze_reader(
        reader: &mut (impl Read + Seek),
        length: u64,
    ) -> Result<PeAnalysis, PeError> {
        Self::analyze_reader_with(reader, length, current_timestamp(), &|| false)
    }

    pub(crate) fn analyze_reader_with(
        reader: &mut (impl Read + Seek),
        length: u64,
        timestamp: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<PeAnalysis, PeError> {
        let mut source = Source {
            reader,
            length,
            reads: 0,
            names: 0,
            cancelled,
        };
        let (dos, coff, optional, mut sections) = parse_headers(&mut source)?;
        let rich_header = rich::parse(&mut source, dos.pe_offset)?;
        let image = Image {
            headers_size: optional.headers_size,
            sections: &sections,
        };
        let imports = tables::parse_imports(&mut source, &image, &optional)?;
        let exports = tables::parse_exports(&mut source, &image, &optional)?;
        let reproducible_build = tables::reproducible_build(&mut source, &image, &optional)?;
        let imphash = calculate_imphash(&imports);
        let certificate = parse_certificate(&mut source, &optional, &sections)?;
        let (certificate_fingerprints, certificates_complete) = match certificate {
            Some(range) => certificates::inspect(&mut source, range)?,
            None => (Vec::new(), true),
        };
        for section in &mut sections {
            section.entropy =
                source.entropy(u64::from(section.raw_offset), u64::from(section.raw_size))?;
        }
        let architecture = match coff.machine {
            0x014c => Some(Architecture::X86),
            0x8664 => Some(Architecture::X64),
            _ => None,
        };
        let mut code_analysis = Vec::<CodeAnalysis>::new();
        let mut disassembly_budget = MAX_DISASSEMBLY_BYTES
            .min(source.remaining_read_budget().min(usize::MAX as u64) as usize);
        let mut disassembly_limited = false;
        if let Some(architecture) = architecture {
            for section in &sections {
                if section.raw_size == 0 || !is_code_candidate(section) {
                    continue;
                }
                if disassembly_budget == 0 {
                    disassembly_limited = true;
                    break;
                }
                let count = (section.raw_size as usize)
                    .min(MAX_CODE_BYTES)
                    .min(disassembly_budget);
                let mut bytes = vec![0; count];
                source.read_into(u64::from(section.raw_offset), &mut bytes)?;
                let address = optional
                    .image_base
                    .saturating_add(u64::from(section.virtual_address));
                let mut code =
                    disasm::analyze(&bytes, architecture, u64::from(section.raw_offset), address);
                code.truncated |= count < section.raw_size as usize;
                disassembly_budget -= count;
                code_analysis.push(code);
            }
        }
        let image_end = sections
            .iter()
            .filter(|section| section.raw_size != 0)
            .map(|section| u64::from(section.raw_offset) + u64::from(section.raw_size))
            .max()
            .unwrap_or(0)
            .max(u64::from(optional.headers_size));
        let overlay = (length > image_end).then_some(FileRange {
            offset: image_end,
            size: length.saturating_sub(image_end),
        });
        let mut result = PeAnalysis {
            dos,
            rich_header,
            coff,
            optional,
            sections,
            code_analysis,
            imports,
            exports,
            reproducible_build,
            imphash,
            certificate,
            certificate_fingerprints,
            overlay,
            score: 0,
            findings: Vec::new(),
        };
        analysis::analyze(&mut result, timestamp);
        if !certificates_complete {
            result.findings.push(crate::engine::Finding {
                engine: "pe".into(),
                rule_id: "pe.certificate.unsupported".into(),
                offset: certificate.map(|range| range.offset),
                explanation: "Certificate fingerprint analysis incomplete: unsupported or malformed SignedData; no trust validation performed".into(),
            });
        }
        for code in &result.code_analysis {
            result.score = result.score.saturating_add(code.score).min(100);
            result.findings.extend(code.findings.iter().cloned());
            if code.truncated {
                result.findings.push(crate::engine::Finding {
                    engine: "disasm".into(),
                    rule_id: "disasm.analysis.truncated".into(),
                    offset: Some(code.file_offset.saturating_add(code.analyzed_bytes as u64)),
                    explanation: "Code disassembly stopped at the configured per-section or aggregate byte limit".into(),
                });
            }
        }
        if disassembly_limited {
            result.findings.push(crate::engine::Finding {
                engine: "disasm".into(),
                rule_id: "disasm.analysis.truncated".into(),
                offset: None,
                explanation: "Additional code sections were not decoded because the aggregate analysis budget was reached".into(),
            });
        }
        Ok(result)
    }
}

pub(crate) fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct Source<'a, R> {
    reader: &'a mut R,
    length: u64,
    reads: u64,
    names: usize,
    cancelled: &'a dyn Fn() -> bool,
}

impl<R: Read + Seek> Source<'_, R> {
    fn remaining_read_budget(&self) -> u64 {
        MAX_READS.saturating_sub(self.reads)
    }

    fn read_into(&mut self, offset: u64, bytes: &mut [u8]) -> Result<(), PeError> {
        if (self.cancelled)() {
            return Err(PeError::new(
                offset,
                PeErrorKind::Cancelled,
                "analysis cancelled",
            ));
        }
        self.range(offset, bytes.len() as u64)?;
        if bytes.len() as u64 > MAX_READS.saturating_sub(self.reads) {
            return Err(PeError::limit(offset, "analysis read budget exceeded"));
        }
        self.reads += bytes.len() as u64;
        self.reader
            .seek(SeekFrom::Start(offset))
            .map_err(|e| PeError::io(offset, e))?;
        let mut filled = 0;
        while filled < bytes.len() {
            if (self.cancelled)() {
                return Err(PeError::new(
                    offset + filled as u64,
                    PeErrorKind::Cancelled,
                    "analysis cancelled",
                ));
            }
            match self.reader.read(&mut bytes[filled..]) {
                Ok(0) => {
                    return Err(PeError::io(
                        offset + filled as u64,
                        std::io::ErrorKind::UnexpectedEof.into(),
                    ));
                }
                Ok(count) => filled += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(PeError::io(offset + filled as u64, error)),
            }
        }
        if (self.cancelled)() {
            return Err(PeError::new(
                offset,
                PeErrorKind::Cancelled,
                "analysis cancelled",
            ));
        }
        Ok(())
    }

    fn read<const N: usize>(&mut self, offset: u64) -> Result<[u8; N], PeError> {
        let mut bytes = [0; N];
        self.read_into(offset, &mut bytes)?;
        Ok(bytes)
    }

    fn range(&self, offset: u64, size: u64) -> Result<(), PeError> {
        if offset > self.length || size > self.length - offset {
            Err(PeError::malformed(offset, "range extends beyond file"))
        } else {
            Ok(())
        }
    }

    fn name(&mut self, offset: u64, available: u64) -> Result<String, PeError> {
        let limit = available.min(MAX_NAME as u64) as usize;
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 128];
        while bytes.len() < limit {
            let count = chunk.len().min(limit - bytes.len());
            self.read_into(offset + bytes.len() as u64, &mut chunk[..count])?;
            let end = chunk[..count].iter().position(|&byte| byte == 0);
            let used = end.unwrap_or(count);
            if self.names + used > MAX_NAMES {
                return Err(PeError::limit(offset, "total name bytes exceeded"));
            }
            self.names += used;
            bytes.extend_from_slice(&chunk[..used]);
            if end.is_some() {
                if bytes.is_empty() || !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
                    return Err(PeError::malformed(offset, "empty or non-ASCII PE name"));
                }
                return String::from_utf8(bytes)
                    .map_err(|_| PeError::malformed(offset, "invalid PE name"));
            }
        }
        Err(PeError::malformed(
            offset,
            "unterminated or overlong PE name",
        ))
    }

    fn entropy(&mut self, offset: u64, size: u64) -> Result<f64, PeError> {
        let mut counts = [0u64; 256];
        let mut buffer = [0u8; 16 * 1024];
        let mut read = 0;
        while read < size {
            let count = (size - read).min(buffer.len() as u64) as usize;
            self.read_into(offset + read, &mut buffer[..count])?;
            for &byte in &buffer[..count] {
                counts[usize::from(byte)] += 1;
            }
            read += count as u64;
        }
        Ok(entropy::from_counts(&counts))
    }
}

struct Image<'a> {
    headers_size: u32,
    sections: &'a [PeSection],
}

impl Image<'_> {
    /// Map only bytes present on disk; virtual zero-fill never aliases overlay data.
    fn span(&self, rva: u32) -> Result<(u64, u64), PeError> {
        if rva < self.headers_size {
            return Ok((u64::from(rva), u64::from(self.headers_size - rva)));
        }
        let mut mapped = None;
        for section in self.sections {
            if rva >= section.virtual_address {
                let delta = rva - section.virtual_address;
                if delta < section.virtual_size.max(section.raw_size) {
                    if mapped.is_some() {
                        return Err(PeError::malformed(
                            u64::from(rva),
                            "ambiguous overlapping RVA",
                        ));
                    }
                    mapped = Some((section, delta));
                }
            }
        }
        let (section, delta) =
            mapped.ok_or_else(|| PeError::malformed(u64::from(rva), "unmapped RVA"))?;
        if delta >= section.raw_size {
            return Err(PeError::malformed(
                u64::from(rva),
                "RVA points into virtual zero-fill",
            ));
        }
        Ok((
            u64::from(section.raw_offset) + u64::from(delta),
            u64::from(section.raw_size - delta),
        ))
    }

    fn map(&self, rva: u32, size: u64) -> Result<u64, PeError> {
        let (offset, available) = self.span(rva)?;
        if size > available {
            return Err(PeError::malformed(offset, "RVA range crosses raw mapping"));
        }
        Ok(offset)
    }

    fn name<R: Read + Seek>(
        &self,
        source: &mut Source<'_, R>,
        rva: u32,
    ) -> Result<String, PeError> {
        let (offset, available) = self.span(rva)?;
        source.name(offset, available)
    }
}

fn parse_headers<R: Read + Seek>(
    source: &mut Source<'_, R>,
) -> Result<(DosHeader, CoffHeader, OptionalHeader, Vec<PeSection>), PeError> {
    if source.length < 2 || source.read::<2>(0)? != *b"MZ" {
        return Err(PeError::new(0, PeErrorKind::NotPe, "missing DOS signature"));
    }
    let dos_bytes = source.read::<64>(0)?;
    let pe_offset = u32_at(&dos_bytes, 60);
    if pe_offset < 64 {
        return Err(PeError::malformed(60, "PE header overlaps DOS header"));
    }
    let offset = u64::from(pe_offset);
    let header = source.read::<24>(offset)?;
    if header[..4] != *b"PE\0\0" {
        return Err(PeError::malformed(offset, "missing PE signature"));
    }
    let coff = CoffHeader {
        machine: u16_at(&header, 4),
        number_of_sections: u16_at(&header, 6),
        timestamp: u32_at(&header, 8),
        symbol_table_offset: u32_at(&header, 12),
        number_of_symbols: u32_at(&header, 16),
        optional_header_size: u16_at(&header, 20),
        characteristics: u16_at(&header, 22),
    };
    if coff.number_of_sections == 0 {
        return Err(PeError::malformed(offset + 6, "PE has no sections"));
    }
    if usize::from(coff.number_of_sections) > MAX_SECTIONS {
        return Err(PeError::limit(offset + 6, "section count exceeds 96"));
    }
    let optional_offset = offset + 24;
    source.range(optional_offset, u64::from(coff.optional_header_size))?;
    if coff.optional_header_size < 2 {
        return Err(PeError::malformed(
            optional_offset,
            "missing optional header",
        ));
    }
    let magic = u16::from_le_bytes(source.read::<2>(optional_offset)?);
    let (kind, base_size) = match magic {
        0x10b => (PeKind::Pe32, 96usize),
        0x20b => (PeKind::Pe32Plus, 112usize),
        _ => {
            return Err(PeError::malformed(
                optional_offset,
                "unsupported optional header magic",
            ));
        }
    };
    if usize::from(coff.optional_header_size) < base_size {
        return Err(PeError::malformed(
            optional_offset,
            "truncated optional header",
        ));
    }
    let mut bytes = [0u8; 112];
    source.read_into(optional_offset, &mut bytes[..base_size])?;
    let directory_count = u32_at(&bytes, base_size - 4);
    if u64::from(directory_count) * 8 > u64::from(coff.optional_header_size) - base_size as u64 {
        return Err(PeError::malformed(
            optional_offset + base_size as u64 - 4,
            "data directories exceed optional header",
        ));
    }
    let mut directories = Vec::new();
    for index in 0..directory_count.min(16) {
        let entry = source.read::<8>(optional_offset + base_size as u64 + u64::from(index) * 8)?;
        let directory = DataDirectory {
            address: u32_at(&entry, 0),
            size: u32_at(&entry, 4),
        };
        if (directory.address == 0) != (directory.size == 0) {
            return Err(PeError::malformed(
                optional_offset + base_size as u64 + u64::from(index) * 8,
                "incomplete data directory",
            ));
        }
        directories.push(directory);
    }
    let optional = OptionalHeader {
        kind,
        entry_point: u32_at(&bytes, 16),
        image_base: if kind == PeKind::Pe32 {
            u64::from(u32_at(&bytes, 28))
        } else {
            u64_at(&bytes, 24)
        },
        section_alignment: u32_at(&bytes, 32),
        file_alignment: u32_at(&bytes, 36),
        image_size: u32_at(&bytes, 56),
        headers_size: u32_at(&bytes, 60),
        checksum: u32_at(&bytes, 64),
        subsystem: u16_at(&bytes, 68),
        dll_characteristics: u16_at(&bytes, 70),
        directories,
    };
    let section_table = optional_offset + u64::from(coff.optional_header_size);
    let table_end = section_table + u64::from(coff.number_of_sections) * 40;
    if u64::from(optional.headers_size) < table_end || optional.image_size < optional.headers_size {
        return Err(PeError::malformed(
            optional_offset + 56,
            "inconsistent image/header size",
        ));
    }
    source.range(0, u64::from(optional.headers_size))?;
    let mut sections = Vec::new();
    for index in 0..coff.number_of_sections {
        let table_offset = section_table + u64::from(index) * 40;
        let bytes = source.read::<40>(table_offset)?;
        let end = bytes[..8].iter().position(|&b| b == 0).unwrap_or(8);
        let section = PeSection {
            name: String::from_utf8_lossy(&bytes[..end]).into_owned(),
            virtual_size: u32_at(&bytes, 8),
            virtual_address: u32_at(&bytes, 12),
            raw_size: u32_at(&bytes, 16),
            raw_offset: u32_at(&bytes, 20),
            characteristics: u32_at(&bytes, 36),
            table_offset,
            entropy: 0.0,
        };
        if section.raw_size != 0 {
            if section.raw_offset < optional.headers_size {
                return Err(PeError::malformed(
                    table_offset + 20,
                    "section raw data overlaps headers",
                ));
            }
            source.range(u64::from(section.raw_offset), u64::from(section.raw_size))?;
        }
        if u64::from(section.virtual_address)
            + u64::from(section.virtual_size.max(section.raw_size))
            > u64::from(u32::MAX) + 1
        {
            return Err(PeError::malformed(
                table_offset + 12,
                "section RVA overflows address space",
            ));
        }
        sections.push(section);
    }
    Ok((
        DosHeader {
            pe_offset,
            bytes_in_last_page: u16_at(&dos_bytes, 2),
            pages: u16_at(&dos_bytes, 4),
            relocation_count: u16_at(&dos_bytes, 6),
            header_paragraphs: u16_at(&dos_bytes, 8),
        },
        coff,
        optional,
        sections,
    ))
}

fn parse_certificate<R: Read + Seek>(
    source: &mut Source<'_, R>,
    optional: &OptionalHeader,
    sections: &[PeSection],
) -> Result<Option<FileRange>, PeError> {
    let Some(directory) = optional.directory(4) else {
        return Ok(None);
    };
    // The security directory uniquely uses a FILE OFFSET, not an RVA.
    let range = FileRange {
        offset: u64::from(directory.address),
        size: u64::from(directory.size),
    };
    source.range(range.offset, range.size)?;
    let image_end = sections
        .iter()
        .filter(|s| s.raw_size != 0)
        .map(|s| u64::from(s.raw_offset) + u64::from(s.raw_size))
        .max()
        .unwrap_or(0)
        .max(u64::from(optional.headers_size));
    if range.offset < image_end || !range.offset.is_multiple_of(8) {
        return Err(PeError::malformed(
            range.offset,
            "certificate table overlaps image or is unaligned",
        ));
    }
    let mut position = range.offset;
    let end = range.offset + range.size;
    let mut entries = 0;
    while position < end {
        if entries == MAX_MODULES {
            return Err(PeError::limit(position, "certificate entry count exceeded"));
        }
        entries += 1;
        if end - position < 8 {
            return Err(PeError::malformed(position, "truncated WIN_CERTIFICATE"));
        }
        let bytes = source.read::<8>(position)?;
        let size = u64::from(u32_at(&bytes, 0));
        if size < 8 || size > end - position {
            return Err(PeError::malformed(
                position,
                "invalid WIN_CERTIFICATE length",
            ));
        }
        position += (size + 7) & !7;
        if position > end {
            return Err(PeError::malformed(
                position,
                "certificate padding exceeds directory",
            ));
        }
    }
    Ok(Some(range))
}

/// Ordered, lowercase `dll.function` names hashed with MD5. DLL/OCX/SYS suffixes
/// are stripped; ordinal-only imports use `ordN` (no platform ordinal database).
/// Thus named imports match pefile imphash; ordinal-resolved library databases
/// used by other tools can produce different hashes for ordinal-only imports.
pub fn calculate_imphash(imports: &[ImportModule]) -> Option<String> {
    let mut names = Vec::new();
    for module in imports {
        let lower = module.name.to_ascii_lowercase();
        let dll = [".dll", ".ocx", ".sys"]
            .into_iter()
            .find_map(|suffix| lower.strip_suffix(suffix))
            .unwrap_or(&lower);
        for symbol in &module.symbols {
            let function = match &symbol.name {
                ImportName::Name(name) => name.to_ascii_lowercase(),
                ImportName::Ordinal(ordinal) => format!("ord{ordinal}"),
            };
            names.push(format!("{dll}.{function}"));
        }
    }
    (!names.is_empty()).then(|| md5(names.join(",").as_bytes()))
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}
fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn is_code_candidate(section: &PeSection) -> bool {
    if section.executable() {
        return true;
    }
    let name = section.name.to_ascii_lowercase();
    name == ".text"
        || name == "code"
        || name.starts_with(".init")
        || name.starts_with("upx")
        || name.starts_with(".vmp")
        || name.starts_with(crate::masked!([116, 59, 41, 42, 59, 57, 49]))
        || name.starts_with(crate::masked!([116, 46, 50, 63, 55, 51, 62, 59]))
}

#[cfg(test)]
mod intelligence_tests;
#[cfg(test)]
mod tests;
