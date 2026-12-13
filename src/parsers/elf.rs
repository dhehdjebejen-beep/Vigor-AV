//! ELF32/ELF64 headers, program headers and sections in either byte order.
//! Extended section numbering is supported. Tables are capped at 4,096 entries,
//! section-name data at 1 MiB, and cumulative reads at 128 MiB.
use std::io::{Cursor, Read, Seek};

use super::{
    AnalysisError, AnalysisErrorKind, Endian,
    binary::{Source, add},
};
use crate::disasm::{self, Architecture, CodeAnalysis, MAX_CODE_BYTES};
use crate::engine::{Finding, Severity};

const MAX_DISASSEMBLY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElfClass {
    Elf32,
    Elf64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ElfSegment {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub virtual_address: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub alignment: u64,
    /// Measured for executable PT_LOAD data; zero for other segment types.
    pub entropy: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ElfSection {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ElfAnalysis {
    pub class: ElfClass,
    pub endian: Endian,
    pub file_type: u16,
    pub machine: u16,
    pub entry_point: u64,
    pub segments: Vec<ElfSegment>,
    pub sections: Vec<ElfSection>,
    /// Static x86/x64 decoding for executable sections or load segments.
    pub code_analysis: Vec<CodeAnalysis>,
    /// Absence of SHT_SYMTAB, not proof of packing or maliciousness.
    pub stripped: bool,
    pub score: u8,
    pub findings: Vec<Finding>,
}

impl ElfAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

pub struct ElfAnalyzer;

impl ElfAnalyzer {
    pub fn analyze(bytes: &[u8]) -> Result<ElfAnalysis, AnalysisError> {
        Self::analyze_reader(&mut Cursor::new(bytes), bytes.len() as u64)
    }
    pub fn analyze_reader(
        reader: &mut (impl Read + Seek),
        length: u64,
    ) -> Result<ElfAnalysis, AnalysisError> {
        Self::analyze_reader_with(reader, length, &|| false)
    }
    pub(crate) fn analyze_reader_with(
        reader: &mut (impl Read + Seek),
        length: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ElfAnalysis, AnalysisError> {
        let mut s = Source::new(reader, length, cancelled);
        s.check_cancelled()?;
        if length < 4 || s.read::<4>(0)? != *b"\x7fELF" {
            return Err(AnalysisError::new(
                0,
                AnalysisErrorKind::NotFormat,
                "not ELF",
            ));
        }
        let ident = s.read::<16>(0)?;
        let class = match ident[4] {
            1 => ElfClass::Elf32,
            2 => ElfClass::Elf64,
            _ => return Err(AnalysisError::malformed(4, "invalid ELF class")),
        };
        let e = match ident[5] {
            1 => Endian::Little,
            2 => Endian::Big,
            _ => return Err(AnalysisError::malformed(5, "invalid ELF byte order")),
        };
        if ident[6] != 1 {
            return Err(AnalysisError::malformed(
                6,
                "invalid ELF identification version",
            ));
        }
        let wide = class == ElfClass::Elf64;
        let h = s.bytes(0, if wide { 64 } else { 52 })?;
        if e.u32(&h, 20) != 1 {
            return Err(AnalysisError::malformed(20, "invalid ELF version"));
        }
        let (entry_point, phoff, shoff, tail) = if wide {
            (e.u64(&h, 24), e.u64(&h, 32), e.u64(&h, 40), 52)
        } else {
            (
                u64::from(e.u32(&h, 24)),
                u64::from(e.u32(&h, 28)),
                u64::from(e.u32(&h, 32)),
                40,
            )
        };
        let header_size = e.u16(&h, tail);
        if usize::from(header_size) < h.len() {
            return Err(AnalysisError::malformed(
                tail as u64,
                "undersized ELF header",
            ));
        }
        s.range(0, u64::from(header_size))?;
        let phsize = e.u16(&h, tail + 2);
        let mut phnum = u64::from(e.u16(&h, tail + 4));
        let shsize = e.u16(&h, tail + 6);
        let mut shnum = u64::from(e.u16(&h, tail + 8));
        let mut names_index = u64::from(e.u16(&h, tail + 10));
        if (shnum == 0 && shoff != 0) || phnum == 0xffff || names_index == 0xffff {
            if shoff == 0 || usize::from(shsize) < if wide { 64 } else { 40 } {
                return Err(AnalysisError::malformed(
                    shoff,
                    "missing extended-numbering section",
                ));
            }
            let zero = s.bytes(shoff, if wide { 64 } else { 40 })?;
            if e.u32(&zero, 4) != 0 {
                return Err(AnalysisError::malformed(
                    shoff,
                    "section zero must be SHT_NULL",
                ));
            }
            if shnum == 0 {
                shnum = if wide {
                    e.u64(&zero, 32)
                } else {
                    u64::from(e.u32(&zero, 20))
                };
            }
            if phnum == 0xffff {
                phnum = u64::from(e.u32(&zero, if wide { 44 } else { 28 }));
            }
            if names_index == 0xffff {
                names_index = u64::from(e.u32(&zero, if wide { 40 } else { 24 }));
            }
        }
        table(&s, phoff, phsize, phnum, if wide { 56 } else { 32 })?;
        table(&s, shoff, shsize, shnum, if wide { 64 } else { 40 })?;
        if names_index != 0 && names_index >= shnum {
            return Err(AnalysisError::malformed(
                shoff,
                "section-name table index out of bounds",
            ));
        }
        let mut result = ElfAnalysis {
            class,
            endian: e,
            file_type: e.u16(&h, 16),
            machine: e.u16(&h, 18),
            entry_point,
            segments: Vec::new(),
            sections: Vec::new(),
            code_analysis: Vec::new(),
            stripped: true,
            score: 0,
            findings: Vec::new(),
        };
        let mut name_offsets = Vec::new();
        for i in 0..shnum {
            let at = shoff + i * u64::from(shsize);
            let b = s.bytes(at, if wide { 64 } else { 40 })?;
            let section = ElfSection {
                name: String::new(),
                kind: e.u32(&b, 4),
                flags: if wide {
                    e.u64(&b, 8)
                } else {
                    u64::from(e.u32(&b, 8))
                },
                address: if wide {
                    e.u64(&b, 16)
                } else {
                    u64::from(e.u32(&b, 12))
                },
                offset: if wide {
                    e.u64(&b, 24)
                } else {
                    u64::from(e.u32(&b, 16))
                },
                size: if wide {
                    e.u64(&b, 32)
                } else {
                    u64::from(e.u32(&b, 20))
                },
                entropy: 0.0,
            };
            if i == 0 && section.kind != 0 {
                return Err(AnalysisError::malformed(
                    at,
                    "section zero must be SHT_NULL",
                ));
            }
            if section.kind != 0 && section.kind != 8 {
                s.range(section.offset, section.size)?;
            }
            if section.address.checked_add(section.size).is_none() {
                return Err(AnalysisError::malformed(at, "section address overflow"));
            }
            let align = if wide {
                e.u64(&b, 48)
            } else {
                u64::from(e.u32(&b, 32))
            };
            if align != 0 && !align.is_power_of_two() {
                return Err(AnalysisError::malformed(at, "invalid section alignment"));
            }
            if section.kind == 2 {
                result.stripped = false;
            }
            name_offsets.push(e.u32(&b, 0) as usize);
            result.sections.push(section);
        }
        let names = if names_index != 0 {
            let names = &result.sections[names_index as usize];
            if names.kind != 3 {
                return Err(AnalysisError::malformed(
                    names.offset,
                    "section names require SHT_STRTAB",
                ));
            }
            if names.size > 1024 * 1024 {
                return Err(AnalysisError::limit(
                    names.offset,
                    "section-name table exceeds 1 MiB",
                ));
            }
            s.bytes(names.offset, names.size as usize)?
        } else {
            Vec::new()
        };
        let mut name_budget = 1024 * 1024;
        for (i, section) in result.sections.iter_mut().enumerate() {
            if names_index != 0 {
                let p = name_offsets[i];
                let tail = names.get(p..).ok_or_else(|| {
                    AnalysisError::malformed(section.offset, "section-name offset out of bounds")
                })?;
                let n = tail
                    .iter()
                    .take(4097)
                    .position(|&b| b == 0)
                    .ok_or_else(|| {
                        AnalysisError::malformed(
                            section.offset,
                            "unterminated/overlong section name",
                        )
                    })?;
                if n > name_budget {
                    return Err(AnalysisError::limit(
                        section.offset,
                        "total section-name bytes exceeded",
                    ));
                }
                name_budget -= n;
                section.name = String::from_utf8_lossy(&tail[..n]).into_owned();
            }
            if section.kind != 0 && section.kind != 8 {
                section.entropy = s.entropy(section.offset, section.size)?;
            }
            if section.flags & 7 == 7 {
                add(
                    &mut result.findings,
                    &mut result.score,
                    "elf",
                    "section.rwx",
                    25,
                    shoff + i as u64 * u64::from(shsize),
                    format!("Section {:?} is writable and executable", section.name),
                );
            }
            if section.flags & 4 != 0 && section.size >= 512 && section.entropy >= 7.2 {
                add(
                    &mut result.findings,
                    &mut result.score,
                    "elf",
                    "section.high_entropy",
                    15,
                    section.offset,
                    format!(
                        "Executable section {:?} has {:.3} bits/byte entropy; packing is possible",
                        section.name, section.entropy
                    ),
                );
            }
            if section
                .name
                .to_ascii_lowercase()
                .trim_start_matches('.')
                .starts_with("upx")
            {
                add(
                    &mut result.findings,
                    &mut result.score,
                    "elf",
                    "packer.upx",
                    10,
                    section.offset,
                    "UPX-like section name; benign packed software also uses UPX",
                );
            }
        }
        for i in 0..phnum {
            let at = phoff + i * u64::from(phsize);
            let b = s.bytes(at, if wide { 56 } else { 32 })?;
            let mut p = if wide {
                ElfSegment {
                    kind: e.u32(&b, 0),
                    flags: e.u32(&b, 4),
                    offset: e.u64(&b, 8),
                    virtual_address: e.u64(&b, 16),
                    file_size: e.u64(&b, 32),
                    memory_size: e.u64(&b, 40),
                    alignment: e.u64(&b, 48),
                    entropy: 0.0,
                }
            } else {
                ElfSegment {
                    kind: e.u32(&b, 0),
                    flags: e.u32(&b, 24),
                    offset: u64::from(e.u32(&b, 4)),
                    virtual_address: u64::from(e.u32(&b, 8)),
                    file_size: u64::from(e.u32(&b, 16)),
                    memory_size: u64::from(e.u32(&b, 20)),
                    alignment: u64::from(e.u32(&b, 28)),
                    entropy: 0.0,
                }
            };
            if p.kind != 0 {
                s.range(p.offset, p.file_size)?;
            }
            if p.virtual_address.checked_add(p.memory_size).is_none() {
                return Err(AnalysisError::malformed(at, "segment address overflow"));
            }
            if p.kind == 1 {
                if p.file_size > p.memory_size
                    || (p.alignment != 0 && !p.alignment.is_power_of_two())
                {
                    return Err(AnalysisError::malformed(
                        at,
                        "invalid load-segment size/alignment",
                    ));
                }
                if p.alignment > 1 && p.offset % p.alignment != p.virtual_address % p.alignment {
                    return Err(AnalysisError::malformed(
                        at,
                        "incongruent load-segment address/alignment",
                    ));
                }
                if p.flags & 3 == 3 {
                    add(
                        &mut result.findings,
                        &mut result.score,
                        "elf",
                        "segment.wx",
                        25,
                        at,
                        "Load segment is writable and executable",
                    );
                }
                if p.flags & 1 != 0 {
                    p.entropy = s.entropy(p.offset, p.file_size)?;
                    if result.sections.iter().all(|s| s.flags & 4 == 0)
                        && p.file_size >= 512
                        && p.entropy >= 7.2
                    {
                        add(
                            &mut result.findings,
                            &mut result.score,
                            "elf",
                            "segment.high_entropy",
                            15,
                            p.offset,
                            "Sectionless executable segment has high entropy; packing is possible",
                        );
                    }
                    if p.memory_size > p.file_size.saturating_mul(8).max(4096) {
                        add(
                            &mut result.findings,
                            &mut result.score,
                            "elf",
                            "segment.virtual_expansion",
                            15,
                            at,
                            "Executable load segment has excessive zero-fill expansion",
                        );
                    }
                }
            } else if p.kind == 0x6474_e551 && p.flags & 1 != 0 {
                add(
                    &mut result.findings,
                    &mut result.score,
                    "elf",
                    "stack.executable",
                    15,
                    at,
                    "PT_GNU_STACK requests an executable stack",
                );
            }
            result.segments.push(p);
        }
        if matches!(result.file_type, 2 | 3) && entry_point != 0 {
            let backed = result.segments.iter().any(|p| {
                p.kind == 1
                    && p.flags & 1 != 0
                    && entry_point >= p.virtual_address
                    && entry_point - p.virtual_address < p.file_size
            });
            if !backed {
                add(
                    &mut result.findings,
                    &mut result.score,
                    "elf",
                    "entry.unmapped",
                    20,
                    24,
                    "Entry point has no executable file-backed load segment",
                );
            }
        }
        if result.stripped && matches!(result.file_type, 2 | 3) {
            add(
                &mut result.findings,
                &mut result.score,
                "elf",
                "symbols.stripped",
                0,
                0,
                "No static symbol table; stripping is common in benign release binaries",
            );
        }
        let architecture = match result.machine {
            3 => Some(Architecture::X86),
            62 => Some(Architecture::X64),
            _ => None,
        };
        if let Some(architecture) = architecture {
            let mut budget = MAX_DISASSEMBLY_BYTES
                .min(s.remaining_read_budget().min(usize::MAX as u64) as usize);
            let mut disassembly_limited = false;
            for section in &result.sections {
                if !is_code_candidate(section) || section.kind == 8 || section.size == 0 {
                    continue;
                }
                if budget == 0 {
                    disassembly_limited = true;
                    break;
                }
                let count = usize::try_from(section.size)
                    .unwrap_or(usize::MAX)
                    .min(MAX_CODE_BYTES)
                    .min(budget);
                let bytes = s.bytes(section.offset, count)?;
                let mut code =
                    disasm::analyze(&bytes, architecture, section.offset, section.address);
                code.truncated |= (count as u64) < section.size;
                budget -= count;
                result.code_analysis.push(code);
            }
            // Sectionless executables still expose executable file-backed code
            // through PT_LOAD. Do not decode duplicate ranges already covered
            // by a flagged code section.
            if result.code_analysis.is_empty() {
                for segment in &result.segments {
                    if segment.kind != 1
                        || segment.flags & 1 == 0
                        || segment.file_size == 0
                        || budget == 0
                    {
                        continue;
                    }
                    let count = usize::try_from(segment.file_size)
                        .unwrap_or(usize::MAX)
                        .min(MAX_CODE_BYTES)
                        .min(budget);
                    let bytes = s.bytes(segment.offset, count)?;
                    let mut code = disasm::analyze(
                        &bytes,
                        architecture,
                        segment.offset,
                        segment.virtual_address,
                    );
                    code.truncated |= (count as u64) < segment.file_size;
                    budget -= count;
                    result.code_analysis.push(code);
                }
            }
            if disassembly_limited {
                result.findings.push(Finding {
                    engine: "disasm".into(),
                    rule_id: "disasm.analysis.truncated".into(),
                    offset: None,
                    explanation: "Additional code sections were not decoded because the aggregate analysis budget was reached".into(),
                });
            }
        }
        for code in &result.code_analysis {
            result.score = result.score.saturating_add(code.score).min(100);
            result.findings.extend(code.findings.iter().cloned());
            if code.truncated {
                result.findings.push(Finding {
                    engine: "disasm".into(),
                    rule_id: "disasm.analysis.truncated".into(),
                    offset: Some(code.file_offset.saturating_add(code.analyzed_bytes as u64)),
                    explanation: "Code disassembly stopped at the configured per-section or aggregate byte limit".into(),
                });
            }
        }
        Ok(result)
    }
}

fn is_code_candidate(section: &ElfSection) -> bool {
    if section.flags & 4 != 0 {
        return true;
    }
    let name = section.name.to_ascii_lowercase();
    name == ".text"
        || name == "text"
        || name.starts_with(".init")
        || name.starts_with(".plt")
        || name.starts_with("upx")
        || name.starts_with(".upx")
}

fn table<R: Read + Seek>(
    s: &Source<'_, R>,
    offset: u64,
    stride: u16,
    count: u64,
    minimum: u16,
) -> Result<(), AnalysisError> {
    if count > 4096 {
        return Err(AnalysisError::limit(
            offset,
            "ELF table exceeds 4,096 entries",
        ));
    }
    if count == 0 {
        return Ok(());
    }
    if offset == 0 || stride < minimum {
        return Err(AnalysisError::malformed(
            offset,
            "missing or undersized ELF table",
        ));
    }
    s.range(offset, count * u64::from(stride))
}

#[cfg(test)]
mod tests;
