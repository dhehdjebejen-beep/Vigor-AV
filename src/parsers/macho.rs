//! Bounded Mach-O32/64 and universal (fat32/fat64) analysis in either byte order.
//! At most 16 images, 4,096 commands/sections per image, 1 MiB of commands,
//! 65,536 symbols and 128 MiB of cumulative reads are permitted.
use std::io::{Cursor, Read, Seek};

use super::{
    AnalysisError, AnalysisErrorKind, Endian,
    binary::{Source, add, fixed_name},
};
use crate::engine::{Finding, Severity};

#[derive(Clone, Debug, PartialEq)]
pub struct MachSection {
    pub name: String,
    pub segment_name: String,
    pub address: u64,
    pub size: u64,
    /// Absolute offset in the outer file; zero-fill sections have no file data.
    pub offset: u64,
    pub flags: u32,
    pub zero_fill: bool,
    pub entropy: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MachSegment {
    pub name: String,
    pub address: u64,
    pub memory_size: u64,
    pub offset: u64,
    pub file_size: u64,
    pub max_protection: u32,
    pub initial_protection: u32,
    pub sections: Vec<MachSection>,
    /// Measured only for executable, sectionless segments; otherwise see sections.
    pub entropy: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MachImage {
    pub offset: u64,
    pub size: u64,
    pub is_64: bool,
    pub endian: Endian,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub flags: u32,
    /// Absolute file offset from LC_MAIN, when present. LC_UNIXTHREAD is not decoded.
    pub entry_point: Option<u64>,
    pub stripped: bool,
    pub segments: Vec<MachSegment>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MachOAnalysis {
    pub universal: bool,
    pub images: Vec<MachImage>,
    pub score: u8,
    pub findings: Vec<Finding>,
}

impl MachOAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

pub struct MachOAnalyzer;

impl MachOAnalyzer {
    pub fn analyze(bytes: &[u8]) -> Result<MachOAnalysis, AnalysisError> {
        Self::analyze_reader(&mut Cursor::new(bytes), bytes.len() as u64)
    }
    pub fn analyze_reader(
        reader: &mut (impl Read + Seek),
        length: u64,
    ) -> Result<MachOAnalysis, AnalysisError> {
        Self::analyze_reader_with(reader, length, &|| false)
    }
    pub(crate) fn analyze_reader_with(
        reader: &mut (impl Read + Seek),
        length: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MachOAnalysis, AnalysisError> {
        let mut s = Source::new(reader, length, cancelled);
        s.check_cancelled()?;
        if length < 4 {
            return Err(AnalysisError::new(
                0,
                AnalysisErrorKind::NotFormat,
                "not Mach-O",
            ));
        }
        let magic = s.read::<4>(0)?;
        let fat = match magic {
            [0xca, 0xfe, 0xba, 0xbe] => Some((Endian::Big, false)),
            [0xbe, 0xba, 0xfe, 0xca] => Some((Endian::Little, false)),
            [0xca, 0xfe, 0xba, 0xbf] => Some((Endian::Big, true)),
            [0xbf, 0xba, 0xfe, 0xca] => Some((Endian::Little, true)),
            _ => None,
        };
        if fat.is_none() && thin_magic(magic).is_none() {
            return Err(AnalysisError::new(
                0,
                AnalysisErrorKind::NotFormat,
                "not Mach-O",
            ));
        }
        let mut result = MachOAnalysis {
            universal: fat.is_some(),
            images: Vec::new(),
            score: 0,
            findings: Vec::new(),
        };
        if let Some((e, wide)) = fat {
            let n = e.u32(&s.read::<8>(0)?, 4);
            if n > 16 {
                return Err(AnalysisError::limit(4, "universal image count exceeds 16"));
            }
            if n == 0 {
                return Err(AnalysisError::malformed(4, "empty universal image table"));
            }
            let stride = if wide { 32 } else { 20 };
            let table_end = 8 + u64::from(n) * stride;
            s.range(0, table_end)?;
            let mut ranges = Vec::new();
            for i in 0..n {
                let at = 8 + u64::from(i) * stride;
                let b = s.bytes(at, stride as usize)?;
                let (offset, size, alignment) = if wide {
                    (e.u64(&b, 8), e.u64(&b, 16), e.u32(&b, 24))
                } else {
                    (
                        u64::from(e.u32(&b, 8)),
                        u64::from(e.u32(&b, 12)),
                        e.u32(&b, 16),
                    )
                };
                s.range(offset, size)?;
                if offset < table_end
                    || size < 28
                    || alignment > 31
                    || offset % (1u64 << alignment) != 0
                {
                    return Err(AnalysisError::malformed(
                        at,
                        "invalid universal slice bounds/alignment",
                    ));
                }
                if ranges
                    .iter()
                    .any(|&(start, end)| offset < end && start < offset + size)
                {
                    return Err(AnalysisError::malformed(at, "overlapping universal slices"));
                }
                ranges.push((offset, offset + size));
                let image = parse_image(&mut s, offset, size, &mut result)?;
                if image.cpu_type != e.u32(&b, 0) || image.cpu_subtype != e.u32(&b, 4) {
                    return Err(AnalysisError::malformed(
                        at,
                        "universal and Mach-O CPU types disagree",
                    ));
                }
                result.images.push(image);
            }
        } else {
            let image = parse_image(&mut s, 0, length, &mut result)?;
            result.images.push(image);
        }
        Ok(result)
    }
}

fn thin_magic(m: [u8; 4]) -> Option<(Endian, bool)> {
    match m {
        [0xce, 0xfa, 0xed, 0xfe] => Some((Endian::Little, false)),
        [0xcf, 0xfa, 0xed, 0xfe] => Some((Endian::Little, true)),
        [0xfe, 0xed, 0xfa, 0xce] => Some((Endian::Big, false)),
        [0xfe, 0xed, 0xfa, 0xcf] => Some((Endian::Big, true)),
        _ => None,
    }
}

fn image_range(base: u64, length: u64, offset: u64, size: u64) -> Result<u64, AnalysisError> {
    if offset > length || size > length - offset {
        return Err(AnalysisError::malformed(
            base,
            "range extends beyond Mach-O image",
        ));
    }
    Ok(base + offset)
}

fn parse_image<R: Read + Seek>(
    s: &mut Source<'_, R>,
    base: u64,
    size: u64,
    result: &mut MachOAnalysis,
) -> Result<MachImage, AnalysisError> {
    let (e, wide) = thin_magic(s.read::<4>(base)?).ok_or_else(|| {
        AnalysisError::malformed(base, "universal slice is not a thin Mach-O image")
    })?;
    let header_size = if wide { 32 } else { 28 };
    image_range(base, size, 0, header_size)?;
    let h = s.bytes(base, header_size as usize)?;
    let n = e.u32(&h, 16);
    let commands_size = u64::from(e.u32(&h, 20));
    if n > 4096 || commands_size > 1024 * 1024 {
        return Err(AnalysisError::limit(base + 16, "Mach-O load-command limit"));
    }
    image_range(base, size, header_size, commands_size)?;
    if u64::from(n) * 8 > commands_size {
        return Err(AnalysisError::malformed(
            base + 16,
            "load commands cannot fit declared area",
        ));
    }
    let mut image = MachImage {
        offset: base,
        size,
        is_64: wide,
        endian: e,
        cpu_type: e.u32(&h, 4),
        cpu_subtype: e.u32(&h, 8),
        file_type: e.u32(&h, 12),
        flags: e.u32(&h, 24),
        entry_point: None,
        stripped: true,
        segments: Vec::new(),
    };
    let mut pos = base + header_size;
    let commands_end = pos + commands_size;
    let mut sections_count = 0;
    let mut main_entry = None;
    let mut symbol_table_seen = false;
    for _ in 0..n {
        if commands_end - pos < 8 {
            return Err(AnalysisError::malformed(pos, "truncated load command"));
        }
        let command = s.read::<8>(pos)?;
        let kind = e.u32(&command, 0);
        let len = u64::from(e.u32(&command, 4));
        if len < 8 || len > commands_end - pos || len % if wide { 8 } else { 4 } != 0 {
            return Err(AnalysisError::malformed(
                pos,
                "invalid load-command size/alignment",
            ));
        }
        if kind == 1 || kind == 0x19 {
            if (kind == 0x19) != wide {
                return Err(AnalysisError::malformed(
                    pos,
                    "segment bitness disagrees with header",
                ));
            }
            let fixed = if wide { 72 } else { 56 };
            let section_stride = if wide { 80 } else { 68 };
            if len < fixed {
                return Err(AnalysisError::malformed(pos, "short segment command"));
            }
            let b = s.bytes(pos, fixed as usize)?;
            let ns = e.u32(&b, if wide { 64 } else { 48 });
            sections_count += u64::from(ns);
            if sections_count > 4096 {
                return Err(AnalysisError::limit(
                    pos,
                    "Mach-O section count exceeds 4,096",
                ));
            }
            if fixed + u64::from(ns) * section_stride != len {
                return Err(AnalysisError::malformed(
                    pos,
                    "segment section count/size mismatch",
                ));
            }
            let mut seg = if wide {
                MachSegment {
                    name: fixed_name(&b[8..24]),
                    address: e.u64(&b, 24),
                    memory_size: e.u64(&b, 32),
                    offset: e.u64(&b, 40),
                    file_size: e.u64(&b, 48),
                    max_protection: e.u32(&b, 56),
                    initial_protection: e.u32(&b, 60),
                    sections: Vec::new(),
                    entropy: 0.0,
                }
            } else {
                MachSegment {
                    name: fixed_name(&b[8..24]),
                    address: u64::from(e.u32(&b, 24)),
                    memory_size: u64::from(e.u32(&b, 28)),
                    offset: u64::from(e.u32(&b, 32)),
                    file_size: u64::from(e.u32(&b, 36)),
                    max_protection: e.u32(&b, 40),
                    initial_protection: e.u32(&b, 44),
                    sections: Vec::new(),
                    entropy: 0.0,
                }
            };
            seg.offset = image_range(base, size, seg.offset, seg.file_size)?;
            if seg.file_size > seg.memory_size || seg.address.checked_add(seg.memory_size).is_none()
            {
                return Err(AnalysisError::malformed(
                    pos,
                    "invalid segment virtual size",
                ));
            }
            if seg.initial_protection & 6 == 6 {
                add(
                    &mut result.findings,
                    &mut result.score,
                    "macho",
                    "segment.wx",
                    25,
                    pos,
                    format!("Segment {:?} is writable and executable", seg.name),
                );
            }
            if seg.initial_protection & !seg.max_protection != 0 {
                add(
                    &mut result.findings,
                    &mut result.score,
                    "macho",
                    "segment.protection",
                    10,
                    pos,
                    "Initial segment protections exceed maximum protections",
                );
            }
            for j in 0..ns {
                let at = pos + fixed + u64::from(j) * section_stride;
                let b = s.bytes(at, section_stride as usize)?;
                let address = if wide {
                    e.u64(&b, 32)
                } else {
                    u64::from(e.u32(&b, 32))
                };
                let length = if wide {
                    e.u64(&b, 40)
                } else {
                    u64::from(e.u32(&b, 36))
                };
                let offset = u64::from(e.u32(&b, if wide { 48 } else { 40 }));
                let flags = e.u32(&b, if wide { 64 } else { 56 });
                let zero_fill = matches!(flags & 0xff, 1 | 0xc | 0x12);
                if address < seg.address
                    || address - seg.address > seg.memory_size
                    || length > seg.memory_size - (address - seg.address)
                {
                    return Err(AnalysisError::malformed(
                        at,
                        "section extends beyond virtual segment",
                    ));
                }
                let mut section = MachSection {
                    name: fixed_name(&b[..16]),
                    segment_name: fixed_name(&b[16..32]),
                    address,
                    size: length,
                    offset: if zero_fill {
                        0
                    } else {
                        image_range(base, size, offset, length)?
                    },
                    flags,
                    zero_fill,
                    entropy: 0.0,
                };
                if !zero_fill && length != 0 {
                    if section.offset < seg.offset
                        || section.offset - seg.offset > seg.file_size
                        || length > seg.file_size - (section.offset - seg.offset)
                    {
                        return Err(AnalysisError::malformed(
                            at,
                            "section extends beyond file-backed segment",
                        ));
                    }
                    section.entropy = s.entropy(section.offset, length)?;
                    if seg.initial_protection & 4 != 0
                        && flags & 0x8000_0400 != 0
                        && length >= 512
                        && section.entropy >= 7.2
                    {
                        add(
                            &mut result.findings,
                            &mut result.score,
                            "macho",
                            "section.high_entropy",
                            15,
                            section.offset,
                            format!(
                                "Instruction section {:?} has {:.3} bits/byte entropy; packing is possible",
                                section.name, section.entropy
                            ),
                        );
                    }
                }
                if section
                    .name
                    .to_ascii_lowercase()
                    .trim_start_matches(['_', '.'])
                    .starts_with("upx")
                {
                    add(
                        &mut result.findings,
                        &mut result.score,
                        "macho",
                        "packer.upx",
                        10,
                        at,
                        "UPX-like section name; packed software may be benign",
                    );
                }
                seg.sections.push(section);
            }
            if seg.initial_protection & 4 != 0 && seg.file_size != 0 {
                if seg.sections.is_empty() {
                    seg.entropy = s.entropy(seg.offset, seg.file_size)?;
                    if seg.file_size >= 512 && seg.entropy >= 7.2 {
                        add(
                            &mut result.findings,
                            &mut result.score,
                            "macho",
                            "segment.high_entropy",
                            15,
                            seg.offset,
                            "Sectionless executable segment has high entropy",
                        );
                    }
                }
                if seg.memory_size > seg.file_size.saturating_mul(8).max(4096) {
                    add(
                        &mut result.findings,
                        &mut result.score,
                        "macho",
                        "segment.virtual_expansion",
                        15,
                        pos,
                        "Executable segment has excessive zero-fill expansion",
                    );
                }
            }
            image.segments.push(seg);
        } else if kind == 2 {
            if len != 24 || symbol_table_seen {
                return Err(AnalysisError::malformed(
                    pos,
                    "invalid or duplicate LC_SYMTAB",
                ));
            }
            symbol_table_seen = true;
            let b = s.read::<24>(pos)?;
            let symbols = e.u32(&b, 12);
            if symbols > 65_536 {
                return Err(AnalysisError::limit(pos, "Mach-O symbol count limit"));
            }
            image_range(
                base,
                size,
                u64::from(e.u32(&b, 8)),
                u64::from(symbols) * if wide { 16 } else { 12 },
            )?;
            image_range(
                base,
                size,
                u64::from(e.u32(&b, 16)),
                u64::from(e.u32(&b, 20)),
            )?;
            image.stripped = symbols == 0;
        } else if kind == 0x8000_0028 {
            if len != 24 || main_entry.is_some() {
                return Err(AnalysisError::malformed(
                    pos,
                    "invalid or duplicate LC_MAIN",
                ));
            }
            main_entry = Some(e.u64(&s.read::<24>(pos)?, 8));
        }
        pos += len;
    }
    if pos != commands_end {
        return Err(AnalysisError::malformed(
            pos,
            "load-command count leaves unparsed bytes",
        ));
    }
    if let Some(entry) = main_entry {
        image.entry_point = image
            .segments
            .iter()
            .find(|s| s.name == "__TEXT")
            .and_then(|s| s.offset.checked_add(entry));
        if !image.entry_point.is_some_and(|p| {
            image.segments.iter().any(|s| {
                s.initial_protection & 4 != 0 && p >= s.offset && p - s.offset < s.file_size
            })
        }) {
            add(
                &mut result.findings,
                &mut result.score,
                "macho",
                "entry.unmapped",
                20,
                base + header_size,
                "LC_MAIN has no executable file-backed entry point",
            );
        }
    }
    if image.stripped && image.file_type != 1 {
        add(
            &mut result.findings,
            &mut result.score,
            "macho",
            "symbols.stripped",
            0,
            base,
            "No static symbols; stripping is common in benign release binaries",
        );
    }
    Ok(image)
}

#[cfg(test)]
mod tests;
