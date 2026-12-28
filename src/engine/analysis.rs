use std::{
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use crate::{
    disasm::{Architecture, CodeAnalysis},
    engine::ScanProfile,
    engine::{DisassemblySummary, FileIntelligence, Finding, PhishingIoc, SectionEntropy},
    parsers::{
        AnalysisError, AnalysisErrorKind,
        archive::{ArchiveInspector, ArchiveLimits, ZipMarkers},
        dex::DexAnalyzer,
        elf::{ElfAnalysis, ElfAnalyzer},
        java::JavaAnalyzer,
        macho::{MachOAnalysis, MachOAnalyzer},
        office::OfficeAnalyzer,
        pdf::{PdfAnalysis, PdfAnalyzer},
        pe::{PeAnalysis, PeAnalyzer, PeErrorKind, current_timestamp},
        script::{MAX_SCRIPT_BYTES, ScriptAnalyzer, ScriptLanguage},
    },
};

const MAX_REPORTED_CODE_REGIONS: usize = 128;
const MAX_REPORTED_PHISHING_IOCS: usize = 256;

#[derive(Default)]
pub(super) struct ContentAnalysis {
    pub score: u8,
    pub findings: Vec<Finding>,
    pub imphash: Option<String>,
    pub certificate_fingerprints: Vec<crate::parsers::pe::CertificateFingerprint>,
    pub intelligence: FileIntelligence,
}

#[derive(Debug)]
pub(super) enum AnalysisFailure {
    Cancelled,
    Io(std::io::Error),
}

/// Dispatch from a short signature probe so unrelated data never goes through
/// parsers that copy bounded but potentially multi-megabyte inputs.
#[cfg(test)]
fn analyze(
    reader: &mut (impl Read + Seek),
    length: u64,
    path: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<ContentAnalysis, AnalysisFailure> {
    analyze_with_profile(reader, length, path, ScanProfile::DeepForensics, cancelled)
}

pub(super) fn analyze_with_profile(
    reader: &mut (impl Read + Seek),
    length: u64,
    path: &Path,
    profile: ScanProfile,
    cancelled: &dyn Fn() -> bool,
) -> Result<ContentAnalysis, AnalysisFailure> {
    match profile {
        ScanProfile::QuickTriage => Ok(ContentAnalysis::default()),
        ScanProfile::SmartScan => {
            let Some(language) = ScriptLanguage::from_path(path) else {
                return Ok(ContentAnalysis::default());
            };
            analyze_script(reader, length, language, cancelled)
        }
        ScanProfile::DeepForensics => analyze_deep(reader, length, path, cancelled),
    }
}

/// Bytes worth retaining during hashing for the only seek-based fast parser.
pub(super) fn smart_input_limit(path: &Path) -> Option<usize> {
    ScriptLanguage::from_path(path).map(|_| MAX_SCRIPT_BYTES)
}

/// Analyze the bounded prefix captured during the primary read. Large scripts
/// still report incomplete analysis; their hashes cover the complete file.
pub(super) fn analyze_smart_bytes(
    bytes: &[u8],
    length: u64,
    path: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<ContentAnalysis, AnalysisFailure> {
    let Some(language) = ScriptLanguage::from_path(path) else {
        return Ok(ContentAnalysis::default());
    };
    script_content(
        &bytes[..bytes.len().min(MAX_SCRIPT_BYTES)],
        length,
        language,
        cancelled,
    )
}

fn analyze_deep(
    reader: &mut (impl Read + Seek),
    length: u64,
    path: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<ContentAnalysis, AnalysisFailure> {
    let mut prefix = [0u8; 8];
    let prefix_len = read_prefix(reader, length, &mut prefix, cancelled)?;
    let signature = &prefix[..prefix_len.min(4)];

    if signature.starts_with(b"MZ") {
        return match PeAnalyzer::analyze_reader_with(reader, length, current_timestamp(), cancelled)
        {
            Ok(analysis) => {
                let mut intelligence = FileIntelligence::default();
                for section in &analysis.sections {
                    let entry = u64::from(analysis.optional.entry_point);
                    let start = u64::from(section.virtual_address);
                    if entry >= start && entry - start < u64::from(section.raw_size) {
                        let architecture = match analysis.coff.machine {
                            0x14c => Some(Architecture::X86),
                            0x8664 => Some(Architecture::X64),
                            _ => None,
                        };
                        if let Some(architecture) = architecture {
                            super::detail::entry_listing(
                                reader,
                                u64::from(section.raw_offset) + entry - start,
                                u64::from(section.raw_size) - (entry - start),
                                analysis.optional.image_base.saturating_add(entry),
                                architecture,
                                cancelled,
                                &mut intelligence,
                            )?;
                        }
                        break;
                    }
                }
                let mut content = from_pe(analysis);
                content.intelligence.entry_instructions = intelligence.entry_instructions;
                content.intelligence.entry_instructions_truncated =
                    intelligence.entry_instructions_truncated;
                Ok(content)
            }
            Err(error) => incomplete(
                "pe",
                AnalysisError::new(
                    error.offset,
                    match error.kind {
                        PeErrorKind::Cancelled => AnalysisErrorKind::Cancelled,
                        PeErrorKind::Io(kind) => AnalysisErrorKind::Io(kind),
                        PeErrorKind::LimitExceeded => AnalysisErrorKind::LimitExceeded,
                        _ => AnalysisErrorKind::Malformed,
                    },
                    error.message,
                ),
            ),
        };
    }
    if signature == b"\x7fELF" {
        return match ElfAnalyzer::analyze_reader_with(reader, length, cancelled) {
            Ok(analysis) => {
                let mut intelligence = FileIntelligence::default();
                let architecture = match analysis.machine {
                    3 => Some(Architecture::X86),
                    62 => Some(Architecture::X64),
                    _ => None,
                };
                if let Some(architecture) = architecture {
                    for segment in &analysis.segments {
                        if segment.kind == 1
                            && segment.flags & 1 != 0
                            && analysis.entry_point >= segment.virtual_address
                            && analysis.entry_point - segment.virtual_address < segment.file_size
                        {
                            let delta = analysis.entry_point - segment.virtual_address;
                            super::detail::entry_listing(
                                reader,
                                segment.offset + delta,
                                segment.file_size - delta,
                                analysis.entry_point,
                                architecture,
                                cancelled,
                                &mut intelligence,
                            )?;
                            break;
                        }
                    }
                }
                let mut content = from_elf(analysis);
                content.intelligence.entry_instructions = intelligence.entry_instructions;
                content.intelligence.entry_instructions_truncated =
                    intelligence.entry_instructions_truncated;
                Ok(content)
            }
            Err(error) => incomplete("elf", error),
        };
    }

    // CAFEBABE is shared by Java classes and universal Mach-O. Java's version
    // check is the inexpensive discriminator; a non-class magic then falls
    // through to the Mach-O parser.
    if signature == [0xca, 0xfe, 0xba, 0xbe] {
        match JavaAnalyzer::analyze_reader_with(reader, length, cancelled) {
            Ok(analysis) => {
                let format_summary = vec![
                    ("format".into(), "Java class".into()),
                    ("java.class".into(), analysis.class_name.clone()),
                    (
                        "java.version".into(),
                        format!("{}.{}", analysis.major_version, analysis.minor_version),
                    ),
                    ("java.methods".into(), analysis.methods.len().to_string()),
                    ("java.fields".into(), analysis.field_count.to_string()),
                ];
                return Ok(ContentAnalysis {
                    score: analysis.score,
                    findings: analysis.findings,
                    intelligence: FileIntelligence {
                        format_summary,
                        ..Default::default()
                    },
                    ..ContentAnalysis::default()
                });
            }
            Err(error) if error.kind == AnalysisErrorKind::NotFormat => {}
            Err(error) => return incomplete("java", error),
        }
        return match MachOAnalyzer::analyze_reader_with(reader, length, cancelled) {
            Ok(analysis) => {
                let code = macho_code_regions(reader, &analysis, cancelled)?;
                Ok(from_macho(analysis, code))
            }
            Err(error) => incomplete("macho", error),
        };
    }
    if is_thin_macho(signature) || is_fat_macho(signature) {
        return match MachOAnalyzer::analyze_reader_with(reader, length, cancelled) {
            Ok(analysis) => {
                let code = macho_code_regions(reader, &analysis, cancelled)?;
                Ok(from_macho(analysis, code))
            }
            Err(error) => incomplete("macho", error),
        };
    }
    if signature.starts_with(b"dex\n") {
        return match DexAnalyzer::analyze_reader_with(reader, length, cancelled) {
            Ok(analysis) => Ok(from_dex(analysis)),
            Err(error) if error.kind == AnalysisErrorKind::NotFormat => {
                Ok(ContentAnalysis::default())
            }
            Err(error) => incomplete("dex", error),
        };
    }

    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_zip = crate::parsers::archive::is_zip(signature);
    let markers = if is_zip {
        match crate::parsers::archive::zip_markers(reader, length, cancelled) {
            Ok(markers) => markers,
            Err(error) => match error.kind {
                AnalysisErrorKind::Cancelled => return Err(AnalysisFailure::Cancelled),
                AnalysisErrorKind::Io(kind) => {
                    return Err(AnalysisFailure::Io(std::io::Error::new(kind, error)));
                }
                _ => ZipMarkers::default(),
            },
        }
    } else {
        ZipMarkers::default()
    };
    if is_zip && (extension == "apk" || markers.android_package) {
        match DexAnalyzer::analyze_reader_with(reader, length, cancelled) {
            Ok(analysis) => return Ok(from_dex(analysis)),
            Err(error) if error.kind == AnalysisErrorKind::NotFormat => {}
            Err(error) => return incomplete("dex", error),
        }
    }

    if is_pdf_candidate(reader, length, signature, cancelled)? {
        match PdfAnalyzer::analyze_reader_with(reader, length, cancelled) {
            Ok(analysis) => return Ok(from_pdf(analysis)),
            Err(error) if error.kind == AnalysisErrorKind::NotFormat => {}
            Err(error) => return incomplete("pdf", error),
        }
    }

    if is_office_candidate(signature, is_zip, &extension, markers.office_package) {
        match OfficeAnalyzer::analyze_reader_with(reader, length, path, cancelled) {
            Ok(analysis) => {
                let office_indicators: Vec<String> = analysis
                    .findings
                    .iter()
                    .filter(|finding| {
                        finding.rule_id.contains("suspicious_url")
                            || finding.rule_id.contains("display_uri_mismatch")
                            || finding.rule_id.contains("phishing_lure")
                            || finding.rule_id.contains("reply_to_mismatch")
                    })
                    .map(|finding| finding.rule_id.clone())
                    .collect();
                let phishing_iocs = analysis
                    .urls
                    .iter()
                    .take(MAX_REPORTED_PHISHING_IOCS)
                    .map(|value| PhishingIoc {
                        format: match analysis.format {
                            crate::parsers::office::OfficeFormat::Ooxml => "OOXML",
                            crate::parsers::office::OfficeFormat::Ole2 => "OLE2",
                            crate::parsers::office::OfficeFormat::Lnk => "LNK",
                            crate::parsers::office::OfficeFormat::Eml => "EML",
                        }
                        .to_owned(),
                        value: value.clone(),
                        offset: None,
                        indicators: office_indicators.clone(),
                    })
                    .collect();
                let format = match analysis.format {
                    crate::parsers::office::OfficeFormat::Ooxml => "OOXML",
                    crate::parsers::office::OfficeFormat::Ole2 => "OLE2",
                    crate::parsers::office::OfficeFormat::Lnk => "LNK",
                    crate::parsers::office::OfficeFormat::Eml => "EML",
                };
                return Ok(ContentAnalysis {
                    score: analysis.score,
                    findings: analysis.findings,
                    intelligence: FileIntelligence {
                        format_summary: vec![("format".into(), format.into())],
                        phishing_iocs,
                        phishing_iocs_truncated: analysis.urls.len() > MAX_REPORTED_PHISHING_IOCS,
                        ..FileIntelligence::default()
                    },
                    ..ContentAnalysis::default()
                });
            }
            Err(error) if error.kind == AnalysisErrorKind::NotFormat => {}
            Err(error) => return incomplete("office", error),
        }
    }

    if is_zip {
        return match ArchiveInspector::analyze_reader_with(
            reader,
            length,
            &ArchiveLimits::default(),
            cancelled,
        ) {
            Ok(analysis) => Ok(ContentAnalysis {
                score: analysis.score,
                findings: analysis.findings,
                intelligence: FileIntelligence {
                    format_summary: vec![
                        ("format".into(), "ZIP".into()),
                        ("archive.entries".into(), analysis.entries.len().to_string()),
                        (
                            "archive.expanded_bytes".into(),
                            analysis.expanded_bytes.to_string(),
                        ),
                        ("archive.complete".into(), analysis.complete.to_string()),
                    ],
                    ..FileIntelligence::default()
                },
                ..ContentAnalysis::default()
            }),
            Err(error) if error.kind == AnalysisErrorKind::NotFormat => {
                Ok(ContentAnalysis::default())
            }
            Err(error) => incomplete("archive", error),
        };
    }

    // Script analysis is extension-gated. Ordinary text and binary files do
    // not get copied into a parser merely because they are not another format.
    let Some(language) = ScriptLanguage::from_path(path) else {
        return Ok(ContentAnalysis::default());
    };
    analyze_script(reader, length, language, cancelled)
}

fn analyze_script(
    reader: &mut (impl Read + Seek),
    length: u64,
    language: ScriptLanguage,
    cancelled: &dyn Fn() -> bool,
) -> Result<ContentAnalysis, AnalysisFailure> {
    if cancelled() {
        return Err(AnalysisFailure::Cancelled);
    }
    let input_limit = MAX_SCRIPT_BYTES as u64;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(AnalysisFailure::Io)?;
    let mut bytes = Vec::with_capacity(length.min(input_limit) as usize);
    let mut buffer = [0; 16 * 1024];
    while (bytes.len() as u64) < length.min(input_limit) {
        if cancelled() {
            return Err(AnalysisFailure::Cancelled);
        }
        let count =
            (length.min(input_limit) - bytes.len() as u64).min(buffer.len() as u64) as usize;
        match reader.read(&mut buffer[..count]) {
            Ok(0) => {
                return Err(AnalysisFailure::Io(
                    std::io::ErrorKind::UnexpectedEof.into(),
                ));
            }
            Ok(count) => bytes.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(AnalysisFailure::Io(error)),
        }
    }
    script_content(&bytes, length, language, cancelled)
}

fn script_content(
    bytes: &[u8],
    length: u64,
    language: ScriptLanguage,
    cancelled: &dyn Fn() -> bool,
) -> Result<ContentAnalysis, AnalysisFailure> {
    if cancelled() {
        return Err(AnalysisFailure::Cancelled);
    }
    let mut analysis = ScriptAnalyzer::analyze(bytes, language);
    if length > MAX_SCRIPT_BYTES as u64
        && !analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "script.analysis.limit")
    {
        analysis.findings.push(Finding {
            engine: "script".into(),
            rule_id: "script.analysis.limit".into(),
            offset: None,
            explanation: "Script analysis incomplete: source exceeds 4 MiB input limit".into(),
        });
    }
    Ok(ContentAnalysis {
        score: analysis.score,
        findings: analysis.findings,
        intelligence: FileIntelligence {
            format_summary: vec![("format".into(), script_format(language).into())],
            ..FileIntelligence::default()
        },
        ..ContentAnalysis::default()
    })
}

fn script_format(language: ScriptLanguage) -> &'static str {
    match language {
        ScriptLanguage::PowerShell => "PowerShell",
        ScriptLanguage::Batch => "Batch",
        ScriptLanguage::VbScript => "VBScript",
        ScriptLanguage::JavaScript => "JavaScript",
        ScriptLanguage::Python => "Python",
        ScriptLanguage::Hta => "HTA",
        ScriptLanguage::Html => "HTML",
        ScriptLanguage::Unknown => "Script",
    }
}

fn from_dex(analysis: crate::parsers::dex::DexAnalysis) -> ContentAnalysis {
    let format = match analysis.format {
        crate::parsers::dex::DexFormat::Dex => "DEX",
        crate::parsers::dex::DexFormat::Apk => "APK",
    };
    ContentAnalysis {
        score: analysis.score,
        findings: analysis.findings,
        intelligence: FileIntelligence {
            format_summary: vec![
                ("format".into(), format.into()),
                ("dex.classes".into(), analysis.class_count.to_string()),
                ("dex.methods".into(), analysis.method_count.to_string()),
                ("dex.complete".into(), analysis.complete.to_string()),
            ],
            ..FileIntelligence::default()
        },
        ..ContentAnalysis::default()
    }
}

fn from_pe(analysis: PeAnalysis) -> ContentAnalysis {
    let mut format_summary = vec![
        ("format".into(), "PE".into()),
        (
            "pe.machine".into(),
            format!("0x{:x}", analysis.coff.machine),
        ),
        (
            "pe.image_base".into(),
            format!("0x{:x}", analysis.optional.image_base),
        ),
        (
            "pe.entry_rva".into(),
            format!("0x{:x}", analysis.optional.entry_point),
        ),
        (
            "pe.import_modules".into(),
            analysis.imports.len().to_string(),
        ),
        (
            "pe.imphash".into(),
            analysis.imphash.clone().unwrap_or_default(),
        ),
        (
            "pe.certificate_present".into(),
            analysis.certificate.is_some().to_string(),
        ),
    ];
    format_summary.extend(crate::system_health::network::imported_network_apis(
        &analysis.imports,
    ));
    let certificate_sha256 = analysis
        .certificate_fingerprints
        .iter()
        .map(|c| c.sha256.clone())
        .collect();
    ContentAnalysis {
        score: analysis.score,
        findings: analysis.findings,
        imphash: analysis.imphash,
        certificate_fingerprints: analysis.certificate_fingerprints,
        intelligence: FileIntelligence {
            format_summary,
            sections: analysis
                .sections
                .iter()
                .map(|s| SectionEntropy {
                    name: s.name.clone(),
                    offset: u64::from(s.raw_offset),
                    size: u64::from(s.raw_size),
                    millibits: (s.entropy * 1000.0).round().clamp(0.0, 8000.0) as u16,
                })
                .collect(),
            certificate_sha256,
            disassembly: disassembly_summaries("PE", &analysis.code_analysis),
            disassembly_truncated: analysis.code_analysis.len() > MAX_REPORTED_CODE_REGIONS,
            ..FileIntelligence::default()
        },
    }
}

fn from_elf(analysis: ElfAnalysis) -> ContentAnalysis {
    ContentAnalysis {
        score: analysis.score,
        findings: analysis.findings,
        intelligence: FileIntelligence {
            format_summary: vec![("format".into(), "ELF".into())],
            sections: analysis
                .sections
                .iter()
                .take(128)
                .map(|s| SectionEntropy {
                    name: s.name.clone(),
                    offset: s.offset,
                    size: s.size,
                    millibits: (s.entropy * 1000.0).round().clamp(0.0, 8000.0) as u16,
                })
                .collect(),
            sections_truncated: analysis.sections.len() > 128,
            disassembly: disassembly_summaries("ELF", &analysis.code_analysis),
            disassembly_truncated: analysis.code_analysis.len() > MAX_REPORTED_CODE_REGIONS,
            ..FileIntelligence::default()
        },
        ..ContentAnalysis::default()
    }
}

fn from_macho(analysis: MachOAnalysis, code: Vec<CodeAnalysis>) -> ContentAnalysis {
    let sections: Vec<_> = analysis
        .images
        .iter()
        .flat_map(|image| image.segments.iter())
        .flat_map(|segment| segment.sections.iter())
        .filter(|section| !section.zero_fill && section.size != 0)
        .take(128)
        .map(|section| SectionEntropy {
            name: section.name.clone(),
            offset: section.offset,
            size: section.size,
            millibits: (section.entropy * 1000.0).round().clamp(0.0, 8000.0) as u16,
        })
        .collect();
    let section_count = analysis
        .images
        .iter()
        .flat_map(|image| image.segments.iter())
        .flat_map(|segment| segment.sections.iter())
        .filter(|section| !section.zero_fill && section.size != 0)
        .count();
    ContentAnalysis {
        score: analysis.score,
        findings: analysis.findings,
        intelligence: FileIntelligence {
            format_summary: vec![("format".into(), "Mach-O".into())],
            sections,
            sections_truncated: section_count > 128,
            disassembly: disassembly_summaries("Mach-O", &code),
            disassembly_truncated: code.len() > MAX_REPORTED_CODE_REGIONS,
            ..FileIntelligence::default()
        },
        ..ContentAnalysis::default()
    }
}

/// Decode only executable, file-backed Mach-O sections.  The structural Mach-O
/// parser already checked section bounds; this second pass is capped at one MiB
/// per region and at the report region limit, so a universal binary cannot turn
/// the dashboard listing into an unbounded allocation or read workload.
fn macho_code_regions(
    reader: &mut (impl Read + Seek),
    analysis: &MachOAnalysis,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<CodeAnalysis>, AnalysisFailure> {
    let mut regions = Vec::new();
    for image in &analysis.images {
        let Some(architecture) = (match image.cpu_type {
            7 => Some(Architecture::X86),
            0x0100_0007 => Some(Architecture::X64),
            _ => None,
        }) else {
            continue;
        };
        for segment in &image.segments {
            if segment.initial_protection & 4 == 0 {
                continue;
            }
            for section in &segment.sections {
                if section.zero_fill || section.size == 0 {
                    continue;
                }
                if regions.len() >= MAX_REPORTED_CODE_REGIONS {
                    return Ok(regions);
                }
                let length = section.size.min(crate::disasm::MAX_CODE_BYTES as u64) as usize;
                let mut bytes = vec![0u8; length];
                read_region(reader, section.offset, &mut bytes, cancelled)?;
                let mut region =
                    crate::disasm::analyze(&bytes, architecture, section.offset, section.address);
                if section.size > length as u64 {
                    region.truncated = true;
                }
                regions.push(region);
            }
        }
    }
    Ok(regions)
}

fn read_region(
    reader: &mut (impl Read + Seek),
    offset: u64,
    bytes: &mut [u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<(), AnalysisFailure> {
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(AnalysisFailure::Io)?;
    let mut filled = 0;
    while filled < bytes.len() {
        if cancelled() {
            return Err(AnalysisFailure::Cancelled);
        }
        match reader.read(&mut bytes[filled..]) {
            Ok(0) => {
                return Err(AnalysisFailure::Io(
                    std::io::ErrorKind::UnexpectedEof.into(),
                ));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(AnalysisFailure::Io(error)),
        }
    }
    if cancelled() {
        Err(AnalysisFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn disassembly_summaries(format: &str, analyses: &[CodeAnalysis]) -> Vec<DisassemblySummary> {
    analyses
        .iter()
        .take(MAX_REPORTED_CODE_REGIONS)
        .map(|analysis| DisassemblySummary {
            format: format.to_owned(),
            architecture: match analysis.architecture {
                Architecture::X86 => "x86".to_owned(),
                Architecture::X64 => "x86-64".to_owned(),
            },
            file_offset: analysis.file_offset,
            analyzed_bytes: analysis.analyzed_bytes,
            instruction_count: analysis.instructions.len(),
            basic_block_count: analysis.basic_blocks.len(),
            control_flow_edges: analysis.cfg_edges.len(),
            cyclomatic_complexity: analysis.cyclomatic_complexity,
            truncated: analysis.truncated,
        })
        .collect()
}

fn from_pdf(analysis: PdfAnalysis) -> ContentAnalysis {
    let format_summary = vec![
        ("format".into(), "PDF".into()),
        ("pdf.objects".into(), analysis.objects.len().to_string()),
        (
            "pdf.object_streams".into(),
            analysis.object_streams.to_string(),
        ),
        (
            "pdf.xref_entries".into(),
            analysis.xref_entries.len().to_string(),
        ),
        (
            "pdf.streams".into(),
            analysis
                .objects
                .iter()
                .filter(|o| o.has_stream)
                .count()
                .to_string(),
        ),
        ("pdf.urls".into(), analysis.urls.len().to_string()),
        ("pdf.complete".into(), analysis.complete.to_string()),
    ];
    let phishing_iocs: Vec<_> = analysis
        .urls
        .iter()
        .take(MAX_REPORTED_PHISHING_IOCS)
        .map(|url| {
            let indicators = analysis
                .findings
                .iter()
                .filter(|finding| {
                    finding.offset == Some(url.offset)
                        && matches!(
                            finding.rule_id.as_str(),
                            "pdf.ip_url" | "pdf.shortener_url" | "pdf.lookalike_url"
                        )
                })
                .map(|finding| finding.rule_id.clone())
                .collect();
            PhishingIoc {
                format: "PDF".to_owned(),
                value: url.value.clone(),
                offset: Some(url.offset),
                indicators,
            }
        })
        .collect();
    let phishing_iocs_truncated = analysis.urls.len() > MAX_REPORTED_PHISHING_IOCS;
    let mut findings = analysis.findings;
    let mut score = analysis.score;
    let mut malformed = false;
    for issue in analysis.issues {
        let (suffix, weight) = match issue.kind {
            AnalysisErrorKind::LimitExceeded => ("analysis.limit", 0),
            AnalysisErrorKind::Unsupported => ("analysis.unsupported", 0),
            _ => {
                // Broken objects, xref and streams describe one structural
                // problem family. Preserve every observation, score it once.
                let weight = if malformed { 0 } else { 15 };
                malformed = true;
                ("analysis.malformed", weight)
            }
        };
        score = score.saturating_add(weight).min(100);
        findings.push(Finding {
            engine: "pdf".into(),
            rule_id: format!("pdf.{suffix}"),
            offset: Some(issue.offset),
            explanation: format!("PDF analysis incomplete: {}", issue.message),
        });
    }
    ContentAnalysis {
        score,
        findings,
        intelligence: FileIntelligence {
            format_summary,
            phishing_iocs,
            phishing_iocs_truncated,
            ..FileIntelligence::default()
        },
        ..ContentAnalysis::default()
    }
}

fn simple(score: u8, findings: Vec<Finding>) -> ContentAnalysis {
    ContentAnalysis {
        score,
        findings,
        ..ContentAnalysis::default()
    }
}

fn is_pdf_candidate(
    reader: &mut (impl Read + Seek),
    length: u64,
    signature: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<bool, AnalysisFailure> {
    if signature.starts_with(b"%PDF-") {
        return Ok(true);
    }
    let mut prefix = [0u8; 1024];
    let prefix_len = read_prefix(reader, length, &mut prefix, cancelled)?;
    Ok(prefix[..prefix_len]
        .windows(5)
        .any(|window| window == b"%PDF-"))
}

fn is_office_candidate(
    signature: &[u8],
    is_zip: bool,
    extension: &str,
    office_package: bool,
) -> bool {
    let is_lnk = signature == [0x4c, 0, 0, 0];
    let is_ole = signature.starts_with(&[0xd0, 0xcf, 0x11, 0xe0]);
    let package_extension = matches!(
        extension,
        "docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm"
    );
    is_lnk
        || is_ole
        || extension == "lnk"
        || extension == "eml"
        || (is_zip && (package_extension || office_package))
}

fn is_thin_macho(signature: &[u8]) -> bool {
    matches!(
        signature,
        [0xce, 0xfa, 0xed, 0xfe]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xce]
            | [0xfe, 0xed, 0xfa, 0xcf]
    )
}

fn is_fat_macho(signature: &[u8]) -> bool {
    matches!(
        signature,
        [0xca, 0xfe, 0xba, 0xbf] | [0xbf, 0xba, 0xfe, 0xca]
    )
}

fn read_prefix(
    reader: &mut (impl Read + Seek),
    length: u64,
    buffer: &mut [u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<usize, AnalysisFailure> {
    if cancelled() {
        return Err(AnalysisFailure::Cancelled);
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(AnalysisFailure::Io)?;
    let target = length.min(buffer.len() as u64) as usize;
    let mut filled = 0;
    while filled < target {
        if cancelled() {
            return Err(AnalysisFailure::Cancelled);
        }
        match reader.read(&mut buffer[filled..target]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(AnalysisFailure::Io(error)),
        }
    }
    Ok(filled)
}

fn incomplete(engine: &str, error: AnalysisError) -> Result<ContentAnalysis, AnalysisFailure> {
    let (suffix, score) = match error.kind {
        AnalysisErrorKind::Cancelled => return Err(AnalysisFailure::Cancelled),
        AnalysisErrorKind::Io(kind) => {
            return Err(AnalysisFailure::Io(std::io::Error::new(kind, error)));
        }
        AnalysisErrorKind::LimitExceeded => ("analysis.limit", 0),
        AnalysisErrorKind::Unsupported => ("unsupported", 0),
        _ => ("malformed", if engine == "pdf" { 15 } else { 10 }),
    };
    Ok(simple(
        score,
        vec![Finding {
            engine: engine.into(),
            rule_id: format!("{engine}.{suffix}"),
            offset: None,
            explanation: format!("{engine} analysis incomplete: {error}"),
        }],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Seek, SeekFrom};

    #[test]
    fn pdf_signature_routes_misnamed_documents_through_pdf_analysis() {
        let mut bytes = b"%PDF-1.7\n".to_vec();
        let object_offset = bytes.len();
        bytes.extend_from_slice(b"1 0 obj << /Type /Catalog /JavaScript true >> endobj\n");
        let xref_offset = bytes.len();
        bytes.extend_from_slice(format!("xref\n0 2\n0000000000 65535 f \n{object_offset:010} 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes());
        let analysis = analyze(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            Path::new("document.bin"),
            &|| false,
        )
        .unwrap();
        assert!(
            analysis
                .findings
                .iter()
                .any(|finding| finding.rule_id == "pdf.javascript")
        );
        assert_eq!(analysis.score, 20);
    }

    #[test]
    fn unknown_large_inputs_use_only_the_signature_probe() {
        struct CountingReader {
            bytes: Vec<u8>,
            position: usize,
            bytes_read: usize,
        }
        impl Read for CountingReader {
            fn read(&mut self, target: &mut [u8]) -> std::io::Result<usize> {
                let count = target
                    .len()
                    .min(self.bytes.len().saturating_sub(self.position));
                target[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
                self.position += count;
                self.bytes_read += count;
                Ok(count)
            }
        }
        impl Seek for CountingReader {
            fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
                let next = match position {
                    SeekFrom::Start(position) => position as i128,
                    SeekFrom::Current(offset) => self.position as i128 + i128::from(offset),
                    SeekFrom::End(offset) => self.bytes.len() as i128 + i128::from(offset),
                };
                if !(0..=self.bytes.len() as i128).contains(&next) {
                    return Err(std::io::ErrorKind::InvalidInput.into());
                }
                self.position = next as usize;
                Ok(self.position as u64)
            }
        }

        let mut reader = CountingReader {
            bytes: vec![0x41; 4 * 1024 * 1024],
            position: 0,
            bytes_read: 0,
        };
        let analysis = analyze(
            &mut reader,
            4 * 1024 * 1024,
            Path::new("opaque.bin"),
            &|| false,
        )
        .unwrap();
        assert_eq!(analysis.score, 0);
        assert!(analysis.findings.is_empty());
        assert_eq!(reader.bytes_read, 8 + 1024);
    }
}
