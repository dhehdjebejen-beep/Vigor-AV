//! Read-only ZIP inspection. Members are verified and inspected in memory, never
//! extracted or executed. Stored/raw-DEFLATE, descriptors, UTF-8/CP437 names and
//! validated Unicode-path extras are supported. Encryption, ZIP64 and multi-disk
//! archives are explicitly incomplete, never silently considered inspected.
use super::deflate;

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read, Seek},
};

use super::{
    AnalysisError, AnalysisErrorKind, Endian,
    binary::Source,
    elf::ElfAnalyzer,
    java::{JavaAnalyzer, looks_like_class},
    macho::MachOAnalyzer,
    pe::{PeAnalyzer, PeErrorKind},
    script::{IocKind, ScriptAnalyzer, ScriptIoc, ScriptLanguage},
};
use crate::{
    engine::{Finding, Severity},
    heuristics::filename::analyze_filename,
};
use deflate::{crc32, inflate};

// Directory and local-header metadata share one budget at every nesting level,
// including local-only extra fields and failed member validations.
const MAX_METADATA_BYTES: usize = 1024 * 1024;
const MAX_ARCHIVE_IOCS: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveLimits {
    /// Root ZIP is depth zero. Hard maximum: 8.
    pub max_depth: usize,
    /// Shared across all nested ZIPs. Hard maximum: 4,096.
    pub max_entries: usize,
    /// Both compressed input and expanded output of one member; at most 32 MiB.
    pub max_entry_size: u64,
    /// Cumulative expanded bytes, counting nested archive bytes again; <=128 MiB.
    /// Compressed work shares this ceiling plus 64 KiB of container overhead,
    /// including failed decodes and nested members with zero expanded output.
    pub max_total_size: u64,
    /// Inclusive metadata ratio, 1..=10,000. Empty input cannot expand.
    /// DEFLATE also enforces an independent 256:1 runtime ceiling.
    pub max_compression_ratio: u32,
}
impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_entries: 1024,
            max_entry_size: 8 * 1024 * 1024,
            max_total_size: 32 * 1024 * 1024,
            max_compression_ratio: 100,
        }
    }
}
impl ArchiveLimits {
    pub fn validate(&self) -> Result<(), AnalysisError> {
        if self.max_depth > 8
            || self.max_entries > 4096
            || self.max_entry_size > 32 * 1024 * 1024
            || self.max_total_size > 128 * 1024 * 1024
            || !(1..=10_000).contains(&self.max_compression_ratio)
        {
            return Err(AnalysisError::limit(
                0,
                "archive configuration exceeds hard resource ceilings",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveEntry {
    /// Virtual member path; `!/` separates nested archives. Never a disk path.
    pub path: String,
    pub depth: usize,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    /// True only after CRC/size validation and completion of member inspection.
    pub inspected: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveIssue {
    pub entry_path: String,
    /// Offset is relative to the ZIP containing this member.
    pub error: AnalysisError,
}

/// IOC evidence recovered from a script member. Offsets are relative to the
/// member bytes and are absent when the script parser had to decode or transform
/// the source before finding the value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveIoc {
    pub entry_path: String,
    pub kind: IocKind,
    pub value: String,
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveAnalysis {
    pub entries: Vec<ArchiveEntry>,
    /// Expansion budget consumed, including reserved sizes of failed decodes.
    pub expanded_bytes: u64,
    pub complete: bool,
    pub issues: Vec<ArchiveIssue>,
    pub score: u8,
    pub findings: Vec<Finding>,
    /// Bounded IOC evidence extracted from inspected script members.
    pub iocs: Vec<ArchiveIoc>,
    /// Number of validated JVM class members inspected, including nested ZIPs.
    pub java_classes: usize,
    /// Score contributed only by Java member analysis.
    pub java_score: u8,
}
impl Default for ArchiveAnalysis {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            expanded_bytes: 0,
            complete: true,
            issues: Vec::new(),
            score: 0,
            findings: Vec::new(),
            iocs: Vec::new(),
            java_classes: 0,
            java_score: 0,
        }
    }
}
impl ArchiveAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
    fn issue(&mut self, path: &str, error: AnalysisError) {
        self.complete = false;
        let (suffix, weight) = match error.kind {
            AnalysisErrorKind::LimitExceeded => ("analysis.limit", 0),
            AnalysisErrorKind::Unsupported => ("unsupported", 0),
            _ => ("malformed", 10),
        };
        self.score = self.score.saturating_add(weight).min(100);
        self.findings.push(Finding {
            engine: "archive".into(),
            rule_id: format!("archive.{suffix}"),
            offset: None,
            explanation: format!("ZIP analysis incomplete for {path:?}: {error}"),
        });
        self.issues.push(ArchiveIssue {
            entry_path: path.into(),
            error,
        });
    }
}

pub struct ArchiveInspector;
impl ArchiveInspector {
    pub fn analyze(bytes: &[u8]) -> Result<ArchiveAnalysis, AnalysisError> {
        Self::analyze_with_limits(bytes, &ArchiveLimits::default())
    }
    pub fn analyze_with_limits(
        bytes: &[u8],
        limits: &ArchiveLimits,
    ) -> Result<ArchiveAnalysis, AnalysisError> {
        Self::analyze_source(
            &mut Cursor::new(bytes),
            bytes.len() as u64,
            limits,
            &|| false,
            Some(bytes),
        )
    }
    pub fn analyze_reader(
        reader: &mut (impl Read + Seek),
        length: u64,
    ) -> Result<ArchiveAnalysis, AnalysisError> {
        Self::analyze_reader_with_limits(reader, length, &ArchiveLimits::default())
    }
    pub fn analyze_reader_with_limits(
        reader: &mut (impl Read + Seek),
        length: u64,
        limits: &ArchiveLimits,
    ) -> Result<ArchiveAnalysis, AnalysisError> {
        Self::analyze_reader_with(reader, length, limits, &|| false)
    }
    pub(crate) fn analyze_reader_with(
        reader: &mut (impl Read + Seek),
        length: u64,
        limits: &ArchiveLimits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ArchiveAnalysis, AnalysisError> {
        Self::analyze_source(reader, length, limits, cancelled, None)
    }
    fn analyze_source(
        reader: &mut (impl Read + Seek),
        length: u64,
        limits: &ArchiveLimits,
        cancelled: &dyn Fn() -> bool,
        backing: Option<&[u8]>,
    ) -> Result<ArchiveAnalysis, AnalysisError> {
        limits.validate()?;
        let mut source = Source::new(reader, length, cancelled);
        source.check_cancelled()?;
        if length < 4 || !is_zip(&source.read::<4>(0)?) {
            return Err(AnalysisError::new(
                0,
                AnalysisErrorKind::NotFormat,
                "not ZIP",
            ));
        }
        let mut state = State {
            limits,
            entries: 0,
            names: 0,
            compressed_bytes: 0,
            finding_text_bytes: 0,
            result: ArchiveAnalysis::default(),
        };
        match state.inspect(&mut source, 0, "", backing) {
            Err(e)
                if matches!(
                    e.kind,
                    AnalysisErrorKind::Cancelled | AnalysisErrorKind::Io(_)
                ) =>
            {
                return Err(e);
            }
            Err(e) => state.result.issue("", e),
            Ok(()) => {}
        }
        Ok(state.result)
    }
}

pub(crate) fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x01\x02")
}

/// Recognize a structurally credible self-extracting ZIP member. The normal
/// reader intentionally rejects prepended data because ZIP offsets become
/// ambiguous across tools; detecting it here prevents nested SFX archives
/// from falling through as ordinary opaque bytes.
fn is_prefixed_zip(bytes: &[u8]) -> bool {
    if bytes.len() < 22 {
        return false;
    }
    let tail_len = bytes.len().min(22 + usize::from(u16::MAX));
    let base = bytes.len() - tail_len;
    let tail = &bytes[base..];
    let Some(relative_end) = (0..=tail.len() - 22).rev().find(|&at| {
        &tail[at..at + 4] == b"PK\x05\x06"
            && at + 22 + usize::from(Endian::Little.u16(tail, at + 20)) == tail.len()
    }) else {
        return false;
    };
    let end = base + relative_end;
    let record = &bytes[end..end + 22];
    if Endian::Little.u16(record, 4) != 0
        || Endian::Little.u16(record, 6) != 0
        || Endian::Little.u16(record, 8) != Endian::Little.u16(record, 10)
        || Endian::Little.u16(record, 10) == 0
    {
        return false;
    }
    let directory_size = u64::from(Endian::Little.u32(record, 12));
    let directory_offset = u64::from(Endian::Little.u32(record, 16));
    if directory_size == u64::from(u32::MAX) || directory_offset == u64::from(u32::MAX) {
        return false;
    }
    let Some(directory_start) = (end as u64).checked_sub(directory_size) else {
        return false;
    };
    let Some(prefix) = directory_start.checked_sub(directory_offset) else {
        return false;
    };
    if prefix != 0 {
        if directory_start < prefix + 4 || prefix > usize::MAX as u64 {
            return false;
        }
        let prefix = prefix as usize;
        let directory_start = directory_start as usize;
        return bytes.get(prefix..prefix + 4) == Some(b"PK\x03\x04")
            && bytes.get(directory_start..directory_start + 4) == Some(b"PK\x01\x02");
    }

    // Some SFX writers patch the EOCD and each local-header offset to absolute
    // file positions. Validate a local/central name pair after the executable
    // stub so this encoding is recognized too.
    let directory_start = directory_start as usize;
    if directory_offset != directory_start as u64
        || bytes
            .get(directory_start..directory_start + 46)
            .is_none_or(|entry| &entry[..4] != b"PK\x01\x02")
    {
        return false;
    }
    let entry = &bytes[directory_start..directory_start + 46];
    let name_len = usize::from(Endian::Little.u16(entry, 28));
    let local = Endian::Little.u32(entry, 42) as usize;
    let Some(central_name) = bytes.get(directory_start + 46..directory_start + 46 + name_len)
    else {
        return false;
    };
    let Some(local_header) = bytes.get(local..local.saturating_add(30)) else {
        return false;
    };
    if local == 0
        || &local_header[..4] != b"PK\x03\x04"
        || usize::from(Endian::Little.u16(local_header, 26)) != name_len
    {
        return false;
    }
    bytes.get(local + 30..local + 30 + name_len) == Some(central_name)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ZipMarkers {
    pub office_package: bool,
    pub android_package: bool,
}

/// Identify package types from bounded central-directory metadata before any
/// format parser copies or decompresses the archive contents.
pub(crate) fn zip_markers<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    cancelled: &dyn Fn() -> bool,
) -> Result<ZipMarkers, AnalysisError> {
    let mut source = Source::new(reader, length, cancelled);
    source.check_cancelled()?;
    if length < 4 || !is_zip(&source.read::<4>(0)?) {
        return Ok(ZipMarkers::default());
    }
    let (central, size, count) = directory(&mut source)?;
    if count > 4096 {
        return Err(AnalysisError::limit(
            central,
            "ZIP marker entry-count limit",
        ));
    }
    let end = central + size;
    let mut position = central;
    let mut names_size = 0usize;
    let mut markers = ZipMarkers::default();
    for _ in 0..count {
        source.check_cancelled()?;
        if end.saturating_sub(position) < 46 {
            return Err(AnalysisError::malformed(
                position,
                "truncated ZIP central entry while classifying package",
            ));
        }
        let entry = source.read::<46>(position)?;
        if &entry[..4] != b"PK\x01\x02" {
            return Err(AnalysisError::malformed(
                position,
                "invalid ZIP central entry while classifying package",
            ));
        }
        let endian = Endian::Little;
        let name_len = usize::from(endian.u16(&entry, 28));
        let extra_len = usize::from(endian.u16(&entry, 30));
        let comment_len = usize::from(endian.u16(&entry, 32));
        let variable_len = name_len
            .checked_add(extra_len)
            .and_then(|size| size.checked_add(comment_len))
            .ok_or_else(|| AnalysisError::limit(position, "ZIP marker name length overflow"))?;
        let next = position
            .checked_add(46 + variable_len as u64)
            .ok_or_else(|| AnalysisError::limit(position, "ZIP marker range overflow"))?;
        if next > end || name_len == 0 || name_len > 4096 {
            return Err(AnalysisError::malformed(
                position,
                "invalid ZIP filename while classifying package",
            ));
        }
        names_size = names_size
            .checked_add(name_len + extra_len)
            .filter(|size| *size <= 1024 * 1024)
            .ok_or_else(|| AnalysisError::limit(position, "ZIP marker name budget"))?;
        let name = source.bytes(position + 46, name_len)?;
        markers.office_package |= name.eq_ignore_ascii_case(b"[Content_Types].xml")
            || name
                .get(..5)
                .is_some_and(|value| value.eq_ignore_ascii_case(b"word/"))
            || name
                .get(..3)
                .is_some_and(|value| value.eq_ignore_ascii_case(b"xl/"))
            || name
                .get(..4)
                .is_some_and(|value| value.eq_ignore_ascii_case(b"ppt/"))
            || name
                .windows(10)
                .any(|value| value.eq_ignore_ascii_case(b"vbaproject"));
        markers.android_package |= name.eq_ignore_ascii_case(b"AndroidManifest.xml")
            || name
                .rsplit(|byte| *byte == b'/')
                .next()
                .is_some_and(|value| value.eq_ignore_ascii_case(b"classes.dex"));
        position = next;
    }
    if position != end {
        return Err(AnalysisError::malformed(
            position,
            "ZIP central size/count mismatch while classifying package",
        ));
    }
    Ok(markers)
}

struct State<'a> {
    limits: &'a ArchiveLimits,
    entries: usize,
    names: usize,
    compressed_bytes: u64,
    finding_text_bytes: usize,
    result: ArchiveAnalysis,
}
struct Member {
    raw_name: Vec<u8>,
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    expanded: u64,
    local: u64,
    symlink: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PathKind {
    Directory,
    File,
    Symlink,
}

impl PathKind {
    fn member(name: &str, symlink: bool) -> Self {
        if symlink {
            Self::Symlink
        } else if name.ends_with(['/', '\\']) {
            Self::Directory
        } else {
            Self::File
        }
    }
}

impl State<'_> {
    fn inspect<R: Read + Seek>(
        &mut self,
        s: &mut Source<'_, R>,
        depth: usize,
        prefix: &str,
        backing: Option<&[u8]>,
    ) -> Result<(), AnalysisError> {
        s.check_cancelled()?;
        let initial_issues = self.result.issues.len();
        if depth > self.limits.max_depth {
            return Err(AnalysisError::limit(0, "nested ZIP depth limit"));
        }
        let (central, size, count) = directory(s)?;
        if count > self.limits.max_entries.saturating_sub(self.entries) {
            return Err(AnalysisError::limit(
                central,
                "shared ZIP entry-count limit",
            ));
        }
        self.entries += count;
        let end = central + size;
        let mut pos = central;
        let mut occupied = BTreeMap::new();
        let mut names: BTreeMap<String, [u8; 32]> = BTreeMap::new();
        // Store only explicit member paths, never every expanded parent prefix.
        // This keeps the index proportional to the shared filename budget.
        let mut paths = BTreeMap::new();
        for _ in 0..count {
            s.check_cancelled()?;
            if end - pos < 46 {
                return Err(AnalysisError::malformed(pos, "truncated ZIP central entry"));
            }
            let b = s.read::<46>(pos)?;
            let e = Endian::Little;
            if &b[..4] != b"PK\x01\x02" {
                return Err(AnalysisError::malformed(
                    pos,
                    "invalid central-directory signature",
                ));
            }
            let name_len = usize::from(e.u16(&b, 28));
            let extra_len = usize::from(e.u16(&b, 30));
            let next = pos + 46 + name_len as u64 + extra_len as u64 + u64::from(e.u16(&b, 32));
            if next > end {
                return Err(AnalysisError::malformed(
                    pos,
                    "central entry exceeds directory",
                ));
            }
            if name_len == 0
                || name_len > 4096
                || self.names + name_len + extra_len > MAX_METADATA_BYTES
            {
                return Err(AnalysisError::limit(pos, "ZIP name/extra-field budget"));
            }
            self.names += name_len + extra_len;
            let raw_name = s.bytes(pos + 46, name_len)?;
            let extra = s.bytes(pos + 46 + name_len as u64, extra_len)?;
            let flags = e.u16(&b, 8);
            let name = decode_name(&raw_name, flags, &extra)?;
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}!/{name}")
            };
            if path.len() > 4096 {
                return Err(AnalysisError::limit(pos, "nested ZIP path length limit"));
            }
            let m = Member {
                raw_name,
                name,
                flags,
                method: e.u16(&b, 10),
                crc: e.u32(&b, 16),
                compressed: u64::from(e.u32(&b, 20)),
                expanded: u64::from(e.u32(&b, 24)),
                local: u64::from(e.u32(&b, 42)),
                symlink: b[5] == 3 && (e.u32(&b, 38) >> 16) & 0xf000 == 0xa000,
            };
            let index = self.result.entries.len();
            self.result.entries.push(ArchiveEntry {
                path: path.clone(),
                depth,
                method: m.method,
                compressed_size: m.compressed,
                uncompressed_size: m.expanded,
                inspected: false,
            });
            let filename = analyze_filename(&m.name);
            self.findings(&path, filename.score, filename.findings)?;
            // The original legacy name can differ from a Unicode-path override.
            let legacy = decode_name(&m.raw_name, flags, &[])?;
            if legacy != m.name {
                let filename = analyze_filename(&legacy);
                self.findings(&path, filename.score, filename.findings)?;
            }
            if dangerous_path(&m.name) || dangerous_path(&legacy) {
                self.findings(&path, 15, vec![Finding { engine: "archive".into(), rule_id: "archive.path_traversal".into(), offset: None, explanation: "Member name is absolute or contains parent traversal; inspection never extracts it".into() }])?;
            }
            if alternate_stream(&m.name) || alternate_stream(&legacy) {
                self.findings(
                    &path,
                    20,
                    vec![Finding {
                        engine: "archive".into(),
                        rule_id: "archive.alternate_stream".into(),
                        offset: None,
                        explanation: "Member name can address an NTFS alternate data stream".into(),
                    }],
                )?;
            }
            // Either spelling can be used by an extractor. Register both after
            // validating the member bytes, so equal CRC/size metadata cannot
            // hide distinct content under the same normalized name.
            let key = normalized_name(&m.name);
            let legacy_key = normalized_name(&legacy);
            let issue_count = self.result.issues.len();
            let result = if e.u16(&b, 34) != 0 {
                Err(AnalysisError::unsupported(pos, "multi-disk ZIP member"))
            } else {
                self.member(s, &m, central, &mut occupied, backing).and_then(|bytes| {
                    self.register_name(&mut names, &path, [&key, &legacy_key], &bytes)?;
                    self.register_paths(&mut paths, &path, [
                        (&key, PathKind::member(&m.name, m.symlink)),
                        (&legacy_key, PathKind::member(&legacy, m.symlink)),
                    ])?;
                    if m.symlink {
                        if dangerous_path(&String::from_utf8_lossy(&bytes)) {
                        self.findings(&path, 20, vec![Finding {
                                engine: "archive".into(), rule_id: "archive.symlink_escape".into(), offset: None,
                                explanation: "Unix symbolic-link member points to an absolute or parent-traversal target; it is never extracted".into(),
                            }])?;
                        }
                        Ok(())
                    } else {
                        self.content(&bytes, depth, &path, [&m.name, &legacy], s.cancelled)
                    }
                })
            };
            match result {
                Ok(()) => {
                    self.result.entries[index].inspected = self.result.issues.len() == issue_count
                }
                Err(err)
                    if matches!(
                        err.kind,
                        AnalysisErrorKind::Cancelled | AnalysisErrorKind::Io(_)
                    ) =>
                {
                    return Err(err);
                }
                Err(err) => self.issue(&path, err),
            }
            pos = next;
        }
        if pos != end {
            return Err(AnalysisError::malformed(
                pos,
                "central-directory size/count mismatch",
            ));
        }
        // A member skipped by policy may not have a validated local range.
        // Its explicit issue already prevents a complete-looking result.
        if self.result.issues.len() != initial_issues {
            return Ok(());
        }
        // This inspector deliberately does not support SFX prefixes or padding.
        // Account for every byte before the central directory so unreferenced
        // local records or a forged empty EOCD cannot hide member content.
        let mut covered = 0;
        for (start, end) in occupied {
            if start != covered {
                return Err(AnalysisError::malformed(
                    covered,
                    "unreferenced bytes between ZIP member records",
                ));
            }
            covered = end;
        }
        if covered != central {
            return Err(AnalysisError::malformed(
                covered,
                "unreferenced bytes before ZIP central directory",
            ));
        }
        Ok(())
    }

    fn member<'b, R: Read + Seek>(
        &mut self,
        s: &mut Source<'_, R>,
        m: &Member,
        central: u64,
        occupied: &mut BTreeMap<u64, u64>,
        backing: Option<&'b [u8]>,
    ) -> Result<Cow<'b, [u8]>, AnalysisError> {
        if m.flags & !0x080e != 0 {
            return Err(AnalysisError::unsupported(
                m.local,
                "encrypted or unsupported ZIP flags",
            ));
        }
        if !matches!(m.method, 0 | 8) {
            return Err(AnalysisError::unsupported(
                m.local,
                "ZIP compression method is not stored or DEFLATE",
            ));
        }
        if m.compressed == u64::from(u32::MAX)
            || m.expanded == u64::from(u32::MAX)
            || m.local == u64::from(u32::MAX)
        {
            return Err(AnalysisError::unsupported(m.local, "ZIP64 member"));
        }
        if m.compressed > self.limits.max_entry_size || m.expanded > self.limits.max_entry_size {
            return Err(AnalysisError::limit(m.local, "ZIP member size limit"));
        }
        if m.expanded
            > m.compressed
                .saturating_mul(u64::from(self.limits.max_compression_ratio))
        {
            return Err(AnalysisError::limit(
                m.local,
                "ZIP compression-ratio limit (possible zip bomb)",
            ));
        }
        if m.compressed
            > (self.limits.max_total_size + 64 * 1024).saturating_sub(self.compressed_bytes)
        {
            return Err(AnalysisError::limit(
                m.local,
                "shared ZIP compressed-work limit",
            ));
        }
        if m.expanded
            > self
                .limits
                .max_total_size
                .saturating_sub(self.result.expanded_bytes)
        {
            return Err(AnalysisError::limit(
                m.local,
                "shared ZIP expanded-byte limit",
            ));
        }
        if m.local > central || central - m.local < 30 {
            return Err(AnalysisError::malformed(
                m.local,
                "local header overlaps central directory",
            ));
        }
        let b = s.read::<30>(m.local)?;
        let e = Endian::Little;
        if &b[..4] != b"PK\x03\x04" || e.u16(&b, 6) != m.flags || e.u16(&b, 8) != m.method {
            return Err(AnalysisError::malformed(
                m.local,
                "local and central ZIP headers disagree",
            ));
        }
        let nl = usize::from(e.u16(&b, 26));
        let xl = usize::from(e.u16(&b, 28));
        let data = m.local + 30 + nl as u64 + xl as u64;
        if data > central || m.compressed > central - data {
            return Err(AnalysisError::malformed(
                m.local,
                "ZIP member overlaps central directory",
            ));
        }
        if nl != m.raw_name.len() || s.bytes(m.local + 30, nl)? != m.raw_name {
            return Err(AnalysisError::malformed(
                m.local,
                "local and central ZIP names disagree",
            ));
        }
        if xl > MAX_METADATA_BYTES.saturating_sub(self.names) {
            return Err(AnalysisError::limit(
                m.local,
                "shared ZIP name/extra-field budget",
            ));
        }
        self.names += xl;
        let local_extra = s.bytes(m.local + 30 + nl as u64, xl)?;
        let local_name = decode_name(&m.raw_name, m.flags, &local_extra)?;
        let legacy_name = decode_name(&m.raw_name, m.flags, &[])?;
        if local_name != legacy_name && local_name != m.name {
            return Err(AnalysisError::malformed(
                m.local,
                "local and central Unicode ZIP names disagree",
            ));
        }
        let mut end = data + m.compressed;
        if m.flags & 8 == 0 {
            if e.u32(&b, 14) != m.crc
                || u64::from(e.u32(&b, 18)) != m.compressed
                || u64::from(e.u32(&b, 22)) != m.expanded
            {
                return Err(AnalysisError::malformed(
                    m.local,
                    "local and central ZIP sizes/CRC disagree",
                ));
            }
        } else {
            // Descriptor-mode local fields may be zero or repeat central values.
            for (value, expected) in [
                (e.u32(&b, 14), u64::from(m.crc)),
                (e.u32(&b, 18), m.compressed),
                (e.u32(&b, 22), m.expanded),
            ] {
                if value != 0 && u64::from(value) != expected {
                    return Err(AnalysisError::malformed(
                        m.local,
                        "descriptor-mode local fields disagree",
                    ));
                }
            }
            if central - end < 12 {
                return Err(AnalysisError::malformed(end, "missing ZIP data descriptor"));
            }
            let descriptor = s.bytes(end, (central - end).min(16) as usize)?;
            let valid = |p| {
                e.u32(&descriptor, p) == m.crc
                    && u64::from(e.u32(&descriptor, p + 4)) == m.compressed
                    && u64::from(e.u32(&descriptor, p + 8)) == m.expanded
            };
            let signed = descriptor.len() >= 16 && &descriptor[..4] == b"PK\x07\x08" && valid(4);
            if !signed && !valid(0) {
                return Err(AnalysisError::malformed(
                    end,
                    "ZIP data descriptor disagrees with directory",
                ));
            }
            end += if signed { 16 } else { 12 };
        }
        let overlaps_previous = occupied
            .range(..=m.local)
            .next_back()
            .is_some_and(|(_, previous_end)| *previous_end > m.local);
        let overlaps_next = occupied
            .range(m.local..)
            .next()
            .is_some_and(|(&next_start, _)| next_start < end);
        if overlaps_previous || overlaps_next {
            return Err(AnalysisError::malformed(
                m.local,
                "overlapping ZIP member records",
            ));
        }
        occupied.insert(m.local, end);
        if m.method == 0 && m.compressed != m.expanded {
            return Err(AnalysisError::malformed(data, "stored ZIP sizes disagree"));
        }
        // Either filename interpretation may be used by an extractor. Reject
        // directory data before inflation, including a directory legacy alias
        // concealed by a Unicode filename override.
        if m.expanded != 0 && (m.name.ends_with(['/', '\\']) || legacy_name.ends_with(['/', '\\']))
        {
            return Err(AnalysisError::malformed(
                data,
                "ZIP directory member contains data",
            ));
        }
        // Reserve the shared budget before decoding; even failed members cannot
        // reset the resource counter and repeatedly consume expansion work.
        self.result.expanded_bytes += m.expanded;
        self.compressed_bytes += m.compressed;
        let compressed = s.view(data, m.compressed as usize, backing)?;
        let bytes = if m.method == 0 {
            compressed
        } else {
            let expanded =
                inflate(&compressed, m.expanded as usize, s.cancelled).map_err(|mut err| {
                    err.offset = data;
                    err
                })?;
            drop(compressed);
            Cow::Owned(expanded)
        };
        s.check_cancelled()?;
        if deflate::crc32_with(&bytes, s.cancelled)? != m.crc {
            return Err(AnalysisError::malformed(data, "ZIP member CRC-32 mismatch"));
        }
        Ok(bytes)
    }

    fn content(
        &mut self,
        bytes: &[u8],
        depth: usize,
        path: &str,
        names: [&str; 2],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), AnalysisError> {
        if !is_zip(bytes) && is_prefixed_zip(bytes) {
            return Err(AnalysisError::unsupported(
                0,
                "nested self-extracting ZIP prefix is not inspected",
            ));
        }
        if is_zip(bytes) {
            let mut reader = Cursor::new(bytes);
            return self.inspect(
                &mut Source::new(&mut reader, bytes.len() as u64, cancelled),
                depth + 1,
                path,
                Some(bytes),
            );
        }
        if bytes.starts_with(b"MZ") {
            match PeAnalyzer::analyze_reader_with(
                &mut Cursor::new(bytes),
                bytes.len() as u64,
                super::pe::current_timestamp(),
                cancelled,
            ) {
                Ok(a) => {
                    self.findings(path, a.score, a.findings)?;
                    self.executable_extension_mismatch(path)?;
                }
                Err(e) => {
                    return Err(AnalysisError::new(
                        e.offset,
                        match e.kind {
                            PeErrorKind::Cancelled => AnalysisErrorKind::Cancelled,
                            PeErrorKind::Io(k) => AnalysisErrorKind::Io(k),
                            PeErrorKind::LimitExceeded => AnalysisErrorKind::LimitExceeded,
                            _ => AnalysisErrorKind::Malformed,
                        },
                        e.message,
                    ));
                }
            }
        } else if bytes.starts_with(b"\x7fELF") {
            let a = ElfAnalyzer::analyze_reader_with(
                &mut Cursor::new(bytes),
                bytes.len() as u64,
                cancelled,
            )?;
            self.findings(path, a.score, a.findings)?;
            self.executable_extension_mismatch(path)?;
        } else if looks_like_class(bytes) {
            let analysis = JavaAnalyzer::analyze(bytes)?;
            self.result.java_classes = self.result.java_classes.saturating_add(1);
            self.result.java_score = self
                .result
                .java_score
                .saturating_add(analysis.score)
                .min(100);
            self.findings(path, analysis.score, analysis.findings)?;
        } else {
            match MachOAnalyzer::analyze_reader_with(
                &mut Cursor::new(bytes),
                bytes.len() as u64,
                cancelled,
            ) {
                Ok(a) => {
                    self.findings(path, a.score, a.findings)?;
                    self.executable_extension_mismatch(path)?;
                }
                Err(e) if e.kind == AnalysisErrorKind::NotFormat => {
                    // Extractors disagree about Unicode aliases and Windows
                    // trailing dots/spaces or data-stream suffixes. Inspect each
                    // distinct script interpretation, without adding its score
                    // repeatedly or sending binary formats through text analysis.
                    let mut score = 0;
                    let mut findings = Vec::new();
                    let mut complete = true;
                    let mut member_iocs = BTreeSet::new();
                    for language in script_languages(names, bytes) {
                        let script = ScriptAnalyzer::analyze(bytes, language);
                        score = score.max(script.score);
                        complete &= script.complete;
                        self.record_script_iocs(path, &script.iocs, &mut member_iocs)?;
                        for finding in script.findings {
                            if !findings.contains(&finding) {
                                findings.push(finding);
                            }
                        }
                    }
                    self.findings(path, score, findings)?;
                    if !complete {
                        return Err(AnalysisError::limit(0, "nested script analysis budget"));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if cancelled() {
            return Err(AnalysisError::new(
                0,
                AnalysisErrorKind::Cancelled,
                "archive member analysis cancelled",
            ));
        }
        Ok(())
    }

    fn executable_extension_mismatch(&mut self, path: &str) -> Result<(), AnalysisError> {
        if !misleading_document_extension(path) {
            return Ok(());
        }
        self.findings(
            path,
            25,
            vec![Finding {
                engine: "archive".into(),
                rule_id: "archive.executable_extension_mismatch".into(),
                offset: None,
                explanation:
                    "Validated executable content is stored under a document or media extension"
                        .into(),
            }],
        )
    }

    fn record_script_iocs(
        &mut self,
        path: &str,
        iocs: &[ScriptIoc],
        member_iocs: &mut BTreeSet<(IocKind, String)>,
    ) -> Result<(), AnalysisError> {
        for ioc in iocs {
            if !member_iocs.insert((ioc.kind, ioc.value.clone())) {
                continue;
            }
            if self.result.iocs.len() >= MAX_ARCHIVE_IOCS {
                return Err(AnalysisError::limit(0, "archive IOC count limit"));
            }
            self.result.iocs.push(ArchiveIoc {
                entry_path: path.to_owned(),
                kind: ioc.kind,
                value: ioc.value.clone(),
                offset: ioc.offset,
            });
        }
        Ok(())
    }

    fn register_paths(
        &mut self,
        paths: &mut BTreeMap<String, PathKind>,
        path: &str,
        aliases: [(&str, PathKind); 2],
    ) -> Result<(), AnalysisError> {
        let mut conflict = false;
        for (alias, kind) in aliases {
            conflict |= paths.get(alias).is_some_and(|previous| *previous != kind);
            // A file or symbolic link used as a parent gives extractors
            // conflicting destinations, regardless of directory order.
            for (at, _) in alias.match_indices('/') {
                conflict |= paths
                    .get(&alias[..at])
                    .is_some_and(|previous| *previous != PathKind::Directory);
            }
            if kind != PathKind::Directory {
                let prefix = format!("{alias}/");
                conflict |= paths
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|(next, _)| next.starts_with(&prefix));
            }
            paths.entry(alias.to_owned()).or_insert(kind);
        }
        if conflict {
            self.findings(path, 20, vec![Finding {
                engine: "archive".into(),
                rule_id: "archive.path_conflict".into(),
                offset: None,
                explanation: "Member paths conflict as files, directories or symbolic-link parents; extractor destinations may differ".into(),
            }])?;
        }
        Ok(())
    }

    fn register_name(
        &mut self,
        names: &mut BTreeMap<String, [u8; 32]>,
        path: &str,
        aliases: [&str; 2],
        bytes: &[u8],
    ) -> Result<(), AnalysisError> {
        let mut hasher = crate::hashes::Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut conflict = false;
        let mut first = None;
        for alias in aliases {
            if first == Some(alias) {
                continue;
            }
            first = Some(alias);
            if let Some(previous) = names.get(alias) {
                conflict |= previous != &digest;
            } else {
                names.insert(alias.to_owned(), digest);
            }
        }
        if conflict {
            self.findings(
                path,
                20,
                vec![Finding {
                    engine: "archive".into(),
                    rule_id: "archive.conflicting_name".into(),
                    offset: None,
                    explanation: "Distinct member contents share a name after Windows path normalization; extractors may select different contents".into(),
                }],
            )?;
        }
        Ok(())
    }

    fn findings(
        &mut self,
        path: &str,
        score: u8,
        findings: Vec<Finding>,
    ) -> Result<(), AnalysisError> {
        self.result.score = self.result.score.saturating_add(score).min(100);
        if findings.is_empty() {
            return Ok(());
        }
        let prefix = format!("Archive member {path:?}: ");
        for mut finding in findings {
            let size = prefix
                .len()
                .saturating_add(finding.engine.len())
                .saturating_add(finding.rule_id.len())
                .saturating_add(finding.explanation.len());
            if self.result.findings.len() >= 4096
                || size > (4 * 1024 * 1024usize).saturating_sub(self.finding_text_bytes)
            {
                return Err(AnalysisError::limit(
                    0,
                    "shared ZIP finding count/text budget",
                ));
            }
            self.finding_text_bytes += size;
            // Member offsets cannot be advertised as outer-file offsets.
            finding.offset = None;
            finding.explanation = format!("{prefix}{}", finding.explanation);
            self.result.findings.push(finding);
        }
        Ok(())
    }

    fn issue(&mut self, path: &str, error: AnalysisError) {
        self.result.issue(path, error);
        if let Some(finding) = self.result.findings.last() {
            self.finding_text_bytes = self
                .finding_text_bytes
                .saturating_add(finding.engine.len())
                .saturating_add(finding.rule_id.len())
                .saturating_add(finding.explanation.len());
        }
    }
}

fn script_languages(names: [&str; 2], bytes: &[u8]) -> Vec<ScriptLanguage> {
    let mut languages = Vec::new();
    for (index, name) in names.into_iter().enumerate() {
        if index != 0 && name == names[0] {
            continue;
        }
        let basename = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let normalized = basename.trim_end_matches([' ', '.']);
        let base_stream = normalized.split(':').next().unwrap_or(normalized);
        let candidates = [
            basename,
            normalized,
            base_stream.trim_end_matches([' ', '.']),
        ];
        for (index, candidate) in candidates.into_iter().enumerate() {
            if candidates[..index].contains(&candidate) {
                continue;
            }
            if let Some(language) = ScriptLanguage::from_path(candidate)
                && !languages.contains(&language)
            {
                languages.push(language);
            }
        }
    }
    if languages.is_empty() && looks_like_text(bytes) {
        languages.push(ScriptLanguage::Unknown);
    }
    languages
}

fn looks_like_text(bytes: &[u8]) -> bool {
    // Unknown-extension members have no parser-specific budget, so keep this
    // generic text fallback deliberately smaller than the script analyzer cap.
    if bytes.is_empty() || bytes.len() > 256 * 1024 {
        return false;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    !sample.contains(&0)
        && sample
            .iter()
            .filter(|byte| !byte.is_ascii_control() || matches!(**byte, b'\t' | b'\n' | b'\r'))
            .count()
            * 100
            >= sample.len() * 85
}

fn misleading_document_extension(path: &str) -> bool {
    let name = path
        .rsplit("!/")
        .next()
        .unwrap_or(path)
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path);
    let Some((_, extension)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        extension.to_ascii_lowercase().as_str(),
        "pdf"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "rtf"
            | "txt"
            | "csv"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "mp3"
            | "mp4"
    )
}

fn directory<R: Read + Seek>(s: &mut Source<'_, R>) -> Result<(u64, u64, usize), AnalysisError> {
    if s.length < 22 {
        return Err(AnalysisError::malformed(0, "truncated ZIP end record"));
    }
    let size = s.length.min(22 + u64::from(u16::MAX)) as usize;
    let base = s.length - size as u64;
    let tail = s.bytes(base, size)?;
    let e = Endian::Little;
    let p = (0..=size - 22)
        .rev()
        .find(|&p| {
            &tail[p..p + 4] == b"PK\x05\x06" && p + 22 + usize::from(e.u16(&tail, p + 20)) == size
        })
        .ok_or_else(|| {
            AnalysisError::malformed(base, "missing ZIP end-of-central-directory record")
        })?;
    let b = &tail[p..p + 22];
    if e.u16(b, 4) != 0 || e.u16(b, 6) != 0 || e.u16(b, 8) != e.u16(b, 10) {
        return Err(AnalysisError::unsupported(
            base + p as u64,
            "multi-disk ZIP",
        ));
    }
    let (count, size, offset) = (e.u16(b, 10), e.u32(b, 12), e.u32(b, 16));
    if count == u16::MAX || size == u32::MAX || offset == u32::MAX {
        return Err(AnalysisError::unsupported(
            base + p as u64,
            "ZIP64 directory",
        ));
    }
    let offset = u64::from(offset);
    let size = u64::from(size);
    s.range(offset, size)?;
    if offset + size != base + p as u64 {
        return Err(AnalysisError::malformed(
            offset,
            "central directory does not end at ZIP end record",
        ));
    }
    Ok((offset, size, usize::from(count)))
}

fn validate_extra(extra: &[u8]) -> Result<(), AnalysisError> {
    let mut p = 0;
    while p < extra.len() {
        if extra.len() - p < 4 {
            return Err(AnalysisError::malformed(0, "truncated ZIP extra header"));
        }
        let e = Endian::Little;
        let kind = e.u16(extra, p);
        let size = usize::from(e.u16(extra, p + 2));
        if size > extra.len() - p - 4 {
            return Err(AnalysisError::malformed(0, "truncated ZIP extra data"));
        }
        if kind == 1 || kind == 0x9901 {
            return Err(AnalysisError::unsupported(0, "ZIP64/AES extra field"));
        }
        p += 4 + size;
    }
    Ok(())
}

fn decode_name(raw: &[u8], flags: u16, extra: &[u8]) -> Result<String, AnalysisError> {
    validate_extra(extra)?;
    if raw.contains(&0) {
        return Err(AnalysisError::malformed(0, "NUL in ZIP filename"));
    }
    let mut name = if flags & 0x800 != 0 || raw.is_ascii() {
        std::str::from_utf8(raw)
            .map_err(|_| AnalysisError::malformed(0, "invalid UTF-8 ZIP name"))?
            .to_owned()
    } else {
        const CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■ ";
        static TABLE: std::sync::OnceLock<Vec<char>> = std::sync::OnceLock::new();
        let table = TABLE.get_or_init(|| CP437.chars().collect());
        raw.iter()
            .map(|&b| {
                if b < 128 {
                    char::from(b)
                } else {
                    table[usize::from(b - 128)]
                }
            })
            .collect()
    };
    let mut p = 0;
    let mut override_seen = false;
    while p < extra.len() {
        let kind = Endian::Little.u16(extra, p);
        let size = usize::from(Endian::Little.u16(extra, p + 2));
        let data = &extra[p + 4..p + 4 + size];
        if kind == 0x7075
            && data.len() >= 5
            && data[0] == 1
            && Endian::Little.u32(data, 1) == crc32(raw)
        {
            if override_seen {
                return Err(AnalysisError::malformed(
                    0,
                    "duplicate Unicode-path extra field",
                ));
            }
            override_seen = true;
            name = std::str::from_utf8(&data[5..])
                .map_err(|_| AnalysisError::malformed(0, "invalid Unicode-path name"))?
                .into();
        }
        p += 4 + size;
    }
    if name.is_empty() || name.contains('\0') {
        return Err(AnalysisError::malformed(0, "empty/NUL ZIP filename"));
    }
    Ok(name)
}

fn dangerous_path(name: &str) -> bool {
    name.starts_with(['/', '\\'])
        || name.as_bytes().get(1) == Some(&b':')
        || name
            .split(['/', '\\'])
            .any(|p| p.trim_end_matches(' ') == "..")
}

fn alternate_stream(name: &str) -> bool {
    name.split(['/', '\\']).enumerate().any(|(index, part)| {
        part.contains(':')
            && !(index == 0
                && part.len() == 2
                && part.as_bytes()[0].is_ascii_alphabetic()
                && part.ends_with(':'))
    })
}

fn normalized_name(name: &str) -> String {
    name.split(['/', '\\'])
        .filter(|part| *part != "." && !part.is_empty())
        .map(|part| part.trim_end_matches([' ', '.']).to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "archive/iteration46_tests.rs"]
mod iteration46_tests;

#[cfg(test)]
#[path = "archive/iteration52_tests.rs"]
mod iteration52_tests;
