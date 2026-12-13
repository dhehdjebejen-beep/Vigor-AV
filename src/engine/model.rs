use std::{io, path::PathBuf, time::Duration};

use crate::hashes::FileHashes;

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum Severity {
    #[default]
    Clean,
    Suspicious,
    Malicious,
    Critical,
}

impl Severity {
    /// Zero is clean; 1..49 suspicious; 50..79 malicious; 80..100 critical.
    pub fn from_score(score: u8) -> Self {
        match score {
            0 => Self::Clean,
            1..=49 => Self::Suspicious,
            50..=79 => Self::Malicious,
            _ => Self::Critical,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finding {
    pub engine: String,
    pub rule_id: String,
    pub offset: Option<u64>,
    pub explanation: String,
}

/// Bounded summary of one statically decoded executable code region.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisassemblySummary {
    pub format: String,
    pub architecture: String,
    pub file_offset: u64,
    pub analyzed_bytes: usize,
    pub instruction_count: usize,
    pub basic_block_count: usize,
    pub control_flow_edges: usize,
    pub cyclomatic_complexity: usize,
    pub truncated: bool,
}

/// A recovered document URL. PDF findings are URL-specific; Office/email
/// findings describe the containing document, not necessarily this destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhishingIoc {
    /// Parser-identified document format, such as PDF, OOXML, or EML.
    pub format: String,
    pub value: String,
    pub offset: Option<u64>,
    pub indicators: Vec<String>,
}

/// Entropy in thousandths of a bit per byte (0..=8000), without float equality.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SectionEntropy {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub millibits: u16,
}

/// A bounded instruction listing starting at the executable entry point.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryInstruction {
    pub offset: u64,
    pub address: u64,
    pub bytes: String,
    pub kind: String,
    pub target: Option<u64>,
}

/// Additional report intelligence. Parser-level caps keep detail bounded per file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileIntelligence {
    /// Small structural facts retained from the existing parser pass.
    pub format_summary: Vec<(String, String)>,
    pub disassembly: Vec<DisassemblySummary>,
    pub disassembly_truncated: bool,
    pub phishing_iocs: Vec<PhishingIoc>,
    pub phishing_iocs_truncated: bool,
    pub sections: Vec<SectionEntropy>,
    pub sections_truncated: bool,
    pub entry_instructions: Vec<EntryInstruction>,
    pub entry_instructions_truncated: bool,
    pub certificate_sha256: Vec<String>,
    pub iocs: crate::ioc::IocReport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SkipReason {
    Excluded,
    TooLarge,
    Symlink,
    UnsupportedFileType,
    DepthLimit,
    Cancelled,
    /// The file length or modification timestamp changed during the read.
    FileChanged,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanIssue {
    pub path: PathBuf,
    pub operation: String,
    pub kind: io::ErrorKind,
    pub message: String,
}

impl ScanIssue {
    pub(crate) fn new(path: PathBuf, operation: &str, error: io::Error) -> Self {
        Self {
            path,
            operation: operation.to_owned(),
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileStatus {
    Scanned,
    Skipped(SkipReason),
    Error(ScanIssue),
}

/// A result for a regular file, or an entry that could not safely be inspected.
/// Only `Scanned` entries contain complete content hashes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVerdict {
    pub path: PathBuf,
    /// Observed metadata length; zero when metadata was unavailable.
    pub size: u64,
    /// Bytes read by the streaming pass, including any size-limit probe.
    /// Additional bounded format-analysis/decompression reads are excluded.
    pub bytes_scanned: u64,
    pub hashes: Option<FileHashes>,
    pub score: u8,
    pub severity: Severity,
    /// Category hints from scored rule metadata; use `classification()` for the final category.
    pub threat_family: Option<crate::ThreatFamily>,
    pub findings: Vec<Finding>,
    pub intelligence: FileIntelligence,
    pub status: FileStatus,
    pub elapsed: Duration,
}

impl FileVerdict {
    pub(crate) fn new(path: PathBuf, size: u64, status: FileStatus) -> Self {
        Self {
            path,
            size,
            bytes_scanned: 0,
            hashes: None,
            score: 0,
            severity: Severity::Clean,
            threat_family: None,
            findings: Vec::new(),
            intelligence: FileIntelligence::default(),
            status,
            elapsed: Duration::ZERO,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScanSummary {
    pub scanned: usize,
    pub skipped: usize,
    /// Includes both entry failures and directory enumeration failures.
    pub errors: usize,
    pub bytes_scanned: u64,
    pub max_score: u8,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub root: PathBuf,
    /// Sorted by path, independent of worker completion order.
    pub files: Vec<FileVerdict>,
    /// Directory errors not attributable to an individual file.
    pub issues: Vec<ScanIssue>,
    pub summary: ScanSummary,
    pub elapsed: Duration,
    pub cancelled: bool,
    /// Invocation observations never contribute to an on-disk file score.
    pub live_process_audit: Option<crate::system_health::Audit>,
}

impl ScanReport {
    pub(crate) fn assemble(
        root: PathBuf,
        mut files: Vec<FileVerdict>,
        mut issues: Vec<ScanIssue>,
        elapsed: Duration,
        cancelled: bool,
    ) -> Self {
        for file in &mut files {
            file.threat_family = file.classification();
        }
        files.sort_by(|left, right| left.path.cmp(&right.path));
        issues.sort_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.operation.cmp(&right.operation))
                .then_with(|| left.message.cmp(&right.message))
        });
        let mut summary = ScanSummary {
            errors: issues.len(),
            ..ScanSummary::default()
        };
        for file in &files {
            match file.status {
                FileStatus::Scanned => summary.scanned += 1,
                FileStatus::Skipped(_) => summary.skipped += 1,
                FileStatus::Error(_) => summary.errors += 1,
            }
            summary.bytes_scanned = summary.bytes_scanned.saturating_add(file.bytes_scanned);
            summary.max_score = summary.max_score.max(file.score);
        }
        Self {
            root,
            files,
            issues,
            summary,
            elapsed,
            cancelled,
            live_process_audit: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_boundaries() {
        for (score, expected) in [
            (0, Severity::Clean),
            (1, Severity::Suspicious),
            (49, Severity::Suspicious),
            (50, Severity::Malicious),
            (79, Severity::Malicious),
            (80, Severity::Critical),
            (100, Severity::Critical),
        ] {
            assert_eq!(Severity::from_score(score), expected);
        }
    }

    #[test]
    fn report_sorts_entries_and_accounts_for_failures() {
        let issue = ScanIssue::new(
            "directory".into(),
            "read directory",
            io::Error::from(io::ErrorKind::PermissionDenied),
        );
        let mut scanned = FileVerdict::new("a".into(), 3, FileStatus::Scanned);
        scanned.bytes_scanned = 3;
        let report = ScanReport::assemble(
            "root".into(),
            vec![
                FileVerdict::new("z".into(), 0, FileStatus::Error(issue.clone())),
                FileVerdict::new("b".into(), 10, FileStatus::Skipped(SkipReason::TooLarge)),
                scanned,
            ],
            vec![issue],
            Duration::ZERO,
            false,
        );
        assert_eq!(report.files[0].path, PathBuf::from("a"));
        assert_eq!(
            report.summary,
            ScanSummary {
                scanned: 1,
                skipped: 1,
                errors: 2,
                bytes_scanned: 3,
                max_score: 0
            }
        );
    }
}
