//! Streaming, spreadsheet-safe CSV. JSON remains the lossless evidence format.
use std::io::{self, Write};

use crate::{FileStatus, ScanReport};

/// Version one uses one file row plus separate finding, IOC and issue rows.
pub const CSV_COLUMNS: &str = "schema_version,record_type,path,status,score,severity,size,sha256,engine,rule_id,ioc_kind,value,source,offset,explanation\r\n";

pub fn render_csv(report: &ScanReport) -> String {
    let mut out = Vec::with_capacity(4096);
    write_csv(report, &mut out).expect("writing CSV to a byte vector cannot fail");
    String::from_utf8(out).expect("CSV serialization always emits UTF-8")
}

/// Write RFC 4180 records without retaining a second copy of report evidence.
/// Text cells that could be spreadsheet formulas receive an apostrophe prefix.
/// Directional controls and non-whitespace control characters are made visible.
pub fn write_csv<W: Write + ?Sized>(report: &ScanReport, out: &mut W) -> io::Result<()> {
    super::output::buffered(out, |out| write_csv_into(report, out, false))
}

/// Stream file, finding, and IOC rows for nonzero-score verdicts only.
pub fn write_threat_csv<W: Write + ?Sized>(report: &ScanReport, out: &mut W) -> io::Result<()> {
    super::output::buffered(out, |out| write_csv_into(report, out, true))
}

pub fn render_threat_csv(report: &ScanReport) -> String {
    let mut out = Vec::with_capacity(2048);
    write_threat_csv(report, &mut out).expect("writing CSV to a byte vector cannot fail");
    String::from_utf8(out).expect("CSV serialization always emits UTF-8")
}

fn write_csv_into(report: &ScanReport, out: &mut impl Write, threats_only: bool) -> io::Result<()> {
    out.write_all(CSV_COLUMNS.as_bytes())?;
    for file in &report.files {
        let scanned = matches!(file.status, FileStatus::Scanned);
        if threats_only && (!scanned || file.score == 0) {
            continue;
        }
        let path = file.path.to_string_lossy();
        let size = super::observed_size(file).map(|bytes| bytes.to_string());
        let score = scanned.then(|| file.score.to_string());
        let digest = file.hashes.as_ref().filter(|_| scanned);
        let base = [
            path.as_ref(),
            super::status_name(&file.status),
            score.as_deref().unwrap_or_default(),
            if scanned {
                super::severity_name(file.severity)
            } else {
                ""
            },
            size.as_deref().unwrap_or_default(),
            digest.map_or("", |hash| hash.sha256.as_str()),
        ];
        let reason = match &file.status {
            FileStatus::Skipped(reason) => format!("{reason:?}"),
            _ => String::new(),
        };
        row(
            out,
            if threats_only { "threat_file" } else { "file" },
            base,
            [
                "",
                "",
                "",
                "",
                "",
                "",
                match file.status {
                    FileStatus::Skipped(_) => reason.as_str(),
                    _ => "",
                },
            ],
        )?;
        for finding in &file.findings {
            let offset = finding.offset.map(|value| value.to_string());
            row(
                out,
                if threats_only {
                    "threat_finding"
                } else {
                    "finding"
                },
                base,
                [
                    &finding.engine,
                    &finding.rule_id,
                    "",
                    "",
                    "",
                    offset.as_deref().unwrap_or(""),
                    &finding.explanation,
                ],
            )?;
        }
        for ioc in &file.intelligence.iocs.indicators {
            let offset = ioc.offset.map(|value| value.to_string());
            row(
                out,
                if threats_only { "threat_ioc" } else { "ioc" },
                base,
                [
                    "",
                    "",
                    super::summary::indicator_kind(&ioc.kind),
                    &ioc.value,
                    ioc.source,
                    offset.as_deref().unwrap_or(""),
                    "",
                ],
            )?;
        }
        for ioc in &file.intelligence.phishing_iocs {
            let offset = ioc.offset.map(|value| value.to_string());
            row(
                out,
                if threats_only {
                    "threat_document_url"
                } else {
                    "document_url"
                },
                base,
                [
                    "",
                    "",
                    "Url",
                    &ioc.value,
                    &ioc.format,
                    offset.as_deref().unwrap_or(""),
                    "",
                ],
            )?;
        }
        if let FileStatus::Error(issue) = &file.status {
            issue_row(out, issue)?;
        }
    }
    // Audit observations have no file score or verdict. Keep them separate
    // from the threat-only view and use the same escaping as file evidence.
    if !threats_only && let Some(audit) = &report.live_process_audit {
        for item in &audit.observations {
            row(
                out,
                "audit",
                [&item.location, "review", "", "", "", ""],
                ["", &item.rule_id, "", "", "", "", &item.explanation],
            )?;
        }
        for issue in &audit.issues {
            row(
                out,
                "audit_issue",
                ["", "error", "", "", "", ""],
                ["", "", "", "", "", "", issue],
            )?;
        }
    }
    for issue in super::export_issues(report, threats_only) {
        issue_row(out, issue)?;
    }
    Ok(())
}

fn issue_row(out: &mut impl Write, issue: &crate::ScanIssue) -> io::Result<()> {
    let path = issue.path.to_string_lossy();
    row(
        out,
        "issue",
        [path.as_ref(), "error", "", "", "", ""],
        [&issue.operation, "", "", "", "", "", &issue.message],
    )
}

fn row(out: &mut impl Write, kind: &str, base: [&str; 6], evidence: [&str; 7]) -> io::Result<()> {
    out.write_all(b"1,")?;
    out.write_all(kind.as_bytes())?;
    for value in base.into_iter().chain(evidence) {
        out.write_all(b",")?;
        cell(out, value)?;
    }
    out.write_all(b"\r\n")
}

fn cell(out: &mut impl Write, value: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    // Spreadsheet importers may ignore whitespace and invisible formatting
    // before a formula. Also guard leading tab/newline cells independently.
    if value.starts_with(['\t', '\r', '\n'])
        || value
            .chars()
            .find(|ch| {
                !(ch.is_whitespace()
                    || ch.is_control()
                    || super::bidi_marker(*ch).is_some()
                    || matches!(
                        ch,
                        '\u{feff}' | '\u{180e}' | '\u{200b}'..='\u{200d}' | '\u{2060}'
                    ))
            })
            .is_some_and(|ch| matches!(ch, '=' | '+' | '-' | '@'))
    {
        out.write_all(b"'")?;
    }
    let mut start = 0;
    for (index, ch) in value.char_indices() {
        let replacement = if ch == '"' {
            Some("\"\"")
        } else {
            super::bidi_marker(ch)
        };
        if let Some(replacement) = replacement {
            out.write_all(&value.as_bytes()[start..index])?;
            out.write_all(replacement.as_bytes())?;
            start = index + ch.len_utf8();
        } else if ch.is_control() && !matches!(ch, '\r' | '\n' | '\t') {
            out.write_all(&value.as_bytes()[start..index])?;
            write!(out, "⟦U+{:04X}⟧", ch as u32)?;
            start = index + ch.len_utf8();
        }
    }
    out.write_all(&value.as_bytes()[start..])?;
    out.write_all(b"\"")
}
