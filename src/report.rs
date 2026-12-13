//! Self-contained machine-readable and HTML scan report renderers.

use std::{
    collections::BTreeMap,
    io::{self, Write},
};

use crate::engine::{FileStatus, FileVerdict, ScanIssue, ScanReport, Severity, SkipReason};
mod compact;
mod csv;
mod dashboard;
mod detail;
mod evidence;
mod instructions;
mod output;
mod performance;
mod security;
mod signals;
#[cfg(test)]
mod stress;
mod summary;
#[cfg(test)]
mod threat_stress;
const MAX_FINDING_GROUPS: usize = 4096;

pub use compact::{render_threat_html, write_threat_html};
pub use csv::{CSV_COLUMNS, render_csv, render_threat_csv, write_csv, write_threat_csv};

/// Strict JSON Schema for the versioned report and dashboard envelopes.
pub const JSON_SCHEMA: &str = include_str!("report/schema.json");

/// Render a complete scan report as UTF-8 JSON without external dependencies.
/// HTML delimiters and directional controls use lossless JSON escapes.
pub fn render_json(report: &ScanReport) -> String {
    let mut out = Vec::with_capacity(4096);
    write_json(report, &mut out).expect("writing JSON to a byte vector cannot fail");
    String::from_utf8(out).expect("JSON serialization always emits UTF-8")
}

/// Serialize a report directly to a caller-provided writer.
///
/// This avoids constructing an intermediate report-sized `String`, which is
/// useful for large scans and for composing the report into another JSON
/// document. String values are escaped as they are written. An error leaves an
/// incomplete prefix; callers should publish an export only after success.
pub fn write_json<W: Write + ?Sized>(report: &ScanReport, out: &mut W) -> io::Result<()> {
    output::buffered(out, |out| write_json_into(report, out, false))
}

/// Serialize only files with a nonzero threat score, retaining the original scan totals.
/// The `view` property makes the intentional file filtering explicit to consumers.
pub fn render_threat_json(report: &ScanReport) -> String {
    let mut out = Vec::with_capacity(2048);
    write_threat_json(report, &mut out).expect("writing JSON to a byte vector cannot fail");
    String::from_utf8(out).expect("JSON serialization always emits UTF-8")
}

/// Stream a compact, threat-focused report without cloning report evidence.
pub fn write_threat_json<W: Write + ?Sized>(report: &ScanReport, out: &mut W) -> io::Result<()> {
    output::buffered(out, |out| write_json_into(report, out, true))
}

fn write_json_into<W: Write + ?Sized>(
    report: &ScanReport,
    out: &mut W,
    threats_only: bool,
) -> io::Result<()> {
    out.write_all(b"{\n  \"schema_version\": 1,\n  \"root\": ")?;
    write_json_string(out, &report.root.to_string_lossy())?;
    out.write_all(b",\n  \"summary\": {\n")?;
    let summary = &report.summary;
    write!(
        out,
        "    \"scanned\": {},\n    \"skipped\": {},\n    \"errors\": {},\n    \"bytes_scanned\": {},\n    \"max_score\": {}\n  }},\n  \"elapsed_ms\": {},\n  \"cancelled\": {},\n  \"telemetry\": ",
        summary.scanned,
        summary.skipped,
        summary.errors,
        summary.bytes_scanned,
        summary.max_score,
        report.elapsed.as_secs_f64() * 1000.0,
        report.cancelled,
    )?;
    write_telemetry_json(report, out)?;
    out.write_all(b",\n  \"live_process_audit\": ")?;
    write_process_audit(out, report.live_process_audit.as_ref())?;
    out.write_all(b",\n")?;
    if threats_only {
        out.write_all(b"  \"view\": \"threats\",\n")?;
    }
    out.write_all(b"  \"files\": [")?;
    let mut file_count = 0;
    for (index, file) in report
        .files
        .iter()
        .filter(|file| !threats_only || file.score > 0)
        .enumerate()
    {
        file_count = index + 1;
        out.write_all(if index == 0 { b"\n" } else { b",\n" })?;
        out.write_all(b"    {\n      \"path\": ")?;
        write_json_string(out, &file.path.to_string_lossy())?;
        write!(
            out,
            ",\n      \"size\": {},\n      \"bytes_scanned\": {},\n      \"score\": {},\n      \"severity\": ",
            file.size, file.bytes_scanned, file.score
        )?;
        write_json_string(out, severity_name(file.severity))?;
        out.write_all(b",\n      \"threat_family\": ")?;
        if let Some(family) = file.classification() {
            write_json_string(out, family.as_str())?;
        } else {
            out.write_all(b"null")?;
        }
        out.write_all(b",\n      \"summary_ru\": ")?;
        write_json_string(out, &file.summary_ru())?;
        write!(
            out,
            ",\n      \"elapsed_ms\": {},\n      \"status\": ",
            file.elapsed.as_secs_f64() * 1000.0
        )?;
        match &file.status {
            FileStatus::Scanned => out.write_all(b"{\"kind\": \"scanned\"}")?,
            FileStatus::Skipped(reason) => {
                out.write_all(b"{\"kind\": \"skipped\", \"reason\": ")?;
                write_json_string(out, &format!("{reason:?}"))?;
                out.write_all(b"}")?;
            }
            FileStatus::Error(issue) => {
                out.write_all(b"{\"kind\": \"error\", \"issue\": ")?;
                json_issue(out, issue)?;
                out.write_all(b"}")?;
            }
        }
        out.write_all(b",\n      \"hashes\": ")?;
        if let Some(hashes) = &file.hashes {
            out.write_all(b"{\"sha256\": ")?;
            write_json_string(out, &hashes.sha256)?;
            out.write_all(b", \"fast_hash\": ")?;
            write_json_string(out, &hashes.fast_hash)?;
            out.write_all(b", \"fuzzy_hash\": ")?;
            write_json_string(out, &hashes.fuzzy_hash.to_string())?;
            out.write_all(b"}")?;
        } else {
            out.write_all(b"null")?;
        }
        out.write_all(b",\n      \"findings\": [")?;
        for (finding_index, finding) in file.findings.iter().enumerate() {
            out.write_all(if finding_index == 0 { b"\n" } else { b",\n" })?;
            out.write_all(b"        {\"engine\": ")?;
            write_json_string(out, &finding.engine)?;
            out.write_all(b", \"rule_id\": ")?;
            write_json_string(out, &finding.rule_id)?;
            out.write_all(b", \"offset\": ")?;
            match finding.offset {
                Some(offset) => write!(out, "{offset}")?,
                None => out.write_all(b"null")?,
            }
            out.write_all(b", \"explanation\": ")?;
            write_json_string(out, &finding.explanation)?;
            out.write_all(b"}")?;
        }
        if !file.findings.is_empty() {
            out.write_all(b"\n      ")?;
        }
        out.write_all(b"],\n      \"intelligence\": ")?;
        json_intelligence(out, &file.intelligence)?;
        out.write_all(b"\n    }")?;
    }
    if file_count != 0 {
        out.write_all(b"\n  ")?;
    }
    out.write_all(b"],\n  \"mitre_attack\": ")?;
    summary::write_mitre_json(report, out, threats_only)?;
    out.write_all(b",\n  \"ioc_summary\": ")?;
    summary::write_ioc_json(report, out, threats_only)?;
    out.write_all(b",\n  \"issues\": [")?;
    let mut issue_count = 0;
    for (index, issue) in export_issues(report, threats_only).enumerate() {
        issue_count = index + 1;
        out.write_all(if index == 0 { b"\n" } else { b",\n" })?;
        out.write_all(b"    ")?;
        json_issue(out, issue)?;
    }
    if issue_count != 0 {
        out.write_all(b"\n  ")?;
    }
    out.write_all(b"]\n}\n")
}

// Full reports retain file errors in their verdicts. A filtered export must
// promote errors from omitted verdicts so it cannot hide failed scan coverage.
fn write_process_audit<W: Write + ?Sized>(
    out: &mut W,
    audit: Option<&crate::system_health::Audit>,
) -> io::Result<()> {
    let Some(audit) = audit else {
        return out.write_all(b"null");
    };
    write!(
        out,
        "{{\"processes_checked\":{},\"commands_unavailable\":{},\"observations\":[",
        audit.processes_checked, audit.commands_unavailable
    )?;
    for (index, observation) in audit.observations.iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"rule_id\":")?;
        write_json_string(out, &observation.rule_id)?;
        out.write_all(b",\"location\":")?;
        write_json_string(out, &observation.location)?;
        out.write_all(b",\"explanation\":")?;
        write_json_string(out, &observation.explanation)?;
        out.write_all(b"}")?;
    }
    out.write_all(b"],\"issues\":[")?;
    for (index, issue) in audit.issues.iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        write_json_string(out, issue)?;
    }
    out.write_all(b"]}")
}

fn export_issues(report: &ScanReport, threats_only: bool) -> impl Iterator<Item = &ScanIssue> {
    let omitted_files = if threats_only { &report.files[..] } else { &[] };
    report
        .issues
        .iter()
        .chain(omitted_files.iter().filter_map(|file| match &file.status {
            FileStatus::Error(issue) if file.score == 0 => Some(issue),
            _ => None,
        }))
}

/// Render a self-contained dark dashboard. All report-provided text is escaped.
pub fn render_html(report: &ScanReport) -> String {
    // Reserve for the common inventory footprint without letting an enormous
    // corpus force a correspondingly enormous initial allocation.
    let capacity = 4096usize
        .saturating_add(report.files.len().saturating_mul(512))
        .min(8 * 1024 * 1024);
    let mut out = String::with_capacity(capacity);
    render_html_into(report, &mut out);
    out
}

/// Stream a self-contained HTML report to a caller-provided writer.
pub fn write_html<W: Write + ?Sized>(report: &ScanReport, out: &mut W) -> io::Result<()> {
    output::buffered(out, |out| {
        let mut html = IoHtmlOutput { out, error: None };
        render_html_into(report, &mut html);
        html.error.map_or(Ok(()), Err)
    })
}

fn observed_size(file: &FileVerdict) -> Option<u64> {
    match &file.status {
        FileStatus::Skipped(SkipReason::Excluded | SkipReason::DepthLimit) if file.size == 0 => {
            None
        }
        FileStatus::Error(issue) if issue.operation == "read metadata" => None,
        _ => Some(file.size),
    }
}

fn render_html_into<O: HtmlOutput + ?Sized>(report: &ScanReport, mut out: &mut O) {
    let assets = security::html_assets();
    let flagged = report
        .files
        .iter()
        .filter(|file| matches!(file.status, FileStatus::Scanned) && file.score > 0)
        .count();
    out.push_str(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"",
    );
    out.push_str(&assets.policy);
    out.push_str("\"><meta name=\"referrer\" content=\"no-referrer\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Vigor Scanner Report</title><style>");
    out.push_str(&assets.style);
    out.push_str("</style></head><body><main class=\"shell\"><header><div><p class=\"eyebrow\">VIGOR / STATIC ANALYSIS</p><h1>Scan report</h1><p class=\"muted path\">");
    html_text(&mut out, &report.root.to_string_lossy());
    out.push_str("</p></div><div class=\"stamp\">READ-ONLY<br>ANALYSIS</div></header><section class=\"cards\">");
    card(
        &mut out,
        "Files scanned",
        &report.summary.scanned.to_string(),
        "blue",
    );
    card(&mut out, "Flagged", &flagged.to_string(), "amber");
    card(
        &mut out,
        "Skipped",
        &report.summary.skipped.to_string(),
        "gray",
    );
    card(
        &mut out,
        "Errors",
        &report.summary.errors.to_string(),
        "red",
    );
    out.push_str("</section><section class=\"panel overview\"><div><span class=\"label\">Data read</span><strong>");
    html_text(&mut out, &format_bytes(report.summary.bytes_scanned));
    out.push_str("</strong></div><div><span class=\"label\">Peak score</span><strong>");
    if report.summary.scanned == 0 {
        out.push_str("Not scored");
    } else {
        html_text(&mut out, &format!("{}/100", report.summary.max_score));
    }
    out.push_str("</strong></div><div><span class=\"label\">Elapsed</span><strong>");
    html_text(&mut out, &format!("{:.3}s", report.elapsed.as_secs_f64()));
    out.push_str("</strong></div><div><span class=\"label\">Completion</span><strong>");
    html_text(
        &mut out,
        if report.cancelled {
            "Partial"
        } else {
            "Complete"
        },
    );
    out.push_str("</strong></div><div><span class=\"label\">Throughput</span><strong>");
    let elapsed = report.elapsed.as_secs_f64();
    let throughput = if elapsed > 0.0 {
        report.summary.bytes_scanned as f64 / (1024.0 * 1024.0) / elapsed
    } else {
        0.0
    };
    let files_per_second = if elapsed > 0.0 {
        report.summary.scanned as f64 / elapsed
    } else {
        0.0
    };
    html_text(
        &mut out,
        &format!("{throughput:.2} MiB/s · {files_per_second:.1} files/s"),
    );
    out.push_str("</strong></div></section>");
    if out.failed() {
        return;
    }
    dashboard::charts(&mut out, report);
    if out.failed() {
        return;
    }
    summary::html(&mut out, report);
    if out.failed() {
        return;
    }
    performance::format_profile(&mut out, report);
    if out.failed() {
        return;
    }
    dashboard::intelligence(&mut out, report);
    if out.failed() {
        return;
    }
    out.push_str("<section class=\"panel\"><div class=\"section-head\"><div><p class=\"eyebrow\">SIGNAL SUMMARY</p><h2>Findings breakdown</h2></div></div><div class=\"severity-strip\">");
    for (severity, label, class) in [
        (Severity::Clean, "Clean", "green"),
        (Severity::Suspicious, "Suspicious", "amber"),
        (Severity::Malicious, "Malicious", "red"),
        (Severity::Critical, "Critical", "red"),
    ] {
        if out.failed() {
            return;
        }
        let count = report
            .files
            .iter()
            .filter(|file| matches!(file.status, FileStatus::Scanned) && file.severity == severity)
            .count();
        out.push_str("<span class=\"severity-item ");
        html_text(&mut out, class);
        out.push_str("\"><span>");
        html_text(&mut out, label);
        out.push_str("</span><strong>");
        html_text(&mut out, &count.to_string());
        out.push_str("</strong></span>");
    }
    out.push_str("</div>");
    if out.failed() {
        return;
    }
    // Borrow report strings instead of cloning every distinct engine/rule pair.
    // Large scans can retain many unique rule IDs, so avoid a second owned copy
    // of that evidence while building the static summary.
    let mut breakdown = BTreeMap::<(&str, &str), usize>::new();
    let mut omitted_findings = 0usize;
    for finding in report.files.iter().flat_map(|file| &file.findings) {
        if !breakdown.contains_key(&(finding.engine.as_str(), finding.rule_id.as_str()))
            && breakdown.len() == MAX_FINDING_GROUPS
        {
            omitted_findings = omitted_findings.saturating_add(1);
            continue;
        }
        let count = breakdown
            .entry((finding.engine.as_str(), finding.rule_id.as_str()))
            .or_default();
        *count = count.saturating_add(1);
    }
    if breakdown.is_empty() {
        out.push_str("<p class=\"muted\">No findings were recorded.</p>");
    } else {
        out.push_str("<div class=\"table-wrap breakdown-table\"><table><thead><tr><th>Engine</th><th>Rule</th><th>Occurrences</th></tr></thead><tbody>");
        for ((engine, rule_id), count) in breakdown {
            if out.failed() {
                return;
            }
            out.push_str("<tr><td>");
            html_text(&mut out, engine);
            out.push_str("</td><td class=\"finding-id\">");
            html_text(&mut out, rule_id);
            out.push_str("</td><td>");
            html_text(&mut out, &count.to_string());
            out.push_str("</td></tr>");
        }
        out.push_str("</tbody></table></div>");
    }
    if omitted_findings != 0 {
        out.push_str("<p class=\"muted\">");
        html_text(
            &mut out,
            &format!(
                "{omitted_findings} additional finding rows were omitted from this summary to bound memory."
            ),
        );
        out.push_str("</p>");
    }
    out.push_str("</section><section class=\"panel\"><div class=\"section-head\"><div><p class=\"eyebrow\">INVENTORY</p><h2>File verdicts</h2></div><span class=\"muted\">");
    html_text(&mut out, &format!("{} entries", report.files.len()));
    out.push_str("</span></div>");
    dashboard::controls(&mut out, report);
    out.push_str("<div class=\"table-wrap\"><table id=\"verdicts\"><thead><tr><th>File</th><th>Status</th><th>Score</th><th>Size</th><th>Findings</th></tr></thead>");
    for (index, file) in report.files.iter().enumerate() {
        if out.failed() {
            return;
        }
        let scanned = matches!(file.status, FileStatus::Scanned);
        let size = observed_size(file);
        out.push_str(&format!("<tbody class=\"file-entry\" id=\"file-{index}\" data-index=\"{index}\" data-status=\"{}\"", status_name(&file.status)));
        if scanned {
            out.push_str(&format!(
                " data-score=\"{}\" data-severity=\"{}\"",
                file.score,
                severity_name(file.severity)
            ));
        }
        if let Some(bytes) = size {
            out.push_str(&format!(" data-size=\"{bytes}\""));
        }
        out.push_str(">");
        out.push_str("<tr><td class=\"file\"><strong>");
        html_text(&mut out, &file.path.to_string_lossy());
        out.push_str("</strong>");
        if scanned && let Some(hashes) = &file.hashes {
            out.push_str("<small>SHA-256 ");
            html_text(&mut out, &hashes.sha256);
            out.push_str("</small>");
        }
        out.push_str("</td><td>");
        match &file.status {
            FileStatus::Scanned => badge(&mut out, "SCANNED", "blue"),
            FileStatus::Skipped(reason) => {
                badge(&mut out, &format!("SKIPPED · {reason:?}"), "gray")
            }
            FileStatus::Error(_) => badge(&mut out, "ERROR", "red"),
        }
        out.push_str("</td><td>");
        if scanned {
            badge(
                &mut out,
                &format!("{} · {}", file.score, severity_name(file.severity)),
                severity_class(file.severity),
            );
            if let Some(family) = file.classification() {
                out.push_str("<br>");
                html_text(&mut out, family.as_str());
                out.push_str("<br><span class=\"muted\">");
                html_text(&mut out, &file.summary_ru());
                out.push_str("</span>");
            }
        } else {
            badge(&mut out, "Not scored", "gray");
        }
        out.push_str("</td><td>");
        match size {
            Some(bytes) => html_text(&mut out, &format_bytes(bytes)),
            None => out.push_str("Unavailable"),
        }
        out.push_str("</td><td>");
        html_text(&mut out, &file.findings.len().to_string());
        out.push_str("</td></tr>");
        for finding in &file.findings {
            if out.failed() {
                return;
            }
            out.push_str("<tr class=\"finding-row\"><td colspan=\"5\"><span class=\"finding-id\" data-engine=\"");
            security::html_key(&mut out, &finding.engine);
            out.push_str("\">");
            html_text(&mut out, &finding.engine);
            out.push_str(" / ");
            html_text(&mut out, &finding.rule_id);
            if let Some(offset) = finding.offset {
                out.push_str(" @ 0x");
                html_text(&mut out, &format!("{offset:x}"));
            }
            out.push_str("</span> ");
            html_text(&mut out, &finding.explanation);
            out.push_str("</td></tr>");
        }
        if let FileStatus::Error(issue) = &file.status {
            out.push_str("<tr class=\"finding-row\"><td colspan=\"5\">");
            html_text(&mut out, &issue.operation);
            out.push_str(": ");
            html_text(&mut out, &issue.message);
            out.push_str("</td></tr>");
        }
        out.push_str("</tbody>");
    }
    if report.files.is_empty() {
        out.push_str(
            "<tbody><tr><td colspan=\"5\" class=\"empty\">No file entries were produced.</td></tr></tbody>",
        );
    }
    out.push_str("<tbody id=\"no-results\" hidden><tr><td colspan=\"5\" class=\"empty\">No files match these filters.</td></tr></tbody></table></div></section>");
    if let Some(audit) = &report.live_process_audit {
        out.push_str("<section class=\"panel\"><h2>Running process audit</h2><p>Invocation observations require review and do not change file verdicts.</p><p>");
        html_text(
            &mut out,
            &format!(
                "{} processes checked; {} command lines unavailable",
                audit.processes_checked, audit.commands_unavailable
            ),
        );
        out.push_str("</p>");
        for observation in &audit.observations {
            out.push_str("<pre>");
            html_text(&mut out, &observation.location);
            out.push_str(" · ");
            html_text(&mut out, &observation.rule_id);
            out.push_str(": ");
            html_text(&mut out, &observation.explanation);
            out.push_str("</pre>");
        }
        for issue in &audit.issues {
            out.push_str("<pre>");
            html_text(&mut out, issue);
            out.push_str("</pre>");
        }
        out.push_str("</section>");
    }
    if !report.issues.is_empty() {
        out.push_str("<section class=\"panel\"><div class=\"section-head\"><div><p class=\"eyebrow\">TRAVERSAL</p><h2>Directory issues</h2></div></div><ul class=\"issues\">");
        for issue in &report.issues {
            if out.failed() {
                return;
            }
            out.push_str("<li><strong>");
            html_text(&mut out, &issue.path.to_string_lossy());
            out.push_str("</strong> · ");
            html_text(&mut out, &issue.operation);
            out.push_str(": ");
            html_text(&mut out, &issue.message);
            out.push_str("</li>");
        }
        out.push_str("</ul></section>");
    }
    out.push_str("<footer>Static indicators are evidence for review; they do not establish that a file executed or is malicious.</footer></main><script>");
    out.push_str(&assets.script);
    out.push_str("</script></body></html>\n");
}

pub(super) trait HtmlOutput {
    fn push_str(&mut self, value: &str);
    fn push(&mut self, value: char);

    /// A streaming sink has failed; stop traversing and formatting evidence.
    fn failed(&self) -> bool {
        false
    }
}

impl HtmlOutput for String {
    fn push_str(&mut self, value: &str) {
        String::push_str(self, value);
    }

    fn push(&mut self, value: char) {
        String::push(self, value);
    }
}

impl<O: HtmlOutput + ?Sized> HtmlOutput for &mut O {
    fn push_str(&mut self, value: &str) {
        (**self).push_str(value);
    }

    fn push(&mut self, value: char) {
        (**self).push(value);
    }

    fn failed(&self) -> bool {
        (**self).failed()
    }
}

struct IoHtmlOutput<'a, W: Write> {
    out: &'a mut W,
    error: Option<io::Error>,
}

impl<W: Write> HtmlOutput for IoHtmlOutput<'_, W> {
    fn push_str(&mut self, value: &str) {
        if self.error.is_none()
            && let Err(error) = self.out.write_all(value.as_bytes())
        {
            self.error = Some(error);
        }
    }

    fn push(&mut self, value: char) {
        let mut bytes = [0; 4];
        self.push_str(value.encode_utf8(&mut bytes));
    }

    fn failed(&self) -> bool {
        self.error.is_some()
    }
}

fn json_issue<W: Write + ?Sized>(out: &mut W, issue: &ScanIssue) -> io::Result<()> {
    out.write_all(b"{\"path\": ")?;
    write_json_string(out, &issue.path.to_string_lossy())?;
    out.write_all(b", \"operation\": ")?;
    write_json_string(out, &issue.operation)?;
    out.write_all(b", \"kind\": ")?;
    write_json_string(out, &format!("{:?}", issue.kind))?;
    out.write_all(b", \"message\": ")?;
    write_json_string(out, &issue.message)?;
    out.write_all(b"}")
}

fn json_intelligence<W: Write + ?Sized>(
    out: &mut W,
    intelligence: &crate::engine::FileIntelligence,
) -> io::Result<()> {
    out.write_all(b"{\"disassembly_truncated\": ")?;
    out.write_all(if intelligence.disassembly_truncated {
        b"true"
    } else {
        b"false"
    })?;
    out.write_all(b", \"disassembly\": [")?;
    for (index, region) in intelligence.disassembly.iter().enumerate() {
        if index != 0 {
            out.write_all(b", ")?;
        }
        out.write_all(b"{\"format\": ")?;
        write_json_string(out, &region.format)?;
        out.write_all(b", \"architecture\": ")?;
        write_json_string(out, &region.architecture)?;
        write!(
            out,
            ", \"file_offset\": {}, \"analyzed_bytes\": {}, \"instruction_count\": {}, \"basic_block_count\": {}, \"control_flow_edges\": {}, \"cyclomatic_complexity\": {}, \"truncated\": {} }}",
            region.file_offset,
            region.analyzed_bytes,
            region.instruction_count,
            region.basic_block_count,
            region.control_flow_edges,
            region.cyclomatic_complexity,
            region.truncated
        )?;
    }
    out.write_all(b"], \"phishing_iocs_truncated\": ")?;
    out.write_all(if intelligence.phishing_iocs_truncated {
        b"true"
    } else {
        b"false"
    })?;
    out.write_all(b", \"phishing_iocs\": [")?;
    for (index, ioc) in intelligence.phishing_iocs.iter().enumerate() {
        if index != 0 {
            out.write_all(b", ")?;
        }
        out.write_all(b"{\"format\": ")?;
        write_json_string(out, &ioc.format)?;
        out.write_all(b", \"value\": ")?;
        write_json_string(out, &ioc.value)?;
        out.write_all(b", \"offset\": ")?;
        write_optional_u64(out, ioc.offset)?;
        out.write_all(b", \"indicators\": [")?;
        for (indicator_index, indicator) in ioc.indicators.iter().enumerate() {
            if indicator_index != 0 {
                out.write_all(b", ")?;
            }
            write_json_string(out, indicator)?;
        }
        out.write_all(b"]}")?;
    }
    out.write_all(b"]")?;
    detail::json(out, intelligence)?;
    out.write_all(b"}")
}

pub(crate) fn json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        if let Some(escaped) = json_escape(ch) {
            out.push_str(escaped);
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

pub(crate) fn write_json_string<W: Write + ?Sized>(out: &mut W, value: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    let mut plain_start = 0;
    for (index, ch) in value.char_indices() {
        if let Some(escaped) = json_escape(ch) {
            out.write_all(&value.as_bytes()[plain_start..index])?;
            out.write_all(escaped.as_bytes())?;
            plain_start = index + ch.len_utf8();
        }
    }
    out.write_all(&value.as_bytes()[plain_start..])?;
    out.write_all(b"\"")
}

fn write_telemetry_json<W: Write + ?Sized>(report: &ScanReport, out: &mut W) -> io::Result<()> {
    let elapsed_seconds = report.elapsed.as_secs_f64();
    let files_per_second = if elapsed_seconds > 0.0 {
        report.summary.scanned as f64 / elapsed_seconds
    } else {
        0.0
    };
    let bytes_per_second = if elapsed_seconds > 0.0 {
        report.summary.bytes_scanned as f64 / elapsed_seconds
    } else {
        0.0
    };
    write!(
        out,
        "{{\"files_per_second\": {}, \"bytes_per_second\": {}, \"mib_per_second\": {}}}",
        files_per_second,
        bytes_per_second,
        bytes_per_second / (1024.0 * 1024.0)
    )
}

fn write_optional_u64<W: Write + ?Sized>(out: &mut W, value: Option<u64>) -> io::Result<()> {
    match value {
        Some(value) => write!(out, "{value}"),
        None => out.write_all(b"null"),
    }
}

fn json_escape(ch: char) -> Option<&'static str> {
    match ch {
        '"' => Some("\\\""),
        '\\' => Some("\\\\"),
        // Preserve the decoded evidence while making JSON safe in HTML raw-text
        // elements as well as standalone application/json responses. Escaping
        // '<' also prevents script closing tags and HTML comment delimiters.
        '<' => Some("\\u003c"),
        '>' => Some("\\u003e"),
        '&' => Some("\\u0026"),
        '\u{08}' => Some("\\b"),
        '\u{0c}' => Some("\\f"),
        '\n' => Some("\\n"),
        '\r' => Some("\\r"),
        '\t' => Some("\\t"),
        ch if ch <= '\u{1f}' => {
            // The formatter only needs two hexadecimal digits for C0 controls.
            Some(match ch as u32 {
                0 => "\\u0000",
                1 => "\\u0001",
                2 => "\\u0002",
                3 => "\\u0003",
                4 => "\\u0004",
                5 => "\\u0005",
                6 => "\\u0006",
                7 => "\\u0007",
                0x0b => "\\u000b",
                0x0e => "\\u000e",
                0x0f => "\\u000f",
                0x10 => "\\u0010",
                0x11 => "\\u0011",
                0x12 => "\\u0012",
                0x13 => "\\u0013",
                0x14 => "\\u0014",
                0x15 => "\\u0015",
                0x16 => "\\u0016",
                0x17 => "\\u0017",
                0x18 => "\\u0018",
                0x19 => "\\u0019",
                0x1a => "\\u001a",
                0x1b => "\\u001b",
                0x1c => "\\u001c",
                0x1d => "\\u001d",
                0x1e => "\\u001e",
                0x1f => "\\u001f",
                _ => unreachable!("handled control characters above"),
            })
        }
        // JSON permits C1 controls literally, but terminal/log viewers can
        // interpret them as display commands. Keep the evidence lossless while
        // ensuring that the exported JSON itself contains no active controls.
        '\u{7f}'..='\u{9f}' => Some(
            [
                "\\u007f", "\\u0080", "\\u0081", "\\u0082", "\\u0083", "\\u0084", "\\u0085",
                "\\u0086", "\\u0087", "\\u0088", "\\u0089", "\\u008a", "\\u008b", "\\u008c",
                "\\u008d", "\\u008e", "\\u008f", "\\u0090", "\\u0091", "\\u0092", "\\u0093",
                "\\u0094", "\\u0095", "\\u0096", "\\u0097", "\\u0098", "\\u0099", "\\u009a",
                "\\u009b", "\\u009c", "\\u009d", "\\u009e", "\\u009f",
            ][ch as usize - 0x7f],
        ),
        '\u{061c}' => Some("\\u061c"),
        '\u{200e}' => Some("\\u200e"),
        '\u{200f}' => Some("\\u200f"),
        '\u{2028}' => Some("\\u2028"),
        '\u{2029}' => Some("\\u2029"),
        '\u{202a}' => Some("\\u202a"),
        '\u{202b}' => Some("\\u202b"),
        '\u{202c}' => Some("\\u202c"),
        '\u{202d}' => Some("\\u202d"),
        '\u{202e}' => Some("\\u202e"),
        '\u{2066}' => Some("\\u2066"),
        '\u{2067}' => Some("\\u2067"),
        '\u{2068}' => Some("\\u2068"),
        '\u{2069}' => Some("\\u2069"),
        '\u{206a}' => Some("\\u206a"),
        '\u{206b}' => Some("\\u206b"),
        '\u{206c}' => Some("\\u206c"),
        '\u{206d}' => Some("\\u206d"),
        '\u{206e}' => Some("\\u206e"),
        '\u{206f}' => Some("\\u206f"),
        _ => None,
    }
}

fn html_text<O: HtmlOutput + ?Sized>(out: &mut O, value: &str) {
    html_text_limited(out, value, usize::MAX);
}

/// Escape at most `max_chars` Unicode scalar values and report whether any
/// content was omitted, keeping untrusted long values cheap in HTML reports.
fn html_text_limited<O: HtmlOutput + ?Sized>(out: &mut O, value: &str, max_chars: usize) -> bool {
    if out.failed() {
        return false;
    }
    let mut plain_start = 0;
    for (count, (index, ch)) in value.char_indices().enumerate() {
        if count == max_chars {
            out.push_str(&value[plain_start..index]);
            return true;
        }
        let escaped = bidi_marker(ch).or(match ch {
            '&' => Some("&amp;"),
            '<' => Some("&lt;"),
            '>' => Some("&gt;"),
            '"' => Some("&quot;"),
            '\'' => Some("&#39;"),
            // Keep evidence text intact through HTML newline normalization.
            '\r' => Some("&#13;"),
            _ => None,
        });
        if escaped.is_none() && (!ch.is_control() || matches!(ch, '\r' | '\n' | '\t')) {
            continue;
        }
        out.push_str(&value[plain_start..index]);
        if out.failed() {
            return false;
        }
        if let Some(escaped) = escaped {
            out.push_str(escaped);
        } else {
            out.push_str(&format!("⟦U+{:04X}⟧", ch as u32));
        }
        plain_start = index + ch.len_utf8();
        // A failed sink must not keep escaping (and allocating control markers
        // for) the remainder of an adversarial, potentially enormous field.
        if out.failed() {
            return false;
        }
    }
    out.push_str(&value[plain_start..]);
    false
}

fn bidi_marker(ch: char) -> Option<&'static str> {
    Some(match ch {
        '\u{061c}' => "⟦U+061C ARABIC LETTER MARK⟧",
        '\u{200e}' => "⟦U+200E LEFT-TO-RIGHT MARK⟧",
        '\u{200f}' => "⟦U+200F RIGHT-TO-LEFT MARK⟧",
        '\u{202a}' => "⟦U+202A LEFT-TO-RIGHT EMBEDDING⟧",
        '\u{202b}' => "⟦U+202B RIGHT-TO-LEFT EMBEDDING⟧",
        '\u{202c}' => "⟦U+202C POP DIRECTIONAL FORMATTING⟧",
        '\u{202d}' => "⟦U+202D LEFT-TO-RIGHT OVERRIDE⟧",
        '\u{202e}' => "⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧",
        '\u{2066}' => "⟦U+2066 LEFT-TO-RIGHT ISOLATE⟧",
        '\u{2067}' => "⟦U+2067 RIGHT-TO-LEFT ISOLATE⟧",
        '\u{2068}' => "⟦U+2068 FIRST STRONG ISOLATE⟧",
        '\u{2069}' => "⟦U+2069 POP DIRECTIONAL ISOLATE⟧",
        '\u{206a}' => "⟦U+206A INHIBIT SYMMETRIC SWAPPING⟧",
        '\u{206b}' => "⟦U+206B ACTIVATE SYMMETRIC SWAPPING⟧",
        '\u{206c}' => "⟦U+206C INHIBIT ARABIC FORM SHAPING⟧",
        '\u{206d}' => "⟦U+206D ACTIVATE ARABIC FORM SHAPING⟧",
        '\u{206e}' => "⟦U+206E NATIONAL DIGIT SHAPES⟧",
        '\u{206f}' => "⟦U+206F NOMINAL DIGIT SHAPES⟧",
        _ => return None,
    })
}

fn card<O: HtmlOutput + ?Sized>(out: &mut O, label: &str, value: &str, class: &str) {
    out.push_str("<article class=\"card ");
    html_text(out, class);
    out.push_str("\"><span class=\"label\">");
    html_text(out, label);
    out.push_str("</span><strong>");
    html_text(out, value);
    out.push_str("</strong></article>");
}

fn badge<O: HtmlOutput + ?Sized>(out: &mut O, value: &str, class: &str) {
    out.push_str("<span class=\"badge ");
    html_text(out, class);
    out.push_str("\">");
    html_text(out, value);
    out.push_str("</span>");
}

fn status_name(status: &FileStatus) -> &'static str {
    match status {
        FileStatus::Scanned => "scanned",
        FileStatus::Skipped(_) => "skipped",
        FileStatus::Error(_) => "error",
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Clean => "Clean",
        Severity::Suspicious => "Suspicious",
        Severity::Malicious => "Malicious",
        Severity::Critical => "Critical",
    }
}

fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Clean => "green",
        Severity::Suspicious => "amber",
        Severity::Malicious | Severity::Critical => "red",
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

const HTML_STYLE: &str = r#"
:root{color-scheme:dark;--bg:#08111f;--panel:#101d2e;--line:#20344c;--text:#e7eef8;--muted:#91a3b9;--blue:#44b5f5;--amber:#f3b84d;--red:#ff6b72;--green:#42d39a}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 15% 0%,#152944 0,transparent 36%),var(--bg);color:var(--text);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}.shell{max-width:1320px;margin:0 auto;padding:48px 28px}header,.section-head{display:flex;justify-content:space-between;align-items:center;gap:20px}header{margin-bottom:30px}h1{font-size:clamp(32px,5vw,48px);letter-spacing:-.04em;margin:2px 0 4px}h2{font-size:20px;margin:0}.eyebrow{font-size:11px;letter-spacing:.16em;font-weight:800;color:var(--blue);margin:0 0 5px}.muted,.label,small{color:var(--muted)}.path{word-break:break-all}.stamp{border:1px solid #2c5271;border-radius:12px;padding:10px 14px;color:#72cdfb;font-weight:800;letter-spacing:.12em;font-size:10px;text-align:center}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:14px}.card,.panel{background:linear-gradient(145deg,rgba(17,31,49,.98),rgba(12,23,37,.98));border:1px solid var(--line);border-radius:14px;box-shadow:0 14px 40px #0002}.card{padding:18px 20px;border-top:2px solid currentColor}.card strong,.overview strong{display:block;font-size:28px;line-height:1.25;margin-top:8px}.blue{color:var(--blue)}.amber{color:var(--amber)}.gray{color:#9baabd}.red{color:var(--red)}.green{color:var(--green)}.panel{padding:22px;margin:14px 0}.overview{display:grid;grid-template-columns:repeat(6,1fr);gap:18px}.overview strong{font-size:18px}.section-head{margin-bottom:18px}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left;min-width:760px}th{font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);padding:11px 12px;border-bottom:1px solid var(--line)}td{padding:13px 12px;border-bottom:1px solid #1b2b40;vertical-align:top}tr:last-child td{border-bottom:0}.file{max-width:500px;overflow-wrap:anywhere}.file small{display:block;margin-top:4px;font:10px ui-monospace,monospace;overflow-wrap:anywhere}.badge{display:inline-block;border:1px solid currentColor;border-radius:999px;padding:3px 9px;font-size:10px;font-weight:800;letter-spacing:.04em;white-space:nowrap}.finding-row td{background:#0b1726;color:#bdcad9;font-size:12px}.finding-id{color:#6fc9fa;font-family:ui-monospace,monospace}.empty{text-align:center;color:var(--muted);padding:28px}.issues{padding-left:20px;color:#c5d0de}.issues li{margin:8px 0;overflow-wrap:anywhere}footer{color:var(--muted);font-size:11px;text-align:center;padding:24px 0}@media(max-width:720px){.shell{padding:28px 14px}.cards{grid-template-columns:repeat(2,1fr)}.overview{grid-template-columns:repeat(2,1fr)}.stamp{display:none}.panel{padding:16px}}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Finding, ScanReport};
    use std::{path::PathBuf, time::Duration};

    fn report_with_untrusted_text() -> ScanReport {
        let mut file = FileVerdict {
            path: PathBuf::from("<script>alert(\"x\")</script>.bin"),
            size: 3,
            bytes_scanned: 3,
            hashes: None,
            score: 60,
            severity: Severity::Malicious,
            threat_family: None,
            findings: vec![Finding {
                engine: "test&engine".into(),
                rule_id: "rule\n\"id".into(),
                offset: Some(2),
                explanation: "<unsafe> & detail".into(),
            }],
            intelligence: crate::engine::FileIntelligence {
                disassembly: vec![crate::engine::DisassemblySummary {
                    format: "<ELF>".into(),
                    architecture: "x86&64".into(),
                    file_offset: 4,
                    analyzed_bytes: 8,
                    instruction_count: 2,
                    basic_block_count: 1,
                    control_flow_edges: 0,
                    cyclomatic_complexity: 1,
                    truncated: false,
                }],
                phishing_iocs: vec![crate::engine::PhishingIoc {
                    format: "PDF".into(),
                    value: "https://example.invalid/<script>".into(),
                    offset: Some(12),
                    indicators: vec!["pdf.lookalike_url".into()],
                }],
                ..crate::engine::FileIntelligence::default()
            },
            status: FileStatus::Scanned,
            elapsed: Duration::from_millis(1),
        };
        file.elapsed = Duration::from_millis(1);
        ScanReport {
            root: PathBuf::from("root\n\"path"),
            files: vec![file],
            issues: Vec::new(),
            summary: crate::engine::ScanSummary {
                scanned: 1,
                skipped: 0,
                errors: 0,
                bytes_scanned: 3,
                max_score: 60,
            },
            elapsed: Duration::from_millis(12),
            cancelled: false,
            live_process_audit: None,
        }
    }

    #[test]
    fn unread_inventory_has_no_verdict_and_does_not_invent_zero_lengths() {
        let mut report = report_with_untrusted_text();
        report.files.clear();
        for (name, size, status) in [
            ("empty", 0, FileStatus::Scanned),
            ("private", 0, FileStatus::Skipped(SkipReason::Excluded)),
            ("deep", 0, FileStatus::Skipped(SkipReason::DepthLimit)),
            ("large", 5, FileStatus::Skipped(SkipReason::TooLarge)),
            (
                "busy",
                13,
                FileStatus::Error(ScanIssue::new(
                    "busy".into(),
                    "open file",
                    io::ErrorKind::PermissionDenied.into(),
                )),
            ),
            (
                "missing",
                0,
                FileStatus::Error(ScanIssue::new(
                    "missing".into(),
                    "read metadata",
                    io::ErrorKind::NotFound.into(),
                )),
            ),
        ] {
            report
                .files
                .push(FileVerdict::new(name.into(), size, status));
        }
        let html = render_html(&report);
        let rows: Vec<_> = html
            .split("<tbody class=\"file-entry\"")
            .skip(1)
            .map(|row| row.split_once("</tbody>").unwrap().0)
            .collect();
        assert_eq!(rows.len(), 6);
        assert!(rows[0].contains("0 · Clean"));
        assert!(rows[0].contains("<td>0 B</td>"));
        for row in &rows[1..] {
            assert!(row.contains("Not scored"));
            assert!(
                !row.contains("Clean")
                    && !row.contains("data-score")
                    && !row.contains("data-severity")
            );
        }
        for index in [1, 2, 5] {
            assert!(rows[index].contains("<td>Unavailable</td>"));
            assert!(!rows[index].contains("data-size"));
        }
        assert!(rows[3].contains("SKIPPED · TooLarge") && rows[3].contains("<td>5 B</td>"));
        assert!(rows[4].contains("open file") && rows[4].contains("<td>13 B</td>"));
        let csv = render_csv(&report);
        assert!(csv.contains(r#""empty","scanned","0","Clean","0""#));
        assert!(csv.contains(r#""private","skipped","","","""#));
        assert!(csv.contains(r#""busy","error","","","13""#));
    }

    #[test]
    fn json_escapes_strings_and_contains_full_report_shape() {
        let json = render_json(&report_with_untrusted_text());
        assert!(json.contains("root\\n\\\"path"));
        assert!(json.contains("rule\\n\\\"id"));
        assert!(json.contains("\"offset\": 2"));
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"telemetry\": {\"files_per_second\":"));
        assert!(json.contains("\"bytes_per_second\":"));
        assert!(json.contains("\"mib_per_second\":"));
    }

    #[test]
    fn zero_duration_telemetry_is_finite_and_reports_zero_rates() {
        let mut report = report_with_untrusted_text();
        report.elapsed = Duration::ZERO;
        let json = render_json(&report);
        assert!(json.contains(
            "\"telemetry\": {\"files_per_second\": 0, \"bytes_per_second\": 0, \"mib_per_second\": 0}"
        ));
        // Unrelated string fields (including the ATT&CK "inferred" key) may
        // contain "inf" or "NaN". Check the numeric telemetry in isolation.
        assert_eq!(telemetry_rates(&json), [0.0; 3]);
    }

    fn telemetry_rates(json: &str) -> [f64; 3] {
        let telemetry = json
            .split_once("\"telemetry\": {")
            .expect("report has telemetry")
            .1
            .split_once('}')
            .expect("telemetry object is closed")
            .0;
        let rates: Vec<f64> = telemetry
            .split(',')
            .map(|field| {
                let value: f64 = field.split_once(':').unwrap().1.trim().parse().unwrap();
                assert!(value.is_finite() && value >= 0.0);
                value
            })
            .collect();
        rates.try_into().expect("three telemetry rates")
    }

    #[test]
    fn telemetry_uses_wall_time_and_stays_finite_at_duration_extremes() {
        let mut report = report_with_untrusted_text();
        report.root = PathBuf::from("information about NaN and infinity");
        report.summary.scanned = 10;
        report.summary.bytes_scanned = 3 * 1024 * 1024;
        report.elapsed = Duration::from_secs(2);
        assert_eq!(
            telemetry_rates(&render_json(&report)),
            [5.0, 1_572_864.0, 1.5]
        );

        report.summary.scanned = usize::MAX;
        report.summary.bytes_scanned = u64::MAX;
        for elapsed in [Duration::ZERO, Duration::from_nanos(1), Duration::MAX] {
            report.elapsed = elapsed;
            let json = render_json(&report);
            assert!(json.contains("information about NaN and infinity"));
            let rates = telemetry_rates(&json);
            if elapsed.is_zero() {
                assert_eq!(rates, [0.0; 3]);
            } else {
                assert!(rates.iter().all(|&value| value > 0.0));
            }
        }
    }

    #[test]
    fn json_writer_matches_string_renderer_and_makes_bidi_controls_visible_in_html() {
        let mut report = report_with_untrusted_text();
        report.files[0].path = PathBuf::from("invoice\u{202e}fdp.exe");
        let rendered = render_json(&report);
        let mut streamed = Vec::new();
        write_json(&report, &mut streamed).unwrap();
        assert_eq!(streamed, rendered.as_bytes());
        assert!(rendered.contains("invoice\\u202efdp.exe"));
        assert!(!rendered.contains('\u{202e}'));

        let html = render_html(&report);
        assert!(html.contains("invoice⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧fdp.exe"));
        assert!(!html.contains('\u{202e}'));

        let mut streamed_html = Vec::new();
        write_html(&report, &mut streamed_html).unwrap();
        assert_eq!(streamed_html, html.as_bytes());
    }

    #[test]
    fn json_writer_propagates_downstream_write_failures() {
        struct FailAfter(usize);
        impl std::io::Write for FailAfter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                let count = bytes.len().min(self.0);
                self.0 -= count;
                Ok(count)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut writer = FailAfter(8);
        let error = write_json(&report_with_untrusted_text(), &mut writer).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(writer.0, 0);
    }

    #[test]
    fn html_writer_propagates_downstream_write_failures() {
        struct FailAfter(usize);
        impl std::io::Write for FailAfter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                let count = bytes.len().min(self.0);
                self.0 -= count;
                Ok(count)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut writer = FailAfter(8);
        let error = write_html(&report_with_untrusted_text(), &mut writer).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(writer.0, 0);
    }

    #[test]
    fn report_summaries_aggregate_iocs_and_only_explicit_attack_ids() {
        let mut report = report_with_untrusted_text();
        report.files[0].intelligence.iocs.complete = true;
        report.files[0]
            .intelligence
            .iocs
            .indicators
            .push(crate::ioc::Indicator {
                kind: crate::ioc::IndicatorKind::Url,
                value: "https://example.invalid/a".into(),
                source: "original",
                decoded_source: None,
                offset: Some(4),
            });
        report.files[0].findings[0].rule_id = "yara.attack_t1059_001".into();
        report.files[0].findings[0].explanation = "Technique T1059.001 evidence".into();

        let mut second = report.files[0].clone();
        second.path = PathBuf::from("second.bin");
        second.intelligence.iocs.indicators[0].source = "document";
        second.findings[0].rule_id = "T1059.001".into();
        report.files.push(second);

        let json = render_json(&report);
        assert!(json.contains("\"unique_techniques\": 1"));
        assert!(json.contains("\"id\": \"T1059.001\", \"findings\": 2, \"files\": 2"));
        assert!(json.contains("\"total_indicators\": 2, \"unique_indicators\": 1"));
        assert!(json.contains(
            "\"occurrences\": 2, \"files\": 2, \"sources\": [\"original\",\"document\"]"
        ));

        let html = render_html(&report);
        assert!(html.contains("MITRE ATT&amp;CK references"));
        assert!(html.contains("T1059.001"));
        assert!(html.contains("Cross-file IOC summary"));
        assert!(html.contains("https://example.invalid/a"));
        assert!(html.contains("2 occurrences · 1 unique values"));
    }

    #[test]
    fn engine_charts_count_files_consistently_before_and_after_interaction() {
        let mut report = report_with_untrusted_text();
        let repeated = report.files[0].findings[0].clone();
        report.files[0].findings = vec![repeated.clone(); 4];
        let mut second = report.files[0].clone();
        second.findings = vec![
            repeated,
            Finding {
                engine: "other".into(),
                rule_id: "inert".into(),
                offset: None,
                explanation: "ordinary evidence".into(),
            },
        ];
        report.files.push(second);
        let mut html = String::new();
        dashboard::charts(&mut html, &report);
        for (engine, count) in [("test%26engine", 2), ("other", 1)] {
            let marker = format!("data-chart-engine=\"{engine}\"");
            let bar = html
                .split_once(&marker)
                .unwrap()
                .1
                .split("</div>")
                .next()
                .unwrap();
            assert!(bar.contains(&format!("max=\"2\" value=\"{count}\"")));
            assert!(bar.contains(&format!("<strong>{count}</strong>")));
        }
        assert!(html.contains("Files with findings by engine"));
        assert!(!html.contains("test&engine"));
        for file in &mut report.files {
            file.findings.clear();
        }
        html.clear();
        dashboard::charts(&mut html, &report);
        assert!(html.contains("No findings were recorded."));
        assert!(!html.contains("data-chart-engine"));
    }

    #[test]
    fn html_escapes_untrusted_strings_and_is_self_contained() {
        let html = render_html(&report_with_untrusted_text());
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("test&amp;engine"));
        assert!(html.contains("&lt;unsafe&gt; &amp; detail"));
        assert!(html.contains("https://example.invalid/&lt;script&gt;"));
        assert!(html.contains("&lt;ELF&gt;"));
        assert!(html.contains("Findings breakdown"));
        assert!(html.contains("Disassembly intelligence"));
        assert!(html.contains("Phishing IOC view"));
        assert!(html.contains("&lt;ELF&gt; · 1 regions · 8 B · 2 instructions"));
        assert!(html.contains("PDF · 1 URLs · 1 unique · 1 with indicators"));
        assert!(html.contains("MiB/s"));
        assert!(html.contains("83.3 files/s"));
        assert!(html.contains("Occurrences"));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("VIGOR / STATIC ANALYSIS"));
        assert!(!html.contains("href=\"https://"));
    }

    #[test]
    fn html_throughput_keeps_file_rate_finite_for_zero_duration_reports() {
        let mut report = report_with_untrusted_text();
        report.elapsed = Duration::ZERO;
        let html = render_html(&report);
        assert!(html.contains("0.00 MiB/s · 0.0 files/s"));
        assert!(!html.contains("NaN"));
        assert!(!html.contains("inf MiB/s") && !html.contains("inf files/s"));
    }

    #[test]
    fn html_bounds_global_intelligence_rows_and_long_untrusted_values() {
        let mut report = report_with_untrusted_text();
        let file = &mut report.files[0];
        file.path = PathBuf::from("x".repeat(700));
        let region = file.intelligence.disassembly[0].clone();
        file.intelligence
            .disassembly
            .extend(std::iter::repeat_n(region, 2048));
        let ioc = crate::engine::PhishingIoc {
            format: "PDF".into(),
            value: "<".repeat(600),
            offset: None,
            indicators: Vec::new(),
        };
        file.intelligence
            .phishing_iocs
            .extend(std::iter::repeat_n(ioc, 2048));

        let html = render_html(&report);
        assert!(html.contains("Showing the first 2048 of 2049 code regions"));
        assert!(html.contains("Showing the first 2048 of 2049 document URLs"));
        assert!(html.contains("(path display truncated)"));
        assert!(html.contains("(display truncated)"));
        assert!(html.contains("&lt;&lt;&lt;"));
        assert!(!html.contains(&"<".repeat(600)));
    }

    #[test]
    fn html_caps_temporary_unique_url_counting_for_large_reports() {
        let mut report = report_with_untrusted_text();
        let file = &mut report.files[0];
        file.intelligence.phishing_iocs.clear();
        file.intelligence
            .phishing_iocs
            .extend((0..16_385).map(|index| crate::engine::PhishingIoc {
                format: "PDF".into(),
                value: format!("https://example.invalid/{index}"),
                offset: None,
                indicators: Vec::new(),
            }));

        let html = render_html(&report);
        assert!(html.contains("PDF · 16385 URLs · at least 16384 unique (count capped)"));
        assert!(html.contains(
            "Per-format unique URL counting is capped at 16384 distinct format/URL pairs"
        ));
    }

    #[test]
    fn intelligence_controls_escape_formats_and_scope_document_indicators() {
        let mut report = report_with_untrusted_text();
        let file = &mut report.files[0];
        file.intelligence.disassembly[0].format = "\"><img src=x onerror=alert(1)>".into();
        file.intelligence
            .phishing_iocs
            .push(crate::engine::PhishingIoc {
                format: "EML".into(),
                value: "https://example.invalid/help".into(),
                offset: None,
                indicators: vec!["office.eml.reply_to_mismatch".into()],
            });
        let html = render_html(&report);
        assert_eq!(html.matches("class=\"intel-filters\"").count(), 2);
        assert!(html.contains("id=\"code-format\""));
        assert!(html.contains("id=\"ioc-format\""));
        assert!(html.contains("data-format=\"%22%3E%3Cimg"));
        assert!(html.contains("(document-level)"));
        assert!(html.contains("(URL-specific)"));
        assert!(html.contains("No intelligence rows match these filters."));
        assert!(!html.contains("<img src="));
        assert!(!html.contains("href=\"https://"));
    }

    #[test]
    fn entry_listings_preserve_full_addresses_and_html_escaping() {
        let mut report = report_with_untrusted_text();
        let file = &mut report.files[0];
        file.intelligence
            .entry_instructions
            .push(crate::engine::EntryInstruction {
                offset: 4,
                address: 0xffff_ffff_ffff_ffff,
                bytes: "<byte>".into(),
                kind: "<instruction>".into(),
                target: Some(0xfedc_ba98_7654_3210),
            });
        file.intelligence.entry_instructions_truncated = true;
        let html = render_html(&report);
        assert!(html.contains("Entry-point instructions"));
        assert!(html.contains("0xffffffffffffffff"));
        assert!(html.contains("0xfedcba9876543210"));
        assert!(html.contains("&lt;byte&gt;"));
        assert!(html.contains("&lt;instruction&gt;"));
        assert!(!html.contains("<instruction>"));
        assert!(html.contains("Entry listing truncated"));
        report.files[0].intelligence.entry_instructions[0].offset = 12;
        assert!(!render_html(&report).contains("<details class=\"entry-listing\">"));
    }

    #[test]
    fn entry_listing_rows_share_one_global_html_budget() {
        let mut report = report_with_untrusted_text();
        let file = &mut report.files[0];
        file.intelligence.entry_instructions = vec![
            crate::engine::EntryInstruction {
                offset: 4,
                address: 0x1000,
                bytes: "00".into(),
                kind: "other".into(),
                target: None,
            };
            64
        ];
        report.files = vec![file.clone(); 40];
        let html = render_html(&report);
        assert_eq!(html.matches("<td>0x1000</td>").count(), 2048);
        assert_eq!(
            html.matches("<details class=\"entry-listing\">").count(),
            32
        );
        assert!(html.contains("shared HTML display limit of 2048"));
    }

    #[test]
    fn signal_ranges_handle_zero_sizes_and_the_highest_file_offset() {
        let mut report = report_with_untrusted_text();
        let file = &mut report.files[0];
        file.findings = vec![Finding {
            engine: "disasm".into(),
            rule_id: "edge.signal".into(),
            offset: Some(u64::MAX),
            explanation: "Inert range boundary".into(),
        }];
        file.intelligence.disassembly[0].file_offset = u64::MAX;
        file.intelligence.disassembly[0].analyzed_bytes = 1;
        let mut out = String::new();
        dashboard::intelligence(&mut out, &report);
        assert!(out.contains("data-flagged=\"true\""));
        assert_eq!(out.matches("edge.signal").count(), 2);
        assert!(out.contains("Finding evidence"));
        assert!(out.contains("@ 0xffffffffffffffff"));
        report.files[0].intelligence.disassembly[0].analyzed_bytes = 0;
        out.clear();
        dashboard::intelligence(&mut out, &report);
        assert!(!out.contains("edge.signal"));
    }

    #[test]
    fn intelligence_evidence_respects_code_ranges_and_pdf_url_scope() {
        let mut report = report_with_untrusted_text();
        let file = &mut report.files[0];
        file.findings.clear();
        for (engine, id, offset, text) in [
            (
                "disasm",
                "code.signal",
                Some(4),
                "Code evidence <safe> & bounded",
            ),
            ("disasm", "code.outside", Some(12), "Outside code range"),
            ("pdf", "pdf.lookalike_url", Some(12), "Exact URL evidence"),
            ("pdf", "pdf.lookalike_url", Some(13), "Other URL evidence"),
            (
                "office",
                "office.eml.phishing_lure",
                None,
                "Document context",
            ),
        ] {
            file.findings.push(Finding {
                engine: engine.into(),
                rule_id: id.into(),
                offset,
                explanation: text.into(),
            });
        }
        file.intelligence
            .phishing_iocs
            .push(crate::engine::PhishingIoc {
                format: "EML".into(),
                value: "https://example.invalid/help".into(),
                offset: None,
                indicators: vec!["office.eml.phishing_lure".into()],
            });
        let mut out = String::new();
        dashboard::intelligence(&mut out, &report);
        assert!(out.contains("Code evidence &lt;safe&gt; &amp; bounded"));
        assert!(!out.contains("Outside code range"));
        assert!(out.contains("Exact URL evidence"));
        assert!(!out.contains("Other URL evidence"));
        assert!(out.contains("Document context"));
        assert_eq!(out.matches("class=\"signal-evidence\"").count(), 3);
        assert!(out.contains("data-signals=\"1\" data-metric=\"1\""));
        let html = render_html(&report);
        assert!(html.contains("href=\"#file-0\""));
        assert!(html.contains("id=\"file-0\""));
        assert!(!html.contains("href=\"https://"));
    }

    #[test]
    fn finding_detail_budget_is_shared_between_code_and_ioc_views() {
        let mut report = report_with_untrusted_text();
        let file = &mut report.files[0];
        file.findings = vec![
            Finding {
                engine: "disasm".into(),
                rule_id: "code.signal".into(),
                offset: Some(4),
                explanation: "Bounded code evidence".into(),
            },
            Finding {
                engine: "pdf".into(),
                rule_id: "pdf.lookalike_url".into(),
                offset: Some(12),
                explanation: "URL evidence beyond shared budget".into(),
            },
        ];
        file.intelligence.disassembly = vec![file.intelligence.disassembly[0].clone(); 513];
        let mut out = String::new();
        dashboard::intelligence(&mut out, &report);
        assert_eq!(out.matches("class=\"signal-evidence\"").count(), 512);
        assert!(!out.contains("URL evidence beyond shared budget"));
        assert!(out.contains("Finding evidence reached a display limit"));
    }
}
