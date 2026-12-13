//! Bounded, threat-focused HTML export for quick review and sharing.
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    io::{self, Write},
    sync::OnceLock,
};

use crate::{
    engine::{FileStatus, ScanReport},
    ioc::IndicatorKind,
};

use super::{HtmlOutput, IoHtmlOutput, html_text, html_text_limited, output, security};

const MAX_THREATS: usize = 128;
const MAX_FINDINGS_PER_FILE: usize = 32;
const MAX_IOCS_PER_FILE: usize = 32;
const MAX_FIELD_CHARS: usize = 512;
// A shared scalar budget also bounds expansion of visible control markers.
// Per-field limits alone multiply with the file/evidence limits on hostile input.
const MAX_TEXT_CHARS: usize = 16 * 1024;
const MAX_ISSUES: usize = 16;
const STYLE: &str = r#"*{box-sizing:border-box}body{margin:0;background:#08111f;color:#e7eef8;font:14px/1.5 system-ui,sans-serif}.shell{max-width:980px;margin:auto;padding:32px 20px}header,.threat-head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px}header>div,.threat-head>div{min-width:0}header .muted{overflow-wrap:anywhere}.eyebrow,.muted,small{color:#91a3b9}.eyebrow{font-size:10px;font-weight:800;letter-spacing:.14em}.card,.threat{background:#101d2e;border:1px solid #20344c;border-radius:12px;padding:16px;margin:12px 0}.stats{display:flex;gap:12px;flex-wrap:wrap}.stats strong{font-size:22px}.threat h2{font-size:16px;margin:0;overflow-wrap:anywhere}.score{font-weight:800;color:#ffb454}.hash,code{font:11px ui-monospace,monospace;overflow-wrap:anywhere;color:#9ddcff}.evidence{border-top:1px solid #20344c;padding-top:10px;margin-top:10px;overflow-wrap:anywhere}.evidence p{margin:6px 0}.label{color:#91a3b9;font-size:11px}footer{margin-top:24px;color:#91a3b9;font-size:11px} .empty{color:#91a3b9;padding:20px;text-align:center}"#;

/// Stream a script-free summary with bounded evidence and visible omissions.
/// JSON retains complete selected evidence; CSV retains all finding and IOC rows.
pub fn write_threat_html<W: Write + ?Sized>(report: &ScanReport, out: &mut W) -> io::Result<()> {
    output::buffered(out, |out| {
        let mut html = IoHtmlOutput { out, error: None };
        render_into(report, &mut html);
        html.error.map_or(Ok(()), Err)
    })
}

pub fn render_threat_html(report: &ScanReport) -> String {
    let mut out = String::with_capacity(4096);
    render_into(report, &mut out);
    out
}

pub(super) fn render_into<O: HtmlOutput + ?Sized>(report: &ScanReport, out: &mut O) {
    static STYLE_HASH: OnceLock<String> = OnceLock::new();
    let style_hash = STYLE_HASH.get_or_init(|| security::sha256_base64(STYLE));
    let mut text_budget = MAX_TEXT_CHARS;
    let (flagged, preview) = threat_preview(report);
    let issue_count = super::export_issues(report, true).count();
    out.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-");
    out.push_str(style_hash);
    out.push_str("'; base-uri 'none'; form-action 'none'; object-src 'none'\"><title>Vigor Threat Summary</title><style>");
    out.push_str(STYLE);
    out.push_str("</style></head><body><main class=\"shell\"><header><div><p class=\"eyebrow\">VIGOR / STATIC ANALYSIS</p><h1>Threat summary</h1><p class=\"muted\">");
    field(
        out,
        &report.root.to_string_lossy(),
        MAX_FIELD_CHARS,
        &mut text_budget,
    );
    out.push_str("</p></div><span class=\"score\">");
    html_text(out, &format!("{} flagged files", flagged));
    out.push_str("</span></header><section class=\"stats\"><div class=\"card\"><span class=\"label\">Files scanned</span><br><strong>");
    html_text(out, &report.summary.scanned.to_string());
    out.push_str(
        "</strong></div><div class=\"card\"><span class=\"label\">Flagged</span><br><strong>",
    );
    html_text(out, &flagged.to_string());
    out.push_str(
        "</strong></div><div class=\"card\"><span class=\"label\">Peak score</span><br><strong>",
    );
    html_text(out, &format!("{}/100", report.summary.max_score));
    out.push_str("</strong></div></section><section class=\"card\"><p>Threat view: only nonzero-score verdicts are shown. Scan totals include all files.</p><p class=\"muted\">Completion: ");
    html_text(
        out,
        if report.cancelled {
            "Partial (cancelled)"
        } else {
            "Finished"
        },
    );
    html_text(
        out,
        &format!(
            " · {} skipped · {} errors · {} scan issues",
            report.summary.skipped, report.summary.errors, issue_count
        ),
    );
    out.push_str("</p><p class=\"muted\">This compact preview shows highest scores first and limits files, findings, indicators and text. Truncated fields end with [truncated]. Threat JSON retains complete evidence; threat CSV retains all selected finding and indicator rows.</p></section>");
    if out.failed() {
        return;
    }
    if flagged == 0 {
        out.push_str("<section class=\"threat empty\">No nonzero-score file verdicts were recorded.</section>");
    }
    let mut displayed_files = 0;
    for index in preview {
        let file = &report.files[index];
        if out.failed() {
            return;
        }
        if text_budget == 0 {
            break;
        }
        displayed_files += 1;
        out.push_str("<article class=\"threat\"><div class=\"threat-head\"><div><p class=\"eyebrow\">FLAGGED FILE</p><h2>");
        field(
            out,
            &file.path.to_string_lossy(),
            MAX_FIELD_CHARS,
            &mut text_budget,
        );
        out.push_str("</h2></div><span class=\"score\">");
        html_text(
            out,
            &format!(
                "{} / 100 · {}",
                file.score,
                super::severity_name(file.severity)
            ),
        );
        if let Some(family) = file.classification() {
            out.push_str(" · ");
            html_text(out, family.as_str());
        }
        out.push_str("</span></div><p class=\"muted\">");
        let status = match file.status {
            FileStatus::Scanned => "scanned",
            FileStatus::Skipped(_) => "skipped",
            FileStatus::Error(_) => "error",
        };
        html_text(
            out,
            &format!(
                "{} · {} bytes · {status}",
                super::severity_name(file.severity),
                file.size
            ),
        );
        out.push_str("</p>");
        match &file.status {
            FileStatus::Scanned => {}
            FileStatus::Skipped(reason) => {
                out.push_str("<p class=\"muted\">Scan skipped: ");
                html_text(out, &format!("{reason:?}"));
                out.push_str("</p>");
            }
            FileStatus::Error(issue) => {
                out.push_str("<p class=\"muted\">Scan error: ");
                field(out, &issue.operation, 96, &mut text_budget);
                out.push_str(": ");
                field(out, &issue.message, MAX_FIELD_CHARS, &mut text_budget);
                out.push_str("</p>");
            }
        }
        if let Some(hashes) = &file.hashes {
            out.push_str("<p class=\"hash\">SHA-256 ");
            field(out, &hashes.sha256, MAX_FIELD_CHARS, &mut text_budget);
            out.push_str("</p>");
        }
        let finding_count = file.findings.len();
        if finding_count != 0 {
            out.push_str("<div class=\"evidence\"><span class=\"label\">Findings</span>");
            let mut displayed_findings = 0;
            for finding in file.findings.iter().take(MAX_FINDINGS_PER_FILE) {
                if out.failed() {
                    return;
                }
                if text_budget == 0 {
                    break;
                }
                displayed_findings += 1;
                out.push_str("<p><strong>");
                field(out, &finding.engine, 96, &mut text_budget);
                out.push_str(" / ");
                field(out, &finding.rule_id, 160, &mut text_budget);
                out.push_str("</strong> ");
                field(out, &finding.explanation, MAX_FIELD_CHARS, &mut text_budget);
                if let Some(offset) = finding.offset {
                    html_text(out, &format!(" · offset {offset}"));
                }
                out.push_str("</p>");
            }
            if finding_count > displayed_findings {
                out.push_str("<p class=\"muted\">");
                html_text(
                    out,
                    &format!(
                        "{} additional findings omitted",
                        finding_count - displayed_findings
                    ),
                );
                out.push_str("</p>");
            }
            out.push_str("</div>");
        }
        if !file.intelligence.iocs.complete || file.intelligence.phishing_iocs_truncated {
            out.push_str("<p class=\"muted\">Indicator extraction is partial; additional indicators may be unavailable.</p>");
        }
        let ioc_count =
            file.intelligence.iocs.indicators.len() + file.intelligence.phishing_iocs.len();
        if ioc_count != 0 {
            out.push_str("<div class=\"evidence\"><span class=\"label\">Indicators</span>");
            let mut displayed_iocs = 0;
            for (kind, value) in file
                .intelligence
                .iocs
                .indicators
                .iter()
                .map(|ioc| {
                    let kind = match ioc.kind {
                        IndicatorKind::Url => "URL",
                        IndicatorKind::Domain => "Domain",
                        IndicatorKind::Ip => "IP",
                        IndicatorKind::Wallet => "Wallet candidate",
                    };
                    (kind, ioc.value.as_str())
                })
                .chain(
                    file.intelligence
                        .phishing_iocs
                        .iter()
                        .map(|ioc| ("Document URL", ioc.value.as_str())),
                )
                .take(MAX_IOCS_PER_FILE)
            {
                if out.failed() {
                    return;
                }
                if text_budget == 0 {
                    break;
                }
                displayed_iocs += 1;
                out.push_str("<p><span class=\"label\">");
                html_text(out, kind);
                out.push_str("</span> <code>");
                field(out, value, MAX_FIELD_CHARS, &mut text_budget);
                out.push_str("</code></p>");
            }
            if ioc_count > displayed_iocs {
                out.push_str("<p class=\"muted\">");
                html_text(
                    out,
                    &format!(
                        "{} additional indicators omitted",
                        ioc_count - displayed_iocs
                    ),
                );
                out.push_str("</p>");
            }
            out.push_str("</div>");
        }
        out.push_str("</article>");
    }
    if out.failed() {
        return;
    }
    if flagged > displayed_files {
        out.push_str("<p class=\"muted\">");
        html_text(
            out,
            &format!(
                "{} additional flagged files omitted",
                flagged - displayed_files
            ),
        );
        out.push_str("</p>");
    }
    if issue_count != 0 {
        out.push_str("<section class=\"card evidence\"><h2>Scan issues</h2>");
        let mut displayed = 0;
        for issue in super::export_issues(report, true).take(MAX_ISSUES) {
            if out.failed() {
                return;
            }
            if text_budget == 0 {
                break;
            }
            displayed += 1;
            out.push_str("<p>");
            field(
                out,
                &issue.path.to_string_lossy(),
                MAX_FIELD_CHARS,
                &mut text_budget,
            );
            out.push_str(" · ");
            field(out, &issue.operation, 96, &mut text_budget);
            out.push_str(": ");
            field(out, &issue.message, MAX_FIELD_CHARS, &mut text_budget);
            out.push_str("</p>");
        }
        if issue_count > displayed {
            html_text(
                out,
                &format!("{} additional scan issues omitted", issue_count - displayed),
            );
        }
        out.push_str("</section>");
    }
    if text_budget == 0 {
        out.push_str("<p class=\"muted\">The compact text display budget was reached; remaining fields may be omitted.</p>");
    }
    out.push_str("<footer>Static indicators are evidence for review. A zero score is not a safety guarantee.</footer></main></body></html>\n");
}

// Keep only the best display candidates. The heap's largest key is the lowest
// score, or the latest source position for a tie. Neither a large inventory nor
// a hostile early field can crowd a later higher-score verdict out of selection.
fn threat_preview(report: &ScanReport) -> (usize, Vec<usize>) {
    let mut flagged = 0;
    let mut candidates = BinaryHeap::with_capacity(MAX_THREATS);
    for (index, file) in report.files.iter().enumerate() {
        if file.score == 0 {
            continue;
        }
        flagged += 1;
        let key = (Reverse(file.score), index);
        if candidates.len() < MAX_THREATS {
            candidates.push(key);
        } else if let Some(mut worst) = candidates.peek_mut()
            && key < *worst
        {
            *worst = key;
        }
    }
    let preview = candidates
        .into_sorted_vec()
        .into_iter()
        .map(|(_, index)| index)
        .collect();
    (flagged, preview)
}

fn field<O: HtmlOutput + ?Sized>(out: &mut O, value: &str, limit: usize, budget: &mut usize) {
    if out.failed() {
        return;
    }
    let limit = limit.min(*budget);
    let shown = value.chars().take(limit).count();
    *budget -= shown;
    if html_text_limited(out, value, limit) && !out.failed() {
        out.push_str("… [truncated]");
    }
}
