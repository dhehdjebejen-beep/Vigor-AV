//! Server-rendered charts and controls; input text only enters escaped HTML.
use super::*;

const MAX_HTML_DISASSEMBLY_ROWS: usize = 2048;
const MAX_HTML_PHISHING_IOC_ROWS: usize = 2048;
const MAX_HTML_PHISHING_UNIQUE_URLS: usize = 16_384;
const MAX_HTML_PATH_CHARS: usize = 512;
const MAX_HTML_URL_CHARS: usize = 512;
const MAX_CHART_ENGINES: usize = 64;
const MAX_FILTER_ENGINES: usize = 64;
const MAX_HTML_FORMATS: usize = 64;

pub(super) fn charts<O: HtmlOutput + ?Sized>(out: &mut O, report: &ScanReport) {
    out.push_str("<section class=\"panel\" aria-label=\"Threat visualizations\"><p class=\"eyebrow\">THREAT LANDSCAPE</p><h2>Visible scan signals</h2><p class=\"muted\">Charts follow the inventory filters. Score and severity charts include scanned files.</p><div class=\"charts\"><div><h3>Severity distribution</h3>");
    let total = report.summary.scanned.max(1);
    for severity in [
        Severity::Clean,
        Severity::Suspicious,
        Severity::Malicious,
        Severity::Critical,
    ] {
        if out.failed() {
            return;
        }
        let label = severity_name(severity);
        let count = report
            .files
            .iter()
            .filter(|f| matches!(f.status, FileStatus::Scanned) && f.severity == severity)
            .count();
        bar(out, label, count, total, "severity", label);
    }
    out.push_str("</div><div><h3>Threat score distribution</h3>");
    for (index, label) in ["0–24", "25–49", "50–74", "75–100"].iter().enumerate() {
        if out.failed() {
            return;
        }
        let count = report
            .files
            .iter()
            .filter(|f| {
                matches!(f.status, FileStatus::Scanned) && usize::from(f.score / 25).min(3) == index
            })
            .count();
        bar(out, label, count, total, "score", &index.to_string());
    }
    out.push_str("</div><div><h3>Files with findings by engine</h3>");
    // Match the interactive chart's file counts without building a separate
    // set for each file or counting several rules from one engine repeatedly.
    let mut engines = BTreeMap::<&str, (usize, usize)>::new();
    let mut omitted_engine_rows = 0usize;
    for (index, file) in report.files.iter().enumerate() {
        for finding in &file.findings {
            if !engines.contains_key(finding.engine.as_str()) && engines.len() == MAX_CHART_ENGINES
            {
                omitted_engine_rows = omitted_engine_rows.saturating_add(1);
                continue;
            }
            let (count, last_file) = engines.entry(&finding.engine).or_insert((0, usize::MAX));
            if *last_file != index {
                *count += 1;
                *last_file = index;
            }
        }
    }
    let max = engines.values().map(|(count, _)| *count).max().unwrap_or(1);
    for (engine, (count, _)) in &engines {
        if out.failed() {
            return;
        }
        bar(out, engine, *count, max, "engine", engine);
    }
    if engines.is_empty() {
        out.push_str("<p class=\"muted\">No findings were recorded.</p>");
    }
    if omitted_engine_rows != 0 {
        out.push_str("<p class=\"muted\">Additional engine finding rows were omitted from these charts to bound memory.</p>");
    }
    out.push_str("</div></div></section>");
}

pub(super) fn intelligence<O: HtmlOutput + ?Sized>(out: &mut O, report: &ScanReport) {
    let mut evidence = super::evidence::EvidenceBudget::default();
    out.push_str("<section class=\"panel intel-panel\" id=\"disassembly-panel\" aria-label=\"Disassembly intelligence\"><p class=\"eyebrow\">CODE ANALYSIS</p><h2>Disassembly intelligence</h2><p class=\"muted\">Bounded x86/x64 instruction and control-flow summaries for supported executable formats. Expand a code range to inspect its entry-point listing.</p>");
    let region_count: usize = report
        .files
        .iter()
        .map(|file| file.intelligence.disassembly.len())
        .sum();
    if region_count == 0 {
        out.push_str("<p class=\"empty\">No executable code regions were decoded.</p>");
    } else {
        let mut formats = BTreeMap::<&str, (usize, u64, usize)>::new();
        let mut omitted_formats = false;
        for region in report
            .files
            .iter()
            .flat_map(|file| &file.intelligence.disassembly)
        {
            if !formats.contains_key(region.format.as_str()) && formats.len() == MAX_HTML_FORMATS {
                omitted_formats = true;
                continue;
            }
            let totals = formats.entry(region.format.as_str()).or_default();
            totals.0 = totals.0.saturating_add(1);
            totals.1 = totals.1.saturating_add(region.analyzed_bytes as u64);
            totals.2 = totals.2.saturating_add(region.instruction_count);
        }
        out.push_str("<div class=\"format-summary\" aria-label=\"Disassembly regions by format\">");
        for (format, (regions, bytes, instructions)) in &formats {
            out.push_str("<span class=\"format-badge\">");
            html_text(out, format);
            html_text(
                out,
                &format!(
                    " · {regions} regions · {} · {instructions} instructions",
                    format_bytes(*bytes)
                ),
            );
            out.push_str("</span>");
        }
        out.push_str("</div>");
        if omitted_formats {
            out.push_str("<p class=\"muted\">Additional code format groups were omitted from this summary to bound memory.</p>");
        }
        intelligence_controls(
            out,
            "code",
            formats.keys().copied(),
            "Code regions with signals only",
            "Highest complexity",
        );
        out.push_str("<div class=\"table-wrap intel-table\"><table><thead><tr><th>File</th><th>Format</th><th>Architecture</th><th>Code range</th><th>Instructions</th><th>Blocks / edges</th><th>Complexity</th><th>Signals</th></tr></thead><tbody class=\"intel-rows\">");
        let mut rendered_regions = 0;
        let mut instruction_rows = super::instructions::MAX_ROWS;
        'regions: for (file_index, file) in report.files.iter().enumerate() {
            if rendered_regions == MAX_HTML_DISASSEMBLY_ROWS {
                break;
            }
            if file.intelligence.disassembly.is_empty() {
                continue;
            }
            let disassembly_findings = super::signals::CodeIndex::new(&file.findings);
            for region in &file.intelligence.disassembly {
                if out.failed() {
                    return;
                }
                if rendered_regions == MAX_HTML_DISASSEMBLY_ROWS {
                    break 'regions;
                }
                rendered_regions += 1;
                let signal_count = disassembly_findings.in_region(region).count();
                intelligence_row(
                    out,
                    &region.format,
                    signal_count,
                    region.cyclomatic_complexity,
                );
                out.push_str("<td class=\"file\">");
                if html_text_limited(out, &file.path.to_string_lossy(), MAX_HTML_PATH_CHARS) {
                    out.push_str(" <span class=\"muted\">(path display truncated)</span>");
                }
                verdict_link(out, file_index);
                out.push_str("</td><td><span class=\"format-badge\">");
                html_text(out, &region.format);
                out.push_str("</span>");
                out.push_str("</td><td>");
                html_text(out, &region.architecture);
                out.push_str("</td><td class=\"finding-id\">0x");
                html_text(out, &format!("{:x}", region.file_offset));
                out.push_str(" + ");
                html_text(out, &format_bytes(region.analyzed_bytes as u64));
                if region.truncated {
                    out.push_str(" <span class=\"amber\">truncated</span>");
                }
                super::instructions::listing(
                    out,
                    &file.intelligence,
                    region,
                    &mut instruction_rows,
                );
                out.push_str("</td><td>");
                html_text(out, &region.instruction_count.to_string());
                out.push_str("</td><td>");
                html_text(
                    out,
                    &format!(
                        "{} / {}",
                        region.basic_block_count, region.control_flow_edges
                    ),
                );
                out.push_str("</td><td>");
                html_text(out, &region.cyclomatic_complexity.to_string());
                out.push_str("</td><td>");
                for (index, finding) in disassembly_findings.in_region(region).take(32).enumerate()
                {
                    if index != 0 {
                        out.push_str(", ");
                    }
                    html_text(out, &finding.rule_id);
                }
                if signal_count == 0 {
                    out.push_str("<span class=\"muted\">No heuristic signals</span>");
                } else if signal_count > 32 {
                    out.push_str(" + ");
                    html_text(out, &(signal_count - 32).to_string());
                    out.push_str(" more");
                }
                evidence.details(out, disassembly_findings.in_region(region));
                out.push_str("</td></tr>");
            }
        }
        out.push_str("</tbody></table></div>");
        if instruction_rows == 0 {
            out.push_str("<p class=\"muted\">Entry-point instruction rows reached the shared HTML display limit of 2048.</p>");
        }
        if region_count > rendered_regions {
            out.push_str("<p class=\"muted\">Showing the first ");
            html_text(out, &rendered_regions.to_string());
            out.push_str(" of ");
            html_text(out, &region_count.to_string());
            out.push_str(" code regions in this HTML view; JSON retains the complete bounded per-file details.</p>");
        }
    }
    if report
        .files
        .iter()
        .any(|file| file.intelligence.disassembly_truncated)
    {
        out.push_str("<p class=\"muted\">Some code regions were omitted after the per-file report detail limit.</p>");
    }
    out.push_str("</section><section class=\"panel intel-panel\" id=\"phishing-panel\" aria-label=\"Phishing IOC intelligence\"><p class=\"eyebrow\">DOCUMENT INTELLIGENCE</p><h2>Phishing IOC view</h2><p class=\"muted\">URLs extracted from supported documents, with heuristic indicators when available. PDF indicators are URL-specific; Office and email indicators describe the containing document. Destinations are never contacted and extracted values are inert text.</p>");
    if out.failed() {
        return;
    }
    let ioc_count: usize = report
        .files
        .iter()
        .map(|file| file.intelligence.phishing_iocs.len())
        .sum();
    if ioc_count == 0 {
        out.push_str("<p class=\"empty\">No document URLs were extracted.</p>");
    } else {
        let mut unique_counted = 0usize;
        let mut unique_count_truncated = false;
        let mut omitted_formats = false;
        let mut formats =
            BTreeMap::<&str, (usize, std::collections::BTreeSet<&str>, usize, bool)>::new();
        for ioc in report
            .files
            .iter()
            .flat_map(|file| &file.intelligence.phishing_iocs)
        {
            if !formats.contains_key(ioc.format.as_str()) && formats.len() == MAX_HTML_FORMATS {
                omitted_formats = true;
                continue;
            }
            let totals = formats.entry(ioc.format.as_str()).or_default();
            totals.0 = totals.0.saturating_add(1);
            if !totals.1.contains(ioc.value.as_str()) {
                if unique_counted < MAX_HTML_PHISHING_UNIQUE_URLS {
                    totals.1.insert(ioc.value.as_str());
                    unique_counted += 1;
                } else {
                    totals.3 = true;
                    unique_count_truncated = true;
                }
            }
            if !ioc.indicators.is_empty() {
                totals.2 = totals.2.saturating_add(1);
            }
        }
        out.push_str("<div class=\"format-summary\" aria-label=\"Phishing URLs by format\">");
        for (format, (urls, unique, flagged, truncated)) in &formats {
            out.push_str("<span class=\"format-badge\">");
            let unique_summary = if *truncated {
                format!("at least {} unique (count capped)", unique.len())
            } else {
                format!("{} unique", unique.len())
            };
            html_text(out, format);
            html_text(
                out,
                &format!(" · {urls} URLs · {unique_summary} · {flagged} with indicators"),
            );
            out.push_str("</span>");
        }
        if omitted_formats {
            out.push_str("<p class=\"muted\">Additional document format groups were omitted from this summary to bound memory.</p>");
        }
        if unique_count_truncated {
            out.push_str("<p class=\"muted\">Per-format unique URL counting is capped at ");
            html_text(out, &MAX_HTML_PHISHING_UNIQUE_URLS.to_string());
            out.push_str(" distinct format/URL pairs to keep large reports bounded.</p>");
        }
        out.push_str("</div>");
        intelligence_controls(
            out,
            "ioc",
            formats.keys().copied(),
            "URLs with indicators only",
            "Most indicators",
        );
        out.push_str("<div class=\"table-wrap intel-table\"><table><thead><tr><th>File</th><th>Format</th><th>Extracted URL</th><th>Source offset</th><th>Indicators / scope</th></tr></thead><tbody class=\"intel-rows\">");
        let mut rendered_iocs = 0;
        'iocs: for (file_index, file) in report.files.iter().enumerate() {
            if rendered_iocs == MAX_HTML_PHISHING_IOC_ROWS {
                break;
            }
            if file.intelligence.phishing_iocs.is_empty() {
                continue;
            }
            let by_rule = super::signals::RuleIndex::new(&file.findings);
            for ioc in &file.intelligence.phishing_iocs {
                if out.failed() {
                    return;
                }
                if rendered_iocs == MAX_HTML_PHISHING_IOC_ROWS {
                    break 'iocs;
                }
                rendered_iocs += 1;
                intelligence_row(out, &ioc.format, ioc.indicators.len(), ioc.indicators.len());
                out.push_str("<td class=\"file\">");
                if html_text_limited(out, &file.path.to_string_lossy(), MAX_HTML_PATH_CHARS) {
                    out.push_str(" <span class=\"muted\">(path display truncated)</span>");
                }
                verdict_link(out, file_index);
                out.push_str("</td><td><span class=\"format-badge\">");
                html_text(out, &ioc.format);
                out.push_str("</span></td><td class=\"ioc-value\">");
                if html_text_limited(out, &ioc.value, MAX_HTML_URL_CHARS) {
                    out.push_str(" <span class=\"muted\">(display truncated)</span>");
                }
                out.push_str("</td><td class=\"finding-id\">");
                html_text(
                    out,
                    &ioc.offset
                        .map_or_else(|| "Unmapped".into(), |v| format!("0x{v:x}")),
                );
                out.push_str("</td><td>");
                if ioc.indicators.is_empty() {
                    out.push_str("<span class=\"muted\">No indicators attached</span>");
                } else {
                    for (index, indicator) in ioc.indicators.iter().take(32).enumerate() {
                        if index != 0 {
                            out.push_str(", ");
                        }
                        html_text_limited(out, indicator, 128);
                    }
                    if ioc.indicators.len() > 32 {
                        out.push_str(" (indicator display truncated)");
                    }
                    out.push_str(if ioc.format == "PDF" {
                        " <span class=\"muted\">(URL-specific)</span>"
                    } else {
                        " <span class=\"muted\">(document-level)</span>"
                    });
                    evidence.details(
                        out,
                        ioc.indicators
                            .iter()
                            .flat_map(|id| by_rule.matching(id))
                            .filter(|finding| {
                                ioc.format != "PDF"
                                    || (ioc.offset.is_some() && finding.offset == ioc.offset)
                            }),
                    );
                }
                out.push_str("</td></tr>");
            }
        }
        out.push_str("</tbody></table></div>");
        if ioc_count > rendered_iocs {
            out.push_str("<p class=\"muted\">Showing the first ");
            html_text(out, &rendered_iocs.to_string());
            out.push_str(" of ");
            html_text(out, &ioc_count.to_string());
            out.push_str(" document URLs in this HTML view; JSON retains the complete bounded per-file details.</p>");
        }
    }
    if report
        .files
        .iter()
        .any(|file| file.intelligence.phishing_iocs_truncated)
    {
        out.push_str("<p class=\"muted\">Some extracted URLs were omitted after the per-file report detail limit.</p>");
    }
    if evidence.truncated {
        out.push_str("<p class=\"muted\">Finding evidence reached a display limit: 512 findings, 128 Ki characters shared, 1024 characters per explanation. File verdicts and JSON retain the original evidence.</p>");
    }
    out.push_str("</section>");
}

fn verdict_link<O: HtmlOutput + ?Sized>(out: &mut O, file_index: usize) {
    out.push_str(&format!(
        "<small><a class=\"intel-file-link\" href=\"#file-{file_index}\">File verdict</a></small>"
    ));
}

fn intelligence_row<O: HtmlOutput + ?Sized>(
    out: &mut O,
    format: &str,
    signals: usize,
    metric: usize,
) {
    out.push_str("<tr data-format=\"");
    security::html_key(out, format);
    out.push_str(if signals != 0 {
        "\" data-flagged=\"true\""
    } else {
        "\" data-flagged=\"false\""
    });
    out.push_str(&format!(
        " data-signals=\"{signals}\" data-metric=\"{metric}\">"
    ));
}

fn intelligence_controls<'a, O: HtmlOutput + ?Sized>(
    out: &mut O,
    key: &str,
    formats: impl Iterator<Item = &'a str>,
    flagged_label: &str,
    metric_label: &str,
) {
    out.push_str("<form class=\"intel-filters\" hidden role=\"search\" aria-label=\"Filter intelligence rows\"><label>Format<select class=\"intel-format\" id=\"");
    out.push_str(key);
    out.push_str("-format\"><option value=\"\">All formats</option>");
    for format in formats {
        out.push_str("<option value=\"");
        security::html_key(out, format);
        out.push_str("\">");
        html_text(out, format);
        out.push_str("</option>");
    }
    out.push_str("</select></label><label>Search displayed intelligence<input class=\"intel-query\" type=\"search\" autocomplete=\"off\" placeholder=\"Path, format, URL or signal\"></label><label>Sort by<select class=\"intel-sort\"><option value=\"original\">Original order</option><option value=\"signals\">Signals first</option><option value=\"metric\">");
    html_text(out, metric_label);
    out.push_str("</option><option value=\"format\">Format</option></select></label><label class=\"intel-checkbox\"><input class=\"intel-flagged\" type=\"checkbox\">");
    html_text(out, flagged_label);
    out.push_str("</label><button type=\"reset\">Reset view</button></form><p class=\"intel-count muted\" role=\"status\" aria-live=\"polite\">All displayed rows. Intelligence filters are independent of inventory filters; format summaries cover all retained evidence.</p><p class=\"intel-empty empty\" hidden>No intelligence rows match these filters.</p>");
}

fn bar<O: HtmlOutput + ?Sized>(
    out: &mut O,
    label: &str,
    count: usize,
    total: usize,
    kind: &str,
    key: &str,
) {
    out.push_str("<div class=\"chart-bar\" data-chart-");
    out.push_str(kind);
    out.push_str("=\"");
    security::html_key(out, key);
    out.push_str("\"><span>");
    html_text(out, label);
    out.push_str(&format!(
        "</span><meter min=\"0\" max=\"{}\" value=\"{count}\" aria-label=\"",
        total.max(1)
    ));
    html_text(out, label);
    out.push_str(&format!("\"></meter><strong>{count}</strong></div>"));
}

pub(super) fn controls<O: HtmlOutput + ?Sized>(out: &mut O, report: &ScanReport) {
    out.push_str(r#"<form id="filters" class="filters" hidden role="search" aria-label="Filter file verdicts">
<label class="search">Search files, hashes or findings<input id="query" type="search" placeholder="Path, SHA-256, rule or evidence" autocomplete="off"></label>
<label>Severity<select id="severity"><option value="">All severities</option><option>Clean</option><option>Suspicious</option><option>Malicious</option><option>Critical</option></select></label>
<label>Status<select id="status"><option value="">All statuses</option><option value="scanned">Scanned</option><option value="skipped">Skipped</option><option value="error">Error</option></select></label>
<label>Engine<select id="engine"><option value="">All engines</option>"#);
    let mut engines = std::collections::BTreeSet::new();
    let mut omitted_engines = false;
    for engine in report
        .files
        .iter()
        .flat_map(|file| &file.findings)
        .map(|finding| &finding.engine)
    {
        if engines.len() < MAX_FILTER_ENGINES || engines.contains(engine) {
            engines.insert(engine);
        } else {
            omitted_engines = true;
        }
    }
    for engine in engines {
        out.push_str("<option value=\"");
        security::html_key(out, engine);
        out.push_str("\">");
        html_text(out, engine);
        out.push_str("</option>");
    }
    out.push_str(r#"</select></label><label>Minimum score<input id="min-score" type="number" min="0" max="100" value="0"></label>
<label>Sort by<select id="sort"><option value="original">Original order</option><option value="score">Highest score</option><option value="size">Largest file</option><option value="path">File path</option></select></label>
<div class="filter-actions"><button type="reset">Reset filters</button><button type="button" id="toggle-findings" aria-pressed="true">Hide findings</button></div></form><p id="filter-count" role="status" aria-live="polite">"#);
    out.push_str(&format!(
        "Showing {} of {} files",
        report.files.len(),
        report.files.len()
    ));
    out.push_str("</p><noscript><p class=\"muted\">Enable JavaScript to filter and sort. All results are displayed below.</p></noscript>");
    if omitted_engines {
        out.push_str("<p class=\"muted\">Engine filters are capped at 64 distinct entries for this report.</p>");
    }
}
