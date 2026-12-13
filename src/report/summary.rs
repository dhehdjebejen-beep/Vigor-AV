//! Bounded cross-file summaries for explicit ATT&CK references and IOC data.

use std::{
    borrow::Borrow,
    collections::BTreeMap,
    io::{self, Write},
};

use crate::{engine::ScanReport, ioc::IndicatorKind};

use super::{HtmlOutput, html_text, html_text_limited, write_json_string};

const MAX_SUMMARY_IOCS: usize = 4096;
const MAX_SUMMARY_TECHNIQUES: usize = 512;
const MAX_TECHNIQUES_PER_FIELD: usize = 32;
const MAX_HTML_IOC_ROWS: usize = 256;

#[derive(Default)]
struct IocCounts {
    occurrences: usize,
    files: usize,
    last_file: usize,
    has_file: bool,
    original: bool,
    decoded: bool,
    document: bool,
    other: bool,
}

struct IocSummary<'a> {
    indicators: BTreeMap<(&'static str, &'a str), IocCounts>,
    total: usize,
    complete: bool,
    truncated: bool,
}

pub(super) fn indicator_kind(kind: &IndicatorKind) -> &'static str {
    match kind {
        IndicatorKind::Url => "Url",
        IndicatorKind::Domain => "Domain",
        IndicatorKind::Ip => "Ip",
        IndicatorKind::Wallet => "Wallet",
    }
}

fn ioc_summary(report: &ScanReport) -> IocSummary<'_> {
    ioc_summary_view(report, false)
}

fn ioc_summary_view(report: &ScanReport, threats_only: bool) -> IocSummary<'_> {
    let mut summary = IocSummary {
        indicators: BTreeMap::new(),
        total: 0,
        complete: !report.cancelled && report.issues.is_empty(),
        truncated: false,
    };
    for (file_index, file) in report.files.iter().enumerate() {
        if !matches!(file.status, crate::engine::FileStatus::Scanned) {
            summary.complete = false;
            continue;
        }
        if threats_only && file.score == 0 {
            continue;
        }
        summary.complete &=
            file.intelligence.iocs.complete && !file.intelligence.phishing_iocs_truncated;
        for indicator in &file.intelligence.iocs.indicators {
            summary.total = summary.total.saturating_add(1);
            let kind = indicator_kind(&indicator.kind);
            let key = (kind, indicator.value.as_str());
            if !summary.indicators.contains_key(&key)
                && summary.indicators.len() >= MAX_SUMMARY_IOCS
            {
                summary.truncated = true;
                continue;
            }
            let counts = summary.indicators.entry(key).or_default();
            counts.occurrences = counts.occurrences.saturating_add(1);
            if !counts.has_file || counts.last_file != file_index {
                counts.files = counts.files.saturating_add(1);
                counts.last_file = file_index;
                counts.has_file = true;
            }
            match indicator.source {
                "original" => counts.original = true,
                "decoded" => counts.decoded = true,
                "document" => counts.document = true,
                _ => counts.other = true,
            }
        }
    }
    summary
}

#[derive(Default)]
struct TechniqueCounts {
    findings: usize,
    files: usize,
    last_file: usize,
    has_file: bool,
}

struct TechniqueSummary {
    techniques: BTreeMap<TechniqueId, TechniqueCounts>,
    truncated: bool,
}

// The longest accepted token is T123456.001. Zero padding preserves lexical
// ordering, so even repeated/omitted tokens need no temporary heap strings.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct TechniqueId([u8; 11]);

impl TechniqueId {
    fn as_str(&self) -> &str {
        let end = self.0.iter().position(|&byte| byte == 0).unwrap_or(11);
        std::str::from_utf8(&self.0[..end]).expect("technique IDs contain only ASCII")
    }
}

impl Borrow<str> for TechniqueId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// Per-field scratch space stays on the stack, even for a finding that repeats
/// the same technique thousands of times. Only the bounded cross-file index
/// allocates. Sort once after parsing rather than maintaining a tree per field.
struct TechniqueIds {
    values: [TechniqueId; MAX_TECHNIQUES_PER_FIELD],
    len: usize,
}

impl TechniqueIds {
    fn iter(&self) -> std::slice::Iter<'_, TechniqueId> {
        self.values[..self.len].iter()
    }

    #[cfg(test)]
    fn contains(&self, id: &str) -> bool {
        self.iter().any(|value| value.as_str() == id)
    }

    fn union<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = TechniqueId> + 'a {
        let mut first = self.iter().peekable();
        let mut second = other.iter().peekable();
        std::iter::from_fn(move || match (first.peek(), second.peek()) {
            (Some(a), Some(b)) if a < b => first.next().copied(),
            (Some(a), Some(b)) if a == b => {
                second.next();
                first.next().copied()
            }
            (Some(_), Some(_)) | (None, Some(_)) => second.next().copied(),
            (Some(_), None) => first.next().copied(),
            (None, None) => None,
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.len
    }
}

fn technique_ids(value: &str) -> (TechniqueIds, bool) {
    let bytes = value.as_bytes();
    let mut ids = TechniqueIds {
        values: [TechniqueId([0; 11]); MAX_TECHNIQUES_PER_FIELD],
        len: 0,
    };
    let mut truncated = false;
    let mut cursor = 0;
    while cursor < bytes.len() {
        if !matches!(bytes[cursor], b'T' | b't')
            || value[..cursor]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
        {
            cursor += 1;
            continue;
        }
        let start = cursor;
        cursor += 1;
        let digit_start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() && cursor - digit_start < 7 {
            cursor += 1;
        }
        let digits = cursor - digit_start;
        if !(4..=6).contains(&digits) || (cursor < bytes.len() && bytes[cursor].is_ascii_digit()) {
            cursor = start + 1;
            continue;
        }
        let mut end = cursor;
        if cursor < bytes.len() && matches!(bytes[cursor], b'.' | b'_') {
            let sub_start = cursor + 1;
            if sub_start < bytes.len() && bytes[sub_start].is_ascii_digit() {
                let mut sub_end = sub_start;
                while sub_end < bytes.len()
                    && bytes[sub_end].is_ascii_digit()
                    && sub_end - sub_start < 4
                {
                    sub_end += 1;
                }
                if sub_end - sub_start == 3
                    && (sub_end == bytes.len() || !bytes[sub_end].is_ascii_digit())
                {
                    end = sub_end;
                } else {
                    // A numeric suffix makes this a sub-technique candidate.
                    // Do not report its parent technique when the suffix is
                    // malformed (for example T1059.0010).
                    cursor = sub_end;
                    continue;
                }
            }
        }
        if value[end..]
            .chars()
            .next()
            .is_some_and(char::is_alphanumeric)
        {
            cursor = start + 1;
            continue;
        }
        let mut id = TechniqueId([0; 11]);
        id.0[..end - start].copy_from_slice(&bytes[start..end]);
        id.0[0] = b'T';
        if end > cursor {
            id.0[cursor - start] = b'.';
        }
        if !ids.values[..ids.len].contains(&id) {
            if ids.len == MAX_TECHNIQUES_PER_FIELD {
                truncated = true;
            } else {
                ids.values[ids.len] = id;
                ids.len += 1;
            }
        }
        cursor = end.max(start + 1);
    }
    ids.values[..ids.len].sort_unstable();
    (ids, truncated)
}

fn mitre_summary(report: &ScanReport) -> TechniqueSummary {
    mitre_summary_view(report, false)
}

fn mitre_summary_view(report: &ScanReport, threats_only: bool) -> TechniqueSummary {
    let mut summary = TechniqueSummary {
        techniques: BTreeMap::new(),
        truncated: false,
    };
    for (file_index, file) in report.files.iter().enumerate() {
        if threats_only && file.score == 0 {
            continue;
        }
        if !matches!(file.status, crate::engine::FileStatus::Scanned) {
            continue;
        }
        for finding in &file.findings {
            let (ids, rule_truncated) = technique_ids(&finding.rule_id);
            let (explanation_ids, explanation_truncated) = technique_ids(&finding.explanation);
            summary.truncated |= rule_truncated || explanation_truncated;
            // Merge in lexical order, counting shared IDs once per finding.
            // Ordering also determines retention at the report-wide cap.
            for id in ids.union(&explanation_ids) {
                if !summary.techniques.contains_key(&id)
                    && summary.techniques.len() >= MAX_SUMMARY_TECHNIQUES
                {
                    summary.truncated = true;
                    continue;
                }
                let counts = summary.techniques.entry(id).or_default();
                counts.findings = counts.findings.saturating_add(1);
                if !counts.has_file || counts.last_file != file_index {
                    counts.files = counts.files.saturating_add(1);
                    counts.last_file = file_index;
                    counts.has_file = true;
                }
            }
        }
    }
    summary
}

pub(super) fn write_ioc_json<W: Write + ?Sized>(
    report: &ScanReport,
    out: &mut W,
    threats_only: bool,
) -> io::Result<()> {
    let summary = ioc_summary_view(report, threats_only);
    write!(
        out,
        "{{\"complete\": {}, \"total_indicators\": {}, \"unique_indicators\": {}, \"truncated\": {}, \"indicators\": [",
        summary.complete,
        summary.total,
        summary.indicators.len(),
        summary.truncated
    )?;
    for (index, ((kind, value), counts)) in summary.indicators.iter().enumerate() {
        if index != 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"kind\": ")?;
        write_json_string(out, kind)?;
        out.write_all(b", \"value\": ")?;
        write_json_string(out, value)?;
        write!(
            out,
            ", \"occurrences\": {}, \"files\": {}, \"sources\": [",
            counts.occurrences, counts.files
        )?;
        let sources = [
            (counts.original, "original"),
            (counts.decoded, "decoded"),
            (counts.document, "document"),
            (counts.other, "other"),
        ];
        let mut first = true;
        for (present, source) in sources {
            if present {
                if !first {
                    out.write_all(b",")?;
                }
                write_json_string(out, source)?;
                first = false;
            }
        }
        out.write_all(b"]}")?;
    }
    out.write_all(b"]}")
}

pub(super) fn write_mitre_json<W: Write + ?Sized>(
    report: &ScanReport,
    out: &mut W,
    threats_only: bool,
) -> io::Result<()> {
    let summary = mitre_summary_view(report, threats_only);
    out.write_all(b"{\"source\": \"explicit_id_shaped_tokens_in_finding_fields\", \"inferred\": false, \"catalog_validated\": false, \"truncated\": ")?;
    write!(
        out,
        "{}, \"unique_techniques\": {}, \"techniques\": [",
        summary.truncated,
        summary.techniques.len()
    )?;
    for (index, (id, counts)) in summary.techniques.iter().enumerate() {
        if index != 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"id\": ")?;
        write_json_string(out, id.as_str())?;
        write!(
            out,
            ", \"findings\": {}, \"files\": {}}}",
            counts.findings, counts.files
        )?;
    }
    out.write_all(b"]}")
}

pub(super) fn html<O: HtmlOutput + ?Sized>(out: &mut O, report: &ScanReport) {
    let mitre = mitre_summary(report);
    out.push_str("<section class=\"panel report-summary\"><p class=\"eyebrow\">FORENSIC SUMMARY</p><h2>MITRE ATT&amp;CK references</h2><p class=\"muted\">Only explicit T-number-shaped tokens in finding IDs or explanations are counted. They are not validated against the ATT&amp;CK catalog, and no technique is inferred from a generic signal.</p>");
    if mitre.techniques.is_empty() {
        out.push_str(
            "<p class=\"empty\">No explicit MITRE ATT&amp;CK technique IDs were recorded.</p>",
        );
    } else {
        out.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Technique ID</th><th>Findings</th><th>Files</th></tr></thead><tbody>");
        for (id, counts) in &mitre.techniques {
            if out.failed() {
                return;
            }
            out.push_str("<tr><td class=\"finding-id\">");
            html_text(out, id.as_str());
            out.push_str("</td><td>");
            html_text(out, &counts.findings.to_string());
            out.push_str("</td><td>");
            html_text(out, &counts.files.to_string());
            out.push_str("</td></tr>");
        }
        out.push_str("</tbody></table></div>");
    }
    if mitre.truncated {
        out.push_str("<p class=\"muted\">Technique summary is partial: at most 32 unique IDs per finding field and 512 unique IDs per report are retained. Full finding evidence remains in JSON and the file inventory.</p>");
    }
    out.push_str("</section>");

    if out.failed() {
        return;
    }
    let iocs = ioc_summary(report);
    out.push_str("<section class=\"panel report-summary\"><p class=\"eyebrow\">INDICATORS</p><h2>Cross-file IOC summary</h2><p class=\"muted\">");
    html_text(
        out,
        if iocs.complete {
            "IOC extraction completed for all scanned files."
        } else {
            "IOC extraction is partial; skipped, incomplete, or capped inputs may omit indicators."
        },
    );
    out.push_str("</p><p class=\"muted\">");
    html_text(
        out,
        &format!(
            "{} occurrences · {} unique values{}",
            iocs.total,
            iocs.indicators.len(),
            if iocs.truncated {
                " shown (summary capped)"
            } else {
                ""
            }
        ),
    );
    out.push_str("</p>");
    if iocs.indicators.is_empty() {
        out.push_str("<p class=\"empty\">No IOC candidates were recorded.</p>");
    } else {
        out.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Type</th><th>Candidate value</th><th>Occurrences</th><th>Files</th><th>Sources</th></tr></thead><tbody>");
        for ((kind, value), counts) in iocs.indicators.iter().take(MAX_HTML_IOC_ROWS) {
            if out.failed() {
                return;
            }
            out.push_str("<tr><td>");
            html_text(out, kind);
            out.push_str("</td><td class=\"ioc-value\">");
            if html_text_limited(out, value, 256) {
                out.push_str(" <span class=\"muted\">(display truncated)</span>");
            }
            out.push_str("</td><td>");
            html_text(out, &counts.occurrences.to_string());
            out.push_str("</td><td>");
            html_text(out, &counts.files.to_string());
            out.push_str("</td><td>");
            let mut first = true;
            for (present, source) in [
                (counts.original, "original"),
                (counts.decoded, "decoded"),
                (counts.document, "document"),
                (counts.other, "other"),
            ] {
                if present {
                    if !first {
                        out.push_str(", ");
                    }
                    html_text(out, source);
                    first = false;
                }
            }
            out.push_str("</td></tr>");
        }
        out.push_str("</tbody></table></div>");
        if iocs.indicators.len() > MAX_HTML_IOC_ROWS {
            out.push_str("<p class=\"muted\">Showing the first 256 unique indicators in this HTML view; JSON includes the complete bounded summary.</p>");
        }
    }
    if iocs.truncated {
        out.push_str("<p class=\"muted\">The unique IOC summary reached its 4096-indicator limit; the occurrence total remains complete.</p>");
    }
    out.push_str("</section>");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_well_formed_explicit_technique_ids() {
        let (ids, truncated) =
            technique_ids("attack_t1003_001; T1059.001; notT1234; T123; T1234567");
        assert_eq!(
            ids.iter().map(TechniqueId::as_str).collect::<Vec<_>>(),
            ["T1003.001", "T1059.001"]
        );
        assert!(!truncated);
    }

    #[test]
    fn malformed_numeric_subtechnique_suffixes_do_not_fall_back_to_parent_ids() {
        let (ids, truncated) = technique_ids(
            "T1059.01 T1059.0010 T1059_1234 T1059_12345 T1059.001x T1059.001; T1003_001",
        );

        assert_eq!(
            ids.iter().map(TechniqueId::as_str).collect::<Vec<_>>(),
            ["T1003.001", "T1059.001"]
        );
        assert!(!truncated);
    }

    #[test]
    fn repeated_ids_at_the_field_limit_do_not_claim_truncation() {
        let field = (1000..1032)
            .map(|id| format!("T{id}"))
            .collect::<Vec<_>>()
            .join(" ");
        let (ids, truncated) = technique_ids(&format!("{field} {field}"));
        assert_eq!(ids.len(), MAX_TECHNIQUES_PER_FIELD);
        assert!(!truncated, "duplicate IDs omit no evidence");
        let (ids, truncated) = technique_ids(&format!("{field} T1032"));
        assert_eq!(ids.len(), MAX_TECHNIQUES_PER_FIELD);
        assert!(truncated);
    }

    #[test]
    fn finding_fields_keep_independent_caps_and_count_shared_ids_once() {
        let mut first =
            crate::engine::FileVerdict::new("first".into(), 0, crate::FileStatus::Scanned);
        let ids = |range: std::ops::Range<u32>| {
            range
                .map(|id| format!("T{id}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        first.findings.push(crate::Finding {
            engine: "synthetic".into(),
            rule_id: ids(1000..1032),
            explanation: ids(1032..1064),
            offset: None,
        });
        first.findings.push(crate::Finding {
            engine: "synthetic".into(),
            rule_id: "t1000 T1000 T1063".into(),
            explanation: "T1000 T1063 t1063".into(),
            offset: None,
        });
        let mut second = first.clone();
        second.path = "second".into();
        let report = ScanReport::assemble(
            "root".into(),
            vec![first, second],
            vec![],
            std::time::Duration::ZERO,
            false,
        );
        let summary = mitre_summary(&report);
        assert!(!summary.truncated);
        assert_eq!(summary.techniques.len(), 64);
        for (id, counts) in &summary.techniques {
            assert_eq!(counts.files, 2);
            assert_eq!(
                counts.findings,
                if matches!(id.as_str(), "T1000" | "T1063") {
                    4
                } else {
                    2
                }
            );
        }
    }

    #[test]
    fn capped_fields_preserve_first_distinct_ids_and_report_real_omissions() {
        let field = (1000..1100)
            .rev()
            .map(|id| format!("T{id} t{id} "))
            .collect::<String>();
        let (ids, truncated) = technique_ids(&field);
        assert!(truncated);
        assert_eq!(ids.len(), MAX_TECHNIQUES_PER_FIELD);
        assert_eq!(
            ids.iter().map(TechniqueId::as_str).collect::<Vec<_>>(),
            (1068..1100).map(|id| format!("T{id}")).collect::<Vec<_>>()
        );
        assert!(!ids.contains("T1067"));
    }

    #[test]
    fn field_union_keeps_lexical_retention_at_the_report_cap() {
        let mut file =
            crate::engine::FileVerdict::new("evidence".into(), 0, crate::FileStatus::Scanned);
        file.findings = (2000..2000 + MAX_SUMMARY_TECHNIQUES - 1)
            .map(|id| crate::Finding {
                engine: "synthetic".into(),
                rule_id: format!("T{id}"),
                explanation: String::new(),
                offset: None,
            })
            .collect();
        file.findings.push(crate::Finding {
            engine: "synthetic".into(),
            rule_id: "T1001".into(),
            explanation: "T1000".into(),
            offset: None,
        });
        let report = ScanReport::assemble(
            "root".into(),
            vec![file],
            vec![],
            std::time::Duration::ZERO,
            false,
        );
        let summary = mitre_summary(&report);
        assert!(summary.truncated);
        assert_eq!(summary.techniques.len(), MAX_SUMMARY_TECHNIQUES);
        assert!(summary.techniques.contains_key("T1000"));
        assert!(!summary.techniques.contains_key("T1001"));
    }

    #[test]
    fn fixed_ids_preserve_lexical_order_and_deduplicate_repeated_field_tokens() {
        let field = "T123456_001 T123456 T12345 t1234_001 T1234 T9999 ".repeat(4096);
        let (ids, truncated) = technique_ids(&field);
        assert!(!truncated);
        assert_eq!(
            ids.iter().map(TechniqueId::as_str).collect::<Vec<_>>(),
            [
                "T1234",
                "T1234.001",
                "T12345",
                "T123456",
                "T123456.001",
                "T9999"
            ]
        );
        assert!(ids.contains("T123456.001"));
    }

    #[test]
    fn technique_tokens_respect_unicode_word_boundaries_and_rule_separators() {
        let (ids, truncated) =
            technique_ids("préT1000 T1001é яT1002 T1004界 attack_t1003_001 （T1059.001）");
        assert_eq!(
            ids.iter().map(TechniqueId::as_str).collect::<Vec<_>>(),
            ["T1003.001", "T1059.001"]
        );
        assert!(!truncated);
    }

    #[test]
    fn enumeration_errors_make_the_ioc_summary_partial_without_losing_evidence() {
        let mut report = crate::Scanner::new(crate::ScanConfig::default())
            .unwrap()
            .scan_bytes("notes.txt", b"https://example.invalid/help")
            .unwrap();
        assert!(ioc_summary(&report).complete);
        let total = ioc_summary(&report).total;
        assert!(total > 0);
        report.issues.push(crate::ScanIssue {
            path: "unreadable-folder".into(),
            operation: "read_dir".into(),
            kind: io::ErrorKind::PermissionDenied,
            message: "synthetic directory error".into(),
        });
        let summary = ioc_summary(&report);
        assert!(!summary.complete);
        assert_eq!(summary.total, total);
        let mut json = Vec::new();
        write_ioc_json(&report, &mut json, false).unwrap();
        assert!(
            String::from_utf8(json)
                .unwrap()
                .starts_with("{\"complete\": false")
        );
        let mut html = String::new();
        super::html(&mut html, &report);
        assert!(html.contains("IOC extraction is partial"));
    }

    #[test]
    fn ioc_summary_counts_files_and_sources_exactly_at_the_unique_value_limit() {
        let mut file =
            crate::engine::FileVerdict::new("first".into(), 0, crate::FileStatus::Scanned);
        file.intelligence.iocs.complete = true;
        for index in 0..=MAX_SUMMARY_IOCS {
            file.intelligence
                .iocs
                .indicators
                .push(crate::ioc::Indicator {
                    kind: IndicatorKind::Domain,
                    value: format!("site-{index}.invalid"),
                    source: "original",
                    decoded_source: None,
                    offset: None,
                });
        }
        let mut repeated = file.intelligence.iocs.indicators[0].clone();
        repeated.source = "decoded";
        file.intelligence.iocs.indicators.push(repeated.clone());
        repeated.source = "document";
        let mut second =
            crate::engine::FileVerdict::new("second".into(), 0, crate::FileStatus::Scanned);
        second.intelligence.iocs.complete = true;
        second.intelligence.iocs.indicators.push(repeated.clone());
        repeated.source = "unrecognized-source";
        second.intelligence.iocs.indicators.push(repeated);
        let report = ScanReport::assemble(
            "root".into(),
            vec![file, second],
            Vec::new(),
            std::time::Duration::ZERO,
            false,
        );
        let summary = ioc_summary(&report);
        assert!(
            summary.complete,
            "summary caps do not change extraction completeness"
        );
        assert!(summary.truncated);
        assert_eq!(summary.total, MAX_SUMMARY_IOCS + 4);
        assert_eq!(summary.indicators.len(), MAX_SUMMARY_IOCS);
        let counts = &summary.indicators[&("Domain", "site-0.invalid")];
        assert_eq!(counts.occurrences, 4);
        assert_eq!(counts.files, 2);
        assert!(counts.original && counts.decoded && counts.document && counts.other);
        assert!(
            !summary
                .indicators
                .contains_key(&("Domain", "site-4096.invalid"))
        );
    }

    #[test]
    fn technique_counts_keep_late_references_after_the_report_limit() {
        let mut file =
            crate::engine::FileVerdict::new("evidence".into(), 0, crate::FileStatus::Scanned);
        file.findings = (0..=MAX_SUMMARY_TECHNIQUES)
            .map(|index| crate::Finding {
                engine: "synthetic".into(),
                rule_id: format!("attack_T{}", 1000 + index),
                offset: None,
                explanation: String::new(),
            })
            .collect();
        let mut repeated = file.findings[0].clone();
        repeated.explanation = "T1000 T1000".into();
        file.findings.push(repeated);
        let report = ScanReport::assemble(
            "root".into(),
            vec![file],
            Vec::new(),
            std::time::Duration::ZERO,
            false,
        );
        let summary = mitre_summary(&report);
        assert!(summary.truncated);
        assert_eq!(summary.techniques.len(), MAX_SUMMARY_TECHNIQUES);
        assert_eq!(summary.techniques["T1000"].findings, 2);
        assert_eq!(summary.techniques["T1000"].files, 1);
        let mut json = Vec::new();
        write_mitre_json(&report, &mut json, false).unwrap();
        assert!(
            String::from_utf8(json)
                .unwrap()
                .contains("\"truncated\": true")
        );
        let mut html = String::new();
        super::html(&mut html, &report);
        assert!(html.contains("32 unique IDs per finding field and 512 unique IDs per report"));
    }
}
