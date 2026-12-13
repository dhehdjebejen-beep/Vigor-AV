//! Synthetic threat-view regressions; no target files are created or executed.
use super::*;
use crate::{Finding, ScanConfig, Scanner, engine::FileVerdict, ioc::Indicator};
use std::{io, path::PathBuf};

fn fixture() -> ScanReport {
    let mut report = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap()
    .scan_bytes("fixture", b"ordinary synthetic notes")
    .unwrap();
    let file = &mut report.files[0];
    file.score = 55;
    file.severity = Severity::Malicious;
    file.path = "flagged.txt".into();
    file.findings = vec![Finding {
        engine: "synthetic".into(),
        rule_id: "test.T1059.001".into(),
        offset: Some(u64::MAX),
        explanation: "inert evidence".into(),
    }];
    file.intelligence.iocs.indicators = vec![Indicator {
        kind: crate::ioc::IndicatorKind::Url,
        value: "https://threat.invalid/evidence".into(),
        source: "original",
        decoded_source: None,
        offset: None,
    }];
    report.summary.max_score = 55;
    report
}

fn clean(file: &FileVerdict) -> FileVerdict {
    let mut file = file.clone();
    file.path = "clean-only.txt".into();
    file.score = 0;
    file.severity = Severity::Clean;
    file.findings[0].rule_id = "test.T9999".into();
    file.intelligence.iocs.indicators[0].value = "https://clean-only.invalid".into();
    file
}

#[test]
fn threat_exports_filter_files_and_summaries_without_changing_scan_totals() {
    let mut report = fixture();
    let first = report.files[0].clone();
    let mut last = first.clone();
    last.path = "last-flagged.txt".into();
    report.files = vec![clean(&first), first, clean(&last), last];
    report.summary.scanned = 4;
    report.summary.bytes_scanned *= 4;
    report.cancelled = true;
    report.issues.push(ScanIssue {
        path: "unreadable.txt".into(),
        operation: "read".into(),
        kind: io::ErrorKind::PermissionDenied,
        message: "<denied>\u{202e}".into(),
    });
    let json = render_threat_json(&report);
    assert!(json.contains("\"scanned\": 4"));
    assert!(json.contains("\"cancelled\": true"));
    assert!(json.contains("\"total_indicators\": 2, \"unique_indicators\": 1"));
    assert!(json.contains("\"occurrences\": 2, \"files\": 2"));
    assert!(json.contains("\"id\": \"T1059.001\", \"findings\": 2, \"files\": 2"));
    assert!(json.contains("\"complete\": false"));
    for output in [
        json,
        render_threat_html(&report),
        render_threat_csv(&report),
    ] {
        assert!(!output.contains("clean-only"));
        assert!(!output.contains("T9999"));
        assert!(output.contains("last-flagged.txt"));
        assert!(output.contains("unreadable.txt"));
    }
    let html = render_threat_html(&report);
    assert!(html.contains("Partial (cancelled)"));
    assert!(html.contains("&lt;denied&gt;⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧"));
    assert!(!render_json(&report).contains("\"view\""));
    assert!(render_json(&report).contains("clean-only"));
    assert_eq!(report.files.len(), 4);
}

#[test]
fn empty_threat_views_retain_failures_and_explain_the_filter() {
    let mut report = fixture();
    report.files[0] = clean(&report.files[0]);
    let issue = ScanIssue {
        path: "unreadable.txt".into(),
        operation: "read".into(),
        kind: io::ErrorKind::Other,
        message: "inert failure".into(),
    };
    let mut failed = report.files[0].clone();
    failed.path = issue.path.clone();
    failed.status = FileStatus::Error(issue.clone());
    failed.hashes = None;
    report.files.push(failed);
    report.summary.errors = 1;
    let json = render_threat_json(&report);
    assert!(json.contains("\"files\": []"));
    assert!(json.contains("\"ioc_summary\": {\"complete\": false"));
    let csv = render_threat_csv(&report);
    assert_eq!(csv.lines().count(), 2);
    assert!(csv.contains("1,issue,\"unreadable.txt\""));
    let html = render_threat_html(&report);
    assert!(html.contains("No nonzero-score file verdicts"));
    assert!(html.contains("1 errors") && html.contains("inert failure"));
    assert!(html.contains("1 scan issues"));
    assert!(report.issues.is_empty());
    // File-local errors remain visible even without any enumeration issues.
    assert!(json.contains("\"operation\": \"read\""));
    assert!(json.contains("inert failure"));
    assert!(render_threat_json(&report).contains("\"ioc_summary\": {\"complete\": false"));
}

#[test]
fn filtered_file_errors_share_the_issue_cap_and_escape_all_export_contexts() {
    let mut report = fixture();
    let template = clean(&report.files[0]);
    for index in 0..18 {
        let issue = ScanIssue {
            path: PathBuf::from(format!("=unreadable-{index:02}<tag>\u{202e}.txt")),
            operation: "read\u{009b}".into(),
            kind: io::ErrorKind::PermissionDenied,
            message: format!("denied-{index:02}<tag>,\"quoted\"\r\n\u{202e}"),
        };
        report.files.push(FileVerdict {
            path: issue.path.clone(),
            status: FileStatus::Error(issue),
            hashes: None,
            ..template.clone()
        });
    }
    report.summary.errors = 18;
    assert!(report.issues.is_empty());
    let json = render_threat_json(&report);
    assert_eq!(json.matches("\"operation\":").count(), 18);
    assert!(json.contains("denied-17\\u003ctag\\u003e,\\\"quoted\\\"\\r\\n\\u202e"));
    let csv = render_threat_csv(&report);
    assert_eq!(csv.matches("1,issue,").count(), 18);
    assert!(csv.contains("\"'=unreadable-17<tag>⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧.txt\""));
    assert!(csv.contains("denied-17<tag>,\"\"quoted\"\"\r\n"));
    let html = render_threat_html(&report);
    assert!(html.contains("18 scan issues"));
    assert!(html.contains("2 additional scan issues omitted"));
    assert!(html.contains("denied-15&lt;tag&gt;,&quot;quoted&quot;"));
    assert!(!html.contains("denied-16") && !html.contains("denied-17"));
    assert!(!html.contains(['\u{009b}', '\u{202e}']));
    assert!(html.contains("read⟦U+009B⟧"));
    assert!(!html.contains("<tag>"));
    // The full inventory already carries these errors on its file verdicts.
    assert_eq!(render_json(&report).matches("\"operation\":").count(), 18);
    assert_eq!(render_csv(&report).matches("1,issue,").count(), 18);
}

#[test]
fn compact_evidence_caps_are_explicit_and_machine_exports_keep_the_tail() {
    let mut report = fixture();
    let file = &mut report.files[0];
    file.findings = (0..33)
        .map(|i| Finding {
            rule_id: format!("rule-{i:02}"),
            ..file.findings[0].clone()
        })
        .collect();
    file.intelligence.iocs.indicators = (0..34)
        .map(|i| Indicator {
            value: format!("https://threat.invalid/{i:02}"),
            ..file.intelligence.iocs.indicators[0].clone()
        })
        .collect();
    file.intelligence.iocs.complete = false;
    let html = render_threat_html(&report);
    assert!(html.contains("1 additional findings omitted"));
    assert!(html.contains("2 additional indicators omitted"));
    assert!(html.contains("Indicator extraction is partial"));
    assert!(html.contains(&format!("offset {}", u64::MAX)));
    assert!(!html.contains("rule-32") && !html.contains("https://threat.invalid/33"));
    for output in [render_threat_json(&report), render_threat_csv(&report)] {
        assert!(output.contains("rule-32") && output.contains("https://threat.invalid/33"));
    }
    let file = &mut report.files[0];
    file.findings.clear();
    file.intelligence.iocs.indicators.clear();
    report.files = (0..130)
        .map(|i| FileVerdict {
            path: PathBuf::from(format!("flag-{i:03}")),
            ..file.clone()
        })
        .collect();
    let html = render_threat_html(&report);
    assert_eq!(html.matches("<article class=\"threat\">").count(), 128);
    assert!(html.contains("2 additional flagged files omitted"));
    assert!(!html.contains("flag-129"));
    assert!(render_threat_json(&report).contains("flag-129"));
    assert!(render_threat_csv(&report).contains("flag-129"));
}

#[test]
fn compact_priority_keeps_late_high_scores_ahead_of_adversarial_text() {
    let mut report = fixture();
    let mut low = report.files[0].clone();
    low.score = 1;
    low.severity = Severity::Suspicious;
    low.findings[0].explanation = "\u{202e}<probe>界😀".repeat(2048);
    low.intelligence.iocs.indicators[0].value = low.findings[0].explanation.clone();
    report.files = (0..130)
        .map(|index| FileVerdict {
            path: format!("low-{index:03}.txt").into(),
            ..low.clone()
        })
        .collect();
    let mut critical = low.clone();
    critical.path = "late-critical<probe>\u{202e}.txt".into();
    critical.score = 100;
    critical.severity = Severity::Critical;
    critical.findings[0].explanation = "critical evidence".into();
    critical.intelligence.iocs.indicators.clear();
    report.files.push(critical);
    report.summary.max_score = 100;
    let html = render_threat_html(&report);
    assert!(html.contains("131 flagged files"));
    assert!(html.contains("highest scores first"));
    assert!(html.contains("critical evidence"));
    assert!(html.contains("late-critical&lt;probe&gt;⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧.txt"));
    assert!(html.find("late-critical").unwrap() < html.find("low-000").unwrap());
    assert!(html.contains("compact text display budget was reached"));
    assert!(html.len() < 1024 * 1024);
    assert!(!html.contains("<probe>") && !html.contains('\u{202e}'));
    assert!(html.ends_with("</main></body></html>\n"));
    let mut streamed = Vec::new();
    write_threat_html(&report, &mut streamed).unwrap();
    assert_eq!(streamed, html.as_bytes());

    // Machine exports retain source order and all evidence, including the tail.
    for output in [render_threat_json(&report), render_threat_csv(&report)] {
        assert!(output.find("low-000").unwrap() < output.find("late-critical").unwrap());
        assert!(output.contains("low-129") && output.contains("critical evidence"));
    }
    assert_eq!(report.files[0].path, PathBuf::from("low-000.txt"));
    assert_eq!(report.files[130].score, 100);
}

#[test]
fn compact_priority_caps_selection_and_preserves_source_order_for_score_ties() {
    let mut report = fixture();
    let mut template = report.files[0].clone();
    template.findings.clear();
    template.intelligence.iocs.indicators.clear();
    template.hashes = None;
    report.files = (0..260)
        .map(|index| FileVerdict {
            path: format!("priority-{index:03}.txt").into(),
            score: if index % 2 == 0 { 1 } else { 100 },
            severity: if index % 2 == 0 {
                Severity::Suspicious
            } else {
                Severity::Critical
            },
            ..template.clone()
        })
        .collect();
    // A clean file can never displace a selected threat.
    report.files.insert(0, clean(&fixture().files[0]));
    let html = render_threat_html(&report);
    assert_eq!(html.matches("<article class=\"threat\">").count(), 128);
    assert!(html.contains("132 additional flagged files omitted"));
    assert!(!html.contains("clean-only"));
    let mut previous = 0;
    for index in 0..260 {
        let name = format!("priority-{index:03}.txt");
        if index % 2 == 1 && index <= 255 {
            let position = html.find(&name).unwrap();
            assert!(position > previous);
            previous = position;
        } else {
            assert!(!html.contains(&name));
        }
    }
}

#[test]
fn compact_generic_and_document_indicators_share_one_display_limit() {
    let mut report = fixture();
    for generic_count in [0, 31, 32, 33] {
        let file = &mut report.files[0];
        file.intelligence.iocs.indicators = (0..generic_count)
            .map(|index| Indicator {
                kind: crate::ioc::IndicatorKind::Url,
                value: format!("https://generic.invalid/{index:02}"),
                source: "original",
                decoded_source: None,
                offset: Some(index as u64),
            })
            .collect();
        file.intelligence.phishing_iocs = (0..3)
            .map(|index| crate::PhishingIoc {
                format: "PDF".into(),
                value: format!("https://document.invalid/{index}<probe>\u{202e}"),
                offset: Some(u64::MAX - index),
                indicators: vec!["synthetic.document".into()],
            })
            .collect();
        file.intelligence.phishing_iocs_truncated = true;

        let html = render_threat_html(&report);
        let displayed_documents = 32_usize.saturating_sub(generic_count).min(3);
        assert_eq!(
            html.matches("https://generic.invalid/").count(),
            generic_count.min(32)
        );
        assert_eq!(
            html.matches("https://document.invalid/").count(),
            displayed_documents
        );
        assert!(html.contains("Indicator extraction is partial"));
        assert!(!html.contains("<probe>") && !html.contains('\u{202e}'));
        if displayed_documents > 0 {
            assert!(html.contains(
                "https://document.invalid/0&lt;probe&gt;⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧"
            ));
        }
        let omitted = (generic_count + 3).saturating_sub(32);
        assert_eq!(html.contains("additional indicators omitted"), omitted > 0);
        if omitted > 0 {
            assert!(html.contains(&format!("{omitted} additional indicators omitted")));
        }

        // The shared HTML limit must not change either machine export's rows.
        let json = render_threat_json(&report);
        assert!(json.contains("https://document.invalid/2\\u003cprobe\\u003e\\u202e"));
        let csv = render_threat_csv(&report);
        assert_eq!(csv.matches("1,threat_ioc,").count(), generic_count);
        assert_eq!(csv.matches("1,threat_document_url,").count(), 3);
        assert!(csv.contains("https://document.invalid/2<probe>⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧"));
    }
}

#[test]
fn compact_text_and_hash_limits_bound_control_expansion_and_close_the_document() {
    let mut report = fixture();
    let hostile = "\u{202e}<tag>\u{009b}界😀".repeat(2048);
    let file = &mut report.files[0];
    file.path = PathBuf::from(&hostile);
    file.hashes.as_mut().unwrap().sha256 = hostile.clone();
    file.findings[0].engine = hostile.clone();
    file.findings[0].rule_id = hostile.clone();
    file.findings[0].explanation = hostile.clone();
    file.intelligence.iocs.indicators[0].value = hostile;
    report.files = vec![file.clone(); 130];
    let html = render_threat_html(&report);
    assert!(
        html.len() < 1024 * 1024,
        "compact output grew to {} bytes",
        html.len()
    );
    assert!(html.contains("… [truncated]"));
    assert!(html.contains("compact text display budget was reached"));
    assert!(html.contains("additional flagged files omitted"));
    assert!(html.ends_with("</main></body></html>\n"));
    assert_eq!(
        html.matches("<article ").count(),
        html.matches("</article>").count()
    );
    assert!(!html.contains(['\u{202e}', '\u{009b}']));
    assert!(!html.contains("<tag>"));

    let mut streamed = Vec::new();
    write_threat_html(&report, &mut streamed).unwrap();
    assert_eq!(streamed, html.as_bytes());
}

#[test]
fn compact_html_is_script_free_with_a_matching_style_digest() {
    let html = render_threat_html(&fixture());
    let style = html
        .split_once("<style>")
        .unwrap()
        .1
        .split_once("</style>")
        .unwrap()
        .0;
    let digest = security::sha256_base64(style);
    assert!(html.contains(&format!("style-src 'sha256-{digest}'")));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("<script") && !html.contains("href="));
}

#[test]
fn compact_partial_verdicts_expose_escaped_status_details_within_the_text_budget() {
    let mut report = fixture();
    // Exporters also accept caller-built partial reports. Do not silently lose
    // an error attached to a selected verdict, even though scanner-produced
    // non-scanned verdicts normally have a zero score and appear as scan issues.
    report.files[0].status = FileStatus::Error(ScanIssue {
        path: report.files[0].path.clone(),
        operation: "read<tag>\u{009b}".into(),
        kind: io::ErrorKind::PermissionDenied,
        message: format!("denied<tag>\u{202e}{}hidden-tail", "界😀".repeat(4096)),
    });
    let mut skipped = report.files[0].clone();
    skipped.path = "changed.txt".into();
    skipped.status = FileStatus::Skipped(crate::SkipReason::FileChanged);
    report.files.push(skipped);
    let html = render_threat_html(&report);
    assert!(html.contains("Scan error: read&lt;tag&gt;⟦U+009B⟧"));
    assert!(html.contains("denied&lt;tag&gt;⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧"));
    assert!(html.contains("Scan skipped: FileChanged"));
    assert!(html.contains("… [truncated]"));
    assert!(!html.contains("hidden-tail"));
    assert!(!html.contains("<tag>") && !html.contains(['\u{202e}', '\u{009b}']));
    assert!(html.len() < 16 * 1024);
    let mut streamed = Vec::new();
    write_threat_html(&report, &mut streamed).unwrap();
    assert_eq!(streamed, html.as_bytes());
}

#[test]
fn clean_evidence_cannot_exhaust_threat_summary_budgets() {
    let mut report = fixture();
    let selected = report.files[0].clone();
    let mut omitted = clean(&selected);
    omitted.intelligence.iocs.indicators = (0..4100)
        .map(|index| Indicator {
            value: format!("https://clean-only.invalid/{index}"),
            ..selected.intelligence.iocs.indicators[0].clone()
        })
        .collect();
    omitted.findings = (1000..1520)
        .map(|index| Finding {
            rule_id: format!("clean.T{index}"),
            ..selected.findings[0].clone()
        })
        .collect();
    report.files = vec![omitted.clone(), selected.clone(), omitted, selected];
    let json = render_threat_json(&report);
    assert!(!json.contains("clean-only") && !json.contains("clean.T"));
    assert!(json.contains("\"truncated\": false, \"unique_techniques\": 1"));
    assert!(json.contains("\"id\": \"T1059.001\", \"findings\": 2, \"files\": 2"));
    assert!(
        json.contains("\"total_indicators\": 2, \"unique_indicators\": 1, \"truncated\": false")
    );
    assert!(json.contains("\"occurrences\": 2, \"files\": 2"));
    for output in [render_threat_html(&report), render_threat_csv(&report)] {
        assert!(!output.contains("clean-only") && !output.contains("clean.T"));
    }
}

#[test]
fn capped_threat_ioc_summaries_keep_late_references_and_full_export_evidence() {
    let mut report = fixture();
    let file = &mut report.files[0];
    file.intelligence.iocs.indicators = (0..4100)
        .map(|index| Indicator {
            value: format!("https://threat.invalid/{index:04}"),
            ..file.intelligence.iocs.indicators[0].clone()
        })
        .collect();
    let mut last = file.clone();
    last.path = "last-flagged.txt".into();
    last.intelligence.iocs.indicators = vec![
        file.intelligence.iocs.indicators[0].clone(),
        file.intelligence.iocs.indicators[4099].clone(),
    ];
    report.files.insert(0, clean(&last));
    report.files.push(last);
    let json = render_threat_json(&report);
    assert!(
        json.contains(
            "\"total_indicators\": 4102, \"unique_indicators\": 4096, \"truncated\": true"
        )
    );
    assert!(
        json.contains(
            "\"value\": \"https://threat.invalid/0000\", \"occurrences\": 2, \"files\": 2"
        )
    );
    assert_eq!(
        json.matches("\"value\": \"https://threat.invalid/4099\"")
            .count(),
        2
    );
    let csv = render_threat_csv(&report);
    assert_eq!(csv.matches("1,threat_ioc,").count(), 4102);
    assert_eq!(csv.matches("\"https://threat.invalid/4099\"").count(), 2);
    assert!(!json.contains("clean-only") && !csv.contains("clean-only"));
}
