use super::{render_csv, render_html, render_json, write_csv, write_html, write_json};
use super::{
    render_threat_csv, render_threat_html, render_threat_json, write_threat_csv, write_threat_html,
    write_threat_json,
};
use crate::{Finding, ScanConfig, Scanner, engine::Severity};
use std::{io, path::PathBuf};

struct CountingWriter {
    bytes: usize,
    largest_write: usize,
}

fn assert_writer_is_bounded(render: impl FnOnce(&mut CountingWriter) -> io::Result<()>) {
    let mut writer = CountingWriter {
        bytes: 0,
        largest_write: 0,
    };
    render(&mut writer).unwrap();
    assert!(writer.bytes > 1_000_000);
    assert!(
        writer.largest_write <= 16 * 1024,
        "unexpected report-sized write: {}",
        writer.largest_write
    );
}

impl io::Write for CountingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes += bytes.len();
        self.largest_write = self.largest_write.max(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ProbeWriter {
    bytes: usize,
    largest_write: usize,
    probe: &'static [u8],
    tail: Vec<u8>,
    found: bool,
}

impl io::Write for ProbeWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(bytes.len());
        self.largest_write = self.largest_write.max(bytes.len());
        if !self.found {
            let mut window = std::mem::take(&mut self.tail);
            window.extend_from_slice(bytes);
            self.found = window
                .windows(self.probe.len())
                .any(|candidate| candidate == self.probe);
            let retain = self.probe.len().saturating_sub(1).min(window.len());
            self.tail = window.split_off(window.len() - retain);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn adversarial_report() -> crate::ScanReport {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    let mut report = scanner
        .scan_bytes(
            "\t=1+1,\"quoted\"\r\ninvoice\u{202e}fdp.exe",
            b"Notes https://example.invalid/help?q=a%2Cb and contact@sample.invalid\n",
        )
        .unwrap();
    let file = &mut report.files[0];
    file.path = PathBuf::from("\t=HYPERLINK(\"https://example.invalid\")\r\n\u{202e}report.csv");
    file.score = 55;
    file.severity = Severity::Malicious;
    file.findings = (0..256)
        .map(|index| Finding {
            engine: format!("engine,\"{index}\""),
            rule_id: format!("=RULE({index})\r\nT1059.001\u{202e}"),
            offset: Some(index),
            explanation: format!(
                "=HYPERLINK(\"https://example.invalid/{index}\")\r\n<script>alert(1)</script><img src=x onerror=alert(1)>{}",
                "é<safe>&\"".repeat(512)
            ),
        })
        .collect();
    file.intelligence.phishing_iocs.push(crate::PhishingIoc {
        format: "PDF,\"test\"".into(),
        value: "https://example.invalid/a,\"b\"\r\n=2+2".into(),
        offset: None,
        indicators: vec!["pdf.test_\u{202e}".into()],
    });
    let indicator = crate::ioc::Indicator {
        kind: crate::ioc::IndicatorKind::Url,
        value: "https://example.invalid/a,\"b\"\r\n=2+2".into(),
        source: "original",
        decoded_source: None,
        offset: None,
    };
    file.intelligence.iocs.indicators.push(indicator);
    report
}

#[test]
fn adversarial_report_json_and_html_escape_every_untrusted_context() {
    let report = adversarial_report();
    let json = render_json(&report);
    assert!(json.starts_with("{\n  \"schema_version\": 1"));
    assert!(json.contains("\\t=HYPERLINK(\\\"https://example.invalid\\\")\\r\\n\\u202ereport.csv"));
    assert!(json.contains("https://example.invalid/a,\\\"b\\\"\\r\\n=2+2"));
    assert!(!json.contains('\u{202e}') && !json.contains('\u{0000}'));

    let html = render_html(&report);
    assert!(!html.contains("<safe>"));
    assert!(!html.contains("<script>alert"));
    assert!(!html.contains("<img src=x"));
    assert!(!html.contains('\u{202e}'));
    assert!(html.contains("⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧"));

    let csv = render_csv(&report);
    assert!(csv.starts_with(super::CSV_COLUMNS));
    assert!(csv.contains("\"'\t=HYPERLINK("));
    assert!(csv.contains("engine,\"\"0\"\""));
    assert!(csv.contains("\r\n") && !csv.replace("\r\n", "").contains('\n'));
    assert!(csv.contains("⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧"));
    assert!(!csv.contains('\u{202e}'));
}

#[test]
fn report_writers_bound_buffering_and_match_string_renderers() {
    let report = adversarial_report();
    let json = render_json(&report);
    let mut streamed_json = Vec::new();
    write_json(&report, &mut streamed_json).unwrap();
    assert_eq!(json.as_bytes(), streamed_json);

    let html = render_html(&report);
    let mut streamed_html = Vec::new();
    write_html(&report, &mut streamed_html).unwrap();
    assert_eq!(html.as_bytes(), streamed_html);

    let csv = render_csv(&report);
    let mut streamed_csv = Vec::new();
    write_csv(&report, &mut streamed_csv).unwrap();
    assert_eq!(csv.as_bytes(), streamed_csv);

    assert_writer_is_bounded(|writer| write_json(&report, writer));
    assert_writer_is_bounded(|writer| write_html(&report, writer));
    assert_writer_is_bounded(|writer| write_csv(&report, writer));
    assert_writer_is_bounded(|writer| write_threat_json(&report, writer));
    assert_writer_is_bounded(|writer| write_threat_csv(&report, writer));
    for (write, expected) in [
        (
            write_threat_json::<Vec<u8>> as fn(&crate::ScanReport, &mut Vec<u8>) -> io::Result<()>,
            render_threat_json(&report),
        ),
        (write_threat_html::<Vec<u8>>, render_threat_html(&report)),
        (write_threat_csv::<Vec<u8>>, render_threat_csv(&report)),
    ] {
        let mut streamed = Vec::new();
        write(&report, &mut streamed).unwrap();
        assert_eq!(streamed, expected.as_bytes());
    }
}

#[test]
fn a_single_large_unescaped_field_cannot_bypass_output_write_limits() {
    let mut report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan_bytes("large-field", b"ordinary text")
        .unwrap();
    // No escaping boundary occurs within this field, and a buffer boundary
    // splits a multibyte scalar. Byte-oriented writers must preserve it exactly.
    let explanation = "plain é界😀 evidence ".repeat(65_536);
    report.files[0].findings.push(Finding {
        engine: "synthetic".into(),
        rule_id: "large-field".into(),
        offset: None,
        explanation: explanation.clone(),
    });
    assert_writer_is_bounded(|writer| write_json(&report, writer));
    assert_writer_is_bounded(|writer| write_html(&report, writer));
    assert_writer_is_bounded(|writer| write_csv(&report, writer));

    let mut json = Vec::new();
    write_json(&report, &mut json).unwrap();
    assert!(String::from_utf8(json).unwrap().contains(&explanation));
    let mut html = Vec::new();
    write_html(&report, &mut html).unwrap();
    assert!(String::from_utf8(html).unwrap().contains(&explanation));
    let mut csv = Vec::new();
    write_csv(&report, &mut csv).unwrap();
    let rows = csv_records(&String::from_utf8(csv).unwrap());
    assert_eq!(rows[2][14], explanation);
}

#[test]
fn high_cardinality_iocs_stream_losslessly_while_html_summary_stays_bounded() {
    const IOC_COUNT: usize = 4097;
    const IOC_FILLER: usize = 1024;
    const LAST_IOC: &[u8] = b"IOC-04096-END";

    let mut report = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap()
    .scan_bytes("ioc-stress", b"ordinary text")
    .unwrap();
    report.files[0].score = 55;
    report.files[0].severity = Severity::Malicious;
    report.files[0].intelligence.iocs.indicators = (0..IOC_COUNT)
        .map(|index| crate::ioc::Indicator {
            kind: crate::ioc::IndicatorKind::Url,
            value: format!(
                "https://example.invalid/{index:04}/<img>\u{202e}{}IOC-{index:05}-END",
                "x".repeat(IOC_FILLER)
            ),
            source: "original",
            decoded_source: None,
            offset: None,
        })
        .collect();

    for (write, expect_last_ioc) in [
        (
            write_json::<ProbeWriter> as fn(&crate::ScanReport, &mut ProbeWriter) -> io::Result<()>,
            true,
        ),
        (write_csv::<ProbeWriter>, true),
        (write_html::<ProbeWriter>, false),
        (write_threat_json::<ProbeWriter>, true),
        (write_threat_csv::<ProbeWriter>, true),
        (write_threat_html::<ProbeWriter>, false),
    ] {
        let mut output = ProbeWriter {
            bytes: 0,
            largest_write: 0,
            probe: LAST_IOC,
            tail: Vec::new(),
            found: false,
        };
        write(&report, &mut output).unwrap();
        assert!(output.largest_write <= 16 * 1024);
        assert_eq!(output.found, expect_last_ioc);
        if expect_last_ioc {
            assert!(output.bytes > IOC_COUNT * IOC_FILLER);
        } else {
            assert!(
                output.bytes < 512 * 1024,
                "HTML summary must cap displayed IOC evidence"
            );
        }
    }

    let html = render_html(&report);
    assert!(html.contains("reached its 4096-indicator limit"));
    assert!(html.contains("Showing the first 256 unique indicators"));
    assert!(html.contains("&lt;img&gt;"));
    assert!(!html.contains("<img>"));
    assert!(!html.contains('\u{202e}'));
}

#[test]
fn html_summary_and_engine_indexes_have_explicit_high_cardinality_caps() {
    let mut report = adversarial_report();
    report.files[0].findings = (0..4100)
        .map(|index| Finding {
            engine: format!("unique-engine-{index}"),
            rule_id: format!("unique-rule-{index}"),
            offset: None,
            explanation: "synthetic test evidence".into(),
        })
        .collect();
    let html = render_html(&report);
    assert!(html.contains("4 additional finding rows were omitted from this summary"));
    assert!(html.contains("Additional engine finding rows were omitted from these charts"));
    assert!(html.contains("Engine filters are capped at 64 distinct entries"));
    assert_eq!(html.matches("data-chart-engine=").count(), 64);
    assert_eq!(html.matches("<option value=\"unique-engine-").count(), 64);
    assert!(
        html.contains("unique-rule-4099"),
        "inventory retains every finding"
    );
}

#[test]
fn html_filter_keys_do_not_merge_distinct_controls_or_visible_marker_text() {
    let mut report = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap()
    .scan_bytes("key-collisions", b"ordinary text")
    .unwrap();
    let template = report.files[0].clone();
    report.files.clear();
    let values = [
        "engine\rname",
        "engine\nname",
        "engine\r\nname",
        "engine%0Dname",
        "engine\u{202e}name",
        "engine⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧name",
        "engine\0name",
    ];
    for value in values {
        let mut file = template.clone();
        file.findings = vec![Finding {
            engine: value.into(),
            rule_id: "inert".into(),
            offset: None,
            explanation: "Synthetic evidence".into(),
        }];
        file.intelligence.phishing_iocs = vec![crate::PhishingIoc {
            format: value.into(),
            value: "https://example.invalid/".into(),
            offset: None,
            indicators: Vec::new(),
        }];
        report.files.push(file);
    }
    let html = render_html(&report);
    let attributes = |marker: &str| -> Vec<String> {
        // Browsers normalize literal CR before resolving character references.
        let normalized = html.replace("\r\n", "\n").replace('\r', "\n");
        normalized
            .split(marker)
            .skip(1)
            .map(|tail| tail.split('"').next().unwrap().to_owned())
            .collect()
    };
    let engines = attributes("data-engine=\"");
    let formats = attributes("data-format=\"");
    let charts = attributes("data-chart-engine=\"");
    let options = attributes("<option value=\"");
    assert_eq!(engines.len(), values.len());
    assert_eq!(formats, engines);
    assert_eq!(
        engines
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        values.len()
    );
    for key in &engines {
        assert_eq!(charts.iter().filter(|chart| *chart == key).count(), 1);
        assert_eq!(options.iter().filter(|option| *option == key).count(), 2);
        assert!(!key.contains(['\r', '\n', '\0', '<', '>', '\u{202e}']));
    }
    let mut streamed = Vec::new();
    write_html(&report, &mut streamed).unwrap();
    assert_eq!(streamed, html.as_bytes());
    let json = render_json(&report);
    for value in values {
        let mut quoted = String::new();
        super::json_string(&mut quoted, value);
        assert!(json.contains(&quoted), "JSON retains each original key");
    }
}

// Independent RFC 4180 reader: quoted CR/LF, commas and escaped quotes must not
// manufacture records or move evidence into another column.
fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut chars = text.chars().peekable();
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut closed = false;
    while let Some(ch) = chars.next() {
        if quoted {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                    closed = true;
                }
            } else {
                field.push(ch);
            }
            continue;
        }
        match ch {
            '"' if field.is_empty() && !closed => quoted = true,
            ',' => {
                record.push(std::mem::take(&mut field));
                closed = false;
            }
            '\r' => {
                assert_eq!(chars.next(), Some('\n'), "records require CRLF");
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
                closed = false;
            }
            '\n' | '"' => panic!("invalid unquoted CSV character"),
            _ => {
                assert!(!closed, "unexpected data after closing quote");
                field.push(ch);
            }
        }
    }
    assert!(!quoted && record.is_empty() && field.is_empty());
    records
}

fn decode_json_string(encoded: &str) -> String {
    let mut chars = encoded.chars();
    assert_eq!(chars.next(), Some('"'));
    let mut decoded = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                assert_eq!(chars.next(), None);
                return decoded;
            }
            '\\' => decoded.push(match chars.next().unwrap() {
                '"' => '"',
                '\\' => '\\',
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap()
                }
                _ => panic!("invalid JSON escape"),
            }),
            _ => {
                assert!(ch >= ' ', "unescaped JSON control character");
                decoded.push(ch);
            }
        }
    }
    panic!("unterminated JSON string");
}

#[test]
fn every_unicode_control_round_trips_without_active_json_or_html_controls() {
    let controls: String = (0..=0xffff)
        .filter_map(char::from_u32)
        .filter(|ch| ch.is_control() || super::bidi_marker(*ch).is_some())
        .collect();
    let value = format!("{controls}é界😀</script>&\"'");
    let mut json = String::new();
    super::json_string(&mut json, &value);
    assert_eq!(decode_json_string(&json), value);
    assert!(!json.chars().any(char::is_control));
    assert!(!json.chars().any(|ch| super::bidi_marker(ch).is_some()));
    assert!(!json.contains(['<', '>', '&']));
    let mut streamed = Vec::new();
    super::write_json_string(&mut streamed, &value).unwrap();
    assert_eq!(streamed, json.as_bytes());

    let mut html = String::new();
    super::html_text(&mut html, &value);
    assert!(
        !html
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
    );
    assert!(html.contains("⟦U+009B⟧"));
    assert!(html.contains("⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧"));
    assert!(html.contains("é界😀&lt;/script&gt;&amp;&quot;&#39;"));

    let mut report = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap()
    .scan_bytes("notes.txt", b"inert text")
    .unwrap();
    report.files[0].score = 55;
    report.files[0].severity = Severity::Malicious;
    report.root = PathBuf::from(&value);
    report.files[0].path = PathBuf::from(&value);
    report.files[0].findings.push(Finding {
        engine: value.clone(),
        rule_id: value.clone(),
        offset: Some(u64::MAX),
        explanation: value,
    });
    let json = render_json(&report);
    assert!(!json.chars().any(|ch| ch.is_control() && ch != '\n'));
    assert!(json.contains("\\u009b"));
    let html = render_html(&report);
    assert!(html.contains("⟦U+009B⟧") && !html.contains('\u{009b}'));
    let csv = render_csv(&report);
    assert!(csv.contains("⟦U+009B⟧") && !csv.contains('\u{009b}'));
    let json = render_threat_json(&report);
    assert!(json.contains("\\u009b") && !json.contains('\u{009b}'));
    let html = render_threat_html(&report);
    assert!(html.contains("⟦U+009B⟧") && !html.contains('\u{009b}'));
    let csv = render_threat_csv(&report);
    assert!(csv.contains("⟦U+009B⟧") && !csv.contains('\u{009b}'));
}

#[cfg(any(windows, unix))]
#[test]
fn invalid_native_filenames_use_the_same_safe_display_across_all_exports() {
    use std::ffi::OsString;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStringExt;
    #[cfg(windows)]
    use std::os::windows::ffi::OsStringExt;

    #[cfg(windows)]
    let names = [
        vec![0xd800],
        vec![0xdc00],
        vec![0xdfff, 0xd800],
        vec![0xd800, 0xd800, 0x0061],
        vec![0xd83d, 0xde00, 0xdc00],
    ]
    .map(|units| OsString::from_wide(&units));
    #[cfg(unix)]
    let names = [
        vec![0xff],
        vec![0xc0, 0xaf],
        vec![0xed, 0xa0, 0x80],
        vec![0xf4, 0x90, 0x80, 0x80],
        vec![0xf0, 0x9f, 0x98, 0x80, 0xff],
    ]
    .map(OsString::from_vec);

    let mut report = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap()
    .scan_bytes("fixture", b"ordinary synthetic text")
    .unwrap();
    report.files[0].score = 55;
    report.files[0].severity = Severity::Malicious;
    for mut name in names {
        name.push("-<probe>,\"quoted\"\r\n\u{202e}😀.txt");
        let expected = name.to_string_lossy().into_owned();
        assert!(expected.contains('\u{fffd}'));
        report.root = PathBuf::from(&name);
        report.files[0].path = PathBuf::from(name);
        report.files[0].intelligence.iocs.indicators = vec![crate::ioc::Indicator {
            kind: crate::ioc::IndicatorKind::Url,
            value: expected.clone(),
            source: "original",
            decoded_source: None,
            offset: None,
        }];
        let mut encoded = String::new();
        super::json_string(&mut encoded, &expected);
        for json in [render_json(&report), render_threat_json(&report)] {
            assert!(json.matches(&encoded).count() >= 3);
            assert_eq!(decode_json_string(&encoded), expected);
        }
        let mut visible = String::new();
        super::html_text(&mut visible, &expected);
        for html in [render_html(&report), render_threat_html(&report)] {
            assert!(html.contains(&visible));
            assert!(!html.contains("<probe>") && !html.contains('\u{202e}'));
        }
        let visible = expected.replace('\u{202e}', "⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧");
        for csv in [render_csv(&report), render_threat_csv(&report)] {
            let rows = csv_records(&csv);
            assert!(rows.iter().all(|row| row.len() == 15));
            assert_eq!(rows[1][2], visible);
            assert_eq!(rows[2][11], visible);
        }
    }
}

#[test]
fn audit_and_file_evidence_round_trip_localized_paths_and_explanations() {
    let mut report = adversarial_report();
    let path = r"C:\Отчёты & logs\файл,1.pdf";
    let message = "Объект /ObjStm, проверка \"PDF\" & <review>";
    let location = r"C:\Задачи\A & B, 2";
    report.files[0].path = path.into();
    report.files[0].findings.truncate(1);
    report.files[0].findings[0].explanation = message.into();
    report.live_process_audit = Some(crate::system_health::Audit {
        observations: vec![crate::system_health::Observation {
            rule_id: "task.suspicious_action".into(),
            location: location.into(),
            explanation: message.into(),
        }],
        issues: vec!["=inert".into()],
        ..Default::default()
    });
    let rows = csv_records(&render_csv(&report));
    for (kind, expected) in [("finding", path), ("audit", location)] {
        let row = rows.iter().find(|r| r[1] == kind).unwrap();
        assert_eq!(row[2], expected);
        assert_eq!(row[14], message);
    }
    assert_eq!(
        rows.iter().find(|r| r[1] == "audit_issue").unwrap()[14],
        "'=inert"
    );
    let html = render_html(&report);
    let json = render_json(&report);
    for value in [path, location, message] {
        let mut encoded = String::new();
        super::json_string(&mut encoded, value);
        assert!(json.contains(&encoded));
        assert_eq!(decode_json_string(&encoded), value);
        let mut visible = String::new();
        super::html_text(&mut visible, value);
        assert!(html.contains(&visible));
    }
    assert!(!html.contains("<review>"));
}

#[test]
fn deterministic_filename_and_ioc_fuzz_round_trips_all_export_contexts() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    let mut report = scanner.scan_bytes("fixture", b"ordinary text").unwrap();
    report.files[0].score = 55;
    report.files[0].severity = Severity::Malicious;
    let alphabet: Vec<char> = (0..=159)
        .filter_map(char::from_u32)
        .chain("éя界😀\u{2028}\u{2029}\u{202e}\u{2066}\u{2069}\u{feff}\u{200d}".chars())
        .collect();
    let prefixes = [
        "=1",
        "+1",
        "-1",
        "@SUM",
        " \t=1",
        "\u{200d}=1",
        "\u{2060}=1",
        "",
    ];
    let mut seed = 0x60c0_ffee_u32;
    for case in 0..256 {
        let mut text = format!("{}safe,<img data-probe=\"inert\">\r\n", prefixes[case % 8]);
        for _ in 0..case % 113 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            text.push(alphabet[seed as usize % alphabet.len()]);
        }
        report.root = PathBuf::from(&text);
        let file = &mut report.files[0];
        file.path = report.root.clone();
        file.findings = vec![Finding {
            engine: text.clone(),
            rule_id: text.clone(),
            offset: Some(u64::MAX),
            explanation: text.clone(),
        }];
        file.intelligence.format_summary = vec![(text.clone(), text.clone())];
        file.intelligence.disassembly = vec![crate::DisassemblySummary {
            format: text.clone(),
            architecture: text.clone(),
            file_offset: 0,
            analyzed_bytes: 1,
            instruction_count: 1,
            basic_block_count: 1,
            control_flow_edges: 0,
            cyclomatic_complexity: 1,
            truncated: false,
        }];
        file.intelligence.sections = vec![crate::SectionEntropy {
            name: text.clone(),
            offset: 0,
            size: 1,
            millibits: 8000,
        }];
        file.intelligence.entry_instructions = vec![crate::EntryInstruction {
            offset: 0,
            address: u64::MAX,
            bytes: text.clone(),
            kind: text.clone(),
            target: Some(u64::MAX),
        }];
        file.intelligence.iocs.decoded = vec![crate::parsers::script::DecodedSource {
            transform: text.clone(),
            depth: 1,
            parent: None,
            text: text.clone(),
        }];
        file.intelligence.iocs.indicators = vec![crate::ioc::Indicator {
            kind: crate::ioc::IndicatorKind::Url,
            value: text.clone(),
            source: "original",
            decoded_source: None,
            offset: Some(u64::MAX),
        }];
        file.intelligence.phishing_iocs = vec![crate::PhishingIoc {
            format: text.clone(),
            value: text.clone(),
            offset: None,
            indicators: vec![text.clone()],
        }];
        report.issues = vec![crate::ScanIssue {
            path: PathBuf::from(&text),
            operation: text.clone(),
            kind: io::ErrorKind::Other,
            message: text.clone(),
        }];

        let mut encoded = String::new();
        super::json_string(&mut encoded, &text);
        assert_eq!(decode_json_string(&encoded), text);
        let json = render_json(&report);
        assert!(json.matches(&encoded).count() >= 19);
        let html = render_html(&report);
        assert!(!html.contains("<img data-probe"));
        assert!(!html.contains('\u{202e}'));
        assert!(
            !html
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\r' | '\n' | '\t'))
        );
        assert!(html.contains("&lt;img data-probe=&quot;inert&quot;&gt;"));
        for attribute in ["data-engine=\"", "data-chart-engine=\"", "data-format=\""] {
            let key = html
                .split_once(attribute)
                .unwrap()
                .1
                .split('"')
                .next()
                .unwrap();
            // Independently decode the URI-style keys after HTML parsing. A
            // control marker or normalized newline cannot replace source data.
            let mut decoded = Vec::new();
            let mut bytes = key.as_bytes().iter().copied();
            while let Some(byte) = bytes.next() {
                decoded.push(if byte == b'%' {
                    let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
                    u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap()
                } else {
                    byte
                });
            }
            assert_eq!(String::from_utf8(decoded).unwrap(), text);
        }

        let rows = csv_records(&render_csv(&report));
        assert_eq!(rows.len(), 6);
        assert!(rows.iter().all(|row| row.len() == 15));
        let mut visible = String::new();
        if case % 8 != 7 {
            visible.push('\'');
        }
        for ch in text.chars() {
            if let Some(marker) = super::bidi_marker(ch) {
                visible.push_str(marker);
            } else if ch.is_control() && !matches!(ch, '\r' | '\n' | '\t') {
                visible.push_str(&format!("⟦U+{:04X}⟧", ch as u32));
            } else {
                visible.push(ch);
            }
        }
        for row in rows.iter().skip(1) {
            assert_eq!(row[2], visible, "path changed CSV columns in case {case}");
        }
        assert_eq!(rows[2][8], visible);
        assert_eq!(rows[2][9], visible);
        assert_eq!(rows[2][13], u64::MAX.to_string());
        assert_eq!(rows[2][14], visible);
        assert_eq!(rows[3][11], visible);
        assert_eq!(rows[4][12], visible);
        assert_eq!(rows[5][14], visible);

        let json = render_threat_json(&report);
        assert!(json.contains("\"view\": \"threats\""));
        assert!(json.matches(&encoded).count() >= 19);
        let html = render_threat_html(&report);
        assert!(!html.contains("<img data-probe"));
        assert!(html.contains("&lt;img data-probe=&quot;inert&quot;&gt;"));
        assert!(!html.chars().any(|ch| super::bidi_marker(ch).is_some()));
        assert!(
            !html
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\r' | '\n' | '\t'))
        );
        let threat_rows = csv_records(&render_threat_csv(&report));
        assert_eq!(threat_rows.len(), rows.len());
        for (index, (threat, full)) in threat_rows.iter().zip(&rows).enumerate() {
            assert_eq!(threat.len(), 15);
            for column in 0..15 {
                let expected = if index > 0 && column == 1 && full[1] != "issue" {
                    format!("threat_{}", full[1])
                } else {
                    full[column].clone()
                };
                assert_eq!(
                    threat[column], expected,
                    "case {case}, row {index}, column {column}"
                );
            }
        }
    }
}

#[test]
fn all_writers_handle_short_writes_zero_writes_and_flush_failures() {
    struct Writer {
        bytes: Vec<u8>,
        max: usize,
        fail_flush: bool,
    }
    impl io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let count = bytes.len().min(self.max);
            self.bytes.extend_from_slice(&bytes[..count]);
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(())
            }
        }
    }
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan_bytes("short-write", b"ordinary text")
        .unwrap();
    for (write, expected) in [
        (
            write_json::<Writer> as fn(&crate::ScanReport, &mut Writer) -> io::Result<()>,
            render_json(&report),
        ),
        (write_html::<Writer>, render_html(&report)),
        (write_csv::<Writer>, render_csv(&report)),
        (write_threat_json::<Writer>, render_threat_json(&report)),
        (write_threat_html::<Writer>, render_threat_html(&report)),
        (write_threat_csv::<Writer>, render_threat_csv(&report)),
    ] {
        for (max, fail_flush, error) in [
            (7, false, None),
            (0, false, Some(io::ErrorKind::WriteZero)),
            (7, true, Some(io::ErrorKind::BrokenPipe)),
        ] {
            let mut writer = Writer {
                bytes: Vec::new(),
                max,
                fail_flush,
            };
            let result = write(&report, &mut writer);
            assert_eq!(result.err().map(|error| error.kind()), error);
            if error.is_none() {
                assert_eq!(writer.bytes, expected.as_bytes());
            }
        }
    }
}

#[test]
fn failed_exports_never_retry_buffered_evidence_during_cleanup() {
    struct FailOnce {
        accepted: usize,
        remaining: usize,
        failed: bool,
        calls_after_failure: usize,
        zero_write: bool,
    }
    impl io::Write for FailOnce {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.failed {
                self.calls_after_failure += 1;
                return Ok(bytes.len());
            }
            if self.remaining == 0 {
                self.failed = true;
                return if self.zero_write {
                    Ok(0)
                } else {
                    Err(io::ErrorKind::BrokenPipe.into())
                };
            }
            let count = self.remaining.min(bytes.len()).min(97);
            self.remaining -= count;
            self.accepted += count;
            Ok(count)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.failed {
                self.calls_after_failure += 1;
            }
            Ok(())
        }
    }

    let report = adversarial_report();
    for write in [
        write_json::<FailOnce> as fn(&crate::ScanReport, &mut FailOnce) -> io::Result<()>,
        write_html::<FailOnce>,
        write_csv::<FailOnce>,
        write_threat_json::<FailOnce>,
        write_threat_html::<FailOnce>,
        write_threat_csv::<FailOnce>,
    ] {
        for zero_write in [false, true] {
            for remaining in [0, 17, 16_400] {
                let mut writer = FailOnce {
                    accepted: 0,
                    remaining,
                    failed: false,
                    calls_after_failure: 0,
                    zero_write,
                };
                assert_eq!(
                    write(&report, &mut writer).unwrap_err().kind(),
                    if zero_write {
                        io::ErrorKind::WriteZero
                    } else {
                        io::ErrorKind::BrokenPipe
                    }
                );
                assert_eq!(writer.accepted, remaining);
                assert_eq!(
                    writer.calls_after_failure, 0,
                    "failed exports must stop I/O"
                );
            }
        }
    }
}

#[test]
fn json_evidence_is_safe_in_html_raw_text_and_round_trips_exactly() {
    let text = "</ScRiPt><script data-probe=\"inert\">&<!--\u{202e}\u{2028}\u{2029}界";
    let mut encoded = String::new();
    super::json_string(&mut encoded, text);
    assert!(!encoded.contains(['<', '>', '&', '\u{202e}', '\u{2028}', '\u{2029}']));
    assert_eq!(decode_json_string(&encoded), text);
    let mut streamed = Vec::new();
    super::write_json_string(&mut streamed, text).unwrap();
    assert_eq!(streamed, encoded.as_bytes());

    let mut report = adversarial_report();
    report.root = PathBuf::from(text);
    report.files[0].findings[0].explanation = text.into();
    let json = render_json(&report);
    assert!(!json.contains(['<', '>', '&']));
    assert!(json.contains(&encoded));
}

#[test]
fn failed_html_sinks_stop_before_formatting_later_evidence() {
    struct StopAt {
        marker: &'static str,
        failed: bool,
        later_evidence: usize,
    }
    impl super::HtmlOutput for StopAt {
        fn push_str(&mut self, text: &str) {
            if self.failed && text.contains("unvisited-") {
                self.later_evidence += 1;
            }
            self.failed |= text.contains(self.marker);
        }

        fn push(&mut self, ch: char) {
            self.push_str(ch.encode_utf8(&mut [0; 4]));
        }

        fn failed(&self) -> bool {
            self.failed
        }
    }

    let mut report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan_bytes("first-file", b"ordinary text")
        .unwrap();
    report.root = "root-marker".into();
    report.files[0].score = 55;
    report.files[0].severity = Severity::Malicious;
    report.files[0].findings = (0..128)
        .map(|index| Finding {
            engine: "synthetic".into(),
            rule_id: "probe".into(),
            offset: None,
            explanation: if index == 0 {
                "evidence-marker".into()
            } else {
                format!("unvisited-evidence-{index}")
            },
        })
        .collect();
    let mut second = report.files[0].clone();
    second.path = "unvisited-file".into();
    report.files.push(second);
    for marker in ["root-marker", "first-file", "evidence-marker"] {
        let mut output = StopAt {
            marker,
            failed: false,
            later_evidence: 0,
        };
        for render in [
            super::render_html_into::<StopAt>,
            super::compact::render_into::<StopAt>,
        ] {
            output.failed = false;
            output.later_evidence = 0;
            render(&report, &mut output);
            assert!(output.failed, "the sink must reach {marker}");
            assert_eq!(output.later_evidence, 0, "stop formatting after {marker}");
        }
    }
}

#[test]
fn html_escaping_stops_inside_a_field_at_the_first_failed_write() {
    struct StopAfter {
        calls: usize,
        stop: usize,
    }
    impl super::HtmlOutput for StopAfter {
        fn push_str(&mut self, _: &str) {
            self.calls += 1;
        }

        fn push(&mut self, _: char) {
            self.calls += 1;
        }

        fn failed(&self) -> bool {
            self.calls >= self.stop
        }
    }
    for text in ["plain<&>", "plain\u{202e}", "plain\u{0000}"] {
        let text = text.repeat(16_384);
        for stop in 0..8 {
            for limited in [false, true] {
                let mut output = StopAfter { calls: 0, stop };
                if limited {
                    assert!(!super::html_text_limited(&mut output, &text, 4096));
                } else {
                    super::html_text(&mut output, &text);
                }
                assert_eq!(output.calls, stop, "stop inside {text:.16?}");
            }
        }
    }
}

#[test]
fn untrusted_format_groups_are_bounded_while_detail_rows_remain_available() {
    let mut report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan_bytes("formats", b"ordinary text")
        .unwrap();
    let intel = &mut report.files[0].intelligence;
    intel.disassembly = (0..70)
        .map(|index| crate::DisassemblySummary {
            format: format!("code-format-{index}"),
            architecture: "x64".into(),
            file_offset: 0,
            analyzed_bytes: 1,
            instruction_count: 1,
            basic_block_count: 1,
            control_flow_edges: 0,
            cyclomatic_complexity: 1,
            truncated: false,
        })
        .collect();
    intel.phishing_iocs = (0..70)
        .map(|index| crate::PhishingIoc {
            format: format!("document-format-{index}"),
            value: format!("https://example.invalid/{index}"),
            offset: None,
            indicators: Vec::new(),
        })
        .collect();
    let html = render_html(&report);
    assert_eq!(html.matches("<option value=\"code-format-").count(), 64);
    assert_eq!(html.matches("<option value=\"document-format-").count(), 64);
    assert!(html.contains("Additional code format groups were omitted"));
    assert!(html.contains("Additional document format groups were omitted"));
    assert!(html.contains("data-format=\"code-format-69\""));
    assert!(html.contains("data-format=\"document-format-69\""));
}
