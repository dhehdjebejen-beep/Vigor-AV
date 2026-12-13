use crate::support;

#[test]
fn iteration31_lolbin_invocations_are_reviewed_without_exposing_commands() {
    use std::path::Path;
    use vigor_scanner::system_health::processes::inspect;
    for (image, args, expected) in [
        (
            vigor_scanner::masked!([40, 63, 61, 41, 44, 40, 105, 104, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([117, 41]),
                vigor_scanner::masked!([
                    117, 51, 96, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116,
                    51, 52, 44, 59, 54, 51, 62, 117, 51, 52, 63, 40, 46, 116, 46, 34, 46
                ]),
                vigor_scanner::masked!([41, 57, 40, 53, 56, 48, 116, 62, 54, 54]),
            ],
            "process.registration_command",
        ),
        (
            vigor_scanner::masked!([40, 47, 52, 62, 54, 54, 105, 104, 116, 63, 34, 63]),
            vec![vigor_scanner::masked!([
                48, 59, 44, 59, 41, 57, 40, 51, 42, 46, 96, 53, 40, 62, 51, 52, 59, 40, 35
            ])],
            "process.library_command",
        ),
        (
            vigor_scanner::masked!([40, 47, 52, 62, 54, 54, 105, 104, 116, 63, 34, 63]),
            vec![vigor_scanner::masked!([
                6, 6, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54, 51, 62, 6, 53, 40, 62,
                51, 52, 59, 40, 35, 116, 62, 54, 54, 118, 31, 52, 46, 40, 35
            ])],
            "process.library_command",
        ),
        (
            vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([117, 57]),
                vigor_scanner::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63]),
                vigor_scanner::masked!([119, 63, 52, 57]),
                vigor_scanner::masked!([27, 27, 103, 103]),
            ],
            "process.shell_command",
        ),
        (
            vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([117, 49]),
                vigor_scanner::masked!([55, 41, 50, 46, 59, 116, 63, 34, 63]),
                vigor_scanner::masked!([
                    50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44,
                    59, 54, 51, 62, 117, 53, 40, 62, 51, 52, 59, 40, 35, 116, 46, 34, 46
                ]),
            ],
            "process.shell_command",
        ),
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let observations = inspect(73, Path::new(image), &args);
        assert_eq!(observations.len(), 1, "{image}");
        assert_eq!(observations[0].rule_id, expected);
        assert!(observations[0].location.starts_with("pid:73 "));
        assert!(!observations[0].explanation.contains("example.invalid"));
        assert!(!observations[0].explanation.contains("AA=="));
    }
    for (image, args) in [
        (
            vigor_scanner::masked!([40, 63, 61, 41, 44, 40, 105, 104, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([117, 41]),
                vigor_scanner::masked!([53, 40, 62, 51, 52, 59, 40, 35, 116, 62, 54, 54]),
            ],
        ),
        (
            vigor_scanner::masked!([40, 63, 61, 41, 44, 40, 105, 104, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([
                    117, 51, 96, 53, 40, 62, 51, 52, 59, 40, 35, 116, 46, 34, 46
                ]),
                vigor_scanner::masked!([41, 57, 40, 53, 56, 48, 116, 62, 54, 54]),
            ],
        ),
        (
            vigor_scanner::masked!([40, 47, 52, 62, 54, 54, 105, 104, 116, 63, 34, 63]),
            vec![vigor_scanner::masked!([
                53, 40, 62, 51, 52, 59, 40, 35, 116, 62, 54, 54, 118, 31, 52, 46, 40, 35
            ])],
        ),
        (
            vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([117, 57]),
                vigor_scanner::masked!([63, 57, 50, 53]),
                vigor_scanner::masked!([
                    50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44,
                    59, 54, 51, 62
                ]),
            ],
        ),
        (
            vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([117, 57]),
                vigor_scanner::masked!([63, 57, 50, 53]),
                vigor_scanner::masked!([
                    42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63, 122, 119, 63, 52, 57,
                    122, 27, 27, 103, 103
                ]),
            ],
        ),
        (
            vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([117, 57]),
                vigor_scanner::masked!([53, 40, 62, 51, 52, 59, 40, 35, 116, 42, 41, 107]),
                vigor_scanner::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63]),
                vigor_scanner::masked!([119, 63, 52, 57]),
            ],
        ),
        (
            vigor_scanner::masked!([56, 40, 53, 45, 41, 63, 40, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63]),
                vigor_scanner::masked!([119, 63, 52, 57]),
                vigor_scanner::masked!([27, 27, 103, 103]),
            ],
        ),
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        assert!(inspect(74, Path::new(image), &args).is_empty(), "{image}");
    }
}
use vigor_scanner::{FileStatus, RuleParser, ScanConfig, ScanProfile, Scanner, ThreatFamily};

fn scanner() -> Scanner {
    Scanner::new(ScanConfig {
        threads: 1,
        profile: ScanProfile::QuickTriage,
        ..ScanConfig::default()
    })
    .unwrap()
}

fn family_rules(label: &str, severity: &str) -> vigor_scanner::RuleSet {
    let source = template()
        .replace("@family@", label)
        .replace("@severity@", severity);
    RuleParser::parse(&source).unwrap()
}

fn template() -> &'static str {
    vigor_scanner::masked!([
        40, 47, 54, 63, 122, 60, 51, 34, 46, 47, 40, 63, 5, 60, 59, 55, 51, 54, 35, 122, 33, 122,
        55, 63, 46, 59, 96, 122, 46, 50, 40, 63, 59, 46, 5, 60, 59, 55, 51, 54, 35, 122, 103, 122,
        120, 26, 60, 59, 55, 51, 54, 35, 26, 120, 122, 41, 63, 44, 63, 40, 51, 46, 35, 122, 103,
        122, 120, 26, 41, 63, 44, 63, 40, 51, 46, 35, 26, 120, 122, 41, 46, 40, 51, 52, 61, 41, 96,
        122, 126, 59, 122, 103, 122, 33, 122, 108, 27, 122, 105, 107, 122, 111, 105, 122, 105, 109,
        122, 39, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39
    ])
}
fn payload() -> &'static [u8] {
    vigor_scanner::masked_bytes!([48, 107, 9, 109])
}

#[test]
fn iteration31_all_categories_are_explainable_and_keep_original_scores() {
    for (label, family) in [
        ("Heuristic", ThreatFamily::Heuristic),
        ("Trojan", ThreatFamily::Trojan),
        ("Ransomware", ThreatFamily::Ransomware),
        ("Dropper", ThreatFamily::Dropper),
        ("Downloader", ThreatFamily::Downloader),
        ("HackTool", ThreatFamily::HackTool),
        ("PUP", ThreatFamily::Pup),
    ] {
        let report = scanner()
            .with_rules(family_rules(label, "high"))
            .scan_bytes("ordinary.bin", payload())
            .unwrap();
        let file = &report.files[0];
        assert_eq!(file.score, 60);
        assert_eq!(file.classification(), Some(family));
        assert!(file.summary_ru().contains(family.as_str()));
        assert!(file.summary_ru().contains("выполнение не подтверждено"));
        let json = vigor_scanner::report::render_json(&report);
        assert!(json.contains(&format!("\"threat_family\": \"{}\"", family.as_str())));
        assert!(json.contains("\"summary_ru\":"));
        assert!(vigor_scanner::report::render_threat_html(&report).contains(family.as_str()));
    }
    let report = scanner().scan_bytes("notice.pdf.exe", payload()).unwrap();
    assert_eq!(
        report.files[0].classification(),
        Some(ThreatFamily::SuspiciousFilename)
    );
    assert_eq!(report.files[0].score, 20);
    let combined = scanner()
        .scan_bytes("notice\u{202e}.pdf.exe", payload())
        .unwrap();
    assert_eq!(combined.files[0].score, 45);
    assert_eq!(
        combined.files[0].classification(),
        Some(ThreatFamily::SuspiciousFilename)
    );
}

#[test]
fn iteration31_weak_loader_capabilities_keep_a_conservative_family() {
    let report = scanner().scan_bytes("ordinary.bin", payload()).unwrap();
    for rule in [
        "pe.imports.reflective_injection",
        "pe.imports.section_injection",
    ] {
        let mut file = report.files[0].clone();
        file.score = 10;
        file.findings.push(vigor_scanner::Finding {
            engine: "pe-imports".into(),
            rule_id: rule.into(),
            offset: None,
            explanation: "Static capability only".into(),
        });
        assert_eq!(file.classification(), Some(ThreatFamily::Heuristic));
    }
}

#[test]
fn iteration31_informational_matches_and_unscanned_files_have_no_family() {
    let informational = template()
        .replace("fixture_family", "ransomware_inventory")
        .replace("@family@", "Trojan")
        .replace("@severity@", "low");
    let filename_only = scanner()
        .with_rules(RuleParser::parse(&informational).unwrap())
        .scan_bytes("notice.pdf.exe", payload())
        .unwrap();
    assert_eq!(
        filename_only.files[0].classification(),
        Some(ThreatFamily::SuspiciousFilename)
    );
    let report = scanner()
        .with_rules(family_rules("Trojan", "low"))
        .scan_bytes("ransomware.txt", payload())
        .unwrap();
    let mut file = report.files[0].clone();
    assert_eq!(file.score, 0);
    assert_eq!(file.classification(), None);
    assert!(file.summary_ru().contains("не гарантирует безопасность"));
    file.score = 60;
    file.status = FileStatus::Skipped(vigor_scanner::SkipReason::Cancelled);
    assert_eq!(file.classification(), None);
    assert!(file.summary_ru().contains("не завершён"));
}

#[test]
fn iteration31_rule_tags_and_behavior_precedence_do_not_depend_on_filename_or_prose() {
    let report = scanner()
        .with_rules(family_rules("script_droppers", "high"))
        .scan_bytes("notice.pdf.exe", payload())
        .unwrap();
    let mut file = report.files[0].clone();
    assert_eq!(file.classification(), Some(ThreatFamily::Dropper));
    file.findings.push(vigor_scanner::Finding {
        engine: "test".into(),
        rule_id: "unrelated".into(),
        offset: None,
        explanation: "Ransomware Trojan arbitrary prose".into(),
    });
    assert_eq!(file.classification(), Some(ThreatFamily::Dropper));
    file.findings.push(vigor_scanner::Finding {
        engine: "script".into(),
        rule_id: "script.ransomware".into(),
        offset: None,
        explanation: String::new(),
    });
    assert_eq!(file.classification(), Some(ThreatFamily::Ransomware));
}

#[test]
fn iteration31_live_repair_cli_refuses_ambiguous_or_unreviewed_requests() {
    let fixture = support::TestDir::new("iteration31-live-cli");
    let sentinel = fixture.write("ordinary.txt", b"ordinary synthetic text");
    for args in [
        vec!["--system-repair", "hosts", "--live"],
        vec!["--system-repair", "registry", "--live", "--confirm"],
        vec![
            "--system-repair",
            "policies",
            "--live",
            "--backup-dir",
            fixture.path().to_str().unwrap(),
        ],
        vec![
            "--system-audit",
            "hosts",
            "--live",
            "--fixture",
            fixture.path().to_str().unwrap(),
        ],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(std::fs::read_dir(fixture.path()).unwrap().count(), 1);
        assert_eq!(
            std::fs::read(&sentinel).unwrap(),
            b"ordinary synthetic text"
        );
    }
}

#[cfg(windows)]
#[test]
fn iteration31_quick_triage_includes_live_audit_and_keeps_file_hashes_separate() {
    let scanner = scanner();
    // Cancellation before discovery must remain cheap and must not claim a full audit.
    scanner.cancellation_token().cancel();
    let cancelled = vigor_scanner::triage::quick_triage_scan(&scanner, None).unwrap();
    assert!(cancelled.cancelled);
    assert!(cancelled.live_process_audit.is_none());
    // Full live observation is covered through the packaged engine regression.
    let audit = vigor_scanner::triage::audit_live_processes();
    assert!(audit.processes_checked > 0);
    assert!(audit.commands_unavailable <= audit.processes_checked);
}
