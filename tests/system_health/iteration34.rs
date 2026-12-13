use crate::support::TestDir;
use std::{fs, path::Path};
use vigor_scanner::{
    RuleSet, ScanConfig, ScanProfile, Scanner, ThreatFamily, hardening,
    system_health::{self as health, processes, registry},
};

fn source(name: &str, severity: &str, family: &str) -> String {
    vigor_scanner::masked!([
        40, 47, 54, 63, 122, 26, 52, 59, 55, 63, 26, 122, 33, 122, 55, 63, 46, 59, 96, 122, 41, 63,
        44, 63, 40, 51, 46, 35, 122, 103, 122, 120, 26, 41, 63, 44, 63, 40, 51, 46, 35, 26, 120,
        122, 57, 59, 46, 63, 61, 53, 40, 35, 122, 103, 122, 120, 26, 60, 59, 55, 51, 54, 35, 26,
        120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 46, 40, 47, 63, 122, 39
    ])
    .replace("@name@", name)
    .replace("@severity@", severity)
    .replace("@family@", family)
}

#[test]
fn scored_categories_ignore_informational_families_in_every_rule_order_and_profile() {
    let rules = [
        source("informational_ransomware", "low", "Ransomware"),
        source("review", "high", "windows;Trojan"),
        source("transfer", "medium", "Downloader"),
    ];
    for profile in [
        ScanProfile::QuickTriage,
        ScanProfile::SmartScan,
        ScanProfile::DeepForensics,
    ] {
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let rule_set = RuleSet::compile(&order.map(|i| rules[i].as_str()).join("\n")).unwrap();
            let report = Scanner::new(ScanConfig {
                threads: 1,
                profile,
                ..Default::default()
            })
            .unwrap()
            .with_rules(rule_set)
            .scan_bytes("ordinary.bin", b"ordinary")
            .unwrap();
            let file = &report.files[0];
            assert_eq!(file.score, 60);
            assert_eq!(file.classification(), Some(ThreatFamily::Trojan));
            assert_eq!(file.findings.len(), 3);
            assert!(file.summary_ru().contains("Оценка: 60/100"));
            assert!(
                vigor_scanner::report::render_json(&report)
                    .contains("\"threat_family\": \"Trojan\"")
            );
            assert!(vigor_scanner::report::render_threat_html(&report).contains("Trojan"));
        }
        for (name, score, family) in [
            ("ordinary.bin", 0, None),
            ("notice.pdf.exe", 20, Some(ThreatFamily::SuspiciousFilename)),
        ] {
            let report = Scanner::new(ScanConfig {
                threads: 1,
                profile,
                ..Default::default()
            })
            .unwrap()
            .with_rules(RuleSet::compile(&rules[0]).unwrap())
            .scan_bytes(name, b"ordinary")
            .unwrap();
            assert_eq!(report.files[0].score, score);
            assert_eq!(report.files[0].classification(), family);
        }
    }
}

#[test]
fn attached_cmd_modes_review_the_first_invocation_and_preserve_argument_privacy() {
    let shell = vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63]);
    let encoded = vigor_scanner::masked!([119, 63, 52, 57]);
    let cmd = Path::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]));
    let path = format!("C:\\Program Files\\Shell\\{shell}");
    for mode in ["/c", "/k", "/C", "/K"] {
        for program in [shell.to_owned(), format!("\"{path}\"")] {
            for arguments in [
                vec![format!("{mode}{program} {encoded} aW5lcnQ=")],
                vec![
                    "/d".into(),
                    "/s".into(),
                    format!("{mode}{program}"),
                    encoded.into(),
                    "aW5lcnQ=".into(),
                ],
            ] {
                let observations = processes::inspect(34, cmd, &arguments);
                assert_eq!(observations.len(), 1, "{arguments:?}");
                assert_eq!(observations[0].rule_id, "process.shell_command");
                assert!(!observations[0].explanation.contains("aW5lcnQ="));
                assert!(!observations[0].location.contains("aW5lcnQ="));
            }
        }
    }
    for arguments in [
        vec![format!("/cecho {shell} {encoded} aW5lcnQ=")],
        vec![format!("/c{shell} -File ordinary.ps1 {encoded} aW5lcnQ=")],
        vec![format!("/c{shell} -WorkingDirectory {encoded} -NoProfile")],
        vec!["/?".into(), format!("/c{shell} {encoded} aW5lcnQ=")],
        vec![
            "ordinary.cmd".into(),
            "/c".into(),
            shell.into(),
            encoded.into(),
        ],
    ] {
        assert!(
            processes::inspect(34, cmd, &arguments).is_empty(),
            "{arguments:?}"
        );
    }
    // Oversized command lines are rejected before tokenization.
    assert!(
        processes::inspect(
            34,
            cmd,
            &[format!("/c{shell} {encoded} {}", "x".repeat(32768))]
        )
        .is_empty()
    );
}

fn recovery_cases() -> Vec<(&'static str, Vec<u8>)> {
    let mut snapshot = health::Snapshot::defaults();
    snapshot.0[0] = "inert-review-shell.exe".into();
    let entries = [registry::Entry {
        hive: "HKCU".into(),
        key: vigor_scanner::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52,
            62, 53, 45, 41, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 10, 53,
            54, 51, 57, 51, 63, 41, 6, 9, 35, 41, 46, 63, 55
        ])
        .into(),
        name: vigor_scanner::masked!([30, 51, 41, 59, 56, 54, 63, 14, 59, 41, 49, 23, 61, 40])
            .into(),
        value: "dword:1".into(),
    }];
    vec![
        (
            "hosts",
            health::write_masked(vigor_scanner::masked!([
                107, 104, 109, 116, 106, 116, 106, 116, 107, 122, 54, 53, 57, 59, 54, 50, 53, 41,
                46, 87, 80, 106, 116, 106, 116, 106, 116, 106, 122, 47, 42, 62, 59, 46, 63, 116,
                55, 51, 57, 40, 53, 41, 53, 60, 46, 116, 57, 53, 55, 122, 60, 51, 34, 46, 47, 40,
                63, 116, 54, 53, 57, 59, 54, 122, 121, 122, 40, 63, 46, 59, 51, 52, 87, 80
            ]))
            .unwrap(),
        ),
        (
            "policies",
            health::write_masked(&registry::encode(&entries)).unwrap(),
        ),
        ("registry", snapshot.encode().unwrap()),
    ]
}

#[test]
fn every_masked_recovery_target_supports_repeated_reviewed_cycles_and_refuses_corrupt_backups() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (target, original) in recovery_cases() {
        let fixture = TestDir::new("iteration34-cycles");
        let path = fixture.write(format!("{target}.vsh"), &original);
        let pin = hardening::sha256_file(&path).unwrap();
        let mut preserved_backup = None;
        for _ in 0..3 {
            let backup =
                health::repair_target(target, fixture.path(), workspace, &pin.to_uppercase(), true)
                    .unwrap();
            assert_eq!(fs::read(&backup).unwrap(), original);
            let repaired = fs::read(&path).unwrap();
            assert_ne!(repaired, original);
            let repaired_pin = hardening::sha256_file(&path).unwrap();
            let reverse = health::restore_target(
                target,
                fixture.path(),
                workspace,
                &repaired_pin.to_uppercase(),
                &pin.to_uppercase(),
                true,
            )
            .unwrap();
            assert_eq!(fs::read(&path).unwrap(), original);
            assert_eq!(fs::read(reverse).unwrap(), repaired);
            assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 3);
            if let Some(previous) = &preserved_backup {
                assert_eq!(&backup, previous);
            }
            preserved_backup = Some(backup);
        }
        let backup = preserved_backup.unwrap();
        let corrupted = original.iter().copied().chain([0]).collect::<Vec<_>>();
        fs::write(&backup, &corrupted).unwrap();
        assert!(health::repair_target(target, fixture.path(), workspace, &pin, true).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(fs::read(&backup).unwrap(), corrupted);
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 3);
    }
}

#[cfg(windows)]
#[test]
fn failed_fixture_publication_cleans_its_stage_and_retries_with_the_same_backup() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (target, original) in recovery_cases() {
        let fixture = TestDir::new("iteration34-publication");
        let path = fixture.write(format!("{target}.vsh"), &original);
        let pin = hardening::sha256_file(&path).unwrap();
        let held = hardening::open_read_only_regular(&path).unwrap();
        assert!(health::repair_target(target, fixture.path(), workspace, &pin, true).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        // The original and verified backup remain; our failed stage is removed.
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
        drop(held);
        let backup = health::repair_target(target, fixture.path(), workspace, &pin, true).unwrap();
        assert_eq!(fs::read(backup).unwrap(), original);
        assert_ne!(fs::read(&path).unwrap(), original);
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
    }
}
