//! Literal capabilities are evidence to explain, not proof of execution.
//! Payloads are decoded only in memory; installed controls are opened read-only.
use crate::pe;
use vigor_scanner::{
    FileStatus, ScanConfig, ScanProfile, Scanner, Severity,
    db::{HashDatabase, IocRecord},
    hashes::StreamingHasher,
};

fn read_only_sha256(path: &str) -> String {
    use std::{fmt::Write, io::Read};
    let file = std::fs::File::open(path).unwrap_or_else(|error| panic!("{path}: {error}"));
    let length = file.metadata().unwrap().len();
    let mut file = file.take(length);
    let mut hasher = vigor_scanner::hashes::Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .unwrap_or_else(|error| panic!("{path}: {error}"));
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let mut digest = String::with_capacity(64);
    for byte in hasher.finalize() {
        write!(digest, "{byte:02x}").unwrap();
    }
    digest
}

fn markers() -> [&'static [u8]; 8] {
    [
        vigor_scanner::masked_bytes!([
            28, 40, 53, 55, 24, 59, 41, 63, 108, 110, 9, 46, 40, 51, 52, 61
        ]),
        vigor_scanner::masked_bytes!([
            19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52
        ]),
        vigor_scanner::masked_bytes!([30, 53, 45, 52, 54, 53, 59, 62, 9, 46, 40, 51, 52, 61]),
        vigor_scanner::masked_bytes!([
            25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62
        ]),
        vigor_scanner::masked_bytes!([
            13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
        ]),
        vigor_scanner::masked_bytes!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
        vigor_scanner::masked_bytes!([
            8, 47, 52, 46, 51, 55, 63, 116, 61, 63, 46, 8, 47, 52, 46, 51, 55, 63
        ]),
        vigor_scanner::masked_bytes!([15, 8, 22, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40]),
    ]
}

fn scanner(profile: ScanProfile) -> Scanner {
    Scanner::new(ScanConfig {
        profile,
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap()
}

#[test]
fn single_api_imports_and_literal_strings_stay_below_twenty_in_both_fast_profiles() {
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let scanner = scanner(profile);
        for plus in [false, true] {
            for (index, marker) in markers().into_iter().enumerate() {
                let name = std::str::from_utf8(marker).unwrap();
                let mut bytes = if (3..=5).contains(&index) {
                    pe::with_imports(plus, &[("kernel32.dll", &[name])])
                } else {
                    pe::minimal(plus)
                };
                bytes[0x1800..0x1800 + marker.len()].copy_from_slice(marker);
                let before = bytes.clone();
                let report = scanner.scan_bytes("inert-control.exe", &bytes).unwrap();
                let file = &report.files[0];
                assert_eq!(file.status, FileStatus::Scanned);
                assert!(file.score < 20, "{profile:?}/{plus}/{index}: {file:?}");
                assert!(file.severity < Severity::Malicious);
                assert!(file.findings.iter().any(|f| f.engine == "fast-indicators"));
                assert_eq!(bytes, before);
            }
        }
    }
}

#[test]
fn two_hundred_sixty_inert_windows_controls_never_become_malicious_from_literals() {
    let markers = markers();
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let scanner = scanner(profile);
        for index in 0..130 {
            let mut bytes = pe::minimal(index % 2 == 0);
            let marker = markers[index % markers.len()];
            let text = format!("component{index}.dll https://telemetry.invalid/config\0");
            bytes[0x1400..0x1400 + text.len()].copy_from_slice(text.as_bytes());
            // Duplication, casing, and unrelated endpoints cannot corroborate
            // a literal capability. No product/path/publisher allowlist is used.
            for repeat in 0..=index % 8 {
                let start = 0x1800 + repeat * 64;
                for (target, byte) in bytes[start..].iter_mut().zip(marker) {
                    *target = if repeat % 2 == 0 {
                        byte.to_ascii_uppercase()
                    } else {
                        *byte
                    };
                }
            }
            let file = scanner
                .scan_bytes("component.exe", &bytes)
                .unwrap()
                .files
                .remove(0);
            assert!(file.score < 20, "{profile:?}/{index}: {file:?}");
            assert!(file.severity < Severity::Malicious);
        }
    }
}

#[test]
fn all_literal_families_and_repetition_share_one_informational_budget() {
    let mut bytes = pe::minimal(true);
    for _ in 0..260 {
        for marker in markers() {
            bytes.push(0);
            bytes.extend_from_slice(marker);
        }
    }
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let file = scanner(profile)
            .scan_bytes("component.exe", &bytes)
            .unwrap()
            .files
            .remove(0);
        assert!(file.score < 20, "{profile:?}: {file:?}");
        let findings: Vec<_> = file
            .findings
            .iter()
            .filter(|f| f.engine == "fast-indicators")
            .collect();
        assert_eq!(findings.len(), markers().len());
        assert!(findings.iter().all(|f| f.offset.is_some()));
    }
}

#[test]
fn certificate_presence_and_product_paths_never_substitute_for_independent_evidence() {
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let scanner = scanner(profile);
        for plus in [false, true] {
            for certificate in [false, true] {
                let mut bytes = pe::minimal(plus);
                bytes[0x1800..0x1800 + markers()[4].len()].copy_from_slice(markers()[4]);
                if certificate {
                    let start = bytes.len();
                    bytes.resize(start + 16, 0);
                    pe::directory(&mut bytes, plus, 4, start as u32, 16);
                    pe::put32(&mut bytes, start, 16);
                    pe::put16(&mut bytes, start + 4, 0x200);
                    pe::put16(&mut bytes, start + 6, 2);
                }
                let expected = scanner
                    .scan_bytes("control.exe", &bytes)
                    .unwrap()
                    .files
                    .remove(0);
                assert!(expected.score < 20);
                for name in [
                    "msedge.exe",
                    "Teams.exe",
                    "devenv.exe",
                    "claude.exe",
                    r"C:\Windows\System32\component.dll",
                ] {
                    let actual = scanner.scan_bytes(name, &bytes).unwrap().files.remove(0);
                    assert_eq!(actual.score, expected.score, "{name}");
                    assert_eq!(actual.findings, expected.findings, "{name}");
                    assert_eq!(actual.hashes, expected.hashes, "{name}");
                }
            }
        }
    }
}

#[test]
fn independent_hash_and_rule_matches_keep_their_verdicts_with_literal_capabilities() {
    let mut bytes = pe::minimal(true);
    bytes.extend_from_slice(b" independent-alpha independent-beta ");
    bytes.extend_from_slice(markers()[4]);
    let mut hasher = StreamingHasher::new();
    hasher.update(&bytes);
    let hashes = hasher.finalize();
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let database =
            HashDatabase::new([IocRecord::new(&hashes.sha256, "inert exact-match control")])
                .unwrap();
        let file = scanner(profile)
            .with_database(database)
            .scan_bytes("component.exe", &bytes)
            .unwrap()
            .files
            .remove(0);
        assert_eq!(file.score, 100);
        assert_eq!(file.severity, Severity::Critical);
        assert!(file.findings.iter().any(|f| f.rule_id == "db.sha256"));

        // This rule needs two independent inert markers, never an API name.
        let rules = vigor_scanner::RuleSet::compile(
            &[
                "rule independent_control ",
                "{ ",
                "meta: severity = \"high\" ",
                "strings: $a = \"independent-alpha\" $b = \"independent-beta\" ",
                "condition: all of them }",
            ]
            .concat(),
        )
        .unwrap();
        let file = scanner(profile)
            .with_rules(rules)
            .scan_bytes("component.exe", &bytes)
            .unwrap()
            .files
            .remove(0);
        assert!(file.score >= 50);
        assert!(
            file.findings
                .iter()
                .any(|f| f.rule_id == "yara.independent_control")
        );
        assert_eq!(file.hashes.as_ref(), Some(&hashes));
    }
}

#[test]
fn literal_capabilities_preserve_independent_rule_severity_instead_of_promoting_it() {
    let baseline = b"independent-alpha independent-beta";
    let mut capabilities = baseline.to_vec();
    for marker in markers() {
        capabilities.push(0);
        capabilities.extend_from_slice(marker);
    }
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        for (severity, expected) in [("medium", 25), ("high", 60), ("critical", 85)] {
            let source = [
                "rule independent_control ",
                "{ ",
                "meta: severity = \"",
                severity,
                "\" ",
                "strings: $a = \"independent-alpha\" $b = \"independent-beta\" ",
                "condition: all of them }",
            ]
            .concat();
            let scanner =
                scanner(profile).with_rules(vigor_scanner::RuleSet::compile(&source).unwrap());
            let without = scanner.scan_bytes("control.bin", baseline).unwrap();
            let with = scanner.scan_bytes("control.bin", &capabilities).unwrap();
            assert_eq!(without.files[0].score, expected);
            assert_eq!(with.files[0].score, expected, "{profile:?}/{severity}");
            assert_eq!(with.files[0].severity, without.files[0].severity);
            assert_eq!(
                with.files[0]
                    .findings
                    .iter()
                    .filter(|finding| finding.engine == "fast-indicators")
                    .count(),
                markers().len()
            );
        }
    }
}

#[test]
fn literal_capabilities_do_not_promote_independent_filename_warnings() {
    let baseline = pe::minimal(true);
    let mut capabilities = baseline.clone();
    for marker in markers() {
        capabilities.push(0);
        capabilities.extend_from_slice(marker);
    }
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let scanner = scanner(profile);
        for name in ["invoice.pdf.exe", "invoice\u{202e}.pdf.exe"] {
            let without = scanner.scan_bytes(name, &baseline).unwrap();
            let with = scanner.scan_bytes(name, &capabilities).unwrap();
            assert!(without.files[0].score >= 20);
            assert!(without.files[0].score < 50);
            assert_eq!(
                with.files[0].score, without.files[0].score,
                "{profile:?}/{name}"
            );
            assert_eq!(with.files[0].severity, without.files[0].severity);
        }
    }
}

#[test]
fn fast_literal_evidence_keeps_first_offsets_and_explains_its_limitations() {
    let mut bytes = vec![0; 17];
    let mut offsets = Vec::new();
    for marker in markers() {
        offsets.push(bytes.len() as u64);
        bytes.extend(marker.iter().map(u8::to_ascii_uppercase));
        bytes.push(0);
        bytes.extend_from_slice(marker);
        bytes.push(0);
    }
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let file = scanner(profile)
            .scan_bytes("inert-control.bin", &bytes)
            .unwrap()
            .files
            .remove(0);
        assert!(file.score < 20, "{profile:?}: {file:?}");
        let findings: Vec<_> = file
            .findings
            .iter()
            .filter(|finding| finding.engine == "fast-indicators")
            .collect();
        assert_eq!(findings.len(), offsets.len());
        for (finding, offset) in findings.into_iter().zip(&offsets) {
            assert_eq!(finding.offset, Some(*offset));
            assert!(finding.explanation.contains("capability observation only"));
            assert!(
                finding
                    .explanation
                    .contains("without sufficient independent context")
            );
        }
    }
}

#[test]
fn single_process_imports_remain_informational_in_deep_forensics() {
    let scanner = scanner(ScanProfile::DeepForensics);
    for plus in [false, true] {
        for marker in &markers()[3..=5] {
            let name = std::str::from_utf8(marker).unwrap();
            let bytes = pe::with_imports(plus, &[("kernel32.dll", &[name])]);
            let file = scanner
                .scan_bytes("inert-control.exe", &bytes)
                .unwrap()
                .files
                .remove(0);
            assert_eq!(file.status, FileStatus::Scanned);
            assert!(file.score < 20, "{plus}/{name}: {file:?}");
            assert!(file.severity < Severity::Malicious);
        }
    }
}

#[test]
fn complete_process_graphs_and_independent_detections_keep_their_scores() {
    let names = markers();
    let process = [
        vigor_scanner::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
        std::str::from_utf8(names[3]).unwrap(),
        std::str::from_utf8(names[4]).unwrap(),
        std::str::from_utf8(names[5]).unwrap(),
    ];
    let scanner = scanner(ScanProfile::DeepForensics);
    let rules = vigor_scanner::RuleSet::compile(
        &[
            "rule independent_control ",
            "{ ",
            "meta: severity = \"high\" ",
            "strings: $a = \"independent-alpha\" $b = \"independent-beta\" ",
            "condition: all of them }",
        ]
        .concat(),
    )
    .unwrap();
    for plus in [false, true] {
        let mut bytes = pe::with_imports(plus, &[("kernel32.dll", &process)]);
        let marker = b"independent-alpha independent-beta";
        bytes[0x1800..0x1800 + marker.len()].copy_from_slice(marker);
        let before = bytes.clone();
        let report = scanner.scan_bytes("control.exe", &bytes).unwrap();
        let file = &report.files[0];
        assert_eq!(file.score, 15);
        assert_eq!(file.severity, Severity::Suspicious);
        assert!(file.findings.iter().any(|finding| {
            finding.rule_id == "pe.imports.remote_thread_injection" && finding.offset.is_some()
        }));
        let mut hasher = StreamingHasher::new();
        hasher.update(&bytes);
        let hashes = hasher.finalize();
        assert_eq!(file.hashes.as_ref(), Some(&hashes));
        let ruled = scanner
            .clone()
            .with_rules(rules.clone())
            .scan_bytes("control.exe", &bytes)
            .unwrap();
        assert_eq!(ruled.files[0].score, 60);
        assert!(
            ruled.files[0]
                .findings
                .iter()
                .any(|f| f.rule_id == "yara.independent_control")
        );
        let database =
            HashDatabase::new([IocRecord::new(&hashes.sha256, "inert control")]).unwrap();
        let exact = scanner
            .clone()
            .with_database(database)
            .scan_bytes("control.exe", &bytes)
            .unwrap();
        assert_eq!(exact.files[0].score, 100);
        assert_eq!(exact.files[0].severity, Severity::Critical);
        assert_eq!(bytes, before);
    }
}

#[test]
fn installed_windows_controls_keep_fast_literal_scores_clean() {
    // Opt-in input list is created inside the workspace after independently
    // checking installed signatures. Inputs are never copied or executed.
    let Some(list) = std::env::var_os("VIGOR_HEURISTICS_CORPUS") else {
        return;
    };
    let list = std::fs::read_to_string(list).unwrap();
    let mut count = 0;
    let mut failures = Vec::new();
    for path in list
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|p| !p.trim().is_empty())
    {
        let original_hash = read_only_sha256(path);
        for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
            // Large signed desktop bundles are streamed with the same one-MiB
            // buffer, rather than silently skipped by the default size cap.
            let scanner = Scanner::new(ScanConfig {
                profile,
                threads: 1,
                max_file_size: 512 * 1024 * 1024,
                ..ScanConfig::default()
            })
            .unwrap();
            let report = scanner.scan(path).unwrap();
            assert!(report.issues.is_empty(), "{path}: {:?}", report.issues);
            let file = &report.files[0];
            assert_eq!(file.status, FileStatus::Scanned, "{path}");
            assert_eq!(
                file.hashes.as_ref().unwrap().sha256,
                original_hash,
                "{path}"
            );
            if file.score != 0 || file.severity != Severity::Clean {
                failures.push(format!(
                    "{profile:?}/{path}: score={} findings={:?}",
                    file.score,
                    file.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
                ));
            }
            eprintln!(
                "{profile:?}: {path}: score={} findings={}",
                file.score,
                file.findings.len()
            );
            count += 1;
        }
        assert_eq!(read_only_sha256(path), original_hash, "{path}");
    }
    assert!(count > 0, "installed control list must not be empty");
    assert!(
        failures.is_empty(),
        "{} of {count} scans produce false alerts:\n{}",
        failures.len(),
        failures.join("\n")
    );
    eprintln!("Installed controls: {count} scans, zero scores and zero alerts");
}
