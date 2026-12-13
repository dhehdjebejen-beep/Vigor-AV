//! Capability calibration through actual PE parsing and scanner verdicts.
//! Synthetic API payloads stay masked at rest and are decoded only in memory.
use crate::pe;
use vigor_scanner::{
    FileStatus, ScanConfig, ScanProfile, Scanner, Severity,
    db::{HashDatabase, IocRecord},
    hashes::StreamingHasher,
    heuristics::imports::analyze_imports,
    parsers::pe::PeAnalyzer,
};

const PROFILES: [ScanProfile; 3] = [
    ScanProfile::QuickTriage,
    ScanProfile::SmartScan,
    ScanProfile::DeepForensics,
];

fn remote_apis() -> [&'static str; 3] {
    [
        vigor_scanner::masked!([
            13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
        ]),
        vigor_scanner::masked!([
            25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62
        ]),
        vigor_scanner::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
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

fn control(index: usize) -> Vec<u8> {
    let plus = index & 1 != 0;
    let api = remote_apis()[index % 3];
    let library = ["kernel32.dll", "KERNELBASE.DLL"][index / 2 % 2];
    let mut bytes = pe::with_imports(plus, &[(library, &[api; 16])]);
    pe::put32(&mut bytes, pe::PE + 8, 1_700_000_000 + index as u32);
    // Repeated imports and differently encoded copies retain one provenance.
    // Ordinary update endpoints are IOC candidates, not database matches.
    let mut at = 0x1000;
    for _ in 0..16 {
        let value = if index & 4 != 0 {
            api.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        } else {
            api.bytes().chain([0]).collect()
        };
        bytes[at..at + value.len()].copy_from_slice(&value);
        at += value.len();
    }
    let endpoint = b" https://updates.invalid/component ";
    bytes[at..at + endpoint.len()].copy_from_slice(endpoint);
    if index & 8 != 0 {
        // A structurally present certificate does not prove publisher trust.
        let start = bytes.len();
        bytes.resize(start + 16, 0);
        pe::directory(&mut bytes, plus, 4, start as u32, 16);
        pe::put32(&mut bytes, start, 16);
        pe::put16(&mut bytes, start + 4, 0x200);
        pe::put16(&mut bytes, start + 6, 2);
    }
    bytes
}

#[test]
fn lone_import_corpus_has_zero_alerts_across_all_profiles() {
    let scanners = PROFILES.map(scanner);
    let names = [
        "msedge.exe",
        "Teams.exe",
        "devenv.exe",
        "claude.exe",
        "component.dll",
        "renamed.exe",
    ];
    for index in 0..260 {
        let bytes = control(index);
        let original = bytes.clone();
        let mut hasher = StreamingHasher::new();
        hasher.update(&bytes);
        let hashes = hasher.finalize();
        let parsed = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
        assert_eq!(analyze_imports(&parsed.imports).score, 0);
        assert_eq!(parsed.score, 0, "control {index}: {:?}", parsed.findings);
        for (profile, scanner) in PROFILES.iter().zip(&scanners) {
            let file = scanner
                .scan_bytes(names[index % names.len()], &bytes)
                .unwrap()
                .files
                .remove(0);
            assert_eq!(file.status, FileStatus::Scanned);
            assert_eq!(file.score, 0, "{profile:?}/{index}: {:?}", file.findings);
            assert_eq!(file.severity, Severity::Clean);
            assert_eq!(file.hashes.as_ref(), Some(&hashes));
            if *profile == ScanProfile::DeepForensics {
                assert!(file.intelligence.iocs.complete);
                assert!(
                    file.intelligence
                        .iocs
                        .indicators
                        .iter()
                        .any(|ioc| ioc.value == "https://updates.invalid/component")
                );
            } else {
                assert!(file.findings.iter().any(|finding| {
                    finding.rule_id.starts_with("triage.process.")
                        && finding.explanation.contains("capability observation only")
                }));
            }
        }
        assert_eq!(bytes, original);
    }
}

#[test]
fn literal_imports_cannot_promote_independent_rule_or_filename_verdicts() {
    for profile in PROFILES {
        for plus in [false, true] {
            let baseline = pe::minimal(plus);
            let bytes = pe::with_imports(plus, &[("kernel32.dll", &remote_apis()[..1])]);
            let scanner = scanner(profile);
            for name in ["invoice.pdf.exe", "invoice\u{202e}.pdf.exe"] {
                let before = scanner.scan_bytes(name, &baseline).unwrap();
                let after = scanner.scan_bytes(name, &bytes).unwrap();
                assert_eq!(after.files[0].score, before.files[0].score);
                assert_eq!(after.files[0].severity, before.files[0].severity);
                assert!(after.files[0].score < 50);
            }
            let mut bytes = bytes;
            let marker = b"independent-alpha independent-beta";
            bytes[0x1800..0x1800 + marker.len()].copy_from_slice(marker);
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
                let file = scanner
                    .clone()
                    .with_rules(vigor_scanner::RuleSet::compile(&source).unwrap())
                    .scan_bytes("component.exe", &bytes)
                    .unwrap()
                    .files
                    .remove(0);
                assert_eq!(file.score, expected, "{profile:?}/{plus}/{severity}");
                assert!(
                    file.findings
                        .iter()
                        .any(|f| f.rule_id == "yara.independent_control")
                );
            }
            let mut hasher = StreamingHasher::new();
            hasher.update(&bytes);
            let hashes = hasher.finalize();
            let database = HashDatabase::new([IocRecord::new(
                &hashes.sha256,
                "synthetic exact-match control",
            )])
            .unwrap();
            let file = scanner
                .with_database(database)
                .scan_bytes("component.exe", &bytes)
                .unwrap()
                .files
                .remove(0);
            assert_eq!(file.score, 100);
            assert_eq!(file.severity, Severity::Critical);
            assert!(file.findings.iter().any(|f| f.rule_id == "db.sha256"));
        }
    }
}
