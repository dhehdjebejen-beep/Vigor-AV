//! Exercise the complete import vocabulary through real scanner verdicts.
//! The vocabulary is decoded in memory; no synthetic executable is written.
use super::*;
use crate::{FileStatus, ScanConfig, ScanProfile, Scanner, Severity};

#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../../tests/support/pe.rs"]
mod pe;

#[test]
fn every_lone_import_stays_clean_across_encodings_certificates_and_profiles() {
    let profiles = [
        ScanProfile::QuickTriage,
        ScanProfile::SmartScan,
        ScanProfile::DeepForensics,
    ];
    let scanners = profiles.map(|profile| {
        Scanner::new(ScanConfig {
            profile,
            threads: 1,
            ..ScanConfig::default()
        })
        .unwrap()
    });
    for api in signatures::definitions() {
        let library = match api.family {
            Library::Kernel => "KERNELBASE.DLL",
            Library::Advapi => "ADVAPI32.DLL",
            Library::Native => "NTDLL.DLL",
            Library::User => "USER32.DLL",
        };
        for plus in [false, true] {
            for certificate in [false, true] {
                let mut bytes = pe::with_imports(plus, &[(library, &[api.name; 8])]);
                // ASCII, UTF-16, and repeated IAT entries share provenance.
                let mut at = 0x1800;
                for _ in 0..8 {
                    for value in [
                        api.name.bytes().chain([0]).collect::<Vec<_>>(),
                        api.name
                            .encode_utf16()
                            .chain([0])
                            .flat_map(u16::to_le_bytes)
                            .collect(),
                    ] {
                        bytes[at..at + value.len()].copy_from_slice(&value);
                        at += value.len();
                    }
                }
                // A plausible endpoint and certificate table do not establish
                // a database hit or a valid/invalid publisher signature.
                let endpoint = b" https://updates.invalid/component ";
                bytes[at..at + endpoint.len()].copy_from_slice(endpoint);
                if certificate {
                    let at = bytes.len();
                    bytes.resize(at + 16, 0);
                    pe::directory(&mut bytes, plus, 4, at as u32, 16);
                    pe::put32(&mut bytes, at, 16);
                    pe::put16(&mut bytes, at + 4, 0x200);
                    pe::put16(&mut bytes, at + 6, 2);
                }
                let original = bytes.clone();
                let mut hasher = crate::hashes::StreamingHasher::new();
                hasher.update(&bytes);
                let hashes = hasher.finalize();
                for (profile, scanner) in profiles.iter().zip(&scanners) {
                    let report = scanner.scan_bytes("component.exe", &bytes).unwrap();
                    let file = &report.files[0];
                    assert_eq!(file.status, FileStatus::Scanned);
                    assert_eq!(
                        file.score, 0,
                        "{profile:?}/{plus}/{certificate}/{library}!{}: {:?}",
                        api.name, file.findings
                    );
                    assert_eq!(file.severity, Severity::Clean);
                    assert_eq!(file.hashes.as_ref(), Some(&hashes));
                    assert!(!file.findings.iter().any(|f| f.engine == "pe-imports"));
                }
                assert_eq!(bytes, original);
            }
        }
    }
}

#[test]
fn application_names_and_certificate_presence_cannot_hide_independent_detections() {
    use crate::db::{HashDatabase, IocRecord};

    // Build the complete graph from the runtime-decoded vocabulary. No API
    // payload is stored unmasked, and no executable fixture is written to disk.
    let names: Vec<_> = [
        Capability::OpenProcess,
        Capability::AllocateRemote,
        Capability::WriteRemote,
        Capability::RemoteThread,
    ]
    .into_iter()
    .map(|role| {
        signatures::definitions()
            .iter()
            .find(|api| api.family == Library::Kernel && api.capability == role)
            .unwrap()
            .name
    })
    .collect();

    for plus in [false, true] {
        for certificate in [false, true] {
            let mut bytes = pe::with_imports(plus, &[("KERNELBASE.DLL", &names)]);
            if certificate {
                // Table presence is structural metadata, never verified trust.
                let at = bytes.len();
                bytes.resize(at + 16, 0);
                pe::directory(&mut bytes, plus, 4, at as u32, 16);
                pe::put32(&mut bytes, at, 16);
                pe::put16(&mut bytes, at + 4, 0x200);
                pe::put16(&mut bytes, at + 6, 2);
            }
            let original = bytes.clone();
            let mut hasher = crate::hashes::StreamingHasher::new();
            hasher.update(&bytes);
            let hashes = hasher.finalize();

            for profile in [
                ScanProfile::QuickTriage,
                ScanProfile::SmartScan,
                ScanProfile::DeepForensics,
            ] {
                let scanner = Scanner::new(ScanConfig {
                    profile,
                    threads: 1,
                    ..ScanConfig::default()
                })
                .unwrap();
                let database = HashDatabase::new([IocRecord::new(
                    &hashes.sha256,
                    "synthetic exact-match control",
                )])
                .unwrap();
                let known = scanner.clone().with_database(database);
                for name in [
                    "msedge.exe",
                    "Teams.exe",
                    "devenv.exe",
                    "claude.exe",
                    "renamed.exe",
                ] {
                    let report = scanner.scan_bytes(name, &bytes).unwrap();
                    let file = &report.files[0];
                    let expected = if profile == ScanProfile::DeepForensics {
                        15
                    } else {
                        0
                    };
                    assert_eq!(file.status, FileStatus::Scanned);
                    assert_eq!(
                        file.score, expected,
                        "{profile:?}/{plus}/{certificate}/{name}: {:?}",
                        file.findings
                    );
                    assert_eq!(file.severity, Severity::from_score(expected));
                    assert_eq!(file.hashes.as_ref(), Some(&hashes));
                    if profile == ScanProfile::DeepForensics {
                        assert!(file.findings.iter().any(|finding| {
                            finding.rule_id == "pe.imports.remote_thread_injection"
                                && finding.offset.is_some()
                        }));
                    }

                    let matched = known.scan_bytes(name, &bytes).unwrap();
                    let file = &matched.files[0];
                    assert_eq!(file.status, FileStatus::Scanned);
                    assert_eq!(file.score, 100, "{profile:?}/{plus}/{certificate}/{name}");
                    assert_eq!(file.severity, Severity::Critical);
                    assert_eq!(file.hashes.as_ref(), Some(&hashes));
                    assert!(
                        file.findings
                            .iter()
                            .any(|finding| finding.rule_id == "db.sha256")
                    );
                }
            }
            assert_eq!(bytes, original);
        }
    }
}
