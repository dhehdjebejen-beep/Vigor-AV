//! Inert Windows application controls; candidates and hashes confer no trust.
#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../tests/support/pe.rs"]
mod pe;

use crate::{
    FileStatus, ScanConfig, Scanner, Severity,
    hashes::{StreamingHasher, TlshHasher, authentihash, authentihash_reader, imphash},
    ioc::{self, IndicatorKind},
    parsers::pe::{PeAnalyzer, calculate_imphash},
};
use std::io::Cursor;

#[test]
fn sprint88_manifest_identity_controls_keep_zero_alerts_and_exact_hashes_in_all_profiles() {
    use crate::{
        ScanProfile,
        hashes::{authentihash_bytes, authentihash_reader_bytes_with_buffer, imphash_bytes},
    };
    let scanners = [
        ScanProfile::QuickTriage,
        ScanProfile::SmartScan,
        ScanProfile::DeepForensics,
    ]
    .map(|profile| {
        Scanner::new(ScanConfig {
            profile,
            threads: 1,
            ..ScanConfig::default()
        })
        .unwrap()
    });
    let controls = [
        (
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                63, 116, 59, 42, 42, 125, 122, 44, 63, 40, 41, 51, 53, 52, 103, 125, 111, 116, 107,
                116, 106, 116, 106, 125, 122, 117, 100
            ]),
            0,
        ),
        (
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                63, 116, 59, 42, 42, 125, 122, 44, 63, 40, 41, 51, 53, 52, 103, 125, 111, 116, 107,
                116, 106, 116, 106, 125, 122, 117, 100, 122, 57, 53, 55, 42, 53, 52, 63, 52, 46,
                116, 63, 34, 59, 55, 42, 54, 63, 116, 59, 42, 42, 122, 111, 116, 107, 116, 106,
                116, 106
            ]),
            2,
        ),
        (
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41,
                116, 51, 52, 44, 59, 54, 51, 62, 117, 57, 53, 52, 60, 51, 61, 125, 122, 44, 63, 40,
                41, 51, 53, 52, 103, 125, 111, 116, 107, 116, 106, 116, 106, 125, 122, 117, 100
            ]),
            2,
        ),
        (
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59, 54, 51, 62, 96,
                110, 110, 105, 125, 122, 44, 63, 40, 41, 51, 53, 52, 103, 125, 107, 99, 104, 116,
                106, 116, 104, 116, 98, 96, 110, 110, 105, 125, 122, 117, 100
            ]),
            2,
        ),
        (
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                63, 116, 59, 42, 42, 125, 122, 52, 59, 55, 63, 103, 125, 62, 47, 42, 54, 51, 57,
                59, 46, 63, 125, 122, 117, 100
            ]),
            1,
        ),
    ];
    for plus in [false, true] {
        for encoding in 0..3 {
            for (text, count) in controls {
                let mut bytes = pe::with_imports(
                    plus,
                    &[
                        ("KERNEL32.DLL", &["CreateFileW", "CloseHandle"]),
                        ("USER32.dll", &["MessageBoxW"]),
                    ],
                );
                let encoded: Vec<u8> = if encoding == 0 {
                    text.bytes().chain([0]).collect()
                } else {
                    text.encode_utf16()
                        .chain([0])
                        .flat_map(|unit| {
                            if encoding == 1 {
                                unit.to_le_bytes()
                            } else {
                                unit.to_be_bytes()
                            }
                        })
                        .collect()
                };
                bytes[0x1200..0x1200 + encoded.len()].copy_from_slice(&encoded);
                let before = bytes.clone();
                let candidates = ioc::extract(&bytes);
                assert!(
                    candidates.complete,
                    "{plus}/{encoding}/{text}: {candidates:?}"
                );
                assert_eq!(candidates.indicators.len(), count, "{text}: {candidates:?}");
                let mut content = StreamingHasher::new();
                content.update(&bytes);
                let content = content.finalize();
                for scanner in &scanners {
                    let report = scanner
                        .scan_bytes("ordinary-component.exe", &bytes)
                        .unwrap();
                    let file = &report.files[0];
                    assert_eq!(file.status, FileStatus::Scanned);
                    assert_eq!(file.score, 0, "{text}: {:?}", file.findings);
                    assert_eq!(file.severity, Severity::Clean);
                    assert!(file.findings.is_empty());
                    assert_eq!(file.intelligence.iocs, candidates);
                    assert_eq!(file.hashes.as_ref(), Some(&content));
                }
                let image = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
                let raw = imphash_bytes(&image.imports).unwrap();
                assert_eq!(
                    Some(raw.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                    calculate_imphash(&image.imports)
                );
                let normalized = authentihash_bytes(&bytes).unwrap();
                for width in [1, 127, 8192] {
                    assert_eq!(
                        authentihash_reader_bytes_with_buffer(
                            &mut Cursor::new(&bytes),
                            bytes.len() as u64,
                            &mut vec![0; width]
                        ),
                        Ok(normalized)
                    );
                }
                let mut whole = TlshHasher::new();
                whole.update(&bytes);
                let whole = whole.finalize().unwrap();
                let mut chunks = TlshHasher::new();
                chunks.update_chunks(bytes.chunks(17));
                assert_eq!(chunks.finalize(), Some(whole));
                assert_eq!(whole.to_hex().parse(), Ok(whole));
                assert_eq!(whole.distance_with_limit(&whole, true, 0), Some(0));
                assert_eq!(bytes, before);
            }
        }
    }
}

#[test]
fn sprint78_windows_controls_keep_zero_verdicts_and_reusable_hash_parity() {
    use crate::hashes::{authentihash_reader_with_buffer, imphash_bytes};
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    let controls = [
        ("resource:///C:/docs/https://help.invalid/page", 0),
        ("pack:///C:/docs/wss://example.invalid/socket", 0),
        (
            "<assemblyIdentity name='component' version='1.2.3.4' processorArchitecture='amd64' />",
            0,
        ),
        (
            "<assemblyIdentity version='1.2.3.4' language='*' name='ordinary'/>",
            0,
        ),
        (
            "https://updates.invalid/redirect/https://nested.invalid/doc",
            2,
        ),
        ("tcp://192.0.2.8:443", 2),
        ("System.IO microsoft.windows.console.host component.dll", 0),
        ("5.1.0.0", 1),
    ];
    let mut storage = [0xa5; 8192];
    for plus in [false, true] {
        for wide in [false, true] {
            for (text, count) in controls {
                let mut bytes = pe::with_imports(
                    plus,
                    &[
                        ("KERNEL32.DLL", &["CreateFileW", "CloseHandle"]),
                        ("USER32.dll", &["MessageBoxW"]),
                    ],
                );
                let value: Vec<_> = if wide {
                    text.encode_utf16()
                        .chain([0])
                        .flat_map(u16::to_le_bytes)
                        .collect()
                } else {
                    text.bytes().chain([0]).collect()
                };
                bytes[0x1200..0x1200 + value.len()].copy_from_slice(&value);
                let original = bytes.clone();
                let report = scanner.scan_bytes("ordinary-app.exe", &bytes).unwrap();
                let file = &report.files[0];
                assert_eq!(file.status, FileStatus::Scanned);
                assert_eq!(file.score, 0, "{plus}/{wide}/{text}: {:?}", file.findings);
                assert_eq!(file.severity, Severity::Clean);
                assert!(file.findings.is_empty());
                assert_eq!(file.intelligence.iocs, ioc::extract(&bytes));
                assert_eq!(file.intelligence.iocs.indicators.len(), count, "{text}");
                assert!(file.intelligence.iocs.complete);
                let mut content = StreamingHasher::new();
                content.update(&bytes);
                assert_eq!(file.hashes, Some(content.finalize()));
                let image = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
                let raw = imphash_bytes(&image.imports).unwrap();
                let text_digest = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
                assert_eq!(Some(text_digest), calculate_imphash(&image.imports));
                let expected = authentihash(&bytes).unwrap();
                for width in [127, storage.len()] {
                    assert_eq!(
                        authentihash_reader_with_buffer(
                            &mut Cursor::new(&bytes),
                            bytes.len() as u64,
                            &mut storage[..width]
                        ),
                        Ok(expected.clone())
                    );
                }
                let mut whole = TlshHasher::new();
                whole.update(&bytes);
                let mut chunks = TlshHasher::new();
                chunks.update_chunks(bytes.chunks(33));
                assert_eq!(whole.finalize(), chunks.finalize());
                assert_eq!(bytes, original);
            }
        }
    }
}

fn version_block(key: &str, kind: u16, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut block = vec![0; 6];
    block.extend(key.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    block.resize((block.len() + 3) & !3, 0);
    block.extend_from_slice(value);
    for child in children {
        block.resize((block.len() + 3) & !3, 0);
        block.extend_from_slice(child);
    }
    let length = block.len() as u16;
    pe::put16(&mut block, 0, length);
    pe::put16(
        &mut block,
        2,
        (value.len() / if kind == 1 { 2 } else { 1 }) as u16,
    );
    pe::put16(&mut block, 4, kind);
    block
}

fn versioned_app(plus: bool, field: &str, value: &str) -> Vec<u8> {
    let mut bytes = pe::with_imports(plus, &[("KERNEL32.dll", &["CreateFileW", "CloseHandle"])]);
    let value: Vec<_> = value
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let string = version_block(field, 1, &value, &[]);
    let table = version_block("040904B0", 1, &[], &[string]);
    let info = version_block("StringFileInfo", 1, &[], &[table]);
    let mut fixed = vec![0; 52];
    pe::put32(&mut fixed, 0, 0xfeef_04bd);
    let root = version_block("VS_VERSION_INFO", 0, &fixed, &[info]);
    let resource = 0x1000;
    // Three resource levels: type, name and language; all offsets stay relative
    // to the resource directory. The value is a separate RVA-mapped data blob.
    pe::directory(&mut bytes, plus, 2, pe::rva(resource), 88);
    for at in [0, 24, 48] {
        pe::put16(&mut bytes, resource + at + 14, 1);
    }
    for (at, id, next) in [(16, 16, 0x8000_0018), (40, 1, 0x8000_0030), (64, 0x409, 72)] {
        pe::put32(&mut bytes, resource + at, id);
        pe::put32(&mut bytes, resource + at + 4, next);
    }
    pe::put32(&mut bytes, resource + 72, pe::rva(0x1100));
    pe::put32(&mut bytes, resource + 76, root.len() as u32);
    bytes[0x1100..0x1100 + root.len()].copy_from_slice(&root);
    bytes
}

#[test]
fn structured_version_resources_do_not_invent_beacons_or_change_application_hashes() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for plus in [false, true] {
        for field in ["FileVersion", "ProductVersion"] {
            for value in ["5.1.0.0", " 10.2.3.4 ", "192.0.2.8"] {
                let mut bytes = versioned_app(plus, field, value);
                let before = bytes.clone();
                let report = scanner
                    .scan_bytes("synthetic-versioned-app.exe", &bytes)
                    .unwrap();
                let file = &report.files[0];
                assert_eq!(file.score, 0, "{:?}", file.findings);
                assert!(file.findings.is_empty());
                assert!(
                    file.intelligence.iocs.indicators.is_empty(),
                    "{:?}",
                    file.intelligence.iocs
                );
                assert!(file.intelligence.iocs.complete);
                let mut hashes = StreamingHasher::new();
                hashes.update(&bytes);
                assert_eq!(file.hashes, Some(hashes.finalize()));
                assert_eq!(
                    authentihash(&bytes),
                    authentihash_reader(&mut Cursor::new(&bytes), bytes.len() as u64)
                );
                assert_eq!(bytes, before);
                // Identical addresses outside metadata remain independent
                // evidence. No global value cache or IP allowlist is involved.
                let endpoint = format!("{}\0https://{}/config\0", value.trim(), value.trim());
                bytes[0x1800..0x1800 + endpoint.len()].copy_from_slice(endpoint.as_bytes());
                let iocs = ioc::extract(&bytes);
                let ip = iocs
                    .indicators
                    .iter()
                    .find(|i| i.kind == IndicatorKind::Ip)
                    .unwrap();
                assert_eq!(ip.value, value.trim());
                assert_eq!(ip.offset, Some(0x1800));
                assert!(iocs.indicators.iter().any(|i| i.kind == IndicatorKind::Url));
            }
        }
    }
}

#[test]
fn malformed_or_unrelated_version_metadata_cannot_hide_addresses() {
    for plus in [false, true] {
        for (field, value) in [
            ("Comments", "192.0.2.8"),
            ("fileversion", "192.0.2.8"),
            ("FileVersion", "endpoint 192.0.2.8"),
            ("FileVersion", "https://192.0.2.8/config"),
        ] {
            let bytes = versioned_app(plus, field, value);
            assert!(
                ioc::extract(&bytes)
                    .indicators
                    .iter()
                    .any(|i| i.value == "192.0.2.8"),
                "{field}/{value}"
            );
        }
        let original = versioned_app(plus, "FileVersion", "192.0.2.8");
        for (at, value) in [
            (0x100c, 0x0101_0000),                 // Shared resource-entry budget.
            (0x1014, 24),                          // Missing directory bit.
            (0x102c, 0x8000_0018),                 // A cycle, not a language directory.
            (0x1044, 0x8000_0048),                 // Data must be a leaf.
            (0x1044, 73),                          // Unaligned data entry.
            (0x1048, u32::MAX),                    // Invalid data RVA.
            (0x104c, 65537),                       // Resource size ceiling.
            (0x1054, 1),                           // Reserved data field.
            (0x1100, 0),                           // Empty root.
            (0x1128, 0),                           // Invalid fixed-info signature.
            (pe::directories(plus) - 4, u32::MAX), // Impossible directory count.
        ] {
            let mut bytes = original.clone();
            pe::put32(&mut bytes, at, value);
            assert!(
                ioc::extract(&bytes)
                    .indicators
                    .iter()
                    .any(|i| i.value == "192.0.2.8"),
                "{plus}/{at:x}"
            );
        }
        // Every truncated resource and deterministic field corruption is safe
        // to inspect; immutable input is never restored or executed.
        for end in 0x1100..0x1300 {
            let _ = ioc::extract(&original[..end]);
        }
    }
}

#[test]
fn benign_windows_apps_keep_zero_scores_while_retaining_network_evidence_and_hashes() {
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    let controls = [
        "System.IO System.Net microsoft.windows.console.host component.dll app.config app.pdb",
        "<assemblyIdentity name='component' version='1.2.3.4' />",
        "custom+https://artifact.invalid/config runtime.https://artifact.invalid/config",
        "https://telemetry.invalid/config wss://updates.invalid/socket tcp://192.0.2.8:443",
    ];
    for plus in [false, true] {
        for wide in [false, true] {
            for (index, text) in controls.into_iter().enumerate() {
                let mut bytes = pe::with_imports(
                    plus,
                    &[
                        (
                            "KERNEL32.DLL",
                            &["CreateFileW", "CloseHandle", "GetModuleHandleW"],
                        ),
                        ("USER32.dll", &["MessageBoxW", "DispatchMessageW"]),
                    ],
                );
                let encoded = if wide {
                    text.encode_utf16()
                        .chain([0])
                        .flat_map(u16::to_le_bytes)
                        .collect::<Vec<_>>()
                } else {
                    text.as_bytes().iter().copied().chain([0]).collect()
                };
                bytes[0x1200..0x1200 + encoded.len()].copy_from_slice(&encoded);
                let before = bytes.clone();
                let report = scanner
                    .scan_bytes("synthetic-windows-app.exe", &bytes)
                    .unwrap();
                let file = &report.files[0];
                assert_eq!(file.status, FileStatus::Scanned);
                assert_eq!(file.score, 0, "{plus}/{wide}/{index}: {:?}", file.findings);
                assert_eq!(file.severity, Severity::Clean);
                assert!(file.findings.is_empty());
                let iocs = &file.intelligence.iocs;
                assert_eq!(*iocs, ioc::extract(&bytes));
                assert!(iocs.complete, "{plus}/{wide}/{index}: {iocs:?}");
                assert!(iocs.decoded.is_empty());
                if index < 3 {
                    assert!(
                        iocs.indicators.is_empty(),
                        "{plus}/{wide}/{index}: {iocs:?}"
                    );
                } else {
                    assert_eq!(iocs.indicators.len(), 6, "{iocs:?}");
                    assert!(
                        iocs.indicators
                            .iter()
                            .any(|i| i.kind == IndicatorKind::Ip && i.value == "192.0.2.8")
                    );
                }
                let mut hashes = StreamingHasher::new();
                hashes.update(&bytes);
                assert_eq!(file.hashes, Some(hashes.finalize()));
                let image = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
                assert_eq!(imphash(&image.imports), calculate_imphash(&image.imports));
                assert_eq!(
                    authentihash(&bytes),
                    authentihash_reader(&mut Cursor::new(&bytes), bytes.len() as u64)
                );
                let mut whole = TlshHasher::new();
                whole.update(&bytes);
                let mut streamed = TlshHasher::new();
                for chunk in bytes.chunks(33) {
                    streamed.update(chunk);
                }
                assert_eq!(whole.finalize(), streamed.finalize());
                assert_eq!(bytes, before);
            }
        }
    }
}

#[test]
fn sprint80_resource_paths_keep_windows_apps_clean_and_hashes_exact_in_every_profile() {
    use crate::{
        ScanProfile,
        hashes::{authentihash_bytes, authentihash_reader_bytes_with_buffer, imphash_bytes},
    };
    let rules = crate::rules::builtin_rules();
    let scanners = [
        ScanProfile::QuickTriage,
        ScanProfile::SmartScan,
        ScanProfile::DeepForensics,
    ]
    .map(|profile| {
        Scanner::new(ScanConfig {
            profile,
            threads: 1,
            ..ScanConfig::default()
        })
        .unwrap()
        .with_rules(rules.clone())
    });
    for value in [
        crate::masked!([
            40, 63, 41, 53, 47, 40, 57, 63, 96, 117, 117, 117, 25, 96, 117, 62, 53, 57, 41, 117,
            50, 63, 54, 42, 101, 50, 53, 41, 46, 103, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52,
            44, 59, 54, 51, 62
        ]),
        crate::masked!([
            42, 59, 57, 49, 96, 117, 117, 117, 25, 96, 117, 62, 53, 57, 41, 117, 50, 63, 54, 42,
            121, 63, 52, 62, 42, 53, 51, 52, 46, 103, 107, 99, 104, 116, 106, 116, 104, 116, 98
        ]),
        crate::masked!([
            57, 47, 41, 46, 53, 55, 113, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60, 59,
            57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 57, 53, 52, 60, 51, 61, 101, 60, 59, 54,
            54, 56, 59, 57, 49, 103, 53, 46, 50, 63, 40, 116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            40, 47, 52, 46, 51, 55, 63, 116, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60,
            59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 57, 53, 52, 60, 51, 61, 101, 50, 53,
            41, 46, 103, 107, 99, 104, 116, 106, 116, 104, 116, 98
        ]),
        crate::masked!([
            25, 96, 6, 62, 53, 57, 41, 6, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60, 59,
            57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 50, 63, 54, 42
        ]),
        crate::masked!([
            25, 96, 117, 62, 53, 57, 41, 117, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60,
            59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 50, 63, 54, 42, 101, 50, 53, 41, 46,
            103, 107, 99, 104, 116, 106, 116, 104, 116, 98
        ]),
        crate::masked!([
            59, 41, 41, 63, 46, 41, 117, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60, 59,
            57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 60, 51, 54, 63
        ]),
        crate::masked!([
            25, 96, 6, 62, 53, 57, 41, 6, 63, 52, 62, 42, 53, 51, 52, 46, 103, 50, 46, 46, 42, 41,
            96, 117, 117, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 50,
            63, 54, 42
        ]),
    ] {
        for plus in [false, true] {
            for wide in [false, true] {
                for network in [false, true] {
                    let mut bytes = pe::with_imports(
                        plus,
                        &[
                            ("KERNEL32.DLL", &["CreateFileW", "CloseHandle"]),
                            ("USER32.dll", &["MessageBoxW"]),
                        ],
                    );
                    let endpoint = crate::masked!([
                        45, 41, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59,
                        54, 51, 62, 117, 41, 53, 57, 49, 63, 46
                    ]);
                    let text = if network {
                        format!("{value} {endpoint}")
                    } else {
                        value.to_owned()
                    };
                    let encoded: Vec<_> = if wide {
                        text.encode_utf16()
                            .chain([0])
                            .flat_map(u16::to_le_bytes)
                            .collect()
                    } else {
                        text.bytes().chain([0]).collect()
                    };
                    bytes[0x1200..0x1200 + encoded.len()].copy_from_slice(&encoded);
                    let original = bytes.clone();
                    let iocs = ioc::extract(&bytes);
                    assert!(iocs.complete, "{value}/{plus}/{wide}: {iocs:?}");
                    assert_eq!(
                        iocs.indicators.len(),
                        usize::from(network) * 2,
                        "{value}: {iocs:?}"
                    );
                    if network {
                        let url = iocs
                            .indicators
                            .iter()
                            .find(|i| i.kind == IndicatorKind::Url)
                            .unwrap();
                        assert_eq!(url.value, endpoint);
                        assert_eq!(url.source, "original");
                        assert_eq!(
                            url.offset,
                            (!wide).then_some((0x1200 + value.len() + 1) as u64)
                        );
                    }
                    let image = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
                    assert_eq!(
                        imphash_bytes(&image.imports).map(|digest| digest
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()),
                        calculate_imphash(&image.imports)
                    );
                    let raw = authentihash_bytes(&bytes).unwrap();
                    let mut storage = [0; 127];
                    assert_eq!(
                        authentihash_reader_bytes_with_buffer(
                            &mut Cursor::new(&bytes),
                            bytes.len() as u64,
                            &mut storage
                        ),
                        Ok(raw)
                    );
                    let mut whole = TlshHasher::new();
                    whole.update(&bytes);
                    let expected = whole.finalize().unwrap();
                    for width in [4, 7, 64, 127] {
                        let mut chunks = TlshHasher::new();
                        chunks.update_chunks(bytes.chunks(width));
                        assert_eq!(chunks.finalize(), Some(expected));
                    }
                    let mut content = StreamingHasher::new();
                    content.update(&bytes);
                    let expected_hashes = content.finalize();
                    for scanner in &scanners {
                        let report = scanner
                            .scan_bytes("ordinary-component.exe", &bytes)
                            .unwrap();
                        assert!(report.issues.is_empty());
                        let file = &report.files[0];
                        assert_eq!(file.status, FileStatus::Scanned);
                        assert_eq!(file.score, 0, "{value}/{plus}/{wide}: {:?}", file.findings);
                        assert_eq!(file.severity, Severity::Clean);
                        assert!(file.findings.is_empty(), "{:?}", file.findings);
                        assert_eq!(file.hashes.as_ref(), Some(&expected_hashes));
                    }
                    assert_eq!(bytes, original);
                }
            }
        }
    }
}
