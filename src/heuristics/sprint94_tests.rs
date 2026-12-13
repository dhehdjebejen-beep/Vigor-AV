//! Assembly display-name controls; all payloads are decoded only in memory.
#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../tests/support/pe.rs"]
mod pe;

use crate::{
    FileStatus, ScanConfig, ScanProfile, Scanner, Severity,
    hashes::{
        StreamingHasher, TlshHasher, authentihash_bytes, authentihash_reader_bytes_with_buffer,
        imphash_bytes,
    },
    ioc::{self, IndicatorKind},
    parsers::pe::{PeAnalyzer, calculate_imphash},
};
use std::io::Cursor;

fn display_name() -> &'static str {
    crate::masked!([
        21, 40, 62, 51, 52, 59, 40, 35, 116, 25, 53, 55, 42, 53, 52, 63, 52, 46, 118, 122, 12, 63,
        40, 41, 51, 53, 52, 103, 111, 116, 107, 116, 106, 116, 106, 118, 122, 25, 47, 54, 46, 47,
        40, 63, 103, 52, 63, 47, 46, 40, 59, 54, 118, 122, 10, 47, 56, 54, 51, 57, 17, 63, 35, 14,
        53, 49, 63, 52, 103, 105, 107, 56, 60, 105, 98, 111, 108, 59, 62, 105, 108, 110, 63, 105,
        111
    ])
}

fn endpoint() -> &'static str {
    crate::masked!([
        45, 41, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59, 54, 51, 62, 117,
        41, 53, 57, 49, 63, 46
    ])
}

fn embed(text: &str, plus: bool, encoding: usize) -> Vec<u8> {
    let mut bytes = pe::with_imports(
        plus,
        &[
            ("KERNEL32.DLL", &["CreateFileW", "CloseHandle", "#12"]),
            ("USER32.dll", &["MessageBoxW"]),
        ],
    );
    let mut payload = vec![0; 2];
    match encoding {
        0 => payload.extend_from_slice(text.as_bytes()),
        1 => payload.extend(text.encode_utf16().flat_map(u16::to_le_bytes)),
        2 => payload.extend(text.encode_utf16().flat_map(u16::to_be_bytes)),
        _ => unreachable!(),
    }
    payload.extend([0; 4]);
    bytes.resize(bytes.len().max(0x1200 + payload.len()), 0);
    bytes[0x1200..0x1200 + payload.len()].copy_from_slice(&payload);
    bytes
}

#[test]
fn complete_display_names_explain_versions_in_ascii_and_both_wide_orders() {
    let template = display_name();
    let fields: Vec<_> = template.split(", ").collect();
    let controls = [
        template.to_owned(),
        template.replace("Version=", "Version = "),
        template.to_ascii_lowercase(),
        template.replace("31bf3856ad364e35", "null"),
        template.replace("neutral", "zh-Hans-CN"),
        format!("{template}, ProcessorArchitecture=AMD64, Retargetable=No, ContentType=Default"),
        format!("{}, {}, {}, {}", fields[0], fields[3], fields[1], fields[2]),
        format!(" \t\"{template}\" "),
    ];
    for text in controls {
        for encoding in 0..3 {
            let report = ioc::extract(&embed(&text, true, encoding));
            assert!(report.complete, "{text}: {report:?}");
            assert!(report.indicators.is_empty(), "{text}: {report:?}");
        }
    }
    // Standalone text has no PE metadata explanation.
    assert!(
        ioc::extract(template.as_bytes())
            .indicators
            .iter()
            .any(|i| i.value == "5.1.0.0")
    );
}

#[test]
fn incomplete_ambiguous_and_invalid_display_names_retain_ip_candidates() {
    let template = display_name();
    let invalid = [
        template.replace(", Culture=neutral", ""),
        template.replace(", PublicKeyToken=31bf3856ad364e35", ""),
        template.replace("31bf3856ad364e35", "short"),
        template.replace("31bf3856ad364e35", "31bf3856ad364e3g"),
        template.replace("neutral", "en--US"),
        template.replace("neutral", "updates.invalid"),
        template.replace("Ordinary.Component", "path=Ordinary.Component"),
        format!("{template}, Version=6.0.0.0"),
        format!("{template}, version=5.1.0.0"),
        format!("{template}, Culture=neutral"),
        format!("{template}, address=5.1.0.0"),
        format!("{template}, ProcessorArchitecture=unknown"),
        format!("{template}, Retargetable=maybe"),
        format!("{template}, ContentType=unknown"),
        format!("{template},"),
        format!("{}.{template}", "a".repeat(4096)),
    ];
    for text in invalid {
        for encoding in 0..3 {
            let report = ioc::extract(&embed(&text, false, encoding));
            assert!(
                report
                    .indicators
                    .iter()
                    .any(|i| i.kind == IndicatorKind::Ip && i.value == "5.1.0.0"),
                "{text}: {report:?}"
            );
        }
    }
}

#[test]
fn independent_endpoints_keep_exact_offsets_after_explained_or_repeated_versions() {
    let template = display_name();
    for text in [
        format!("{template}; 5.1.0.0 {}", endpoint()),
        format!("5.1.0.0; {template}; {}", endpoint()),
        format!("{template}; Version=5.1.0.0 {}", endpoint()),
        format!("{template}; {template}; Version=5.1.0.0 {}", endpoint()),
    ] {
        for encoding in 0..3 {
            let bytes = embed(&text, true, encoding);
            let report = ioc::extract(&bytes);
            assert!(report.complete);
            assert_eq!(report.indicators.len(), 3, "{text}: {report:?}");
            for (kind, value) in [
                (IndicatorKind::Url, endpoint()),
                (IndicatorKind::Domain, "updates.invalid"),
                (IndicatorKind::Ip, "5.1.0.0"),
            ] {
                let indicator = report
                    .indicators
                    .iter()
                    .find(|i| i.kind == kind && i.value == value)
                    .unwrap();
                assert_eq!(indicator.source, "original");
                assert_eq!(indicator.decoded_source, None);
                if encoding == 0 {
                    let at = indicator.offset.unwrap() as usize;
                    assert_eq!(&bytes[at..at + value.len()], value.as_bytes());
                    if kind == IndicatorKind::Ip {
                        // A candidate must come from the independent token.
                        let version = text.find(display_name()).unwrap()
                            + display_name().find("Version=").unwrap()
                            + 8;
                        assert_ne!(at, 0x1202 + version);
                    }
                } else {
                    assert_eq!(indicator.offset, None);
                }
            }
        }
    }
    for value in [endpoint(), "5.1.0.0:443", "[2001:db8::8]:443"] {
        let text = template.replace("5.1.0.0", value);
        assert!(!ioc::extract(&embed(&text, false, 0)).indicators.is_empty());
    }
}

#[test]
fn ordinary_managed_apps_have_zero_alerts_and_exact_hashes_in_every_profile() {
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
        .with_rules(crate::rules::builtin_rules())
    });
    for plus in [false, true] {
        for encoding in 0..3 {
            for network in [false, true] {
                let text = if network {
                    format!("{}; {}", display_name(), endpoint())
                } else {
                    display_name().to_owned()
                };
                let bytes = embed(&text, plus, encoding);
                let original = bytes.clone();
                let iocs = ioc::extract(&bytes);
                assert!(iocs.complete);
                assert_eq!(iocs.indicators.len(), usize::from(network) * 2);
                let mut hasher = StreamingHasher::new();
                hasher.update(&bytes);
                let hashes = hasher.finalize();
                for scanner in &scanners {
                    let report = scanner
                        .scan_bytes("ordinary-managed-app.exe", &bytes)
                        .unwrap();
                    let file = &report.files[0];
                    assert_eq!(file.status, FileStatus::Scanned);
                    assert_eq!(file.score, 0, "{:?}", file.findings);
                    assert_eq!(file.severity, Severity::Clean);
                    assert!(file.findings.is_empty());
                    assert_eq!(file.intelligence.iocs, iocs);
                    assert_eq!(file.hashes.as_ref(), Some(&hashes));
                }
                let image = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
                let imports = imphash_bytes(&image.imports).unwrap();
                assert_eq!(
                    Some(
                        imports
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    ),
                    calculate_imphash(&image.imports)
                );
                let auth = authentihash_bytes(&bytes).unwrap();
                for width in [1, 63, 127, 8192] {
                    assert_eq!(
                        authentihash_reader_bytes_with_buffer(
                            &mut Cursor::new(&bytes),
                            bytes.len() as u64,
                            &mut vec![0; width]
                        ),
                        Ok(auth)
                    );
                }
                let mut whole = TlshHasher::new();
                whole.update(&bytes);
                let whole = whole.finalize().unwrap();
                for width in [1, 4, 17, 127] {
                    let mut chunks = TlshHasher::new();
                    chunks.update_chunks(bytes.chunks(width));
                    assert_eq!(chunks.finalize(), Some(whole));
                }
                assert_eq!(whole.to_hex().parse(), Ok(whole));
                assert_eq!(bytes, original);
            }
        }
    }
}

#[test]
fn display_name_prefixes_and_hostile_mutations_stay_bounded_and_panic_free() {
    let bytes = embed(display_name(), true, 0);
    for end in 0..=bytes.len() {
        let report = ioc::extract(&bytes[..end]);
        assert!(report.indicators.len() <= 256);
        for indicator in report.indicators {
            if let Some(offset) = indicator.offset {
                assert!((offset as usize) < end);
            }
        }
    }
    let mut state = 0x5eed_u32;
    for _ in 0..256 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let mut changed = bytes.clone();
        changed[0x1202 + state as usize % display_name().len()] ^= (state >> 24) as u8;
        assert!(ioc::extract(&changed).indicators.len() <= 256);
    }
}
