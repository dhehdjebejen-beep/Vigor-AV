//! In-memory CLR configuration controls; fixtures remain masked at rest.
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

fn redirect() -> &'static str {
    crate::masked!([
        102, 56, 51, 52, 62, 51, 52, 61, 8, 63, 62, 51, 40, 63, 57, 46, 122, 53, 54, 62, 12, 63,
        40, 41, 51, 53, 52, 103, 125, 106, 116, 106, 116, 106, 116, 106, 119, 111, 116, 107, 116,
        106, 116, 106, 125, 122, 52, 63, 45, 12, 63, 40, 41, 51, 53, 52, 103, 125, 111, 116, 107,
        116, 106, 116, 106, 125, 122, 117, 100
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
fn binding_redirect_context_requires_complete_unique_well_formed_version_pairs() {
    let template = redirect();
    let valid = [
        template.to_owned(),
        template.replace("bindingRedirect", "asm:bindingRedirect"),
        template.replace("0.0.0.0-5.1.0.0", "5.1.0.0"),
        template.replace("0.0.0.0-5.1.0.0", "0.0.0.0-65535.65535.65535.65535"),
        template
            .replace(" oldVersion", "\r\noldVersion")
            .replace('=', " = "),
        template.replace("/>", ">"),
        template.replace("/>", " other='ordinary' />"),
    ];
    for text in &valid {
        for encoding in 0..3 {
            let report = ioc::extract(&embed(text, true, encoding));
            assert!(report.complete, "{text}: {report:?}");
            assert!(report.indicators.is_empty(), "{text}: {report:?}");
        }
    }
    let invalid = [
        template.replace(" oldVersion='0.0.0.0-5.1.0.0'", ""),
        template.replace("newVersion", "newversion"),
        template.replace("bindingRedirect", "bindingRedirectExtra"),
        template.replace("bindingRedirect", "9asm:bindingRedirect"),
        template.replace("bindingRedirect", "asm::bindingRedirect"),
        template.replace("0.0.0.0-5.1.0.0", "6.0.0.0-5.1.0.0"),
        template.replace("0.0.0.0-5.1.0.0", "0.0.0.0-65536.0.0.0"),
        template.replace("0.0.0.0-5.1.0.0", "0.0.0-5.1.0.0"),
        template.replace("0.0.0.0-5.1.0.0", "-1.0.0.0-5.1.0.0"),
        template.replace("/>", " oldVersion='0.0.0.0' />"),
        template.replace("/>", " newVersion='6.0.0.0' />"),
        template.replace("/>", " extra=unquoted />"),
        template.replace("/>", ""),
        template.replace("/>", &format!(" pad='{}' />", "x".repeat(4096))),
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
fn binding_redirects_never_hide_independent_addresses_urls_or_unrelated_values() {
    let template = redirect();
    for prefix in ["", "asm:", "x.y:"] {
        let text = template.replace("bindingRedirect", &format!("{prefix}bindingRedirect"));
        for text in [
            format!("{text} 5.1.0.0 {}", endpoint()),
            format!("5.1.0.0 {text} {}", endpoint()),
            text.replace("/>", &format!(" address='5.1.0.0' url='{}' />", endpoint())),
            text.replace("/>", &format!(" url='{}' address='5.1.0.0' />", endpoint())),
        ] {
            for encoding in 0..3 {
                let bytes = embed(&text, true, encoding);
                let report = ioc::extract(&bytes);
                assert!(report.complete, "{text}: {report:?}");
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
                        let offset = indicator.offset.unwrap() as usize;
                        assert_eq!(&bytes[offset..offset + value.len()], value.as_bytes());
                        if kind == IndicatorKind::Ip {
                            assert!(!text[..offset - 0x1202].ends_with("newVersion='"));
                        }
                    } else {
                        assert_eq!(indicator.offset, None);
                    }
                }
            }
        }
    }
    // Only embedded PE metadata gets this structural explanation.
    assert!(
        ioc::extract(template.as_bytes())
            .indicators
            .iter()
            .any(|i| i.value == "5.1.0.0")
    );
    let text = template.replace(
        "newVersion='5.1.0.0'",
        &format!("newVersion='{}'", endpoint()),
    );
    assert!(
        ioc::extract(&embed(&text, true, 0))
            .indicators
            .iter()
            .any(|i| i.value == endpoint())
    );
}

#[test]
fn ordinary_windows_binding_configs_stay_clean_with_exact_hashes_in_every_profile() {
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
                    format!("{} {}", redirect(), endpoint())
                } else {
                    redirect().into()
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
                        .scan_bytes("ordinary-binding-app.exe", &bytes)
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
                let mut chunks = TlshHasher::new();
                chunks.update_chunks(bytes.chunks(17));
                assert_eq!(chunks.finalize(), Some(whole));
                assert_eq!(whole.to_hex().parse(), Ok(whole));
                assert_eq!(bytes, original);
            }
        }
    }
}

#[test]
fn binding_metadata_prefixes_and_mutations_remain_bounded_and_panic_free() {
    let bytes = embed(redirect(), true, 0);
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
        let at = 0x1200 + state as usize % 256;
        changed[at] ^= (state >> 24) as u8;
        assert!(ioc::extract(&changed).indicators.len() <= 256);
    }
}
