//! Masked, inert Windows manifest controls. Nothing is executed or written out.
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

fn identity() -> &'static str {
    crate::masked!([
        102, 59, 41, 55, 96, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122,
        34, 55, 54, 52, 41, 96, 59, 41, 55, 103, 125, 47, 40, 52, 96, 41, 57, 50, 63, 55, 59, 41,
        119, 55, 51, 57, 40, 53, 41, 53, 60, 46, 119, 57, 53, 55, 96, 59, 41, 55, 116, 44, 107,
        125, 122, 52, 59, 55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59,
        55, 42, 54, 63, 116, 59, 42, 42, 125, 122, 44, 63, 40, 41, 51, 53, 52, 103, 125, 111, 116,
        107, 116, 106, 116, 106, 125, 122, 117, 100
    ])
}

fn endpoint() -> &'static str {
    crate::masked!([
        45, 41, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59, 54, 51, 62, 117,
        41, 53, 57, 49, 63, 46
    ])
}

fn put_text(bytes: &mut [u8], text: &str, encoding: usize) {
    let mut payload = vec![0];
    match encoding {
        0 => payload.extend_from_slice(text.as_bytes()),
        1 => payload.extend(text.encode_utf16().flat_map(u16::to_le_bytes)),
        2 => payload.extend(text.encode_utf16().flat_map(u16::to_be_bytes)),
        _ => unreachable!(),
    }
    payload.extend([0; 4]);
    // Use existing non-executable data storage, leaving the PE layout intact.
    bytes[0x1200..0x1200 + payload.len()].copy_from_slice(&payload);
}

#[test]
fn prefixed_manifest_identity_explains_only_its_exact_attributes() {
    for prefix in ["asm", "v1", "_assembly", "x.y", "x-y"] {
        let text = identity().replace("asm:", &format!("{prefix}:"));
        for encoding in 0..3 {
            let mut bytes = pe::minimal(true);
            put_text(&mut bytes, &text, encoding);
            let report = ioc::extract(&bytes);
            assert!(report.complete, "{text}: {report:?}");
            assert!(report.indicators.is_empty(), "{text}: {report:?}");

            let literal = crate::masked!([
                57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54, 63, 116, 59, 42,
                42
            ]);
            let text = format!("{text} {literal} 5.1.0.0 {}", endpoint());
            let mut bytes = pe::minimal(false);
            put_text(&mut bytes, &text, encoding);
            let report = ioc::extract(&bytes);
            assert!(report.complete, "{text}: {report:?}");
            assert_eq!(report.indicators.len(), 4, "{text}: {report:?}");
            for (kind, value) in [
                (IndicatorKind::Domain, literal),
                (IndicatorKind::Ip, "5.1.0.0"),
                (IndicatorKind::Url, endpoint()),
                (IndicatorKind::Domain, "updates.invalid"),
            ] {
                let candidate = report
                    .indicators
                    .iter()
                    .find(|i| i.kind == kind && i.value == value)
                    .unwrap_or_else(|| panic!("{text}: {report:?}"));
                // PE wide strings have no claimed UTF-8 byte mapping.
                assert_eq!(
                    candidate.offset,
                    (encoding == 0).then(|| {
                        // The independent spelling is the final occurrence; the
                        // identical manifest value must never win deduplication.
                        (0x1201 + text.rfind(value).unwrap()) as u64
                    })
                );
                assert_eq!(candidate.source, "original");
            }
        }
    }
}

#[test]
fn malformed_prefixed_tags_cannot_suppress_network_candidates() {
    let text = identity();
    let mut controls: Vec<_> = [
        ":assemblyIdentity",
        "9asm:assemblyIdentity",
        "asm::assemblyIdentity",
        "asm:assemblyIdentityExtra",
        "asm:assemblyidentity",
        "a/b:assemblyIdentity",
    ]
    .into_iter()
    .map(|name| text.replace("asm:assemblyIdentity", name))
    .collect();
    controls.push(text.trim_end_matches("/>").to_owned());
    controls.push(text.replace("/>", " version='9.8.7.6' />"));
    controls.push(text.replace("/>", " extra=unquoted />"));
    for text in controls {
        for encoding in 0..3 {
            let mut bytes = pe::minimal(true);
            put_text(&mut bytes, &text, encoding);
            let report = ioc::extract(&bytes);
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
fn prefixed_manifest_windows_apps_have_zero_alerts_and_exact_hashes_in_every_profile() {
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
                let mut bytes = pe::with_imports(
                    plus,
                    &[
                        ("KERNEL32.DLL", &["CreateFileW", "CloseHandle", "#12"]),
                        ("USER32.dll", &["MessageBoxW"]),
                    ],
                );
                let text = if network {
                    format!("{} {}", identity(), endpoint())
                } else {
                    identity().into()
                };
                put_text(&mut bytes, &text, encoding);
                let before = bytes.clone();
                let candidates = ioc::extract(&bytes);
                assert!(candidates.complete);
                assert_eq!(candidates.indicators.len(), if network { 2 } else { 0 });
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
                    assert!(file.findings.is_empty(), "{text}: {:?}", file.findings);
                    assert_eq!(file.intelligence.iocs, candidates);
                    assert_eq!(file.hashes.as_ref(), Some(&content));
                }
                let parsed = PeAnalyzer::analyze_at(&bytes, pe::FIXED_TIME).unwrap();
                let raw = imphash_bytes(&parsed.imports).unwrap();
                assert_eq!(
                    Some(raw.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                    calculate_imphash(&parsed.imports)
                );
                let image = authentihash_bytes(&bytes).unwrap();
                for width in [1, 127, 8192] {
                    assert_eq!(
                        authentihash_reader_bytes_with_buffer(
                            &mut Cursor::new(&bytes),
                            bytes.len() as u64,
                            &mut vec![0; width]
                        ),
                        Ok(image)
                    );
                }
                let mut whole = TlshHasher::new();
                whole.update(&bytes);
                let whole = whole.finalize().unwrap();
                let mut chunks = TlshHasher::new();
                chunks.update_chunks(bytes.chunks(17));
                assert_eq!(chunks.finalize(), Some(whole));
                assert_eq!(whole.to_hex().parse(), Ok(whole));
                assert_eq!(bytes, before);
            }
        }
    }
}
