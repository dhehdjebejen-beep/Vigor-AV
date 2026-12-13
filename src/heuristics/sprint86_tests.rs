//! Inert Windows metadata controls; decoded only in memory and never executed.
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

fn local_metadata() -> [&'static str; 13] {
    [
        crate::masked!([
            57, 53, 52, 60, 51, 61, 103, 55, 41, 119, 40, 63, 41, 53, 47, 40, 57, 63, 96, 9, 63,
            46, 46, 51, 52, 61, 41, 103, 54, 53, 57, 59, 54, 101, 50, 53, 41, 46, 103, 59, 40, 46,
            51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            57, 47, 41, 46, 53, 55, 113, 40, 63, 41, 53, 47, 40, 57, 63, 96, 9, 63, 46, 46, 51, 52,
            61, 41, 103, 103, 54, 53, 57, 59, 54, 121, 52, 63, 34, 46, 103, 45, 41, 41, 96, 117,
            117, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 41, 53, 57,
            49, 63, 46
        ]),
        crate::masked!([
            57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 62, 54, 54, 96, 50, 53, 41, 46, 103, 59, 40,
            46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            41, 63, 46, 46, 51, 52, 61, 41, 116, 16, 9, 21, 20, 96, 59, 62, 62, 40, 63, 41, 41,
            103, 107, 99, 104, 116, 106, 116, 104, 116, 98
        ]),
        crate::masked!([
            42, 59, 46, 50, 103, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 40, 63, 41, 53, 47, 40,
            57, 63, 41, 96, 57, 59, 57, 50, 63, 103, 63, 52, 62, 42, 53, 51, 52, 46, 103, 1, 104,
            106, 106, 107, 96, 62, 56, 98, 96, 96, 98, 7, 96, 110, 110, 105
        ]),
        crate::masked!([
            57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 62, 54, 54, 96, 41, 46, 40, 63, 59, 55, 103,
            50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59,
            54, 51, 62, 117, 50, 63, 54, 42
        ]),
        crate::masked!([
            57, 53, 52, 60, 51, 61, 103, 41, 63, 46, 46, 51, 52, 61, 41, 116, 57, 59, 57, 50, 63,
            96, 41, 46, 40, 63, 59, 55, 103, 46, 57, 42, 96, 117, 117, 107, 99, 104, 116, 106, 116,
            104, 116, 98, 96, 110, 110, 105
        ]),
        crate::masked!([
            55, 41, 119, 40, 63, 41, 53, 47, 40, 57, 63, 96, 9, 63, 46, 46, 51, 52, 61, 41, 101,
            50, 53, 41, 46, 103, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            47, 40, 51, 103, 23, 9, 119, 8, 31, 9, 21, 15, 8, 25, 31, 96, 9, 63, 46, 46, 51, 52,
            61, 41, 121, 59, 62, 62, 40, 63, 41, 41, 103, 107, 99, 104, 116, 106, 116, 104, 116,
            98
        ]),
        crate::masked!([
            47, 40, 52, 96, 63, 34, 59, 55, 42, 54, 63, 96, 40, 63, 41, 53, 47, 40, 57, 63, 101,
            63, 52, 62, 42, 53, 51, 52, 46, 103, 1, 104, 106, 106, 107, 96, 62, 56, 98, 96, 96, 98,
            7, 96, 110, 110, 105
        ]),
        crate::masked!([
            55, 41, 119, 40, 63, 41, 53, 47, 40, 57, 63, 96, 9, 63, 46, 46, 51, 52, 61, 41, 101,
            52, 63, 34, 46, 103, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60, 59, 57, 46,
            116, 51, 52, 44, 59, 54, 51, 62, 117, 50, 63, 54, 42
        ]),
        crate::masked!([
            57, 53, 52, 60, 51, 61, 103, 57, 47, 41, 46, 53, 55, 113, 40, 63, 41, 53, 47, 40, 57,
            63, 96, 9, 63, 46, 46, 51, 52, 61, 41, 121, 52, 63, 34, 46, 103, 46, 57, 42, 96, 117,
            117, 107, 99, 104, 116, 106, 116, 104, 116, 98, 96, 110, 110, 105
        ]),
        crate::masked!([
            55, 41, 119, 40, 63, 41, 53, 47, 40, 57, 63, 96, 9, 63, 46, 46, 51, 52, 61, 41, 101,
            52, 63, 34, 46, 103, 63, 52, 62, 42, 53, 51, 52, 46, 103, 45, 41, 41, 96, 117, 117, 59,
            40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 41, 53, 57, 49, 63,
            46
        ]),
    ]
}

#[test]
fn local_streams_and_opaque_uri_parameters_cannot_invent_beacon_endpoints() {
    for text in local_metadata() {
        for input in [
            text.as_bytes().to_vec(),
            text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ] {
            let report = ioc::extract(&input);
            assert!(report.complete, "{text}: {report:?}");
            assert!(report.indicators.is_empty(), "{text}: {report:?}");
        }
    }
}

#[test]
fn independent_endpoints_keep_offsets_and_provenance_after_local_metadata() {
    let url = crate::masked!([
        45, 41, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59, 54, 51, 62, 117,
        41, 53, 57, 49, 63, 46
    ]);
    for text in local_metadata() {
        let text = format!("{text} {url}");
        let report = ioc::extract(text.as_bytes());
        assert!(report.complete, "{text}: {report:?}");
        assert_eq!(report.indicators.len(), 2, "{text}: {report:?}");
        assert_eq!(report.indicators[0].value, url);
        assert_eq!(
            report.indicators[0].offset,
            Some((text.len() - url.len()) as u64)
        );
        assert_eq!(report.indicators[1].value, "updates.invalid");
        assert_eq!(
            report.indicators[1].offset,
            Some((text.len() - url.len() + 6) as u64)
        );
        // Literal transforms still retain the independently recovered endpoint.
        let encoded = format!("'{text}' + ' '");
        let decoded = ioc::extract(encoded.as_bytes());
        let candidate = decoded
            .indicators
            .iter()
            .find(|i| i.kind == IndicatorKind::Url && i.value == url && i.decoded_source.is_some())
            .unwrap_or_else(|| panic!("{encoded}: {decoded:?}"));
        assert!(candidate.offset.is_none());
        assert!(
            decoded.decoded[candidate.decoded_source.unwrap()]
                .text
                .contains(url)
        );
    }
    // URI labels without a query remain ordinary configurations; domain
    // suffixes that double as executable extensions are not file allowlists.
    for prefix in ["endpoint:", "config=", "host.net:endpoint="] {
        let text = format!("{prefix}{url}");
        let report = ioc::extract(text.as_bytes());
        assert!(
            report.indicators.iter().any(|i| i.value == url),
            "{text}: {report:?}"
        );
    }
}

#[test]
fn metadata_controls_keep_windows_apps_clean_and_hashes_exact_in_every_profile() {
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
    for text in local_metadata() {
        for plus in [false, true] {
            for encoding in [0, 1, 2] {
                let mut bytes = pe::with_imports(
                    plus,
                    &[
                        ("KERNEL32.DLL", &["CreateFileW", "CloseHandle", "#12"]),
                        ("USER32.dll", &["MessageBoxW"]),
                    ],
                );
                let encoded: Vec<_> = match encoding {
                    0 => text.bytes().chain([0]).collect(),
                    1 => text
                        .encode_utf16()
                        .chain([0])
                        .flat_map(u16::to_le_bytes)
                        .collect(),
                    _ => text
                        .encode_utf16()
                        .chain([0])
                        .flat_map(u16::to_be_bytes)
                        .collect(),
                };
                bytes[0x1200..0x1200 + encoded.len()].copy_from_slice(&encoded);
                let original = bytes.clone();
                let candidates = ioc::extract(&bytes);
                assert!(
                    candidates.complete,
                    "{text}/{plus}/{encoding}: {candidates:?}"
                );
                assert!(
                    candidates.indicators.is_empty(),
                    "{text}/{plus}/{encoding}: {candidates:?}"
                );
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
                let expected = authentihash_bytes(&bytes).unwrap();
                for width in [1, 63, 512, 4096] {
                    assert_eq!(
                        authentihash_reader_bytes_with_buffer(
                            &mut Cursor::new(&bytes),
                            bytes.len() as u64,
                            &mut vec![0; width]
                        ),
                        Ok(expected)
                    );
                }
                let mut tlsh = TlshHasher::new();
                tlsh.update(&bytes);
                let expected = tlsh.finalize().unwrap();
                for width in [1, 4, 7, 63, 512] {
                    let mut chunks = TlshHasher::new();
                    chunks.update_chunks(bytes.chunks(width));
                    assert_eq!(chunks.finalize(), Some(expected));
                }
                let mut hasher = StreamingHasher::new();
                hasher.update(&bytes);
                let hashes = hasher.finalize();
                for scanner in &scanners {
                    let report = scanner
                        .scan_bytes("ordinary-component.exe", &bytes)
                        .unwrap();
                    assert!(report.issues.is_empty());
                    let file = &report.files[0];
                    assert_eq!(file.status, FileStatus::Scanned);
                    assert_eq!(file.score, 0, "{text}: {:?}", file.findings);
                    assert_eq!(file.severity, Severity::Clean);
                    assert!(file.findings.is_empty());
                    assert_eq!(file.hashes.as_ref(), Some(&hashes));
                }
                assert_eq!(bytes, original);
            }
        }
    }
}
