//! Inert, read-only Windows application controls for beacon calibration.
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

#[test]
fn drive_relative_paths_keep_zero_alerts_without_hiding_independent_endpoints() {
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
    for path in [
        crate::masked!([
            25, 96, 57, 59, 57, 50, 63, 103, 50, 53, 41, 46, 103, 59, 40, 46, 51, 60, 59, 57, 46,
            116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            62, 96, 57, 53, 55, 42, 53, 52, 63, 52, 46, 103, 59, 62, 62, 40, 63, 41, 41, 103, 107,
            99, 104, 116, 106, 116, 104, 116, 98
        ]),
        crate::masked!([
            32, 96, 57, 59, 57, 50, 63, 103, 63, 52, 62, 42, 53, 51, 52, 46, 103, 1, 104, 106, 106,
            107, 96, 62, 56, 98, 96, 96, 98, 7, 96, 110, 110, 105
        ]),
        crate::masked!([
            42, 59, 46, 50, 103, 25, 96, 57, 53, 52, 60, 51, 61, 103, 41, 63, 40, 44, 63, 40, 103,
            59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            25, 96, 57, 53, 55, 42, 53, 52, 63, 52, 46, 103, 63, 52, 62, 42, 53, 51, 52, 46, 103,
            50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59,
            54, 51, 62, 117, 50, 63, 54, 42
        ]),
        crate::masked!([
            42, 59, 46, 50, 103, 62, 96, 57, 59, 57, 50, 63, 103, 50, 46, 46, 42, 41, 96, 117, 117,
            107, 99, 104, 116, 106, 116, 104, 116, 98, 117, 50, 63, 54, 42
        ]),
        crate::masked!([
            25, 96, 57, 53, 55, 42, 53, 52, 63, 52, 46, 96, 50, 46, 46, 42, 41, 96, 117, 117, 59,
            40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 50, 63, 54, 42
        ]),
    ] {
        for plus in [false, true] {
            // ASCII, UTF-16LE and UTF-16BE are independent embedded PE strings.
            for encoding in [0, 1, 2] {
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
                        format!("{path} {endpoint}")
                    } else {
                        path.to_owned()
                    };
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
                    let indicators = ioc::extract(&bytes);
                    assert!(
                        indicators.complete,
                        "{path}/{plus}/{encoding}: {indicators:?}"
                    );
                    assert_eq!(
                        indicators.indicators.len(),
                        usize::from(network) * 2,
                        "{path}/{plus}/{encoding}: {indicators:?}"
                    );
                    if network {
                        let url = indicators
                            .indicators
                            .iter()
                            .find(|i| i.kind == IndicatorKind::Url)
                            .unwrap();
                        assert_eq!(url.value, endpoint);
                        assert_eq!(url.source, "original");
                        assert_eq!(
                            url.offset,
                            (encoding == 0).then_some((0x1200 + path.len() + 1) as u64)
                        );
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
                    let expected = authentihash_bytes(&bytes).unwrap();
                    for width in [1, 63, 127, 512] {
                        assert_eq!(
                            authentihash_reader_bytes_with_buffer(
                                &mut Cursor::new(&bytes),
                                bytes.len() as u64,
                                &mut vec![0; width]
                            ),
                            Ok(expected)
                        );
                    }
                    let mut whole = TlshHasher::new();
                    whole.update(&bytes);
                    let expected = whole.finalize().unwrap();
                    for width in [1, 4, 63, 127] {
                        let mut chunks = TlshHasher::new();
                        chunks.update_chunks(bytes.chunks(width));
                        assert_eq!(chunks.finalize(), Some(expected));
                    }
                    let mut content = StreamingHasher::new();
                    content.update(&bytes);
                    let hashes = content.finalize();
                    for scanner in &scanners {
                        let report = scanner
                            .scan_bytes("ordinary-component.exe", &bytes)
                            .unwrap();
                        assert!(report.issues.is_empty());
                        let file = &report.files[0];
                        assert_eq!(file.status, FileStatus::Scanned);
                        assert_eq!(file.score, 0, "{path}: {:?}", file.findings);
                        assert_eq!(file.severity, Severity::Clean);
                        assert!(file.findings.is_empty());
                        assert_eq!(file.hashes.as_ref(), Some(&hashes));
                    }
                    assert_eq!(bytes, original);
                }
            }
        }
    }
}
