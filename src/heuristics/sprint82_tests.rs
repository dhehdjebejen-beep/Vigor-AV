//! Read-only application calibration with inert, in-memory PE images.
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
fn windows_cache_paths_keep_zero_alerts_and_hash_parity_across_profiles() {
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
            25, 96, 6, 57, 59, 57, 50, 63, 6, 50, 53, 41, 46, 103, 59, 40, 46, 51, 60, 59, 57, 46,
            116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            25, 96, 57, 59, 57, 50, 63, 6, 63, 52, 62, 42, 53, 51, 52, 46, 103, 107, 99, 104, 116,
            106, 116, 104, 116, 98
        ]),
        crate::masked!([
            6, 6, 41, 63, 40, 44, 63, 40, 6, 41, 50, 59, 40, 63, 6, 50, 53, 41, 46, 103, 47, 41,
            63, 40, 26, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            57, 59, 57, 50, 63, 117, 57, 53, 52, 60, 51, 61, 101, 50, 53, 41, 46, 103, 59, 40, 46,
            51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            40, 63, 41, 53, 47, 40, 57, 63, 96, 117, 57, 53, 52, 60, 51, 61, 121, 50, 53, 41, 46,
            103, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
        ]),
        crate::masked!([
            42, 59, 46, 50, 103, 116, 117, 57, 59, 57, 50, 63, 117, 63, 52, 62, 42, 53, 51, 52, 46,
            103, 1, 104, 106, 106, 107, 96, 62, 56, 98, 96, 96, 98, 7, 96, 110, 110, 105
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
                        50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52,
                        44, 59, 54, 51, 62, 117, 57, 53, 55, 42, 53, 52, 63, 52, 46
                    ]);
                    let text = if network {
                        format!("{path} {endpoint}")
                    } else {
                        path.to_owned()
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
                    assert!(iocs.complete, "{path}: {iocs:?}");
                    assert_eq!(
                        iocs.indicators.len(),
                        usize::from(network) * 2,
                        "{path}: {iocs:?}"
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
                            (!wide).then_some((0x1200 + path.len() + 1) as u64)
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
                    let digest = authentihash_bytes(&bytes).unwrap();
                    let mut buffer = [0; 127];
                    assert_eq!(
                        authentihash_reader_bytes_with_buffer(
                            &mut Cursor::new(&bytes),
                            bytes.len() as u64,
                            &mut buffer
                        ),
                        Ok(digest)
                    );
                    let mut whole = TlshHasher::new();
                    whole.update(&bytes);
                    let digest = whole.finalize().unwrap();
                    for width in [1, 7, 64, 127] {
                        let mut chunked = TlshHasher::new();
                        chunked.update_chunks(bytes.chunks(width));
                        assert_eq!(chunked.finalize(), Some(digest));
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
