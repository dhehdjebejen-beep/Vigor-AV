//! Inert regressions and optional read-only installed-binary diagnostics.
use crate::pe;
use vigor_scanner::{
    heuristics::imports::analyze_imports,
    ioc,
    parsers::pe::{PeAnalyzer, PeErrorKind},
};

fn put_string(bytes: &mut Vec<u8>, at: usize, text: &str, wide: Option<bool>) {
    let mut data = match wide {
        None => text.as_bytes().to_vec(),
        Some(big) => text
            .encode_utf16()
            .flat_map(|unit| {
                if big {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            })
            .collect(),
    };
    data.extend([0, 0]);
    bytes.resize(bytes.len().max(at + data.len()), 0);
    bytes[at..at + data.len()].copy_from_slice(&data);
}

#[test]
fn pe_headers_are_not_utf16_documents_and_embedded_endpoints_keep_their_offsets() {
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        put_string(&mut bytes, 0x600, "https://ascii.invalid/config", None);
        put_string(
            &mut bytes,
            0x801,
            "https://little.invalid/poll",
            Some(false),
        );
        put_string(&mut bytes, 0xa01, "tcp://big.invalid:443", Some(true));
        put_string(
            &mut bytes,
            0xc00,
            "helper.dll System.Private.CoreLib.dll",
            None,
        );
        // These instruction-like words spell Unicode letters if the DOS header
        // incorrectly makes the whole image a UTF-16 document.
        bytes[0x200..0x210].copy_from_slice(&[
            0x90, 0x4e, 0x91, 0x4e, 0x92, 0x4e, 0x2e, 0, 0x90, 0x4e, 0x91, 0x4e, 0x92, 0x4e, 0, 0,
        ]);
        let before = bytes.clone();
        let report = ioc::extract(&bytes);
        assert!(report.complete, "{report:?}");
        assert!(report.decoded.is_empty());
        assert_eq!(report.indicators.len(), 6, "{report:?}");
        for (url, offset) in [
            ("https://ascii.invalid/config", Some(0x600)),
            ("https://little.invalid/poll", None),
            ("tcp://big.invalid:443", None),
        ] {
            let indicator = report.indicators.iter().find(|i| i.value == url).unwrap();
            assert_eq!(indicator.offset, offset);
            assert_eq!(indicator.source, "original");
        }
        assert!(report.indicators.iter().all(|i| i.value.is_ascii()));
        assert_eq!(bytes, before);
    }
}

#[test]
fn independent_pe_xor_strings_keep_local_keys_and_rebased_transform_parents() {
    let mut bytes = pe::minimal(true);
    for (at, host, key, wide) in [
        (0x600, "first.invalid", 167, None),
        (0xa01, "second.invalid", 93, Some(false)),
        (0xe01, "third.invalid", 201, Some(true)),
    ] {
        let plain = format!("Write-Output 'https://{host}/config'");
        let cipher: String = plain
            .bytes()
            .map(|byte| format!("{:02x}", byte ^ key))
            .collect();
        put_string(&mut bytes, at, &format!("'{cipher}' -bxor {key}"), wide);
    }
    let report = ioc::extract(&bytes);
    assert!(report.complete, "{report:?}");
    let mut previous = None;
    for host in ["first.invalid", "second.invalid", "third.invalid"] {
        let endpoint = format!("https://{host}/config");
        let indicator = report
            .indicators
            .iter()
            .find(|i| i.value == endpoint)
            .unwrap();
        let index = indicator.decoded_source.unwrap();
        assert!(previous.is_none_or(|old| old < index));
        previous = Some(index);
        assert_eq!(indicator.offset, None);
        assert_eq!(indicator.source, "decoded");
        let source = &report.decoded[index];
        assert_eq!(source.transform, "xor");
        assert!(source.parent.is_some_and(|parent| parent < index));
        assert!(source.text.contains(&endpoint));
    }
    assert!(
        report
            .decoded
            .iter()
            .enumerate()
            .all(|(index, source)| { source.parent.is_none_or(|parent| parent < index) })
    );
}

#[test]
fn pe_string_decode_limits_and_cut_tokens_remain_explicit() {
    let mut bytes = pe::minimal(false);
    for n in 0..40 {
        let plain = format!("https://node{n}.invalid/config");
        let cipher: String = plain
            .bytes()
            .map(|byte| format!("{:02x}", byte ^ 167))
            .collect();
        put_string(
            &mut bytes,
            0x600 + n * 128,
            &format!("'{cipher}' -bxor 167"),
            None,
        );
    }
    let report = ioc::extract(&bytes);
    assert!(!report.complete);
    assert!(report.decoded.len() <= 128);
    assert!(report.decoded.iter().map(|s| s.text.len()).sum::<usize>() <= 256 * 1024);
    assert!(
        report
            .indicators
            .iter()
            .any(|i| i.value == "https://node0.invalid/config")
    );
    assert!(
        !report
            .indicators
            .iter()
            .any(|i| i.value == "https://node39.invalid/config")
    );

    let limit = 4 * 1024 * 1024;
    for wide in [None, Some(false), Some(true)] {
        let mut bytes = pe::minimal(true);
        bytes.resize(limit + 128, 0);
        put_string(&mut bytes, limit - 21, "https://cut.invalid/config", wide);
        let report = ioc::extract(&bytes);
        assert!(!report.complete);
        assert!(report.indicators.is_empty(), "{wide:?}: {report:?}");
        assert!(report.decoded.is_empty());
    }
}

fn managed_identifiers(plus: bool) -> Vec<u8> {
    let mut bytes = pe::minimal(plus);
    pe::directory(&mut bytes, plus, 14, pe::rva(0x400), 72);
    pe::put32(&mut bytes, 0x400, 72);
    pe::put32(&mut bytes, 0x408, pe::rva(0x500));
    pe::put32(&mut bytes, 0x40c, 0x1000);
    bytes[0x500..0x504].copy_from_slice(b"BSJB");
    pe::put32(&mut bytes, 0x50c, 4);
    bytes[0x510..0x514].copy_from_slice(b"v4\0\0");
    pe::put16(&mut bytes, 0x516, 2);
    pe::put32(&mut bytes, 0x518, 0x100);
    let identifiers = b"\0System.Runtime.CompilerServices\0metadata.invalid\0aHR0cHM6Ly9tZXRhZGF0YS5pbnZhbGlkLw==\0https://explicit.invalid/\0 192.0.2.23\0";
    pe::put32(&mut bytes, 0x51c, identifiers.len() as u32);
    bytes[0x520..0x529].copy_from_slice(b"#Strings\0");
    pe::put32(&mut bytes, 0x52c, 0x400);
    pe::put32(&mut bytes, 0x530, 0x100);
    bytes[0x534..0x538].copy_from_slice(b"#US\0");
    bytes[0x600..0x600 + identifiers.len()].copy_from_slice(identifiers);
    put_string(
        &mut bytes,
        0x901,
        "https://literal.invalid/user",
        Some(false),
    );
    put_string(&mut bytes, 0x1100, "outside.invalid", None);
    bytes
}

#[test]
fn clr_identifier_heaps_do_not_become_domains_or_payloads_and_literals_still_do() {
    for plus in [false, true] {
        let bytes = managed_identifiers(plus);
        let report = ioc::extract(&bytes);
        assert!(report.complete, "{report:?}");
        assert!(report.decoded.is_empty());
        for value in [
            "System.Runtime.CompilerServices",
            "system.runtime.compilerservices",
            "metadata.invalid",
        ] {
            assert!(
                !report.indicators.iter().any(|i| i.value.contains(value)),
                "{report:?}"
            );
        }
        for value in [
            "https://explicit.invalid/",
            "explicit.invalid",
            "192.0.2.23",
            "https://literal.invalid/user",
            "outside.invalid",
        ] {
            assert!(
                report.indicators.iter().any(|i| i.value == value),
                "{value}: {report:?}"
            );
        }
    }
}

#[test]
fn malformed_clr_context_cannot_suppress_bare_or_encoded_endpoint_candidates() {
    for plus in [false, true] {
        for (offset, value) in [
            (0x400, 0),
            (0x408, u32::MAX),
            (0x40c, u32::MAX),
            (0x500, 0),
            (0x50c, 0),
            (0x50c, 4097),
            (0x518, 0x18),
            (0x51c, u32::MAX),
            (0x52c, 0x100),
            (0x600, 0x41414141),
        ] {
            let mut bytes = managed_identifiers(plus);
            pe::put32(&mut bytes, offset, value);
            let report = ioc::extract(&bytes);
            assert!(
                report
                    .indicators
                    .iter()
                    .any(|i| i.value == "metadata.invalid"),
                "{offset:x}: {report:?}"
            );
            assert!(
                report
                    .indicators
                    .iter()
                    .any(|i| i.value == "https://metadata.invalid/" && i.decoded_source.is_some()),
                "{offset:x}: {report:?}"
            );
        }
    }
}

#[test]
fn binary_string_boundaries_never_invent_ascii_prefixes_of_unicode_hosts() {
    for wide in [None, Some(false), Some(true)] {
        let mut bytes = pe::minimal(false);
        put_string(&mut bytes, 0x600, "https://prefix界.invalid/path", wide);
        let report = ioc::extract(&bytes);
        assert!(
            !report
                .indicators
                .iter()
                .any(|i| i.value == "https://prefix")
        );
    }
    let mut bytes = pe::minimal(true);
    put_string(&mut bytes, 0x600, "x.io 1.1.1.1", None);
    put_string(&mut bytes, 0x800, "v.md", None);
    let report = ioc::extract(&bytes);
    assert!(report.indicators.iter().any(|i| i.value == "x.io"));
    assert!(report.indicators.iter().any(|i| i.value == "1.1.1.1"));
    assert!(!report.indicators.iter().any(|i| i.value == "v.md"));
}

#[test]
fn pe_ioc_context_is_bounded_for_header_prefixes_and_deterministic_corruption() {
    for plus in [false, true] {
        let bytes = managed_identifiers(plus);
        let check = |input: &[u8]| {
            let result = ioc::extract(input);
            assert!(result.indicators.len() <= 256);
            assert!(result.decoded.len() <= 128);
            for (index, source) in result.decoded.iter().enumerate() {
                assert!(source.parent.is_none_or(|parent| parent < index));
                assert!(source.text.len() <= 8192);
            }
            for indicator in &result.indicators {
                assert!(indicator.value.len() <= 2048);
                assert!(
                    indicator
                        .decoded_source
                        .is_none_or(|index| index < result.decoded.len())
                );
                if let Some(offset) = indicator.offset {
                    assert!((offset as usize) < input.len());
                }
            }
        };
        for length in 0..0x700 {
            check(&bytes[..length]);
        }
        let mut state = 0x5eed_u32;
        for _ in 0..256 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let mut changed = bytes.clone();
            let at = state as usize % 0x600;
            changed[at] ^= (state >> 24) as u8 | 1;
            check(&changed);
        }
    }
}

#[test]
fn native_hollowing_survives_pe_bitness_certificate_markers_and_report_routing() {
    use vigor_scanner::{FileStatus, ScanConfig, Scanner, hashes::StreamingHasher, report};
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for plus in [false, true] {
        for names in [
            [
                vigor_scanner::masked!([
                    20, 46, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 10, 40, 53, 57, 63, 41, 41
                ]),
                vigor_scanner::masked!([
                    20, 46, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55,
                    53, 40, 35
                ]),
                vigor_scanner::masked!([
                    20, 46, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
                ]),
                vigor_scanner::masked!([
                    20, 46, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
                ]),
                vigor_scanner::masked!([20, 46, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                vigor_scanner::masked!([
                    20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52,
                    31, 34
                ]),
            ],
            [
                vigor_scanner::masked!([
                    0, 45, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 10, 40, 53, 57, 63, 41, 41
                ]),
                vigor_scanner::masked!([
                    0, 45, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55,
                    53, 40, 35
                ]),
                vigor_scanner::masked!([
                    0, 45, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
                ]),
                vigor_scanner::masked!([
                    0, 45, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
                ]),
                vigor_scanner::masked!([0, 45, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                vigor_scanner::masked!([
                    0, 45, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52,
                    31, 34
                ]),
            ],
        ] {
            let mut bytes = pe::with_imports(
                plus,
                &[
                    ("ntdll.dll", &names),
                    (
                        "kernel32.dll",
                        &[vigor_scanner::masked!([
                            25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13
                        ])],
                    ),
                ],
            );
            let certificate = bytes.len();
            bytes.resize(certificate + 16, 0);
            pe::directory(&mut bytes, plus, 4, certificate as u32, 16);
            pe::put32(&mut bytes, certificate, 16);
            pe::put16(&mut bytes, certificate + 4, 0x200);
            pe::put16(&mut bytes, certificate + 6, 2);
            let before = bytes.clone();
            let result = scanner.scan_bytes("native-fixture.exe", &bytes).unwrap();
            let file = &result.files[0];
            assert_eq!(file.status, FileStatus::Scanned);
            assert_eq!(file.score, 15, "{:?}", file.findings);
            let finding = file
                .findings
                .iter()
                .find(|f| f.rule_id == "pe.imports.process_hollowing")
                .unwrap();
            assert!(
                finding
                    .offset
                    .is_some_and(|at| (pe::IDATA as u64..certificate as u64).contains(&at))
            );
            assert!(finding.explanation.contains("Static capability only"));
            assert!(report::render_json(&result).contains(&finding.rule_id));
            assert!(report::render_html(&result).contains(&finding.rule_id));
            let mut hasher = StreamingHasher::new();
            hasher.update(&bytes);
            assert_eq!(file.hashes, Some(hasher.finalize()));
            assert_eq!(bytes, before);
        }
    }
}

#[test]
fn synchronous_ui_and_local_native_memory_imports_leave_benign_pe_images_clean() {
    use vigor_scanner::{ScanConfig, Scanner};
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    for plus in [false, true] {
        let bytes = pe::with_imports(
            plus,
            &[
                (
                    "user32.dll",
                    &[
                        vigor_scanner::masked!([29, 63, 46, 17, 63, 35, 9, 46, 59, 46, 63]),
                        vigor_scanner::masked!([
                            29, 63, 46, 17, 63, 35, 56, 53, 59, 40, 62, 9, 46, 59, 46, 63
                        ]),
                        vigor_scanner::masked!([
                            9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 13
                        ]),
                        vigor_scanner::masked!([
                            29, 63, 46, 28, 53, 40, 63, 61, 40, 53, 47, 52, 62, 13, 51, 52, 62, 53,
                            45
                        ]),
                        vigor_scanner::masked!([
                            29, 63, 46, 13, 51, 52, 62, 53, 45, 14, 63, 34, 46, 13
                        ]),
                    ],
                ),
                (
                    "ntdll.dll",
                    &[
                        vigor_scanner::masked!([
                            20, 46, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23,
                            63, 55, 53, 40, 35
                        ]),
                        vigor_scanner::masked!([
                            20, 46, 10, 40, 53, 46, 63, 57, 46, 12, 51, 40, 46, 47, 59, 54, 23, 63,
                            55, 53, 40, 35
                        ]),
                        vigor_scanner::masked!([
                            20, 46, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52,
                            10, 40, 53, 57, 63, 41, 41
                        ]),
                    ],
                ),
            ],
        );
        let result = scanner.scan_bytes("desktop-runtime.dll", &bytes).unwrap();
        assert_eq!(result.files[0].score, 0, "{:?}", result.files[0].findings);
        assert!(result.files[0].findings.is_empty());
    }
}

#[test]
fn installed_windows_corpus_diagnostics() {
    // Opt in with a workspace-local UTF-8 list of already signature-checked
    // files. No scanned executable is ever launched, copied or modified.
    let Some(list) = std::env::var_os("VIGOR_HEURISTICS_CORPUS") else {
        return;
    };
    let list = std::fs::read_to_string(list).unwrap();
    for path in list.trim_start_matches('\u{feff}').lines() {
        let before = std::fs::read(path).unwrap();
        let pe = match PeAnalyzer::analyze(&before) {
            Ok(pe) => pe,
            Err(error) if error.kind == PeErrorKind::LimitExceeded => {
                // This optional parser diagnostic also receives the streaming
                // scanner's large installed binaries. A deliberate parser cap
                // means incomplete coverage, never a clean or threat verdict.
                eprintln!("{path}: PE coverage limited: {error}");
                assert_eq!(std::fs::read(path).unwrap(), before);
                continue;
            }
            Err(error) => panic!("{path}: {error}"),
        };
        let imports = analyze_imports(&pe.imports);
        let start = std::time::Instant::now();
        let iocs = ioc::extract(&before);
        eprintln!(
            "{path}: PE={} imports={} {:?}; IOC={}/{} decoded={} {:.1}ms; domains={:?}",
            pe.score,
            imports.score,
            imports
                .findings
                .iter()
                .map(|f| &f.rule_id)
                .collect::<Vec<_>>(),
            iocs.indicators.len(),
            iocs.complete,
            iocs.decoded.len(),
            start.elapsed().as_secs_f64() * 1000.0,
            iocs.indicators
                .iter()
                .filter(|i| i.kind == ioc::IndicatorKind::Domain)
                .take(8)
                .map(|i| &i.value)
                .collect::<Vec<_>>()
        );
        if std::env::var_os("VIGOR_HEURISTICS_VERBOSE").is_some() {
            eprintln!(
                "  structural={:?}; indicators={:?}; transforms={:?}",
                pe.findings
                    .iter()
                    .filter(|finding| finding.engine != "disasm")
                    .collect::<Vec<_>>(),
                iocs.indicators,
                iocs.decoded.iter().take(16).collect::<Vec<_>>()
            );
        }
        assert_eq!(std::fs::read(path).unwrap(), before);
    }
}
