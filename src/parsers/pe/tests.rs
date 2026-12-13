use super::*;
use std::{cell::Cell, io};

#[path = "../../../tests/support/pe.rs"]
pub(super) mod fixture;
use fixture::*;

#[test]
fn writable_executable_sections_cannot_evade_by_omitting_read_flag() {
    for plus in [false, true] {
        let mut bytes = minimal(plus);
        put32(&mut bytes, section_table(plus) + 36, 0xa000_0020);
        let a = parse(&bytes);
        assert!(has(&a, "pe.section.rwx"));
        assert!(a.score >= 25);
    }
}

#[test]
fn packer_names_require_executable_structural_corroboration() {
    for name in [
        crate::masked!([15, 10, 2, 107]),
        crate::masked!([116, 59, 41, 42, 59, 57, 49]),
        crate::masked!([116, 44, 55, 42, 106]),
        crate::masked!([116, 46, 50, 63, 55, 51, 62, 59]),
    ] {
        for plus in [false, true] {
            let mut bytes = minimal(plus);
            let at = section_table(plus);
            bytes[at..at + 8].fill(0);
            bytes[at..at + name.len()].copy_from_slice(name.as_bytes());
            assert_eq!(parse(&bytes).score, 0, "{name}");
            for (i, b) in bytes[0x200..0x400].iter_mut().enumerate() {
                *b = i as u8;
            }
            let a = parse(&bytes);
            assert!(
                has(&a, "pe.packer.section_layout"),
                "{name}: {:?}",
                a.findings
            );
            assert!(has(&a, "pe.section.high_entropy"));
        }
    }
}

#[test]
fn remote_thread_injection_needs_every_qualified_import_role() {
    let core = [
        "OpenProcess",
        crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
        crate::masked!([
            13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
        ]),
        crate::masked!([
            25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62
        ]),
    ];
    for plus in [false, true] {
        let a = parse(&with_imports(plus, &[("KERNEL32.DLL", &core)]));
        assert!(has(&a, "pe.imports.remote_thread_injection"));
        for missing in 0..core.len() {
            let names: Vec<_> = core
                .iter()
                .enumerate()
                .filter_map(|(i, n)| (i != missing).then_some(*n))
                .collect();
            let a = parse(&with_imports(plus, &[("kernel32.dll", &names)]));
            assert_eq!(a.score, 0, "missing {missing}: {:?}", a.findings);
        }
        assert_eq!(
            parse(&with_imports(plus, &[("lookalike.dll", &core)])).score,
            0
        );
        for thread in [
            crate::masked!([
                25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
            ]),
            crate::masked!([
                20, 46, 25, 40, 63, 59, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
            ]),
        ] {
            let dll = if thread.starts_with("Nt") {
                "ntdll.dll"
            } else {
                "kernelbase.dll"
            };
            let a = parse(&with_imports(
                plus,
                &[("kernel32.dll", &core[..3]), (dll, &[thread])],
            ));
            assert!(has(&a, "pe.imports.remote_thread_injection"), "{thread}");
        }
    }
}

#[test]
fn apc_injection_requires_remote_write_and_a_qualified_apc_api() {
    let core = [
        "OpenProcess",
        crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
        crate::masked!([
            13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
        ]),
    ];
    for plus in [false, true] {
        for (library, apc) in [
            (
                "kernel32.dll",
                crate::masked!([11, 47, 63, 47, 63, 15, 41, 63, 40, 27, 10, 25]),
            ),
            (
                "kernelbase.dll",
                crate::masked!([11, 47, 63, 47, 63, 15, 41, 63, 40, 27, 10, 25]),
            ),
            (
                "ntdll.dll",
                crate::masked!([
                    20, 46, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62
                ]),
            ),
            (
                "ntdll.dll",
                crate::masked!([
                    20, 46, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62, 31, 34
                ]),
            ),
        ] {
            let a = parse(&with_imports(
                plus,
                &[("kernel32.dll", &core), (library, &[apc])],
            ));
            assert!(has(&a, "pe.imports.apc_injection"), "{library}!{apc}");
        }
        for missing in 0..core.len() {
            let partial: Vec<_> = core
                .iter()
                .enumerate()
                .filter_map(|(index, name)| (index != missing).then_some(*name))
                .collect();
            let a = parse(&with_imports(
                plus,
                &[
                    ("kernel32.dll", &partial),
                    (
                        "ntdll.dll",
                        &[crate::masked!([
                            20, 46, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62
                        ])],
                    ),
                ],
            ));
            assert!(!has(&a, "pe.imports.apc_injection"), "missing {missing}");
        }
        assert_eq!(
            parse(&with_imports(
                plus,
                &[
                    ("lookalike.dll", &core),
                    (
                        "lookalike.dll",
                        &[crate::masked!([
                            11, 47, 63, 47, 63, 15, 41, 63, 40, 27, 10, 25
                        ])]
                    ),
                ],
            ))
            .score,
            0
        );
    }
}

#[test]
fn native_section_injection_requires_mapping_unmapping_and_thread_creation() {
    let names = [
        crate::masked!([20, 46, 25, 40, 63, 59, 46, 63, 9, 63, 57, 46, 51, 53, 52]),
        crate::masked!([
            20, 46, 23, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
        ]),
        crate::masked!([
            20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
        ]),
        crate::masked!([
            20, 46, 25, 40, 63, 59, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
        ]),
    ];
    for plus in [false, true] {
        let a = parse(&with_imports(plus, &[("ntdll.dll", &names)]));
        assert!(has(&a, "pe.imports.section_injection"));
        assert_eq!(
            parse(&with_imports(plus, &[("kernel32.dll", &names)])).score,
            0
        );
        for missing in 0..names.len() {
            let partial: Vec<_> = names
                .iter()
                .enumerate()
                .filter_map(|(i, n)| (i != missing).then_some(*n))
                .collect();
            assert_eq!(
                parse(&with_imports(plus, &[("ntdll.dll", &partial)])).score,
                0
            );
        }
    }
}

#[test]
fn per_section_alignment_checks_handle_zero_alignment_without_panicking() {
    for plus in [false, true] {
        let mut bytes = minimal(plus);
        put32(&mut bytes, section_table(plus) + 12, 0x1001);
        assert!(has(&parse(&bytes), "pe.section.misaligned"));
        put32(&mut bytes, OPTIONAL + 32, 0);
        put32(&mut bytes, OPTIONAL + 36, 0);
        assert!(has(&parse(&bytes), "pe.headers.alignment"));
    }
}

pub(super) fn parse(bytes: &[u8]) -> PeAnalysis {
    PeAnalyzer::analyze_at(bytes, FIXED_TIME).unwrap()
}
pub(super) fn has(pe: &PeAnalysis, id: &str) -> bool {
    pe.findings.iter().any(|f| f.rule_id == id)
}
fn word(bytes: &[u8], offset: usize) -> u32 {
    u32_at(bytes, offset)
}

#[test]
fn parses_both_header_layouts_and_clean_sections() {
    for plus in [false, true] {
        let bytes = minimal(plus);
        let pe = parse(&bytes);
        assert_eq!(pe.dos.pe_offset, PE as u32);
        assert_eq!(pe.dos.header_paragraphs, 4);
        assert_eq!(pe.coff.machine, if plus { 0x8664 } else { 0x14c });
        assert_eq!(
            pe.optional.kind,
            if plus { PeKind::Pe32Plus } else { PeKind::Pe32 }
        );
        assert_eq!(
            pe.optional.image_base,
            if plus { 0x1_4000_0000 } else { 0x0040_0000 }
        );
        assert_eq!(pe.optional.entry_point, 0x1000);
        assert_eq!(pe.optional.subsystem, 3);
        assert_eq!(pe.sections.len(), 2);
        assert_eq!(pe.sections[0].name, ".text");
        assert!(pe.sections[0].executable());
        assert!(!pe.sections[0].writable());
        assert_eq!(pe.sections[0].entropy, 0.0);
        assert!(pe.imports.is_empty());
        assert!(pe.exports.is_none());
        assert!(pe.imphash.is_none());
        assert!(pe.overlay.is_none());
        assert!(pe.certificate.is_none());
        assert_eq!(pe.score, 0);
        assert_eq!(pe.severity(), crate::Severity::Clean);
        assert!(pe.findings.is_empty(), "{:?}", pe.findings);
    }
}

#[test]
fn parses_import_names_ordinals_and_hints_in_both_formats() {
    for plus in [false, true] {
        let bytes = with_imports(
            plus,
            &[
                ("KERNEL32.DLL", &["CreateFileW", "CloseHandle", "#42"]),
                ("ntdll.dll", &["NtClose"]),
            ],
        );
        let pe = parse(&bytes);
        assert_eq!(pe.imports.len(), 2);
        let symbols = &pe.imports[0].symbols;
        assert_eq!(symbols.len(), 3);
        assert_eq!(symbols[0].name, ImportName::Name("CreateFileW".into()));
        assert_eq!(symbols[1].hint, Some(1));
        assert_eq!(symbols[2].name, ImportName::Ordinal(42));
        assert_eq!(symbols[2].hint, None);
        for symbol in symbols {
            assert_eq!(
                symbol.thunk_offset,
                u64::from(symbol.thunk_rva - 0x2000) + IDATA as u64
            );
        }
        assert_eq!(pe.score, 0);
    }
}

#[test]
fn original_first_thunk_zero_falls_back_to_iat() {
    for plus in [false, true] {
        let mut bytes = with_imports(plus, &[("kernel32.dll", &["CloseHandle"])]);
        let expected = parse(&bytes).imphash;
        put32(&mut bytes, IDATA, 0);
        assert_eq!(parse(&bytes).imphash, expected);
    }
}

#[test]
fn imphash_is_case_normalized_ordered_and_extension_aware() {
    let a = parse(&with_imports(
        false,
        &[("KERNEL32.DLL", &["CreateFileW", "CloseHandle"])],
    ));
    let b = parse(&with_imports(
        true,
        &[("kernel32.dll", &["createfilew", "closehandle"])],
    ));
    assert_eq!(a.imphash, b.imphash);
    // Independent MD5 calculation (PowerShell/.NET) is also checked by the
    // standard RFC vectors in the hash module.
    assert_eq!(
        a.imphash.as_deref(),
        Some("70175d7d618f00ce5f32db507f3a4aca")
    );
    assert_ne!(
        a.imphash,
        parse(&with_imports(
            false,
            &[("kernel32.dll", &["CloseHandle", "CreateFileW"])]
        ))
        .imphash
    );
    let ordinary = parse(&with_imports(false, &[("fixture.dll", &["Function"])]));
    for extension in ["ocx", "sys"] {
        assert_eq!(
            ordinary.imphash,
            parse(&with_imports(
                false,
                &[(&format!("FIXTURE.{extension}"), &["Function"])]
            ))
            .imphash
        );
    }
    assert_eq!(
        parse(&with_imports(false, &[("fixture.dll", &["#12"])])).imphash,
        Some("f26ac7990ed41f8533ea029ad4f61e56".to_owned())
    );
    assert_eq!(
        parse(&with_imports(false, &[("fixture.ext", &["Function"])])).imphash,
        Some(md5(b"fixture.ext.function"))
    );
}

#[test]
fn parses_exports_aliases_sparse_slots_ordinals_and_forwarders() {
    for plus in [false, true] {
        let pe = parse(&with_exports(plus));
        let exports = pe.exports.unwrap();
        assert_eq!(exports.dll_name, "fixture.dll");
        assert_eq!(exports.ordinal_base, 10);
        assert_eq!(exports.symbols.len(), 3);
        assert_eq!(exports.symbols[0].names, ["Example", "Alias"]);
        assert_eq!(exports.symbols[0].ordinal, 10);
        assert_eq!(
            exports.symbols[1].forwarder.as_deref(),
            Some("KERNEL32.Sleep")
        );
        assert_eq!(exports.symbols[2].ordinal, 13);
        assert!(exports.symbols[2].names.is_empty());
    }
}

#[test]
fn empty_export_table_is_supported() {
    let mut bytes = with_exports(false);
    put32(&mut bytes, IDATA + 20, 0);
    put32(&mut bytes, IDATA + 24, 0);
    assert!(parse(&bytes).exports.unwrap().symbols.is_empty());
}

#[test]
fn headers_can_contain_import_names_and_thunks() {
    let mut bytes = with_imports(false, &[("kernel32.dll", &["CloseHandle"])]);
    // Unused DOS stub bytes map directly rather than through a section.
    bytes[0x40..0x4d].copy_from_slice(b"kernel32.dll\0");
    put32(&mut bytes, IDATA + 12, 0x40);
    assert_eq!(parse(&bytes).imports[0].name, "kernel32.dll");
}

#[test]
fn section_entropy_rwx_expansion_and_excess_have_explanations() {
    let mut bytes = minimal(false);
    for (index, byte) in bytes[0x200..0x400].iter_mut().enumerate() {
        *byte = index as u8;
    }
    let table = section_table(false);
    put32(&mut bytes, table + 36, 0xe000_0020);
    put32(&mut bytes, table + 8, 0x1800);
    put32(&mut bytes, table + 48, 1);
    let pe = parse(&bytes);
    assert_eq!(pe.sections[0].entropy, 8.0);
    for id in [
        "pe.section.rwx",
        "pe.section.high_entropy",
        "pe.section.virtual_expansion",
        "pe.section.raw_excess",
        "pe.section.virtual_overlap",
    ] {
        assert!(has(&pe, id), "missing {id}");
    }
    assert!(
        pe.findings
            .iter()
            .all(|f| f.offset.is_some() && !f.explanation.is_empty())
    );
    assert!(pe.score <= 100);
}

#[test]
fn bss_and_alignment_padding_are_not_packing_evidence() {
    let mut bytes = minimal(false);
    put32(&mut bytes, section_table(false) + 8, 1);
    let data = section_table(false) + 40;
    put32(&mut bytes, data + 8, 0x2000);
    put32(&mut bytes, data + 16, 0);
    // A meaningless raw pointer on a zero-sized section cannot hide overlay.
    put32(&mut bytes, data + 20, u32::MAX);
    bytes.truncate(0x400);
    let pe = parse(&bytes);
    assert_eq!(pe.score, 0);
    assert!(pe.overlay.is_none());
}

#[test]
fn section_overlap_image_bounds_and_bad_alignment_are_reported() {
    let mut bytes = minimal(false);
    let data = section_table(false) + 40;
    put32(&mut bytes, data + 20, 0x200);
    put32(&mut bytes, OPTIONAL + 56, 0x3000);
    put32(&mut bytes, OPTIONAL + 36, 3);
    let pe = parse(&bytes);
    assert!(has(&pe, "pe.section.raw_overlap"));
    assert!(has(&pe, "pe.section.image_bounds"));
    assert!(has(&pe, "pe.headers.alignment"));
}

#[test]
fn entry_point_anomalies_and_resource_only_dlls() {
    for (entry, id) in [
        (0x8000, "pe.entry.unmapped"),
        (0x2000, "pe.entry.not_executable"),
        (0x2000, "pe.entry.outside_text"),
        (0, "pe.entry.missing"),
    ] {
        let mut bytes = minimal(false);
        put32(&mut bytes, OPTIONAL + 16, entry);
        assert!(has(&parse(&bytes), id));
    }
    let mut bytes = minimal(false);
    put32(&mut bytes, OPTIONAL + 16, 0x1300);
    put32(&mut bytes, section_table(false) + 8, 0x400);
    assert!(has(&parse(&bytes), "pe.entry.zero_fill"));
    put32(&mut bytes, OPTIONAL + 16, 0);
    put16(&mut bytes, PE + 22, 0x2102);
    assert_eq!(parse(&bytes).score, 0);
}

#[test]
fn future_timestamps_are_low_weight_and_markers_are_not_threats() {
    for timestamp in [0, u32::MAX, FIXED_TIME as u32 + 86_400, 1_700_000_000] {
        let mut bytes = minimal(false);
        put32(&mut bytes, PE + 8, timestamp);
        assert_eq!(parse(&bytes).score, 0);
    }
    let mut bytes = minimal(false);
    put32(&mut bytes, PE + 8, FIXED_TIME as u32 + 86_401);
    assert!(has(&parse(&bytes), "pe.timestamp.future"));
    assert_eq!(parse(&bytes).score, 5);
}

#[test]
fn overlays_are_described_without_scoring_benign_installers() {
    let mut bytes = minimal(false);
    bytes.extend_from_slice(b"synthetic installer data");
    let pe = parse(&bytes);
    assert_eq!(
        pe.overlay.unwrap(),
        FileRange {
            offset: 0x2400,
            size: 24
        }
    );
    assert!(has(&pe, "pe.overlay.present"));
    assert_eq!(pe.score, 0);
}

#[test]
fn certificate_offsets_are_not_rvas_and_not_trusted_signatures() {
    for plus in [false, true] {
        let mut bytes = minimal(plus);
        bytes.resize(0x2410, 0);
        directory(&mut bytes, plus, 4, 0x2400, 16);
        put32(&mut bytes, 0x2400, 16);
        put16(&mut bytes, 0x2404, 0x200);
        put16(&mut bytes, 0x2406, 2);
        let pe = parse(&bytes);
        assert_eq!(
            pe.certificate.unwrap(),
            FileRange {
                offset: 0x2400,
                size: 16
            }
        );
        assert_eq!(pe.overlay.unwrap().offset, 0x2400);
        assert!(pe.certificate_fingerprints.is_empty());
        assert!(has(&pe, "pe.certificate.unsupported"));
        bytes.extend_from_slice(b"extra");
        assert!(has(&parse(&bytes), "pe.overlay.present"));
    }
}

#[test]
fn all_four_library_qualified_import_combinations_are_detected() {
    type Module<'a> = (&'a str, &'a [&'a str]);
    type Example<'a> = (&'a str, &'a [Module<'a>]);
    let examples: &[Example<'_>] = &[
        (
            "pe.imports.process_hollowing",
            &[
                (
                    "kernel32.dll",
                    &[
                        "CreateProcessW",
                        crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
                        crate::masked!([
                            13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                        ]),
                        crate::masked!([
                            9, 63, 46, 14, 50, 40, 63, 59, 62, 25, 53, 52, 46, 63, 34, 46
                        ]),
                        crate::masked!([8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                    ],
                ),
                (
                    "ntdll.dll",
                    &[crate::masked!([
                        20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53,
                        52
                    ])],
                ),
            ],
        ),
        (
            "pe.imports.reflective_injection",
            &[(
                "kernel32.dll",
                &[
                    "LoadLibraryA",
                    "GetProcAddress",
                    crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57]),
                    crate::masked!([12, 51, 40, 46, 47, 59, 54, 10, 40, 53, 46, 63, 57, 46]),
                ],
            )],
        ),
        (
            "pe.imports.anti_debug",
            &[(
                "kernel32.dll",
                &[
                    crate::masked!([
                        19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
                    ]),
                    crate::masked!([
                        25, 50, 63, 57, 49, 8, 63, 55, 53, 46, 63, 30, 63, 56, 47, 61, 61, 63, 40,
                        10, 40, 63, 41, 63, 52, 46
                    ]),
                ],
            )],
        ),
        (
            "pe.imports.keylogging",
            &[(
                "user32.dll",
                &[
                    crate::masked!([
                        9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 13
                    ]),
                    crate::masked!([
                        29, 63, 46, 27, 41, 35, 52, 57, 17, 63, 35, 9, 46, 59, 46, 63
                    ]),
                ],
            )],
        ),
    ];
    for plus in [false, true] {
        for (id, modules) in examples {
            let pe = parse(&with_imports(plus, modules));
            assert!(has(&pe, id), "missing {id}");
            assert!(pe.score > 0);
            let finding = pe.findings.iter().find(|f| f.rule_id == *id).unwrap();
            assert_eq!(finding.engine, "pe-imports");
            assert!(finding.offset.unwrap() >= IDATA as u64);
        }
    }
}

#[test]
fn import_aliases_and_window_tracking_combinations_work() {
    let pe = parse(&with_imports(
        false,
        &[
            (
                "KERNELBASE.DLL",
                &[
                    "CreateProcessA",
                    crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
                    crate::masked!([
                        13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                    ]),
                    crate::masked!([
                        9, 63, 46, 14, 50, 40, 63, 59, 62, 25, 53, 52, 46, 63, 34, 46
                    ]),
                    crate::masked!([8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                    "LoadLibraryW",
                    "GetProcAddress",
                    crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57]),
                    crate::masked!([
                        19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
                    ]),
                ],
            ),
            (
                "ntdll.dll",
                &[
                    crate::masked!([
                        0, 45, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53,
                        52
                    ]),
                    crate::masked!([
                        20, 46, 10, 40, 53, 46, 63, 57, 46, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55,
                        53, 40, 35
                    ]),
                    crate::masked!([
                        20, 46, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10,
                        40, 53, 57, 63, 41, 41
                    ]),
                ],
            ),
            (
                "user32.dll",
                &[
                    crate::masked!([
                        29, 63, 46, 17, 63, 35, 56, 53, 59, 40, 62, 9, 46, 59, 46, 63
                    ]),
                    "GetForegroundWindow",
                    "GetWindowTextA",
                ],
            ),
        ],
    ));
    for id in [
        "pe.imports.process_hollowing",
        "pe.imports.reflective_injection",
        "pe.imports.anti_debug",
        "pe.imports.keylogging",
    ] {
        assert!(has(&pe, id));
    }
    assert_eq!(pe.score, 15);
    assert_eq!(pe.severity(), crate::Severity::Suspicious);
}

#[test]
fn lone_apis_duplicates_lookalikes_and_arbitrary_strings_do_not_detect() {
    for names in [
        vec![crate::masked!([
            19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
        ])],
        vec![
            crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57]),
            "GetProcAddress",
        ],
        vec![crate::masked!([
            29, 63, 46, 27, 41, 35, 52, 57, 17, 63, 35, 9, 46, 59, 46, 63
        ])],
        vec![
            crate::masked!([
                19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
            ]),
            crate::masked!([
                19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
            ]),
        ],
        vec![
            crate::masked!([
                19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46, 28, 59, 49, 63
            ]),
            crate::masked!([
                25, 50, 63, 57, 49, 8, 63, 55, 53, 46, 63, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40,
                63, 41, 63, 52, 46
            ]),
        ],
    ] {
        assert_eq!(
            parse(&with_imports(false, &[("kernel32.dll", &names)])).score,
            0
        );
    }
    assert_eq!(
        parse(&with_imports(
            false,
            &[(
                "fixture.dll",
                &[
                    crate::masked!([
                        19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
                    ]),
                    crate::masked!([
                        25, 50, 63, 57, 49, 8, 63, 55, 53, 46, 63, 30, 63, 56, 47, 61, 61, 63, 40,
                        10, 40, 63, 41, 63, 52, 46
                    ])
                ]
            )]
        ))
        .score,
        0
    );
    let mut bytes = minimal(false);
    let text = crate::masked_bytes!([
        19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46, 122, 25, 50, 63, 57,
        49, 8, 63, 55, 53, 46, 63, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46, 122,
        9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 13, 122, 29, 63, 46, 27, 41,
        35, 52, 57, 17, 63, 35, 9, 46, 59, 46, 63
    ]);
    bytes[IDATA..IDATA + text.len()].copy_from_slice(text);
    assert_eq!(parse(&bytes).score, 0);
}

#[test]
fn rejects_truncated_headers_and_invalid_sizes_without_panicking() {
    let bytes = minimal(false);
    for length in 0..0x400 {
        assert!(
            PeAnalyzer::analyze(&bytes[..length]).is_err(),
            "length {length}"
        );
    }
    assert_eq!(
        PeAnalyzer::analyze(b"plain text").unwrap_err().kind,
        PeErrorKind::NotPe
    );
    for (offset, value) in [
        (60, u32::MAX),
        (60, 2),
        (OPTIONAL + 56, 1),
        (OPTIONAL + 60, 1),
        (directories(false) - 4, 17),
        (section_table(false) + 20, 2),
        (section_table(false) + 16, u32::MAX),
        (section_table(false) + 12, u32::MAX),
    ] {
        let mut malformed = bytes.clone();
        put32(&mut malformed, offset, value);
        assert!(
            PeAnalyzer::analyze(&malformed).is_err(),
            "accepted offset {offset:x}"
        );
    }
    for (offset, value) in [
        (PE + 6, 0),
        (PE + 6, 97),
        (PE + 20, 0),
        (PE + 20, 80),
        (OPTIONAL, 0x107),
    ] {
        let mut malformed = bytes.clone();
        put16(&mut malformed, offset, value);
        assert!(PeAnalyzer::analyze(&malformed).is_err());
    }
}

#[test]
fn rejects_malformed_import_pointers_thunks_and_unterminated_descriptors() {
    for plus in [false, true] {
        let original = with_imports(plus, &[("kernel32.dll", &["CloseHandle"])]);
        for (offset, value) in [
            (IDATA, 0xffff_ffff),
            (IDATA + 12, 0),
            (IDATA + 12, 0xffff_ffff),
            (IDATA + 16, 0),
        ] {
            let mut bytes = original.clone();
            put32(&mut bytes, offset, value);
            assert!(PeAnalyzer::analyze(&bytes).is_err());
        }
        let mut bytes = original.clone();
        directory(&mut bytes, plus, 1, 0x2000, 20);
        assert!(
            PeAnalyzer::analyze(&bytes)
                .unwrap_err()
                .message
                .contains("descriptor")
        );
        let mut bytes = original.clone();
        let lookup = (word(&bytes, IDATA) - 0x2000) as usize + IDATA;
        if plus {
            put64(&mut bytes, lookup, 0x0000_0001_0000_2000);
        } else {
            put32(&mut bytes, lookup, 0x8001_0001);
        }
        assert!(PeAnalyzer::analyze(&bytes).is_err());
        // Every raw byte to the end is a nonzero ordinal thunk.
        let mut bytes = original.clone();
        put32(&mut bytes, IDATA, 0x3ff8);
        put32(&mut bytes, IDATA + 16, 0x3ff8);
        if plus {
            put64(&mut bytes, 0x23f8, (1 << 63) | 1);
        } else {
            put32(&mut bytes, 0x23f8, 0x8000_0001);
            put32(&mut bytes, 0x23fc, 0x8000_0001);
        }
        assert!(
            PeAnalyzer::analyze(&bytes)
                .unwrap_err()
                .message
                .contains("unterminated")
        );
    }
}

#[test]
fn virtual_tail_and_cross_boundary_rvas_cannot_read_overlays() {
    let mut bytes = with_imports(false, &[("kernel32.dll", &["CloseHandle"])]);
    let data = section_table(false) + 40;
    put32(&mut bytes, data + 8, 0x3000);
    put32(&mut bytes, OPTIONAL + 56, 0x5000);
    bytes.extend_from_slice(&[0u8; 512]);
    put32(&mut bytes, IDATA + 12, 0x4000);
    assert!(
        PeAnalyzer::analyze(&bytes)
            .unwrap_err()
            .message
            .contains("zero-fill")
    );
    directory(&mut bytes, false, 1, 0x3ff0, 40);
    assert!(
        PeAnalyzer::analyze(&bytes)
            .unwrap_err()
            .message
            .contains("crosses")
    );
}

#[test]
fn rejects_overlapping_rva_mapping_and_unterminated_names() {
    let original = with_imports(false, &[("kernel32.dll", &["CloseHandle"])]);
    let mut bytes = original.clone();
    put32(&mut bytes, section_table(false) + 8, 0x3000);
    assert!(
        PeAnalyzer::analyze(&bytes)
            .unwrap_err()
            .message
            .contains("overlapping")
    );
    let mut bytes = original.clone();
    let name = (word(&bytes, IDATA + 12) - 0x2000) as usize + IDATA;
    bytes[name..].fill(b'A');
    assert!(
        PeAnalyzer::analyze(&bytes)
            .unwrap_err()
            .message
            .contains("unterminated")
    );
    let mut bytes = original;
    bytes[name] = 0xff;
    assert!(
        PeAnalyzer::analyze(&bytes)
            .unwrap_err()
            .message
            .contains("ASCII")
    );
}

#[test]
fn malformed_export_counts_ordinals_forwarders_and_addresses_are_rejected() {
    let original = with_exports(false);
    for (offset, value) in [
        (IDATA + 20, u32::MAX),
        (IDATA + 24, u32::MAX),
        (IDATA + 16, u32::MAX),
        (IDATA + 28, u32::MAX),
        (IDATA + 0x40, 0x8000),
    ] {
        let mut bytes = original.clone();
        put32(&mut bytes, offset, value);
        assert!(PeAnalyzer::analyze(&bytes).is_err(), "offset {offset:x}");
    }
    let mut bytes = original.clone();
    put16(&mut bytes, IDATA + 0x60, 4);
    assert!(PeAnalyzer::analyze(&bytes).is_err());
    let mut bytes = original.clone();
    put16(&mut bytes, IDATA + 0x60, 2);
    assert!(PeAnalyzer::analyze(&bytes).is_err());
    let mut bytes = original;
    put32(&mut bytes, IDATA + 0x44, 0x21ff);
    bytes[0x5ff] = b'A';
    assert!(PeAnalyzer::analyze(&bytes).is_err());
}

#[test]
fn malformed_certificate_ranges_and_records_are_rejected() {
    let mut original = minimal(false);
    original.resize(0x2410, 0);
    directory(&mut original, false, 4, 0x2400, 16);
    put32(&mut original, 0x2400, 16);
    for (address, size, record) in [
        (0x2401, 8, 8),
        (0x200, 16, 16),
        (0x2400, 100, 16),
        (0x2400, 16, 0),
        (0x2400, 16, 100),
        (0x2400, 9, 9),
        (0x2400, 4, 16),
    ] {
        let mut bytes = original.clone();
        directory(&mut bytes, false, 4, address, size);
        put32(&mut bytes, 0x2400, record);
        assert!(PeAnalyzer::analyze(&bytes).is_err());
    }
}

#[test]
fn resource_limits_are_explicit_and_checked_before_allocations() {
    let mut bytes = minimal(false);
    put16(&mut bytes, PE + 6, 97);
    assert_eq!(
        PeAnalyzer::analyze(&bytes).unwrap_err().kind,
        PeErrorKind::LimitExceeded
    );
    let mut bytes = with_exports(false);
    put32(&mut bytes, IDATA + 20, u32::MAX);
    assert_eq!(
        PeAnalyzer::analyze(&bytes).unwrap_err().kind,
        PeErrorKind::LimitExceeded
    );
    let mut input = Cursor::new([0u8; 8]);
    let mut source = Source {
        reader: &mut input,
        length: 8,
        reads: MAX_READS,
        names: 0,
        cancelled: &|| false,
    };
    assert_eq!(
        source.read::<1>(0).unwrap_err().kind,
        PeErrorKind::LimitExceeded
    );
    input = Cursor::new(*b"name\0\0\0\0");
    let mut source = Source {
        reader: &mut input,
        length: 8,
        reads: 0,
        names: MAX_NAMES,
        cancelled: &|| false,
    };
    assert_eq!(
        source.name(0, 8).unwrap_err().kind,
        PeErrorKind::LimitExceeded
    );
}

#[test]
fn excessive_import_modules_stop_with_a_limit_error() {
    let mut bytes = minimal(false);
    bytes.resize(0x10000, 0);
    let data = section_table(false) + 40;
    put32(&mut bytes, data + 8, 0xfc00);
    put32(&mut bytes, data + 16, 0xfc00);
    put32(&mut bytes, OPTIONAL + 56, 0x12000);
    directory(&mut bytes, false, 1, 0x2000, 1026 * 20);
    for index in 0..1025 {
        put32(&mut bytes, IDATA + index * 20, rva(0x9020));
        put32(&mut bytes, IDATA + index * 20 + 12, rva(0x9000));
        put32(&mut bytes, IDATA + index * 20 + 16, rva(0x9020));
    }
    bytes[0x9000..0x900c].copy_from_slice(b"fixture.dll\0");
    assert_eq!(
        PeAnalyzer::analyze(&bytes).unwrap_err().kind,
        PeErrorKind::LimitExceeded
    );
}

#[test]
fn cancellation_and_io_errors_are_not_misreported_as_malformed() {
    let bytes = minimal(false);
    let calls = Cell::new(0);
    let result = PeAnalyzer::analyze_reader_with(
        &mut Cursor::new(&bytes),
        bytes.len() as u64,
        FIXED_TIME,
        &|| {
            calls.set(calls.get() + 1);
            calls.get() > 48
        },
    );
    assert_eq!(result.unwrap_err().kind, PeErrorKind::Cancelled);
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    impl Seek for Broken {
        fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
            Ok(0)
        }
    }
    assert_eq!(
        PeAnalyzer::analyze_reader(&mut Broken, 64)
            .unwrap_err()
            .kind,
        PeErrorKind::Io(io::ErrorKind::PermissionDenied)
    );
}

#[test]
fn readers_use_small_bounded_requests_even_for_large_sections() {
    struct Tracked {
        inner: Cursor<Vec<u8>>,
        largest: usize,
    }
    impl Read for Tracked {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.largest = self.largest.max(bytes.len());
            self.inner.read(bytes)
        }
    }
    impl Seek for Tracked {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.inner.seek(position)
        }
    }
    let mut bytes = minimal(false);
    bytes.resize(0x20400, 0);
    put32(&mut bytes, section_table(false) + 48, 0x20000);
    put32(&mut bytes, section_table(false) + 56, 0x20000);
    put32(&mut bytes, OPTIONAL + 56, 0x22000);
    let length = bytes.len() as u64;
    let mut reader = Tracked {
        inner: Cursor::new(bytes),
        largest: 0,
    };
    PeAnalyzer::analyze_reader(&mut reader, length).unwrap();
    assert_eq!(reader.largest, 16 * 1024);
}

#[test]
fn deterministic_mutation_corpus_never_panics() {
    let originals = [
        minimal(false),
        minimal(true),
        with_imports(false, &[("kernel32.dll", &["CloseHandle", "#1"])]),
        with_exports(true),
    ];
    let mut state = 0x1234_5678u32;
    for original in originals {
        for _ in 0..512 {
            let mut bytes = original.clone();
            for _ in 0..4 {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let offset = state as usize % bytes.len();
                bytes[offset] ^= (state >> 24) as u8;
            }
            let _ = PeAnalyzer::analyze_at(&bytes, FIXED_TIME);
        }
    }
}

#[test]
fn reproducible_build_markers_suppress_timestamp_false_positives() {
    for plus in [false, true] {
        let mut bytes = minimal(plus);
        put32(&mut bytes, PE + 8, FIXED_TIME as u32 + 86401);
        directory(&mut bytes, plus, 6, 0x2000, 28);
        put32(&mut bytes, IDATA + 12, 16);
        let pe = parse(&bytes);
        assert!(pe.reproducible_build);
        assert_eq!(pe.score, 0);
        assert!(!has(&pe, "pe.timestamp.future"));
        put32(&mut bytes, IDATA + 12, 2);
        let pe = parse(&bytes);
        assert!(!pe.reproducible_build);
        assert!(has(&pe, "pe.timestamp.future"));
        directory(&mut bytes, plus, 6, 0x2000, 27);
        assert_eq!(
            PeAnalyzer::analyze(&bytes).unwrap_err().kind,
            PeErrorKind::Malformed
        );
        directory(&mut bytes, plus, 6, 0x2000, 1025 * 28);
        assert_eq!(
            PeAnalyzer::analyze(&bytes).unwrap_err().kind,
            PeErrorKind::LimitExceeded
        );
    }
}

#[test]
fn certificate_record_count_is_bounded() {
    let mut bytes = minimal(false);
    bytes.resize(0x2400 + 1025 * 8, 0);
    directory(&mut bytes, false, 4, 0x2400, 1025 * 8);
    for index in 0..1025 {
        put32(&mut bytes, 0x2400 + index * 8, 8);
    }
    assert_eq!(
        PeAnalyzer::analyze(&bytes).unwrap_err().kind,
        PeErrorKind::LimitExceeded
    );
}

#[test]
fn certificate_alignment_padding_alone_is_not_reported_as_payload() {
    let mut bytes = minimal(false);
    bytes.resize(0x2418, 0);
    put32(&mut bytes, section_table(false) + 48, 0x2001);
    put32(&mut bytes, section_table(false) + 56, 0x2001);
    put32(&mut bytes, OPTIONAL + 56, 0x5000);
    directory(&mut bytes, false, 4, 0x2408, 16);
    put32(&mut bytes, 0x2408, 16);
    let pe = parse(&bytes);
    assert_eq!(pe.overlay.unwrap().offset, 0x2401);
    assert!(!has(&pe, "pe.overlay.present"));
    bytes.push(1);
    assert!(has(&parse(&bytes), "pe.overlay.present"));
}

#[test]
fn exports_can_reference_virtual_zero_fill_data() {
    let mut bytes = with_exports(false);
    put32(&mut bytes, section_table(false) + 48, 0x3000);
    put32(&mut bytes, OPTIONAL + 56, 0x5000);
    put32(&mut bytes, IDATA + 0x40, 0x4000);
    assert_eq!(parse(&bytes).exports.unwrap().symbols[0].rva, 0x4000);
}

#[test]
fn optional_headers_without_data_directories_are_supported() {
    for plus in [false, true] {
        let mut bytes = minimal(plus);
        let size = if plus { 112 } else { 96 };
        let table = section_table(plus);
        bytes.copy_within(table..table + 80, OPTIONAL + size);
        put16(&mut bytes, PE + 20, size as u16);
        put32(&mut bytes, OPTIONAL + size - 4, 0);
        let pe = parse(&bytes);
        assert!(pe.optional.directories.is_empty());
        assert_eq!(pe.sections[0].name, ".text");
        assert_eq!(pe.score, 0);
    }
}

#[test]
fn total_import_symbols_are_bounded() {
    let mut bytes = with_imports(false, &[("kernel32.dll", &["#1"])]);
    bytes.resize(0x100000, 0);
    put32(&mut bytes, section_table(false) + 48, 0xffc00);
    put32(&mut bytes, section_table(false) + 56, 0xffc00);
    put32(&mut bytes, OPTIONAL + 56, 0x102000);
    let lookup = (word(&bytes, IDATA) - 0x2000) as usize + IDATA;
    let lookup_rva = word(&bytes, IDATA);
    put32(&mut bytes, IDATA + 16, lookup_rva);
    for index in 0..MAX_SYMBOLS + 1 {
        put32(&mut bytes, lookup + index * 4, 0x8000_0001);
    }
    assert_eq!(
        PeAnalyzer::analyze(&bytes).unwrap_err().kind,
        PeErrorKind::LimitExceeded
    );
}

#[test]
fn hollowing_requires_every_role_in_the_combination() {
    let kernel = [
        "CreateProcessW",
        crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
        crate::masked!([
            13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
        ]),
        crate::masked!([
            9, 63, 46, 14, 50, 40, 63, 59, 62, 25, 53, 52, 46, 63, 34, 46
        ]),
        crate::masked!([8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
    ];
    for absent in 0..6 {
        let names: Vec<_> = kernel
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != absent)
            .map(|(_, name)| *name)
            .collect();
        let ntdll: &[&str] = if absent == 5 {
            &[]
        } else {
            &[crate::masked!([
                20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
            ])]
        };
        let pe = parse(&with_imports(
            false,
            &[("kernel32.dll", &names), ("ntdll.dll", ntdll)],
        ));
        assert!(!has(&pe, "pe.imports.process_hollowing"));
        assert_eq!(pe.score, 0);
    }
}

#[test]
fn short_and_interrupted_reads_are_retried_with_cancellation_checks() {
    struct ShortReader {
        inner: Cursor<Vec<u8>>,
        calls: usize,
    }
    impl Read for ShortReader {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(5) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let count = bytes.len().min(3);
            self.inner.read(&mut bytes[..count])
        }
    }
    impl Seek for ShortReader {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.inner.seek(position)
        }
    }
    let bytes = minimal(false);
    let length = bytes.len() as u64;
    let mut reader = ShortReader {
        inner: Cursor::new(bytes),
        calls: 0,
    };
    assert_eq!(
        PeAnalyzer::analyze_reader(&mut reader, length)
            .unwrap()
            .score,
        0
    );
    let checks = Cell::new(0);
    let error = PeAnalyzer::analyze_reader_with(&mut reader, length, FIXED_TIME, &|| {
        checks.set(checks.get() + 1);
        checks.get() > 20
    })
    .unwrap_err();
    assert_eq!(error.kind, PeErrorKind::Cancelled);
}
