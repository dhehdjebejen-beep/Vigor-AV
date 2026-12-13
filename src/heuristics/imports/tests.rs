use super::*;
use crate::heuristics::scorer::CapabilityEvidence;
use crate::parsers::pe::ImportSymbol;

fn module(library: &str, names: &[&str], base: u64) -> ImportModule {
    ImportModule {
        name: library.into(),
        symbols: names
            .iter()
            .enumerate()
            .map(|(i, name)| ImportSymbol {
                name: ImportName::Name((*name).into()),
                hint: None,
                thunk_rva: 0x2000 + i as u32 * 8,
                thunk_offset: base + i as u64 * 8,
            })
            .collect(),
    }
}

#[test]
fn import_graphs_stay_informational_until_signature_and_file_evidence_agree() {
    let imports = hollowing();
    let uncorroborated = analyze_imports(&imports);
    assert_eq!(uncorroborated.score, 15);
    assert!(has(&uncorroborated, "pe.imports.process_hollowing"));
    assert!(
        uncorroborated
            .findings
            .iter()
            .all(|finding| { finding.explanation.contains("capped at 15 points") })
    );

    for evidence in [
        CapabilityEvidence::default(),
        CapabilityEvidence {
            signature_anomaly: true,
            ..CapabilityEvidence::default()
        },
        CapabilityEvidence {
            packed_layout: true,
            ..CapabilityEvidence::default()
        },
        CapabilityEvidence {
            signature_anomaly: false,
            matched_ioc: true,
            ..CapabilityEvidence::default()
        },
    ] {
        assert_eq!(analyze_imports_with_evidence(&imports, evidence).score, 15);
    }

    for evidence in [
        CapabilityEvidence {
            signature_anomaly: true,
            packed_layout: true,
            ..CapabilityEvidence::default()
        },
        CapabilityEvidence {
            signature_anomaly: true,
            executable_entropy: true,
            ..CapabilityEvidence::default()
        },
        CapabilityEvidence {
            signature_anomaly: true,
            matched_ioc: true,
            ..CapabilityEvidence::default()
        },
        CapabilityEvidence {
            signature_anomaly: true,
            matched_rule: true,
            ..CapabilityEvidence::default()
        },
    ] {
        assert_eq!(analyze_imports_with_evidence(&imports, evidence).score, 70);
    }
}

fn has(result: &ImportIndicators, id: &str) -> bool {
    result.findings.iter().any(|f| f.rule_id == id)
}

#[test]
fn every_single_api_and_its_duplicates_leave_import_scoring_clean() {
    for api in signatures::definitions() {
        let library = match api.family {
            Library::Kernel => "kernel32.dll",
            Library::Advapi => "advapi32.dll",
            Library::Native => "ntdll.dll",
            Library::User => "user32.dll",
        };
        for count in [1, 260] {
            let imports = module(library, &vec![api.name; count], 0x600);
            let result = analyze_imports(&[imports]);
            assert_eq!(result.score, 0, "{library}!{} x{count}", api.name);
            assert!(result.findings.is_empty());
        }
    }
}

#[test]
fn every_pair_of_qualified_apis_stays_informational_without_a_complete_graph() {
    let signatures = signatures::definitions();
    for (index, first) in signatures.iter().enumerate() {
        for second in &signatures[index..] {
            let imports: Vec<_> = [first, second]
                .into_iter()
                .map(|api| {
                    let library = match api.family {
                        Library::Kernel => "kernel32.dll",
                        Library::Advapi => "advapi32.dll",
                        Library::Native => "ntdll.dll",
                        Library::User => "user32.dll",
                    };
                    module(library, &[api.name], 0)
                })
                .collect();
            let result = analyze_imports(&imports);
            assert!(
                result.score <= super::super::scorer::INFORMATIONAL_CAPABILITY_SCORE,
                "{} / {}: {result:?}",
                first.name,
                second.name,
            );
            let mut repeated = imports.clone();
            repeated.reverse();
            repeated.extend(imports);
            assert_eq!(analyze_imports(&repeated), result);
        }
    }
}

#[test]
fn evidence_rendering_preserves_zero_offsets_and_a_distinct_process_boundary() {
    use Capability::*;
    let native = native_roles(&[
        CreateProcess,
        UnmapSection,
        AllocateRemote,
        WriteRemote,
        SetContext,
        Resume,
    ]);
    for offset in [0, u64::MAX] {
        let mut native = native.clone();
        for symbol in &mut native.symbols {
            symbol.thunk_offset = offset;
        }
        let mut boundary = kernel_role(CreateProcess);
        boundary.symbols[0].thunk_offset = u64::MAX;
        let expected: Vec<_> = native
            .symbols
            .iter()
            .chain(&boundary.symbols)
            .enumerate()
            .map(|(index, symbol)| {
                let ImportName::Name(name) = &symbol.name else {
                    unreachable!()
                };
                format!(
                    "{}!{name}",
                    if index < native.symbols.len() {
                        &native.name
                    } else {
                        &boundary.name
                    }
                )
            })
            .collect();
        let imports = [native, boundary];
        let result = analyze_imports(&imports);
        assert_eq!(result.score, 15);
        assert_eq!(result.findings.len(), 1);
        let finding = &result.findings[0];
        assert_eq!(finding.offset, Some(offset));
        let rendered = finding
            .explanation
            .split_once("; imports: ")
            .unwrap()
            .1
            .split_once(". Static capability only;")
            .unwrap()
            .0;
        // A boundary can be the chosen creation role itself when offsets tie.
        // Each selected source must appear once, with no missing separators.
        let actual: Vec<_> = rendered.split(", ").collect();
        assert_eq!(actual.len(), if offset == 0 { 7 } else { 6 });
        for item in &actual {
            assert!(expected.iter().any(|expected| expected == item));
            assert_eq!(actual.iter().filter(|other| *other == item).count(), 1);
        }
        assert!(actual.contains(&expected.last().unwrap().as_str()));
        assert_eq!(
            analyze_imports(&[imports[1].clone(), imports[0].clone()]),
            result
        );
    }
}

#[test]
fn multiple_runtime_capabilities_share_one_informational_budget() {
    let mut imports: Vec<_> = signatures::definitions()
        .iter()
        .filter(|api| {
            !matches!(api.family, Library::Kernel | Library::Advapi)
                || !matches!(
                    api.capability,
                    Capability::OpenProcess | Capability::CreateProcess
                )
        })
        .map(|api| {
            let library = match api.family {
                Library::Kernel => "kernel32.dll",
                Library::Advapi => "advapi32.dll",
                Library::Native => "ntdll.dll",
                Library::User => "user32.dll",
            };
            module(library, &[api.name], 0x600)
        })
        .collect();
    let expected = analyze_imports(&imports);
    assert_eq!(expected.score, 15);
    assert!(expected.findings.len() >= 4);
    assert!(
        expected
            .findings
            .iter()
            .all(|f| f.explanation.contains("capped at 15"))
    );
    imports.reverse();
    let reordered = analyze_imports(&imports);
    assert_eq!(reordered, expected);
    imports.extend(imports.clone());
    assert_eq!(analyze_imports(&imports), expected);
}

fn hollowing() -> Vec<ImportModule> {
    vec![
        module(
            "kernel32.dll",
            &[
                crate::masked!([25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13]),
                crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
                crate::masked!([
                    13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                ]),
                crate::masked!([
                    9, 63, 46, 14, 50, 40, 63, 59, 62, 25, 53, 52, 46, 63, 34, 46
                ]),
                crate::masked!([8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
            ],
            0x800,
        ),
        module(
            "ntdll.dll",
            &[crate::masked!([
                20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
            ])],
            0x600,
        ),
    ]
}

#[test]
fn common_runtime_and_ui_capabilities_keep_conservative_weights() {
    let local = module(
        "kernel32.dll",
        &[
            crate::masked!([22, 53, 59, 62, 22, 51, 56, 40, 59, 40, 35, 13]),
            crate::masked!([29, 63, 46, 10, 40, 53, 57, 27, 62, 62, 40, 63, 41, 41]),
            crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57]),
            crate::masked!([12, 51, 40, 46, 47, 59, 54, 10, 40, 53, 46, 63, 57, 46]),
        ],
        0x400,
    );
    let result = analyze_imports(&[local]);
    assert_eq!(result.score, 5);
    assert!(has(&result, "pe.imports.reflective_injection"));
    assert!(result.findings[0].explanation.contains("JIT runtimes"));

    let window = module(
        "user32.dll",
        &[
            crate::masked!([29, 63, 46, 17, 63, 35, 9, 46, 59, 46, 63]),
            crate::masked!([
                29, 63, 46, 28, 53, 40, 63, 61, 40, 53, 47, 52, 62, 13, 51, 52, 62, 53, 45
            ]),
            crate::masked!([29, 63, 46, 13, 51, 52, 62, 53, 45, 14, 63, 34, 46, 13]),
        ],
        0x500,
    );
    let result = analyze_imports(&[window]);
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
    let hooks = module(
        "user32.dll",
        &[
            crate::masked!([
                29, 63, 46, 27, 41, 35, 52, 57, 17, 63, 35, 9, 46, 59, 46, 63
            ]),
            crate::masked!([
                9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 13
            ]),
        ],
        0x500,
    );
    assert_eq!(analyze_imports(&[hooks]).score, 15);

    let native = module(
        "ntdll.dll",
        &[
            crate::masked!([
                20, 46, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10, 40, 53,
                57, 63, 41, 41
            ]),
            crate::masked!([
                20, 46, 9, 63, 46, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 14, 50, 40, 63, 59,
                62
            ]),
            crate::masked!([
                0, 45, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10, 40, 53,
                57, 63, 41, 41
            ]),
            crate::masked!([
                0, 45, 9, 63, 46, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 14, 50, 40, 63, 59,
                62
            ]),
        ],
        0x600,
    );
    assert_eq!(analyze_imports(&[native]).score, 0);
}

#[test]
fn clr_entrypoint_suppresses_only_the_weak_local_dynamic_code_signal() {
    let local_loader = module(
        "kernel32.dll",
        &[
            crate::masked!([22, 53, 59, 62, 22, 51, 56, 40, 59, 40, 35, 13]),
            crate::masked!([29, 63, 46, 10, 40, 53, 57, 27, 62, 62, 40, 63, 41, 41]),
            crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57]),
            crate::masked!([12, 51, 40, 46, 47, 59, 54, 10, 40, 53, 46, 63, 57, 46]),
        ],
        0x400,
    );
    let clr = module("MSCOREE.DLL", &["_CorExeMain"], 0x500);
    let managed = analyze_imports(&[local_loader.clone(), clr.clone()]);
    assert_eq!(managed.score, 0);
    assert!(managed.findings.is_empty());

    // The CLR marker is not a blanket allowlist: process-specific evidence
    // continues to score even when the common local JIT imports are present.
    let mut imports = vec![local_loader, clr];
    imports.extend(hollowing());
    let result = analyze_imports(&imports);
    assert_eq!(result.score, 15);
    assert!(has(&result, "pe.imports.process_hollowing"));
    assert!(!has(&result, "pe.imports.reflective_injection"));
}

#[test]
fn local_section_mapping_is_weak_until_process_access_is_corroborated() {
    for names in [
        [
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
        ],
        [
            crate::masked!([0, 45, 25, 40, 63, 59, 46, 63, 9, 63, 57, 46, 51, 53, 52]),
            crate::masked!([
                0, 45, 23, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
            ]),
            crate::masked!([
                0, 45, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
            ]),
            crate::masked!([
                0, 45, 25, 40, 63, 59, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
            ]),
        ],
    ] {
        let mut imports = vec![module("nTdLl.DlL", &names, 0x700)];
        let local = analyze_imports(&imports);
        assert_eq!(local.score, 10);
        assert!(has(&local, "pe.imports.section_injection"));
        imports.push(module(
            "KERNELBASE",
            &[crate::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41])],
            0x900,
        ));
        assert_eq!(analyze_imports(&imports).score, 10);
        imports.push(module(
            "ntdll.dll",
            &[crate::masked!([
                20, 46, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
            ])],
            0xa00,
        ));
        assert_eq!(analyze_imports(&imports).score, 15);
    }
}

#[test]
fn correlated_injection_findings_share_the_strongest_weight() {
    let mut imports = hollowing();
    imports.push(module(
        "kernel32.dll",
        &[
            crate::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
            crate::masked!([
                25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
            ]),
            crate::masked!([11, 47, 63, 47, 63, 15, 41, 63, 40, 27, 10, 25]),
        ],
        0xa00,
    ));
    imports.push(module(
        "ntdll.dll",
        &[
            crate::masked!([20, 46, 25, 40, 63, 59, 46, 63, 9, 63, 57, 46, 51, 53, 52]),
            crate::masked!([
                20, 46, 23, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
            ]),
            crate::masked!([
                20, 46, 25, 40, 63, 59, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
            ]),
        ],
        0xb00,
    ));
    let result = analyze_imports(&imports);
    assert_eq!(result.score, 15);
    for id in [
        "pe.imports.process_hollowing",
        "pe.imports.remote_thread_injection",
        "pe.imports.apc_injection",
        "pe.imports.section_injection",
    ] {
        assert!(has(&result, id), "{id}");
    }
    let hollow = result
        .findings
        .iter()
        .find(|f| f.rule_id == "pe.imports.process_hollowing")
        .unwrap();
    assert_eq!(hollow.offset, Some(0x600));
    assert!(hollow.explanation.contains("ntdll.dll!"));
    assert!(
        hollow
            .explanation
            .contains("argument values are not established")
    );

    // Adding a second execution mechanism must not turn 55 into 100.
    let remote = [module(
        "kernel32.dll",
        &[
            crate::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
            crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
            crate::masked!([
                13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
            ]),
            crate::masked!([
                25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62
            ]),
            crate::masked!([11, 47, 63, 47, 63, 15, 41, 63, 40, 27, 10, 25]),
        ],
        0x800,
    )];
    assert_eq!(analyze_imports(&remote).score, 15);
}

#[test]
fn kernelbase_and_native_aliases_preserve_hollowing_roles() {
    let imports = vec![
        module(
            "KERNELBASE.DLL",
            &[crate::masked!([
                25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 27
            ])],
            0x800,
        ),
        module(
            "kernel32.dll",
            &[crate::masked!([
                12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34, 20, 47, 55, 59
            ])],
            0x900,
        ),
        module(
            "ntdll.dll",
            &[
                crate::masked!([
                    0, 45, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
                ]),
                crate::masked!([
                    0, 45, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
                ]),
                crate::masked!([0, 45, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                crate::masked!([
                    0, 45, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
                ]),
            ],
            0x600,
        ),
    ];
    let result = analyze_imports(&imports);
    assert_eq!(result.score, 15);
    assert!(has(&result, "pe.imports.process_hollowing"));
    for missing in 0..6 {
        let mut subset = imports.clone();
        let (index, symbol) = match missing {
            0 => (0, 0),
            1 => (1, 0),
            n => (2, n - 2),
        };
        subset[index].symbols.remove(symbol);
        assert_eq!(analyze_imports(&subset).score, 0, "missing role {missing}");
    }
}

#[test]
fn every_remote_role_is_required_and_aliases_do_not_invent_another_role() {
    for execute in [
        crate::masked!([
            0, 45, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62, 31, 34
        ]),
        crate::masked!([
            20, 46, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62, 31, 34, 104
        ]),
    ] {
        let imports = vec![
            module(
                "kernel32.dll",
                &[crate::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41])],
                0x700,
            ),
            module(
                "kernel32.dll",
                &[crate::masked!([
                    12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34
                ])],
                0x800,
            ),
            module(
                "kernel32.dll",
                &[crate::masked!([
                    13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                ])],
                0x900,
            ),
            module("ntdll.dll", &[execute], 0xa00),
        ];
        assert_eq!(analyze_imports(&imports).score, 15);
        for index in 0..4 {
            let mut subset = imports.clone();
            subset.remove(index);
            assert_eq!(analyze_imports(&subset).score, 0);
        }
    }
    let aliases = module(
        "kernel32.dll",
        &[
            crate::masked!([
                19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
            ]),
            crate::masked!([
                19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
            ]),
        ],
        0x700,
    );
    assert_eq!(analyze_imports(&[aliases]).score, 0);
    let native_aliases = module(
        "ntdll.dll",
        &[
            crate::masked!([
                20, 46, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10, 40, 53,
                57, 63, 41, 41
            ]),
            crate::masked!([
                0, 45, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10, 40, 53,
                57, 63, 41, 41
            ]),
        ],
        0x700,
    );
    assert_eq!(analyze_imports(&[native_aliases]).score, 0);
}

#[test]
fn incorrect_export_case_wrong_dlls_ordinals_and_api_set_lookalikes_are_unscored() {
    let baseline = hollowing();
    assert_eq!(analyze_imports(&baseline).score, 15);
    for library in [
        "fixture.dll",
        "kernel32.dll.extra",
        "C:\\Windows\\System32\\kernel32.dll",
        "api-ms-win-core-memory-l9-9-9.dll",
        "api-ms-win-core-memory-l1-1-0.dll",
        "api-ms-win-core-processthreads-l1-1-0.dll",
        "api-ms-win-core-debug-l1-1-0.dll",
        "api-ms-win-core-libraryloader-l1-1-0.dll",
        "api-ms-win-core-processthreads-l1-1-0.dll.extra",
    ] {
        let mut imports = baseline.clone();
        imports[0].name = library.into();
        assert_eq!(analyze_imports(&imports).score, 0, "{library}");
    }
    for index in 0..baseline[0].symbols.len() {
        let mut imports = baseline.clone();
        let ImportName::Name(name) = &mut imports[0].symbols[index].name else {
            unreachable!()
        };
        *name = name.to_ascii_lowercase();
        assert_eq!(analyze_imports(&imports).score, 0);
        imports[0].symbols[index].name = ImportName::Ordinal(123);
        assert_eq!(analyze_imports(&imports).score, 0);
    }
}

#[test]
fn duplicate_descriptors_choose_the_earliest_evidence_in_any_order() {
    let mut imports = hollowing();
    let mut earlier = imports[1].clone();
    earlier.symbols[0].thunk_offset = 0x300;
    imports.push(earlier);
    let expected = analyze_imports(&imports);
    assert_eq!(expected.score, 15);
    assert_eq!(expected.findings[0].offset, Some(0x300));
    imports.reverse();
    for module in &mut imports {
        module.symbols.reverse();
    }
    assert_eq!(analyze_imports(&imports), expected);
}

#[test]
fn one_debugger_check_and_general_process_queries_do_not_score_windows_wrappers() {
    for library in ["kernel32.dll", "KERNELBASE.DLL"] {
        let mut imports = vec![
            module(
                library,
                &[crate::masked!([
                    19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
                ])],
                0x700,
            ),
            module(
                "ntdll.dll",
                &[crate::masked!([
                    20, 46, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10, 40,
                    53, 57, 63, 41, 41
                ])],
                0x800,
            ),
        ];
        let result = analyze_imports(&imports);
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
        imports.extend(hollowing());
        let result = analyze_imports(&imports);
        assert_eq!(result.score, 15);
        assert!(has(&result, "pe.imports.anti_debug"));
    }
}

#[test]
fn valid_non_ascii_library_names_and_large_irrelevant_tables_are_inert() {
    let mut imports = vec![module(
        "☃.dll",
        &[crate::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41])],
        0,
    )];
    imports[0]
        .symbols
        .extend((0..65_536).map(|index| ImportSymbol {
            name: ImportName::Name(format!("ordinary_{index}")),
            hint: None,
            thunk_rva: index,
            thunk_offset: u64::from(index),
        }));
    assert_eq!(analyze_imports(&imports).score, 0);
    assert_eq!(analyze_imports(&[]).findings.len(), 0);
}

#[test]
fn only_exact_named_clr_entrypoints_suppress_the_local_loader_signal() {
    let local = module(
        "kernel32.dll",
        &[
            crate::masked!([22, 53, 59, 62, 22, 51, 56, 40, 59, 40, 35, 13]),
            crate::masked!([29, 63, 46, 10, 40, 53, 57, 27, 62, 62, 40, 63, 41, 41]),
            crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57]),
            crate::masked!([12, 51, 40, 46, 47, 59, 54, 10, 40, 53, 46, 63, 57, 46]),
        ],
        0x400,
    );
    for name in ["_CorExeMain", "_CorDllMain"] {
        for library in ["mscoree", "MSCOREE.DLL"] {
            let clr = module(library, &[name], 0x500);
            assert_eq!(analyze_imports(&[local.clone(), clr.clone()]).score, 0);
            for replacement in ["", "_corexemain", "_CorExeMainExtra", "ordinary"] {
                let clr = module(library, &[replacement], 0x500);
                assert_eq!(analyze_imports(&[local.clone(), clr]).score, 5);
            }
            let mut ordinal = clr;
            ordinal.symbols[0].name = ImportName::Ordinal(1);
            assert_eq!(analyze_imports(&[local.clone(), ordinal]).score, 5);
        }
        for library in [
            "C:\\Windows\\System32\\mscoree.dll",
            "folder/mscoree.dll",
            "mscoree.dll.extra",
        ] {
            assert_eq!(
                analyze_imports(&[local.clone(), module(library, &[name], 0x500)]).score,
                5
            );
        }
    }
    assert_eq!(
        analyze_imports(&[local, module("mscoree.dll", &[], 0x500)]).score,
        5
    );
}

#[test]
fn synchronous_keyboard_state_requires_remote_process_corroboration() {
    for name in [
        crate::masked!([29, 63, 46, 17, 63, 35, 9, 46, 59, 46, 63]),
        crate::masked!([
            29, 63, 46, 17, 63, 35, 56, 53, 59, 40, 62, 9, 46, 59, 46, 63
        ]),
    ] {
        let imports = [module(
            "user32.dll",
            &[
                name,
                crate::masked!([
                    9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 13
                ]),
                crate::masked!([
                    29, 63, 46, 28, 53, 40, 63, 61, 40, 53, 47, 52, 62, 13, 51, 52, 62, 53, 45
                ]),
                crate::masked!([29, 63, 46, 13, 51, 52, 62, 53, 45, 14, 63, 34, 46, 13]),
            ],
            0x600,
        )];
        let result = analyze_imports(&imports);
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
        let mut corroborated = imports.to_vec();
        corroborated.extend(hollowing());
        let result = analyze_imports(&corroborated);
        assert_eq!(result.score, 15);
        assert!(has(&result, "pe.imports.keylogging"));
        assert!(
            result
                .findings
                .iter()
                .find(|f| f.rule_id == "pe.imports.keylogging")
                .unwrap()
                .explanation
                .contains(name)
        );
    }
}

#[test]
fn native_hollowing_requires_all_six_qualified_roles() {
    for names in [
        [
            crate::masked!([
                20, 46, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 10, 40, 53, 57, 63, 41, 41
            ]),
            crate::masked!([
                20, 46, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53,
                40, 35
            ]),
            crate::masked!([
                20, 46, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
            ]),
            crate::masked!([
                20, 46, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
            ]),
            crate::masked!([20, 46, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
            crate::masked!([
                20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52, 31,
                34
            ]),
        ],
        [
            crate::masked!([
                0, 45, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 10, 40, 53, 57, 63, 41, 41
            ]),
            crate::masked!([
                0, 45, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53,
                40, 35
            ]),
            crate::masked!([
                0, 45, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
            ]),
            crate::masked!([
                0, 45, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
            ]),
            crate::masked!([0, 45, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
            crate::masked!([
                0, 45, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52, 31,
                34
            ]),
        ],
    ] {
        let imports = [module("NTDLL.DLL", &names, 0x700)];
        let expected = analyze_imports(&imports);
        assert_eq!(expected.score, 10);
        assert!(has(&expected, "pe.imports.process_hollowing"));
        assert_eq!(expected.findings[0].offset, Some(0x700));
        assert!(expected.findings[0].explanation.contains("Native-only"));
        let mut corroborated = imports.to_vec();
        corroborated.push(module(
            "kernel32.dll",
            &[crate::masked!([
                25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13
            ])],
            0x900,
        ));
        assert_eq!(analyze_imports(&corroborated).score, 15);
        for missing in 0..names.len() {
            let mut subset = imports.clone();
            subset[0].symbols.remove(missing);
            assert_eq!(analyze_imports(&subset).score, 0, "missing {missing}");
        }
        let mut wrong = imports.clone();
        wrong[0].name = "kernel32.dll".into();
        assert_eq!(analyze_imports(&wrong).score, 0);
        for symbol in &mut wrong[0].symbols {
            let ImportName::Name(name) = &mut symbol.name else {
                unreachable!()
            };
            *name = name.to_ascii_lowercase();
        }
        wrong[0].name = "ntdll.dll".into();
        assert_eq!(analyze_imports(&wrong).score, 0);
        let mut duplicates = imports.to_vec();
        duplicates.extend(hollowing());
        assert_eq!(analyze_imports(&duplicates).score, 15);
    }
}

#[test]
fn native_process_access_and_user_thread_aliases_need_writing_and_allocation() {
    for names in [
        [
            crate::masked!([20, 46, 21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
            crate::masked!([
                20, 46, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53,
                40, 35, 31, 34
            ]),
            crate::masked!([
                20, 46, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
            ]),
            crate::masked!([
                8, 46, 54, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 14, 50, 40, 63, 59, 62
            ]),
        ],
        [
            crate::masked!([0, 45, 21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
            crate::masked!([
                0, 45, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53,
                40, 35, 31, 34
            ]),
            crate::masked!([
                0, 45, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
            ]),
            crate::masked!([
                8, 46, 54, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 14, 50, 40, 63, 59, 62
            ]),
        ],
    ] {
        let imports = [module("ntdll.dll", &names, 0x600)];
        let result = analyze_imports(&imports);
        assert_eq!(result.score, 10);
        assert!(has(&result, "pe.imports.remote_thread_injection"));
        let mut corroborated = imports.to_vec();
        corroborated.push(module(
            "kernel32.dll",
            &[crate::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41])],
            0x900,
        ));
        assert_eq!(analyze_imports(&corroborated).score, 15);
        for missing in 0..names.len() {
            let mut subset = imports.clone();
            subset[0].symbols.remove(missing);
            let result = analyze_imports(&subset);
            assert_eq!(result.score, 0);
            assert!(result.findings.is_empty());
        }
    }
    for allocate in [
        crate::masked!([
            20, 46, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40,
            35
        ]),
        crate::masked!([
            0, 45, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40,
            35, 31, 34
        ]),
    ] {
        let result = analyze_imports(&[module(
            "ntdll.dll",
            &[
                allocate,
                crate::masked!([
                    20, 46, 10, 40, 53, 46, 63, 57, 46, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53,
                    40, 35
                ]),
                crate::masked!([
                    20, 46, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10, 40,
                    53, 57, 63, 41, 41
                ]),
            ],
            0x800,
        )]);
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }
}

#[test]
fn wow64_context_alias_keeps_hollowing_evidence_without_counting_twice() {
    let mut imports = hollowing();
    let name = crate::masked!([
        13, 53, 45, 108, 110, 9, 63, 46, 14, 50, 40, 63, 59, 62, 25, 53, 52, 46, 63, 34, 46
    ]);
    imports[0].symbols[3].name = ImportName::Name(name.into());
    let result = analyze_imports(&imports);
    assert_eq!(result.score, 15);
    assert!(result.findings[0].explanation.contains(name));
}

fn native_roles(roles: &[Capability]) -> ImportModule {
    let names: Vec<_> = roles
        .iter()
        .map(|role| {
            signatures::definitions()
                .iter()
                .find(|api| api.family == Library::Native && api.capability == *role)
                .unwrap()
                .name
        })
        .collect();
    module("ntdll.dll", &names, 0x600)
}

fn kernel_role(role: Capability) -> ImportModule {
    let name = signatures::definitions()
        .iter()
        .find(|api| api.family == Library::Kernel && api.capability == role)
        .unwrap()
        .name;
    module("kernel32.dll", &[name], 0x1000)
}

#[test]
fn process_creation_and_access_only_corroborate_the_matching_remote_graph() {
    use Capability::*;
    for (roles, correct, unrelated, id, score) in [
        (
            vec![
                CreateProcess,
                UnmapSection,
                AllocateRemote,
                WriteRemote,
                SetContext,
                Resume,
            ],
            CreateProcess,
            OpenProcess,
            "pe.imports.process_hollowing",
            70,
        ),
        (
            vec![OpenProcess, AllocateRemote, WriteRemote, RemoteThread],
            OpenProcess,
            CreateProcess,
            "pe.imports.remote_thread_injection",
            55,
        ),
        (
            vec![OpenProcess, AllocateRemote, WriteRemote, QueueApc],
            OpenProcess,
            CreateProcess,
            "pe.imports.apc_injection",
            55,
        ),
        (
            vec![
                OpenProcess,
                WriteRemote,
                CreateSection,
                MapSection,
                UnmapSection,
                RemoteThread,
            ],
            OpenProcess,
            CreateProcess,
            "pe.imports.section_injection",
            50,
        ),
    ] {
        let native = native_roles(&roles);
        for additional in [vec![], vec![kernel_role(unrelated)]] {
            let mut imports = vec![native.clone()];
            imports.extend(additional);
            let result = analyze_imports(&imports);
            assert_eq!(result.score, 10, "{id}: {result:?}");
            assert!(has(&result, id));
            assert!(
                result.findings[0]
                    .explanation
                    .contains("limited to 10 points")
            );
        }
        let boundary = kernel_role(correct);
        let expected = analyze_imports(&[native.clone(), boundary.clone()]);
        assert_eq!(expected.score, 15, "{id}: {expected:?}");
        let corroborated = analyze_imports_with_evidence(
            &[native.clone(), boundary.clone()],
            CapabilityEvidence {
                signature_anomaly: true,
                packed_layout: true,
                ..CapabilityEvidence::default()
            },
        );
        assert_eq!(corroborated.score, score, "{id}: {corroborated:?}");
        let name = match &boundary.symbols[0].name {
            ImportName::Name(name) => name,
            _ => unreachable!(),
        };
        let evidence = format!("{}!{name}", boundary.name);
        assert!(
            expected
                .findings
                .iter()
                .all(|f| f.explanation.contains(&evidence))
        );
        assert_eq!(expected.findings[0].offset, Some(0x600));
        assert_eq!(
            analyze_imports(&[boundary.clone(), native.clone(), boundary]),
            expected
        );
    }
}

#[test]
fn unrelated_process_imports_do_not_enable_keyboard_or_debug_corroboration() {
    use Capability::*;
    let mut imports = vec![
        native_roles(&[
            CreateProcess,
            UnmapSection,
            AllocateRemote,
            WriteRemote,
            SetContext,
            Resume,
        ]),
        kernel_role(OpenProcess),
        kernel_role(DebugLocal),
        native_roles(&[QueryProcess]),
        module(
            "user32.dll",
            &[
                crate::masked!([29, 63, 46, 17, 63, 35, 9, 46, 59, 46, 63]),
                crate::masked!([
                    9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 13
                ]),
            ],
            0x1200,
        ),
    ];
    let weak = analyze_imports(&imports);
    assert_eq!(weak.score, 10);
    assert!(!has(&weak, "pe.imports.keylogging"));
    assert!(!has(&weak, "pe.imports.anti_debug"));
    imports.push(kernel_role(CreateProcess));
    let strong = analyze_imports(&imports);
    assert_eq!(strong.score, 15);
    assert!(has(&strong, "pe.imports.keylogging"));
    assert!(has(&strong, "pe.imports.anti_debug"));
}

#[test]
fn credentialed_process_creation_aliases_require_the_correct_library_and_every_role() {
    use Capability::*;
    let native = native_roles(&[
        UnmapSection,
        AllocateRemote,
        WriteRemote,
        SetContext,
        Resume,
    ]);
    let aliases: Vec<_> = signatures::definitions()
        .iter()
        .filter(|api| api.family == Library::Advapi)
        .collect();
    assert_eq!(aliases.len(), 4);
    for alias in aliases {
        let process = module("ADVAPI32.DLL", &[alias.name], 0x1000);
        let imports = [native.clone(), process];
        let result = analyze_imports(&imports);
        assert_eq!(result.score, 15, "{result:?}");
        assert!(has(&result, "pe.imports.process_hollowing"));
        assert!(result.findings[0].explanation.contains(alias.name));
        for missing in 0..native.symbols.len() {
            let mut changed = imports.clone();
            changed[0].symbols.remove(missing);
            assert_eq!(analyze_imports(&changed).score, 0);
        }
        for library in [
            "kernel32.dll",
            "ntdll.dll",
            "user32.dll",
            "advapi32.dll.evil",
            "C:\\advapi32.dll",
        ] {
            let mut changed = imports.clone();
            changed[1].name = library.into();
            assert_eq!(analyze_imports(&changed).score, 0, "{library}");
        }
        let mut changed = imports.clone();
        changed[1].symbols[0].name = ImportName::Name(alias.name.to_ascii_lowercase());
        assert_eq!(analyze_imports(&changed).score, 0);
        let mut changed = imports.clone();
        changed[1].symbols[0].name = ImportName::Ordinal(1);
        assert_eq!(analyze_imports(&changed).score, 0);
    }
}
