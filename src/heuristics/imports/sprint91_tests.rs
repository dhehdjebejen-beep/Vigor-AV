//! Library-qualified capabilities stay informational without independent context.
//! All API fixtures use the runtime-decoded vocabulary and remain in memory.
use super::*;
use crate::parsers::pe::ImportSymbol;

fn dll(family: Library) -> &'static str {
    match family {
        Library::Kernel => "kernel32.dll",
        Library::Advapi => "advapi32.dll",
        Library::Native => "ntdll.dll",
        Library::User => "user32.dll",
    }
}

fn module(family: Library, names: &[&str]) -> ImportModule {
    ImportModule {
        name: dll(family).into(),
        symbols: names
            .iter()
            .enumerate()
            .map(|(index, name)| ImportSymbol {
                name: ImportName::Name((*name).into()),
                hint: None,
                thunk_rva: 0x2000 + index as u32 * 8,
                thunk_offset: 0x600 + index as u64 * 8,
            })
            .collect(),
    }
}

fn context(bits: u8) -> CapabilityEvidence {
    CapabilityEvidence {
        signature_anomaly: bits & 1 != 0,
        packed_layout: bits & 2 != 0,
        executable_entropy: bits & 4 != 0,
        matched_ioc: bits & 8 != 0,
        matched_rule: bits & 16 != 0,
    }
}

#[test]
fn qualified_lookup_matches_exact_exports_and_rejects_cross_provider_lookalikes() {
    let mut total = 0;
    for family in [
        Library::Kernel,
        Library::Advapi,
        Library::Native,
        Library::User,
    ] {
        let table = signatures::for_library(family);
        total += table.len();
        assert!(table.iter().all(|api| api.family == family));
        assert!(table.windows(2).all(|pair| pair[0].name < pair[1].name));
        for api in signatures::definitions() {
            for name in [
                api.name.to_owned(),
                api.name.to_ascii_lowercase(),
                api.name.to_ascii_uppercase(),
                format!("{}Extra", api.name),
                format!("{}\0", api.name),
                format!("{}\u{200b}", api.name),
            ] {
                let expected = signatures::definitions()
                    .iter()
                    .find(|candidate| candidate.family == family && candidate.name == name)
                    .map(|candidate| candidate.capability);
                let actual = table
                    .binary_search_by_key(&name.as_str(), |candidate| candidate.name)
                    .ok()
                    .map(|index| table[index].capability);
                assert!(
                    actual == expected,
                    "provider {}, export {name:?}",
                    family as usize
                );
            }
        }
    }
    assert_eq!(total, signatures::definitions().len());
}

#[test]
fn single_roles_and_all_their_aliases_stay_unscored_even_with_file_context() {
    for role in 0..CAPABILITIES {
        let imports: Vec<_> = signatures::definitions()
            .iter()
            .filter(|api| api.capability as usize == role)
            .map(|api| module(api.family, &vec![api.name; 260]))
            .collect();
        assert!(!imports.is_empty(), "missing role {role}");
        for bits in 0..32 {
            let result = analyze_imports_with_evidence(&imports, context(bits));
            assert_eq!(result.score, 0, "role {role}, context {bits}");
            assert!(result.findings.is_empty());
        }
    }
}

#[test]
fn process_graphs_require_every_distinct_role_and_both_types_of_context() {
    use Capability::*;
    for (roles, id, weight) in [
        (
            vec![
                CreateProcess,
                UnmapSection,
                AllocateRemote,
                WriteRemote,
                SetContext,
                Resume,
            ],
            "pe.imports.process_hollowing",
            70,
        ),
        (
            vec![OpenProcess, AllocateRemote, WriteRemote, RemoteThread],
            "pe.imports.remote_thread_injection",
            55,
        ),
        (
            vec![OpenProcess, AllocateRemote, WriteRemote, QueueApc],
            "pe.imports.apc_injection",
            55,
        ),
    ] {
        let imports: Vec<_> = roles
            .iter()
            .map(|role| {
                let api = signatures::definitions()
                    .iter()
                    .find(|api| api.capability == *role && api.family == Library::Kernel)
                    .or_else(|| {
                        signatures::definitions()
                            .iter()
                            .find(|api| api.capability == *role)
                    })
                    .unwrap();
                module(api.family, &[api.name; 8])
            })
            .collect();
        for bits in 0..32 {
            let result = analyze_imports_with_evidence(&imports, context(bits));
            assert_eq!(result.findings.len(), 1, "{id}, context {bits}");
            assert_eq!(result.findings[0].rule_id, id);
            assert_eq!(
                result.score,
                if bits & 1 != 0 && bits & 30 != 0 {
                    weight
                } else {
                    15
                }
            );
            let mut repeated = imports.clone();
            repeated.reverse();
            repeated.extend(imports.clone());
            assert_eq!(
                analyze_imports_with_evidence(&repeated, context(bits)),
                result
            );
            for missing in 0..imports.len() {
                let mut subset = imports.clone();
                subset.remove(missing);
                let partial = analyze_imports_with_evidence(&subset, context(bits));
                assert_eq!(partial.score, 0, "{id}, missing {missing}, context {bits}");
                assert!(partial.findings.is_empty());

                // Keeping the export spelling in the IAT is insufficient:
                // another provider cannot fill the missing graph role, even
                // with every independent corroboration flag supplied.
                for provider in [
                    "ordinary-plugin.dll",
                    "user32.dll",
                    "kernel32.dll.extra",
                    "C:\\Windows\\System32\\kernel32.dll",
                ] {
                    let mut substituted = imports.clone();
                    substituted[missing].name = provider.into();
                    let result = analyze_imports_with_evidence(&substituted, context(bits));
                    assert_eq!(
                        result.score, 0,
                        "{id}, role {missing}, provider {provider}, context {bits}"
                    );
                    assert!(result.findings.is_empty());
                }
            }
        }
    }
}

#[test]
fn sprint91_profile_import_lookup() {
    use std::{hint::black_box, time::Instant};
    let mut names: Vec<_> = (0..4096).map(|n| format!("OrdinaryExport{n}")).collect();
    for (slot, api) in names.iter_mut().step_by(37).zip(signatures::definitions()) {
        *slot = api.name.into();
    }
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let imports = [module(Library::Kernel, &names)];
    let expected = analyze_imports(&imports);
    let iterations = if cfg!(debug_assertions) { 256 } else { 4096 };
    for _ in 0..3 {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(analyze_imports(black_box(&imports)));
        }
        eprintln!(
            "import graph: {:.1} us/4096 imports",
            start.elapsed().as_secs_f64() * 1e6 / iterations as f64
        );
    }
    assert_eq!(analyze_imports(&imports), expected);
}
