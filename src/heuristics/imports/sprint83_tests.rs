//! Capability provenance survives producer renames and repeated import aliases.
//! All API names come from the existing masked vocabulary, decoded in memory.
use super::{Capability, Library, analyze_imports, signatures};
use crate::heuristics::scorer::{CapabilityEvidence, ScoreAccumulator, ScoreFeature, ThreatScorer};
use crate::parsers::pe::{ImportModule, ImportName, ImportSymbol};

#[test]
fn explicit_capability_provenance_survives_renaming_grouping_and_repetition() {
    // An aggregator can use its own feature names without turning API/string
    // observations into independent parser, rule or database evidence.
    for name in [
        "renamed",
        "content.heuristics",
        "custom.observation",
        "group",
    ] {
        for independent in [0, 5, 19, 25, 49, 50, 79, 80, 100] {
            let mut features = vec![ScoreFeature::capability(name, 70, 1000); 260];
            features.push(ScoreFeature::new("independent", independent, 1000));
            for _ in 0..3 {
                features.rotate_left(1);
                let mut accumulator = ScoreAccumulator::default();
                for feature in &features {
                    accumulator.add(*feature);
                }
                let result = ThreatScorer.score(&features);
                assert_eq!(result.score, independent.max(15), "{name}");
                assert_eq!(result.score, accumulator.score());
                assert_eq!(
                    result
                        .contributions
                        .iter()
                        .map(|c| u16::from(c.points))
                        .sum::<u16>(),
                    u16::from(result.score)
                );
                assert_eq!(
                    result
                        .contributions
                        .iter()
                        .filter(|c| c.points != 0)
                        .count(),
                    if independent > 0 && independent < 15 {
                        2
                    } else {
                        1
                    }
                );
                assert!(
                    result
                        .contributions
                        .iter()
                        .all(|c| c.name == name || c.name == "independent")
                );
            }
        }
    }
}

#[test]
fn renamed_capabilities_need_both_signature_and_independent_content_evidence() {
    for bits in 0u8..32 {
        let evidence = CapabilityEvidence {
            signature_anomaly: bits & 1 != 0,
            packed_layout: bits & 2 != 0,
            executable_entropy: bits & 4 != 0,
            matched_ioc: bits & 8 != 0,
            matched_rule: bits & 16 != 0,
        };
        for weight in [0, 1, 250, 499, 500, 999, 1000, u16::MAX] {
            let mut features = vec![ScoreFeature::capability("custom", 70, weight); 260];
            features.push(ScoreFeature::new("independent", 25, 1000));
            let result = ThreatScorer.score_with_capability_evidence(&features, evidence);
            let strength = ((70u32 * u32::from(weight.min(1000)) + 500) / 1000) as u8;
            let expected = if bits & 1 != 0 && bits & 30 != 0 {
                strength.max(25)
            } else {
                25
            };
            assert_eq!(result.score, expected, "context {bits}, weight {weight}");
            assert_eq!(result.contributions[0].points, expected - 25);
            assert!(result.contributions[1..260].iter().all(|c| c.points == 0));
            assert_eq!(result.contributions[260].points, 25);
        }
    }
    // Display metadata may change after construction; provenance must not.
    let mut feature = ScoreFeature::capability("original", u8::MAX, u16::MAX);
    feature.name = "renamed";
    assert_eq!(ThreatScorer.score(&[feature]).score, 15);
    // Legacy namespaces also capture provenance at creation. Editing a public
    // display name must not bypass the cap; editing an independent feature
    // into a known producer namespace must not bypass it either.
    const LEGACY: ScoreFeature = ScoreFeature::new("triage.process.remote_write", 70, 1000);
    let mut feature = LEGACY;
    feature.name = "renamed";
    assert_eq!(ThreatScorer.score(&[feature]).score, 15);
    let mut feature = ScoreFeature::new("independent", 70, 1000);
    feature.name = LEGACY.name;
    assert_eq!(ThreatScorer.score(&[feature]).score, 15);
}

#[test]
fn aliases_for_one_import_role_cannot_supply_independent_graph_roles() {
    for role in 0..=Capability::WindowText as usize {
        let mut imports = Vec::new();
        for api in signatures::definitions()
            .iter()
            .filter(|api| api.capability as usize == role)
        {
            let library = match api.family {
                Library::Kernel => "kernel32.dll",
                Library::Advapi => "advapi32.dll",
                Library::Native => "ntdll.dll",
                Library::User => "user32.dll",
            };
            imports.push(ImportModule {
                name: library.into(),
                symbols: (0..260)
                    .map(|index| ImportSymbol {
                        name: ImportName::Name(api.name.into()),
                        hint: None,
                        thunk_rva: 0x1000 + index * 8,
                        thunk_offset: 0x400 + u64::from(index) * 8,
                    })
                    .collect(),
            });
        }
        assert!(!imports.is_empty(), "uncovered role {role}");
        let expected = analyze_imports(&imports);
        assert_eq!(expected.score, 0, "role {role}");
        assert!(expected.findings.is_empty(), "role {role}: {expected:?}");
        imports.reverse();
        imports.extend(imports.clone());
        assert_eq!(analyze_imports(&imports), expected);
    }
}
