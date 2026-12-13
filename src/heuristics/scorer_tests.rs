//! Regression coverage for feature-level capability provenance and budgets.
use super::*;

const CAPABILITIES: [&str; 18] = [
    "triage.process.remote_write",
    "triage.process.remote_thread",
    "triage.process.remote_allocation",
    "triage.script.encoded_data",
    "triage.script.dynamic_eval",
    "triage.script.remote_content",
    "triage.java.dynamic_loader",
    "pe.imports.reflective_injection",
    "capability.custom_api",
    "triage.process",
    "triage.script",
    "triage.java",
    "pe.imports",
    "capability",
    "fast-indicators",
    "fast-indicators.remote_write",
    "pe-imports",
    "pe-imports.process_hollowing",
];

#[test]
fn regrouping_captures_capability_names_assigned_after_construction() {
    for name in CAPABILITIES {
        let mut feature = ScoreFeature::new("pending", 70, 1000);
        // A producer may assign its rule after creating the weighted feature.
        // Grouping must capture that name before replacing it with a label.
        feature.name = name;
        let mut feature = feature.with_source("content.aggregate");
        feature.name = "content.grouped";
        let result = ThreatScorer.score(&[feature; 260]);
        assert_eq!(result.score, 15, "{name}");
        assert_eq!(result.contributions[0].points, 15);
        assert!(result.contributions[1..].iter().all(|c| c.points == 0));
    }
}

#[test]
fn renaming_preserves_both_old_and_new_provenance_and_independent_verdicts() {
    const RENAMED: ScoreFeature = ScoreFeature::new("pending", 70, 1000)
        .with_name("triage.process.remote_write")
        .with_name("content.aggregate");
    assert_eq!(ThreatScorer.score(&[RENAMED]).score, 15);
    for name in CAPABILITIES {
        let from_old = ScoreFeature::new(name, 70, 1000).with_name("grouped");
        let from_new = ScoreFeature::new("pending", 70, 1000)
            .with_name(name)
            .with_name("grouped");
        let mut from_assigned = ScoreFeature::new("pending", 70, 1000);
        from_assigned.name = name;
        let from_assigned = from_assigned.with_name("grouped");
        for feature in [from_old, from_new, from_assigned] {
            for independent in [0, 19, 25, 49, 50, 79, 80, 100] {
                let mut features = vec![feature.with_name("grouped.again"); 260];
                features.push(ScoreFeature::new("hash.sha256", independent, 1000));
                let result = ThreatScorer.score(&features);
                assert_eq!(result.score, independent.max(15), "{name}/{independent}");
                assert_eq!(result.contributions[0].name, "grouped.again");
                assert_eq!(
                    result
                        .contributions
                        .iter()
                        .map(|c| u16::from(c.points))
                        .sum::<u16>(),
                    u16::from(result.score)
                );
                let mut accumulator = ScoreAccumulator::default();
                for feature in features {
                    accumulator.add(feature);
                }
                assert_eq!(accumulator.score(), result.score);
            }
        }
    }
    // Renaming independent features does not change their evidence class.
    let independent = ScoreFeature::new("hash.sha256", 70, 1000).with_name("independent");
    assert_eq!(ThreatScorer.score(&[independent]).score, 70);
}

#[test]
fn renamed_capabilities_require_signature_and_content_corroboration() {
    let feature = ScoreFeature::new("pending", 70, 1000)
        .with_name("triage.process.remote_write")
        .with_name("grouped")
        .with_source("signature.invalid")
        .with_source("yara.matched");
    for bits in 0..32 {
        let evidence = CapabilityEvidence {
            signature_anomaly: bits & 1 != 0,
            packed_layout: bits & 2 != 0,
            executable_entropy: bits & 4 != 0,
            matched_ioc: bits & 8 != 0,
            matched_rule: bits & 16 != 0,
        };
        let result = ThreatScorer.score_with_capability_evidence(&[feature; 260], evidence);
        assert_eq!(
            result.score,
            if bits & 1 != 0 && bits & 30 != 0 {
                70
            } else {
                15
            }
        );
        assert_eq!(result.contributions[0].points, result.score);
        assert!(result.contributions[1..].iter().all(|c| c.points == 0));
    }
}

#[test]
fn producer_label_case_cannot_promote_a_literal_capability() {
    for label in [
        "TRIAGE.PROCESS.REMOTE_WRITE",
        "TrIaGe.ScRiPt.dynamic_eval",
        "TRIAGE.JAVA",
        "PE.IMPORTS",
        "Pe-ImPoRtS.process_hollowing",
        "FAST-INDICATORS",
        "CAPABILITY.custom_api",
    ] {
        for count in [1, 260] {
            let features = vec![ScoreFeature::new(label, 70, 1000); count];
            let result = ThreatScorer.score(&features);
            assert_eq!(result.score, INFORMATIONAL_CAPABILITY_SCORE, "{label}");
            assert_eq!(result.contributions[0].name, label);
            assert_eq!(result.contributions[0].points, result.score);
            assert!(result.contributions[1..].iter().all(|c| c.points == 0));
        }
    }
}

#[test]
fn borrowed_source_provenance_survives_grouping_case_changes_and_relabeling() {
    const GROUPED: ScoreFeature = ScoreFeature::new("content.group", 70, 1000)
        .with_source("FAST-INDICATORS")
        .with_source("unrelated");
    assert_eq!(ThreatScorer.score(&[GROUPED]).score, 15);
    for source in CAPABILITIES {
        for label in [source.to_owned(), source.to_ascii_uppercase()] {
            let mut feature = ScoreFeature::new("grouped", 70, 1000)
                .with_source(&label)
                .with_source("independent.display");
            // The borrowed label can disappear before scoring. Provenance
            // cannot depend on the display name or that label's allocation.
            drop(label);
            feature.name = "renamed.again";
            for independent in [0, 5, 19, 25, 49, 50, 79, 80, 100] {
                let mut features = vec![feature; 260];
                features.push(ScoreFeature::new("pe.structure", independent, 1000));
                let mut accumulator = ScoreAccumulator::default();
                for feature in &features {
                    accumulator.add(*feature);
                }
                let result = ThreatScorer.score(&features);
                assert_eq!(result.score, independent.max(15), "{source}");
                assert_eq!(result.score, accumulator.score());
                assert_eq!(
                    result
                        .contributions
                        .iter()
                        .map(|c| u16::from(c.points))
                        .sum::<u16>(),
                    u16::from(result.score)
                );
            }
        }
    }
}

#[test]
fn source_labels_cannot_supply_signature_or_content_corroboration() {
    let feature = ScoreFeature::new("grouped", 70, 1000)
        .with_source("TRIAGE.PROCESS.REMOTE_WRITE")
        .with_source("signature.invalid")
        .with_source("pe.packed")
        .with_source("ioc.matched")
        .with_source("yara.matched");
    for bits in 0u8..32 {
        let evidence = CapabilityEvidence {
            signature_anomaly: bits & 1 != 0,
            packed_layout: bits & 2 != 0,
            executable_entropy: bits & 4 != 0,
            matched_ioc: bits & 8 != 0,
            matched_rule: bits & 16 != 0,
        };
        let result = ThreatScorer.score_with_capability_evidence(&[feature; 260], evidence);
        let expected = if bits & 1 != 0 && bits & 30 != 0 {
            70
        } else {
            15
        };
        assert_eq!(result.score, expected, "evidence {bits}");
        assert_eq!(result.contributions[0].points, expected);
        assert!(result.contributions[1..].iter().all(|c| c.points == 0));
    }
    for source in [
        "TRIAGE.PROCESS_COUNT",
        "TRIAGE.PROCESSING",
        "PE.IMPORTS_HASH",
        "FAST-INDICATORS_COUNT",
        "CAPABILITY_COUNT",
        "triage.process\u{ff0e}remote_write",
        "yara.independent",
        "hash.sha256",
    ] {
        let feature = ScoreFeature::new("independent", 70, 1000).with_source(source);
        assert_eq!(ThreatScorer.score(&[feature]).score, 70, "{source}");
    }
}

#[test]
fn raw_producer_features_cannot_reintroduce_the_260_false_positive_bug() {
    for name in CAPABILITIES {
        for value in [19, 65, 70, 100, u8::MAX] {
            let feature = ScoreFeature::new(name, value, 1000);
            for count in [1, 2, 260] {
                let result = ThreatScorer.score(&vec![feature; count]);
                assert_eq!(result.score, INFORMATIONAL_CAPABILITY_SCORE, "{name}");
                assert_eq!(result.contributions[0].points, result.score);
                assert!(result.contributions[1..].iter().all(|c| c.points == 0));
            }
        }
    }
}

#[test]
fn aliases_and_feature_order_do_not_promote_an_independent_verdict() {
    for independent in [0, 5, 19, 25, 49, 50, 79, 80, 100] {
        let mut features: Vec<_> = CAPABILITIES
            .iter()
            .map(|name| ScoreFeature::new(name, 70, 1000))
            .collect();
        features.push(ScoreFeature::new("hash.sha256", independent, 1000));
        for _ in 0..features.len() {
            features.rotate_left(1);
            let mut accumulator = ScoreAccumulator::default();
            for feature in &features {
                accumulator.add(*feature);
            }
            let result = ThreatScorer.score(&features);
            assert_eq!(result.score, independent.max(15));
            assert_eq!(accumulator.score(), result.score);
            assert_eq!(
                result
                    .contributions
                    .iter()
                    .map(|c| u16::from(c.points))
                    .sum::<u16>(),
                u16::from(result.score)
            );
        }
    }
}

#[test]
fn capability_promotion_requires_both_signature_and_independent_content_context() {
    let features = [
        ScoreFeature::new("format", 25, 1000),
        ScoreFeature::new(CAPABILITIES[0], 70, 1000),
        ScoreFeature::new(CAPABILITIES[1], 65, 1000),
    ];
    for bits in 0..32 {
        let evidence = CapabilityEvidence {
            signature_anomaly: bits & 1 != 0,
            packed_layout: bits & 2 != 0,
            executable_entropy: bits & 4 != 0,
            matched_ioc: bits & 8 != 0,
            matched_rule: bits & 16 != 0,
        };
        let result = ThreatScorer.score_with_capability_evidence(&features, evidence);
        let corroborated = bits & 1 != 0 && bits & 30 != 0;
        assert_eq!(result.score, if corroborated { 70 } else { 25 });
        assert_eq!(result.contributions[0].points, 25);
        assert_eq!(
            result.contributions[1].points,
            if corroborated { 45 } else { 0 }
        );
        assert_eq!(result.contributions[2].points, 0);
    }
}

#[test]
fn weighting_rounding_and_explanations_use_the_strongest_capability_once() {
    let features = [
        ScoreFeature::new(CAPABILITIES[0], 100, 1),
        ScoreFeature::new(CAPABILITIES[1], 19, 250),
        ScoreFeature::new(CAPABILITIES[2], 20, 0),
        ScoreFeature::new(CAPABILITIES[3], 255, 49),
    ];
    let result = ThreatScorer.score(&features);
    assert_eq!(result.score, 5);
    assert_eq!(
        result
            .contributions
            .iter()
            .map(|c| c.points)
            .collect::<Vec<_>>(),
        [0, 0, 0, 5]
    );
    assert_eq!(result.contributions[3].value, 100);
    let mut extreme = vec![ScoreFeature::new(CAPABILITIES[0], u8::MAX, u16::MAX); 50_000];
    assert_eq!(ThreatScorer.score(&extreme).score, 15);
    extreme.push(ScoreFeature::new("hash.sha256", 100, 1000));
    assert_eq!(ThreatScorer.score(&extreme).score, 100);
}

#[test]
fn zero_weights_and_independent_feature_names_retain_their_meaning() {
    let mut features = Vec::new();
    for name in CAPABILITIES {
        features.push(ScoreFeature::new(name, 100, 0));
        assert_eq!(ThreatScorer.score(&features).score, 0);
    }
    // Only the documented producer namespaces have capability semantics.
    // Independent rules, matches, and parser evidence retain additive scoring.
    for name in [
        "yara.independent",
        "hash.imphash",
        "hash.fuzzy",
        "pe.structure",
        "triage.process_count",
        "triage.processing",
        "triage.scripts",
        "triage.javascript",
        "pe.imports_hash",
        "pe.importsize",
        "capability_count",
        "capabilities",
        "fast-indicators_count",
        "pe-importsize",
    ] {
        let result = ThreatScorer.score(&[ScoreFeature::new(name, 70, 1000)]);
        assert_eq!(result.score, 70, "{name}");
        assert_eq!(result.contributions[0].points, 70);
    }
}

#[test]
fn grouped_capabilities_require_signature_and_content_evidence_together() {
    for name in CAPABILITIES {
        for bits in 0u8..32 {
            let evidence = CapabilityEvidence {
                signature_anomaly: bits & 1 != 0,
                packed_layout: bits & 2 != 0,
                executable_entropy: bits & 4 != 0,
                matched_ioc: bits & 8 != 0,
                matched_rule: bits & 16 != 0,
            };
            let features = [ScoreFeature::new(name, 70, 1000); 260];
            let result = ThreatScorer.score_with_capability_evidence(&features, evidence);
            let expected = if bits & 1 != 0 && bits & 30 != 0 {
                70
            } else {
                INFORMATIONAL_CAPABILITY_SCORE
            };
            assert_eq!(result.score, expected, "{name}/{bits}");
            assert_eq!(result.contributions[0].points, expected);
            assert!(result.contributions[1..].iter().all(|c| c.points == 0));
        }
    }
}

#[test]
fn fractional_evidence_explanations_sum_to_the_final_verdict() {
    let features = [
        ScoreFeature::new("pe.structure", 1, 500),
        ScoreFeature::new("hash.imphash", 1, 500),
        ScoreFeature::new("hash.fuzzy", 1, 499),
        ScoreFeature::new("yara.independent", 1, 1),
    ];
    let result = ThreatScorer.score(&features);
    assert_eq!(result.score, 2);
    assert_eq!(
        result
            .contributions
            .iter()
            .map(|c| c.points)
            .collect::<Vec<_>>(),
        [1, 0, 0, 1]
    );
    let halves = ThreatScorer.score(&features[..2]);
    assert_eq!(halves.score, 1);
    assert_eq!(halves.contributions.iter().map(|c| c.points).sum::<u8>(), 1);
}

#[test]
fn saturated_evidence_explanations_do_not_invent_additional_threat_points() {
    let features = [
        ScoreFeature::new("hash.sha256", 100, 1000),
        ScoreFeature::new("hash.imphash", 60, 400),
        ScoreFeature::new("hash.fuzzy", 100, 650),
        ScoreFeature::new(CAPABILITIES[0], 70, 1000),
    ];
    let result = ThreatScorer.score(&features);
    assert_eq!(result.score, 100);
    assert_eq!(
        result
            .contributions
            .iter()
            .map(|c| c.points)
            .collect::<Vec<_>>(),
        [100, 0, 0, 0]
    );
    // Retain the original evidence strengths even when their effective points
    // are zero, so an explanation never silently drops a database match.
    assert_eq!(result.contributions[1].value, 60);
    assert_eq!(result.contributions[2].weight_milli, 650);
}

#[test]
fn mixed_evidence_explanations_and_incremental_verdicts_agree_at_every_budget() {
    let mut state = 0x81_cafe_u32;
    for bits in 0u8..32 {
        let evidence = CapabilityEvidence {
            signature_anomaly: bits & 1 != 0,
            packed_layout: bits & 2 != 0,
            executable_entropy: bits & 4 != 0,
            matched_ioc: bits & 8 != 0,
            matched_rule: bits & 16 != 0,
        };
        for count in [0, 1, 2, 16, 260] {
            let mut features = Vec::new();
            for index in 0..count {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let name = if index % 3 == 0 {
                    "pe.structure"
                } else {
                    CAPABILITIES[index % CAPABILITIES.len()]
                };
                features.push(ScoreFeature::new(name, (state >> 16) as u8, state as u16));
            }
            for _ in 0..features.len().clamp(1, 4) {
                let mut accumulator = ScoreAccumulator::default();
                for feature in &features {
                    accumulator.add(*feature);
                }
                let result = ThreatScorer.score_with_capability_evidence(&features, evidence);
                assert_eq!(result.score, accumulator.score_with_evidence(evidence));
                assert_eq!(
                    result
                        .contributions
                        .iter()
                        .map(|c| u16::from(c.points))
                        .sum::<u16>(),
                    u16::from(result.score),
                    "context {bits}, features {features:?}"
                );
                if !features.is_empty() {
                    features.rotate_left(1);
                }
            }
        }
    }
}
