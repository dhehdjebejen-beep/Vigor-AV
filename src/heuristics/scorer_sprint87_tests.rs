//! Grouping or qualifying a producer must not turn one API into new evidence.
use super::*;

const GROUPED: [&str; 12] = [
    "triage",
    "TRIAGE",
    "triage:process.remote_write",
    "TrIaGe:triage.process.remote_write",
    "triage.process:remote_write",
    "triage.script:dynamic_eval",
    "triage.java:dynamic_loader",
    "pe.imports:process_hollowing",
    "PE-IMPORTS:pe.imports.process_hollowing",
    "fast-indicators:triage.process.remote_write",
    "FAST-INDICATORS:triage.script.encoded_data",
    "capability:custom_api",
];

#[test]
fn grouped_and_qualified_producers_cannot_escape_the_lone_capability_budget() {
    for name in GROUPED {
        for count in [1, 2, 260] {
            for value in [19, 65, 70, 100, u8::MAX] {
                let features = vec![ScoreFeature::new(name, value, 1000); count];
                let result = ThreatScorer.score(&features);
                assert_eq!(result.score, 15, "{name}/{count}/{value}");
                assert_eq!(result.contributions[0].points, 15);
                assert!(result.contributions[1..].iter().all(|c| c.points == 0));
            }
        }
    }
}

#[test]
fn grouped_source_provenance_survives_renaming_and_cannot_promote_other_evidence() {
    const QUALIFIED: ScoreFeature = ScoreFeature::new("renamed", 70, 1000)
        .with_source("FAST-INDICATORS:triage.process.remote_write");
    assert_eq!(ThreatScorer.score(&[QUALIFIED]).score, 15);
    for source in GROUPED {
        let owned = source.to_owned();
        let mut feature = ScoreFeature::new("renamed", 70, 1000).with_source(&owned);
        drop(owned);
        feature.name = "renamed.again";
        for independent in [0, 19, 25, 49, 50, 79, 80, 100] {
            let mut features = vec![feature; 260];
            features.push(ScoreFeature::new("hash.sha256", independent, 1000));
            for _ in 0..2 {
                features.rotate_left(1);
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
fn grouped_capabilities_still_require_signature_and_independent_content_together() {
    for name in GROUPED {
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
                15
            };
            assert_eq!(result.score, expected, "{name}/{bits}");
            assert_eq!(result.contributions[0].points, expected);
            assert!(result.contributions[1..].iter().all(|c| c.points == 0));
        }
    }
}

#[test]
fn producer_lookalikes_and_independent_rule_hash_and_layout_labels_remain_independent() {
    for source in [
        "triage_count",
        "triages",
        "triage.process_count",
        "triage.processing",
        "triage.process_count:independent",
        "pe.imports_hash:independent",
        "pe-importsize:independent",
        "fast-indicators_count:independent",
        "capability_count:independent",
        "other:triage.process.remote_write",
        "yara.independent",
        "hash.sha256",
        "hash.imphash",
        "pe.structure",
    ] {
        assert_eq!(
            ThreatScorer
                .score(&[ScoreFeature::new(source, 70, 1000)])
                .score,
            70,
            "{source}"
        );
    }
}
