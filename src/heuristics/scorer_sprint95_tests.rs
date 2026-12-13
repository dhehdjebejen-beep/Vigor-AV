//! Verdict-only scoring must retain the detailed scorer's evidence boundaries.
use super::*;

fn context(bits: u8) -> CapabilityEvidence {
    CapabilityEvidence {
        signature_anomaly: bits & 1 != 0,
        packed_layout: bits & 2 != 0,
        executable_entropy: bits & 4 != 0,
        matched_ioc: bits & 8 != 0,
        matched_rule: bits & 16 != 0,
    }
}

fn assert_scores(features: &[ScoreFeature], evidence: CapabilityEvidence, expected: u8) {
    let explained = ThreatScorer.score_with_capability_evidence(features, evidence);
    assert_eq!(explained.score, expected);
    assert_eq!(
        ThreatScorer.score_value_with_capability_evidence(features, evidence),
        expected
    );
    assert_eq!(
        explained
            .contributions
            .iter()
            .map(|item| u16::from(item.points))
            .sum::<u16>(),
        u16::from(expected)
    );
    if evidence == CapabilityEvidence::default() {
        assert_eq!(ThreatScorer.score_value(features), expected);
        assert_eq!(ThreatScorer.score(features), explained);
    }
}

#[test]
fn verdict_only_scoring_keeps_260_capabilities_in_one_informational_budget() {
    for name in [
        "triage.process.remote_write",
        "TRIAGE:process.remote_write",
        "pe.imports.process_hollowing",
        "PE-IMPORTS:pe.imports.remote_thread_injection",
        "fast-indicators",
    ] {
        for raw in [0, 1, 19, 65, 70, 100, u8::MAX] {
            let feature = ScoreFeature::new(name, raw, 1000).with_name("grouped");
            let features = [feature; 260];
            for bits in 0..32 {
                let limit = if bits & 1 != 0 && bits & 30 != 0 {
                    100
                } else {
                    INFORMATIONAL_CAPABILITY_SCORE
                };
                assert_scores(&features, context(bits), raw.min(limit));
            }
        }
    }
}

#[test]
fn verdict_only_scoring_preserves_independent_verdicts_in_every_feature_order() {
    // These include both sides of the malicious and critical thresholds.
    for independent in [0, 5, 19, 25, 49, 50, 79, 80, 100] {
        let mut features = vec![ScoreFeature::capability("renamed", 70, 1000); 260];
        features.push(ScoreFeature::new("hash.sha256", independent, 1000));
        let original = features.clone();
        for _ in 0..features.len() {
            features.rotate_left(1);
            for evidence in [context(0), context(1), context(2), context(3)] {
                let limit = if evidence.corroborates() { 70 } else { 15 };
                assert_scores(&features, evidence, independent.max(limit));
            }
        }
        assert_eq!(features, original);
    }
}

#[test]
fn verdict_only_scoring_matches_a_fixed_point_oracle_at_rounding_and_saturation_boundaries() {
    for length in [0, 1, 2, 3, 19, 260, 50_000] {
        let mut state = 0x95_cafe_u32;
        let features: Vec<_> = (0..length)
            .map(|index| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let value = (state >> 16) as u8;
                let weight = (state as u16) % 2001;
                if index % 3 == 0 {
                    ScoreFeature::capability("api.observation", value, weight)
                } else {
                    ScoreFeature::new("independent", value, weight)
                }
            })
            .collect();
        // Use wider arithmetic and fixture positions, without consulting the
        // scorer's classification, accumulator or rounding helpers.
        let mut independent = 0u64;
        let mut capability = 0u64;
        for (index, feature) in features.iter().enumerate() {
            let weighted =
                u64::from(feature.value.min(100)) * u64::from(feature.weight_milli.min(1000));
            if index % 3 == 0 {
                capability = capability.max(weighted);
            } else {
                independent += weighted;
            }
        }
        for bits in 0..32 {
            let limit = if bits & 1 != 0 && bits & 30 != 0 {
                100
            } else {
                15
            };
            let expected = ((independent + 500) / 1000)
                .min(100)
                .max(((capability + 500) / 1000).min(limit)) as u8;
            assert_scores(&features, context(bits), expected);
        }
    }
}

#[test]
fn fractional_capabilities_cannot_supply_rounding_points_to_an_independent_verdict() {
    for (weight, expected) in [(0, 15), (154, 15), (194, 19), (494, 49), (794, 79)] {
        let features = [
            ScoreFeature::new("pe.structure", 100, weight),
            ScoreFeature::capability("api.observation", 100, 1000),
            ScoreFeature::new("hash.imphash", 1, 99),
        ];
        assert_scores(&features, context(0), expected);
        let mut reversed = features;
        reversed.reverse();
        assert_scores(&reversed, context(0), expected);
    }
    // Capability and independent fractions are rounded separately. A residual
    // half point in either source must never be transferred to the other one.
    let features = [
        ScoreFeature::new("pe.structure", 1, 499),
        ScoreFeature::capability("api.observation", 1, 499),
    ];
    assert_scores(&features, context(0), 0);
    assert_scores(&features, context(31), 0);
}
