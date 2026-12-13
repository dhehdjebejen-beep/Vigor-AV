//! Explainable fixed-point weighted scoring for independent scanner evidence.
//!
//! The linear model keeps source signals visible and caps the public score at
//! 100. Its default weights preserve existing parser/filename scores while
//! treating exact hashes, imphashes, and fuzzy similarity as distinct evidence.
//! Literal capability features share a separate, non-additive budget.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScoreFeature {
    /// Source identifier. `triage.process.*`, `triage.script.*`, `triage.java.*`,
    /// `pe.imports.*`, `pe-imports.*`, `fast-indicators.*` and `capability.*`,
    /// including their namespace roots and the grouped `triage` producer,
    /// share the static-capability budget. A colon may join a producer and rule.
    /// Producer labels are compared without ASCII case sensitivity; their
    /// original spelling is retained in explanations. Prefer `with_name` when
    /// relabeling so the previous name's capability provenance is retained.
    pub name: &'static str,
    /// Signal strength, normalized to 0..=100 by the producing engine.
    pub value: u8,
    /// Fixed-point multiplier in thousandths; 1000 preserves the raw value.
    pub weight_milli: u16,
    // Keep provenance separate from the display/source name. New producers
    // must be able to rename or group observations without making capability
    // strings independent evidence by accident.
    capability: bool,
}

impl ScoreFeature {
    pub const fn new(name: &'static str, value: u8, weight_milli: u16) -> Self {
        Self {
            name,
            value,
            weight_milli,
            capability: capability_name(name),
        }
    }

    /// An API/import/string observation, regardless of its display name.
    ///
    /// Prefer this constructor for new capability producers. The legacy
    /// namespaces recognized by `new` remain capped as well, so neither a
    /// renamed feature nor a caller using an existing namespace can escape the
    /// shared informational budget. Independent context is supplied separately.
    pub const fn capability(name: &'static str, value: u8, weight_milli: u16) -> Self {
        Self {
            name,
            value,
            weight_milli,
            capability: true,
        }
    }

    /// Retain producer provenance when observations receive a grouped or
    /// renamed display label. Pass the original engine and rule identifiers
    /// separately if either can identify a capability source.
    ///
    /// Source labels are borrowed only during this call. Attaching unrelated
    /// labels cannot erase capability provenance or supply independent file
    /// context. Mixed groups must keep independent evidence in separate features.
    #[must_use]
    pub const fn with_source(mut self, source: &str) -> Self {
        // Capture the current display name too. It may have been assigned
        // after construction and be replaced by an aggregate label next.
        self.capability = self.capability || capability_name(self.name) || capability_name(source);
        self
    }

    /// Change the display label without losing the old or new capability
    /// provenance. Repeated regrouping cannot make API/string observations
    /// independent evidence. The returned feature also works in const tables.
    #[must_use]
    pub const fn with_name(mut self, name: &'static str) -> Self {
        self = self.with_source(name);
        self.name = name;
        self
    }

    /// These producer namespaces describe static capabilities. Multiple API
    /// names, aliases or script strings do not become independent evidence just
    /// because a caller passes each one as a separate feature. Grouped producer
    /// scores use the same budget as their individual observations. Match only
    /// a namespace root, a dot-delimited child or a colon-qualified producer,
    /// leaving unrelated names alone.
    fn is_capability(self) -> bool {
        self.capability || capability_name(self.name)
    }

    fn weighted(self) -> u32 {
        u32::from(self.value.min(100)) * u32::from(self.weight_milli.min(1000))
    }
}

// Const evaluation records known producer provenance at construction, including
// static feature definitions. Recheck the current name too: public metadata can
// be edited, but neither direction of renaming may turn a capability independent.
const fn capability_name(name: &str) -> bool {
    let name = name.as_bytes();
    if name.is_empty() {
        return false;
    }
    // A grouped fast-triage producer still describes the same literal names.
    // Only the exact root (or a colon-joined rule) has aggregate semantics:
    // unrelated triage.process_count and triage.processing features retain
    // their independent meaning.
    // Route by the first byte before testing prefixes. Independent hash,
    // filename and content features take this path on every scanned file;
    // they need no repeated comparisons against unrelated producer roots.
    match name[0].to_ascii_lowercase() {
        b't' => {
            capability_prefix(name, b"triage", false)
                || capability_prefix(name, b"triage.process", true)
                || capability_prefix(name, b"triage.script", true)
                || capability_prefix(name, b"triage.java", true)
        }
        b'p' => {
            capability_prefix(name, b"pe.imports", true)
                || capability_prefix(name, b"pe-imports", true)
        }
        b'f' => capability_prefix(name, b"fast-indicators", true),
        b'c' => capability_prefix(name, b"capability", true),
        _ => false,
    }
}

const fn capability_prefix(name: &[u8], root: &[u8], children: bool) -> bool {
    if name.len() < root.len() {
        return false;
    }
    // Reject unrelated producer labels before comparing each prefix byte.
    // The separator belongs to the producer grammar, never a substring match.
    if name.len() > root.len()
        && name[root.len()] != b':'
        && !(children && name[root.len()] == b'.')
    {
        return false;
    }
    let mut at = 0;
    while at < root.len() {
        if name[at].to_ascii_lowercase() != root[at] {
            return false;
        }
        at += 1;
    }
    true
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeatureContribution {
    pub name: &'static str,
    pub value: u8,
    pub weight_milli: u16,
    /// Effective increase in the rounded, capped independent score, attributed
    /// in input order. These points sum to the final verdict. For capabilities,
    /// only the strongest feature receives the increase over independent evidence.
    pub points: u8,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScoreResult {
    pub score: u8,
    pub contributions: Vec<FeatureContribution>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ThreatScorer;

/// Literal API/script names describe a capability, not an observed action.
/// Repetition and additional names from the same source cannot corroborate it.
pub(crate) const INFORMATIONAL_CAPABILITY_SCORE: u8 = 15;

/// File context established independently of a literal/API-name match.
/// Missing/invalid signatures alone are common and provide no threat score.
/// Certificate-table presence cannot establish validity; callers must leave
/// `signature_anomaly` false when signature state is unknown.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CapabilityEvidence {
    pub signature_anomaly: bool,
    pub packed_layout: bool,
    pub executable_entropy: bool,
    /// An IOC database match, rather than a syntactically plausible URL/IP.
    pub matched_ioc: bool,
    /// A rule requiring independent evidence, rather than another API string.
    pub matched_rule: bool,
}

impl CapabilityEvidence {
    pub(crate) fn corroborates(self) -> bool {
        self.signature_anomaly
            && (self.packed_layout
                || self.executable_entropy
                || self.matched_ioc
                || self.matched_rule)
    }
}

/// Combine a literal capability with an independently established verdict.
/// Uncorroborated names share one informational budget and cannot promote an
/// existing verdict. Repeated names, aliases and multiple capability strings
/// never count as independent evidence. Context adds no points of its own.
pub fn with_capability_evidence(
    independent_score: u8,
    capability_score: u8,
    evidence: CapabilityEvidence,
) -> u8 {
    let capability_score = if evidence.corroborates() {
        capability_score.min(100)
    } else {
        capability_score.min(INFORMATIONAL_CAPABILITY_SCORE)
    };
    independent_score.min(100).max(capability_score)
}

/// Retain independent parser/hash/rule evidence without adding literal points
/// to it. In particular, a weak marker must not promote a suspicious verdict
/// across the malicious threshold or amplify an already malicious verdict.
#[cfg(test)]
pub(crate) fn with_uncorroborated_capabilities(independent_score: u8, capability_score: u8) -> u8 {
    with_capability_evidence(
        independent_score,
        capability_score,
        CapabilityEvidence::default(),
    )
}

/// Incremental fixed-point score calculation that does not allocate explanation
/// records. Scanner verdicts need the score on every file, while the expanded
/// contribution list is only useful to callers that explicitly request it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ScoreAccumulator {
    weighted_total: u32,
    capability_peak: u32,
}

impl ScoreAccumulator {
    pub(crate) fn add(&mut self, feature: ScoreFeature) {
        let weighted = feature.weighted();
        if feature.is_capability() {
            self.capability_peak = self.capability_peak.max(weighted);
        } else {
            // No later observation can change an independent verdict at 100.
            // Keep the fixed-point total bounded there as well, so explained
            // scoring can skip rounding for the rest of a large feature set.
            // Both operands are at most 100_000, so the sum cannot overflow.
            self.weighted_total = (self.weighted_total + weighted).min(100_000);
        }
    }

    pub(crate) fn score(self) -> u8 {
        self.score_with_evidence(CapabilityEvidence::default())
    }

    fn independent_score(self) -> u8 {
        rounded_points(self.weighted_total)
    }

    fn score_with_evidence(self, evidence: CapabilityEvidence) -> u8 {
        with_capability_evidence(
            self.independent_score(),
            rounded_points(self.capability_peak),
            evidence,
        )
    }
}

fn rounded_points(weighted: u32) -> u8 {
    (weighted.saturating_add(500) / 1000).min(100) as u8
}

impl ThreatScorer {
    /// Calculate a verdict without allocating explanation records.
    ///
    /// This uses the same fixed-point calculation and shared capability budget
    /// as `score`. Prefer it when a caller only needs the final score, including
    /// when evaluating many files or repeatedly updating a preview.
    pub fn score_value(&self, features: &[ScoreFeature]) -> u8 {
        self.score_value_with_capability_evidence(features, CapabilityEvidence::default())
    }

    /// Calculate a verdict without explanations, using independently verified
    /// signature and content context. Context never contributes points itself.
    pub fn score_value_with_capability_evidence(
        &self,
        features: &[ScoreFeature],
        evidence: CapabilityEvidence,
    ) -> u8 {
        let mut accumulator = ScoreAccumulator::default();
        for feature in features {
            accumulator.add(*feature);
        }
        accumulator.score_with_evidence(evidence)
    }

    /// Combine weighted features using explainable additive evidence.
    ///
    /// Values above 100 or weights above 1000 are clamped defensively. Fractional
    /// points are retained until the final rounding step to avoid per-feature
    /// rounding bias. Capability namespaces share at most 15 points and cannot
    /// increase an independent verdict above that budget.
    pub fn score(&self, features: &[ScoreFeature]) -> ScoreResult {
        self.score_with_capability_evidence(features, CapabilityEvidence::default())
    }

    /// Higher capability weights require independently established signature
    /// and content evidence. Names and certificate-table presence cannot supply
    /// that context. Even with context, duplicated capabilities never add up.
    pub fn score_with_capability_evidence(
        &self,
        features: &[ScoreFeature],
        evidence: CapabilityEvidence,
    ) -> ScoreResult {
        let mut accumulator = ScoreAccumulator::default();
        let mut contributions = Vec::with_capacity(features.len());
        let mut strongest_capability = None;
        for (index, feature) in features.iter().enumerate() {
            let value = feature.value.min(100);
            let weight_milli = feature.weight_milli.min(1000);
            let previous_peak = accumulator.capability_peak;
            let previous_total = accumulator.weighted_total;
            accumulator.add(*feature);
            if accumulator.capability_peak > previous_peak {
                strongest_capability = Some(index);
            }
            contributions.push(FeatureContribution {
                name: feature.name,
                value,
                weight_milli,
                // Attribute cumulative rounding and saturation only here;
                // the scanner's allocation-free path needs no extra work.
                // Capability observations and saturated totals cannot change
                // independent points. Skip both rounding operations for them.
                points: if accumulator.weighted_total == previous_total {
                    0
                } else {
                    accumulator.independent_score() - rounded_points(previous_total)
                },
            });
        }
        let score = accumulator.score_with_evidence(evidence);
        if let Some(index) = strongest_capability {
            // Explain only the effective increase. Repeated observations and
            // capabilities weaker than the independent verdict add no points.
            contributions[index].points = score.saturating_sub(accumulator.independent_score());
        }
        ScoreResult {
            score,
            contributions,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_promotion_requires_signature_anomaly_and_independent_content() {
        for bits in 0u8..32 {
            let evidence = CapabilityEvidence {
                signature_anomaly: bits & 1 != 0,
                packed_layout: bits & 2 != 0,
                executable_entropy: bits & 4 != 0,
                matched_ioc: bits & 8 != 0,
                matched_rule: bits & 16 != 0,
            };
            let corroborated = bits & 1 != 0 && bits & 30 != 0;
            for independent in [0, 5, 15, 19, 25, 49, 50, 79, 80, 100, u8::MAX] {
                for capability in 0..=u8::MAX {
                    let expected = independent.min(100).max(capability.min(if corroborated {
                        100
                    } else {
                        INFORMATIONAL_CAPABILITY_SCORE
                    }));
                    assert_eq!(
                        with_capability_evidence(independent, capability, evidence),
                        expected,
                        "evidence {bits}, independent {independent}, capability {capability}"
                    );
                }
            }
        }
    }

    #[test]
    fn corroboration_flags_do_not_create_points_without_a_capability() {
        let evidence = CapabilityEvidence {
            signature_anomaly: true,
            packed_layout: true,
            executable_entropy: true,
            matched_ioc: true,
            matched_rule: true,
        };
        for independent in 0..=u8::MAX {
            assert_eq!(
                with_capability_evidence(independent, 0, evidence),
                independent.min(100)
            );
        }
    }

    #[test]
    fn literal_capabilities_cannot_accumulate_or_promote_independent_evidence() {
        for independent in 0..=u8::MAX {
            let expected = independent.clamp(INFORMATIONAL_CAPABILITY_SCORE, 100);
            let mut score = independent;
            for _ in 0..260 {
                score = with_uncorroborated_capabilities(score, 100);
                assert_eq!(score, expected);
            }
        }
        for capability_score in 0..=u8::MAX {
            assert_eq!(
                with_uncorroborated_capabilities(0, capability_score),
                capability_score.min(INFORMATIONAL_CAPABILITY_SCORE)
            );
        }
    }

    #[test]
    fn very_large_feature_sets_saturate_without_overflow_in_final_rounding() {
        let features = vec![ScoreFeature::new("bounded", 100, 1000); 50_000];
        let a = ThreatScorer.score(&features);
        assert_eq!(a.score, 100);
        assert_eq!(a.contributions.len(), features.len());
    }

    #[test]
    fn preserves_existing_scores_and_explains_each_signal() {
        let result = ThreatScorer.score(&[
            ScoreFeature::new("format", 35, 1000),
            ScoreFeature::new("filename", 20, 1000),
            ScoreFeature::new("hash.fuzzy", 25, 650),
        ]);
        assert_eq!(result.score, 71);
        assert_eq!(result.contributions[2].points, 16);
        assert_eq!(result.contributions[2].weight_milli, 650);
    }

    #[test]
    fn clamps_scores_and_weights_without_overflow() {
        let result = ThreatScorer.score(&[
            ScoreFeature::new("untrusted", u8::MAX, u16::MAX),
            ScoreFeature::new("second", 100, 1000),
        ]);
        assert_eq!(result.score, 100);
        assert_eq!(result.contributions[0].points, 100);
    }

    #[test]
    fn empty_and_benign_feature_sets_are_clean() {
        assert_eq!(ThreatScorer.score(&[]).score, 0);
        assert_eq!(
            ThreatScorer
                .score(&[ScoreFeature::new("format", 0, 1000)])
                .score,
            0
        );
    }

    #[test]
    fn incremental_scoring_matches_explained_scoring_without_allocating_contributions() {
        let mut state = 0x5eed_u32;
        for length in 0..128 {
            let features: Vec<_> = (0..length)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let value = (state >> 16) as u8;
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let weight = (state >> 16) as u16;
                    ScoreFeature::new("synthetic", value, weight)
                })
                .collect();
            let mut accumulator = ScoreAccumulator::default();
            for feature in &features {
                accumulator.add(*feature);
            }
            assert_eq!(accumulator.score(), ThreatScorer.score(&features).score);
        }
    }
}

#[cfg(test)]
#[path = "scorer_tests.rs"]
mod regression_tests;

#[cfg(test)]
#[path = "scorer_sprint87_tests.rs"]
mod sprint87_tests;

#[cfg(test)]
#[path = "scorer_sprint95_tests.rs"]
mod sprint95_tests;
