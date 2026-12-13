//! Apply caller-selected rules to bytes retained from the primary read.

use super::{FileVerdict, Finding, Severity};
use crate::rules::RuleSet;

pub(super) const MAX_RULE_INPUT: u64 = 64 * 1024 * 1024;

pub(super) fn apply(rules: &RuleSet, bytes: &[u8], verdict: &mut FileVerdict) {
    for matched in rules.scan_summary(bytes) {
        let offset = matched
            .offsets
            .values()
            .flat_map(|offsets| offsets.iter())
            .min()
            .copied();
        let matched_names = if matched.matched_strings.is_empty() {
            "no string identifiers".to_owned()
        } else {
            format!("matched {}", matched.matched_strings.join(", "))
        };
        let score = crate::rules::severity_score(matched.meta.get("severity").map(String::as_str));
        verdict.score = verdict.score.max(score);
        verdict.severity = Severity::from_score(verdict.score);
        if score > 0 {
            let family = matched
                .meta
                .get("threat_family")
                .into_iter()
                .chain(matched.meta.get("category"))
                .chain(matched.meta.get("tags"))
                .filter_map(|value| crate::ThreatFamily::from_labels(value))
                .max()
                .max(crate::classification::rule_family(&matched.rule));
            verdict.threat_family = verdict
                .threat_family
                .max(family.or(Some(crate::ThreatFamily::Heuristic)));
        }
        verdict.findings.push(Finding {
            engine: "signature-rules".into(),
            rule_id: format!("yara.{}", matched.rule),
            offset: offset.map(|value| value as u64),
            explanation: format!("Rule {} matched ({matched_names})", matched.rule),
        });
    }
}

pub(super) fn input_limit_finding(verdict: &mut FileVerdict) {
    verdict.findings.push(Finding {
        engine: "signature-rules".into(),
        rule_id: "rules.analysis.limit".into(),
        offset: None,
        explanation: format!(
            "Rule matching skipped because the file exceeds the {} MiB in-memory rule-analysis limit",
            MAX_RULE_INPUT / (1024 * 1024)
        ),
    });
}
