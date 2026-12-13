//! Bounded borrowed indexes. Oversized finding sets use allocation-free scans,
//! preserving exact counts and evidence even when indexing is not economical.
use std::collections::BTreeMap;

use crate::engine::{DisassemblySummary, Finding};

const MAX_INDEXED_FINDINGS: usize = 4096;

pub(super) struct CodeIndex<'a> {
    entries: Vec<&'a Finding>,
    fallback: Option<&'a [Finding]>,
}

impl<'a> CodeIndex<'a> {
    pub fn new(findings: &'a [Finding]) -> Self {
        let mut entries: Vec<_> = findings
            .iter()
            .filter(|finding| finding.engine == "disasm" && finding.offset.is_some())
            .take(MAX_INDEXED_FINDINGS + 1)
            .collect();
        let fallback = if entries.len() > MAX_INDEXED_FINDINGS {
            entries.clear();
            Some(findings)
        } else {
            entries.sort_unstable_by_key(|finding| finding.offset.unwrap_or(u64::MAX));
            None
        };
        Self { entries, fallback }
    }

    pub fn in_region(&self, region: &DisassemblySummary) -> impl Iterator<Item = &'a Finding> + '_ {
        let start = region.file_offset;
        let size = region.analyzed_bytes as u64;
        let first = self
            .entries
            .partition_point(|finding| finding.offset.unwrap() < start);
        let end = first
            + self.entries[first..]
                .partition_point(|finding| finding.offset.unwrap() - start < size);
        self.entries[first..end]
            .iter()
            .copied()
            .chain(self.fallback.into_iter().flatten().filter(move |finding| {
                finding.engine == "disasm"
                    && finding
                        .offset
                        .is_some_and(|offset| offset >= start && offset - start < size)
            }))
    }
}

pub(super) struct RuleIndex<'a> {
    entries: BTreeMap<&'a str, Vec<&'a Finding>>,
    fallback: Option<&'a [Finding]>,
}

impl<'a> RuleIndex<'a> {
    pub fn new(findings: &'a [Finding]) -> Self {
        let mut entries = BTreeMap::<&str, Vec<&Finding>>::new();
        let fallback = if findings.len() > MAX_INDEXED_FINDINGS {
            Some(findings)
        } else {
            for finding in findings {
                entries.entry(&finding.rule_id).or_default().push(finding);
            }
            None
        };
        Self { entries, fallback }
    }

    pub fn matching<'b>(&'b self, rule: &'b str) -> impl Iterator<Item = &'a Finding> + 'b {
        self.entries.get(rule).into_iter().flatten().copied().chain(
            self.fallback
                .into_iter()
                .flatten()
                .filter(move |finding| finding.rule_id == rule),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_indexes_keep_late_matches_and_exact_counts_without_growing() {
        let findings: Vec<_> = (0..MAX_INDEXED_FINDINGS + 3)
            .map(|index| Finding {
                engine: "disasm".into(),
                rule_id: format!("rule-{index}"),
                offset: Some(u64::MAX - index as u64),
                explanation: String::new(),
            })
            .collect();
        let code = CodeIndex::new(&findings);
        let rules = RuleIndex::new(&findings);
        assert!(code.entries.is_empty() && rules.entries.is_empty());
        assert!(code.entries.capacity() <= (MAX_INDEXED_FINDINGS + 1).next_power_of_two());
        let region = DisassemblySummary {
            format: "PE".into(),
            architecture: "x64".into(),
            file_offset: u64::MAX - 5000,
            analyzed_bytes: 5001,
            instruction_count: 0,
            basic_block_count: 0,
            control_flow_edges: 0,
            cyclomatic_complexity: 0,
            truncated: false,
        };
        assert_eq!(code.in_region(&region).count(), findings.len());
        let last = findings.last().unwrap();
        assert_eq!(rules.matching(&last.rule_id).collect::<Vec<_>>(), [last]);
        assert_eq!(rules.matching("absent").count(), 0);
    }
}
