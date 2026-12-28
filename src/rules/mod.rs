//! A small, dependency-free YARA-compatible rule engine.
//!
//! The parser intentionally implements the portable subset used by the scanner:
//! rule metadata, ASCII/UTF-16 strings, `nocase`, wildcard hex strings with
//! bounded jumps, and the usual boolean/quantifier/file-size conditions. Rules
//! are compiled once and can then be evaluated against many byte slices.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    str::FromStr,
    sync::OnceLock,
};

mod external;
pub use external::{ExternalRulePack, SkippedRule};

#[cfg(test)]
mod iteration56_tests;

#[cfg(test)]
mod iteration60_tests;

/// Shared score mapping for CLI and memory-only dashboard rule evidence.
pub fn severity_score(severity: Option<&str>) -> u8 {
    match severity
        .unwrap_or("malicious")
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" => 85,
        "malicious" | "high" => 60,
        "suspicious" | "medium" => 25,
        "clean" | "informational" | "info" | "low" => 0,
        _ => 50,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleError {
    pub message: String,
    pub position: usize,
}

impl RuleError {
    fn new(position: usize, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            position,
        }
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule syntax at byte {}: {}", self.position, self.message)
    }
}

impl std::error::Error for RuleError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PatternKind {
    Text(String),
    Hex(Vec<HexToken>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HexToken {
    Byte(u8),
    Wildcard,
    Jump { min: usize, max: usize },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StringPattern {
    pub identifier: String,
    pub kind: PatternKind,
    pub nocase: bool,
    pub ascii: bool,
    pub wide: bool,
}

impl StringPattern {
    fn offsets_selected(&self, data: &[u8], anchors: Option<&BTreeSet<usize>>) -> Vec<usize> {
        match &self.kind {
            PatternKind::Text(text) => {
                let mut variants = Vec::new();
                let use_ascii = self.ascii || !self.wide;
                let use_wide = self.wide;
                if use_ascii {
                    variants.push((text.as_bytes().to_vec(), false));
                }
                if use_wide {
                    let mut bytes = Vec::with_capacity(text.len() * 2);
                    for ch in text.encode_utf16() {
                        bytes.push((ch & 0xff) as u8);
                        bytes.push((ch >> 8) as u8);
                    }
                    variants.push((bytes, true));
                }
                let mut result = Vec::new();
                for (needle, wide) in variants {
                    if needle.is_empty() {
                        continue;
                    }
                    for (offset, window) in data.windows(needle.len()).enumerate() {
                        let matched = if self.nocase {
                            if wide {
                                window
                                    .chunks_exact(2)
                                    .zip(needle.chunks_exact(2))
                                    .all(|(a, b)| {
                                        a == b
                                            || a[1] == 0
                                                && b[1] == 0
                                                && a[0].eq_ignore_ascii_case(&b[0])
                                    })
                            } else {
                                window
                                    .iter()
                                    .zip(&needle)
                                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
                            }
                        } else {
                            window == needle
                        };
                        if matched {
                            retain_hit(&mut result, offset, anchors);
                        }
                    }
                }
                result.sort_unstable();
                result.dedup();
                result
            }
            PatternKind::Hex(tokens) => find_hex_offsets(tokens, data, anchors),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SizeOperator {
    Lt,
    Le,
    Eq,
    Ne,
    Ge,
    Gt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PatternSelector {
    All,
    Names(Vec<String>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Condition {
    True,
    False,
    Pattern(String),
    PatternAt {
        pattern: String,
        offset: usize,
    },
    PatternAtUint32 {
        pattern: String,
        address: usize,
    },
    FileSize {
        operator: SizeOperator,
        value: u64,
    },
    Count {
        minimum: usize,
        selector: PatternSelector,
    },
    Not(Box<Condition>),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    pub name: String,
    pub meta: BTreeMap<String, String>,
    pub strings: Vec<StringPattern>,
    pub condition: Condition,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleMatch {
    pub rule: String,
    pub meta: BTreeMap<String, String>,
    pub matched_strings: Vec<String>,
    pub offsets: BTreeMap<String, Vec<usize>>,
}

impl Rule {
    /// Evaluate a compiled rule and return match locations when its condition is true.
    pub fn scan(&self, data: &[u8]) -> Option<RuleMatch> {
        self.scan_selected(data, false)
    }

    fn scan_selected(&self, data: &[u8], summary: bool) -> Option<RuleMatch> {
        let anchors = summary.then(|| condition_anchors(&self.condition, data));
        let mut offsets = BTreeMap::new();
        for pattern in &self.strings {
            let hits = pattern.offsets_selected(data, anchors.as_ref());
            if !hits.is_empty() {
                offsets.insert(pattern.identifier.clone(), hits);
            }
        }
        self.scan_offsets(data, offsets)
    }

    fn scan_offsets(
        &self,
        data: &[u8],
        offsets: BTreeMap<String, Vec<usize>>,
    ) -> Option<RuleMatch> {
        if evaluate(&self.condition, data, &offsets, &self.strings) {
            Some(RuleMatch {
                rule: self.name.clone(),
                meta: self.meta.clone(),
                matched_strings: offsets.keys().cloned().collect(),
                offsets,
            })
        } else {
            None
        }
    }

    pub fn matches(&self, data: &[u8]) -> bool {
        self.scan(data).is_some()
    }
}

#[derive(Clone, Debug)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    compiled_literals: Option<CompiledLiterals>,
}

#[derive(Clone, Debug)]
struct CompiledLiterals {
    source_patterns: Vec<Vec<Option<StringPattern>>>,
    fast_patterns: Vec<Vec<bool>>,
    pattern_starts: Vec<usize>,
    sensitive: AhoCorasickMatcher,
    sensitive_targets: Vec<(usize, usize)>,
    // Fixed-width hex patterns share their longest literal atom with the trie.
    // Hits are candidates until the complete byte/wildcard pattern is checked.
    sensitive_atom_offsets: Vec<Option<usize>>,
    folded: AhoCorasickMatcher,
    folded_targets: Vec<(usize, usize)>,
}

impl CompiledLiterals {
    // Sparse transitions keep large external packs from allocating a 256-entry
    // table per input byte. Bound the total trie input independently of sources.
    const MAX_LITERAL_BYTES: usize = 1024 * 1024;

    fn new(rules: &[Rule]) -> Option<Self> {
        let mut sensitive_patterns = Vec::new();
        let mut sensitive_targets = Vec::new();
        let mut sensitive_atom_offsets = Vec::new();
        let mut folded_patterns = Vec::new();
        let mut folded_targets = Vec::new();
        let mut fast_patterns = Vec::with_capacity(rules.len());
        let mut literal_bytes = 0usize;
        let mut literal_count = 0usize;

        for (rule_index, rule) in rules.iter().enumerate() {
            let mut fast_for_rule = Vec::with_capacity(rule.strings.len());
            let mut identifiers = BTreeSet::new();
            for (string_index, pattern) in rule.strings.iter().enumerate() {
                if !identifiers.insert(pattern.identifier.as_str()) {
                    // Preserve the reference evaluator's handling of malformed duplicate IDs.
                    return None;
                }
                let mut variants = Vec::new();
                let mut atom_offset = None;
                let fold_ascii = match &pattern.kind {
                    PatternKind::Text(text)
                        if !(text.is_empty()
                            // For wide, non-ASCII, nocase text the reference
                            // matcher folds only ASCII code units. Folding the
                            // byte stream globally would also fold bytes in
                            // non-ASCII code units, so keep that rare combination
                            // on the reference path.
                            || pattern.wide && pattern.nocase && !text.is_ascii()) =>
                    {
                        if pattern.ascii || !pattern.wide {
                            variants.push(text.as_bytes().to_vec());
                        }
                        if pattern.wide {
                            variants.push(text.encode_utf16().flat_map(u16::to_le_bytes).collect());
                        }
                        pattern.nocase
                    }
                    PatternKind::Hex(tokens)
                        if !tokens.is_empty()
                            && tokens
                                .iter()
                                .all(|token| matches!(token, HexToken::Byte(_))) =>
                    {
                        // Exact byte signatures share the same traversal as text.
                        // Text modifiers do not change hex matching semantics,
                        // including on publicly constructed/mutated patterns.
                        variants.push(
                            tokens
                                .iter()
                                .filter_map(|token| match token {
                                    HexToken::Byte(byte) => Some(*byte),
                                    _ => None,
                                })
                                .collect(),
                        );
                        false
                    }
                    PatternKind::Hex(tokens)
                        if tokens.iter().all(|token| {
                            matches!(token, HexToken::Byte(_) | HexToken::Wildcard)
                        }) =>
                    {
                        let Some((start, literal)) = longest_hex_atom(tokens) else {
                            fast_for_rule.push(false);
                            continue;
                        };
                        // Bound retained verification state as well as trie bytes.
                        literal_bytes = literal_bytes.saturating_add(tokens.len());
                        atom_offset = Some(start);
                        variants.push(literal);
                        false
                    }
                    _ => {
                        fast_for_rule.push(false);
                        continue;
                    }
                };
                fast_for_rule.push(true);
                for literal in variants {
                    literal_bytes = literal_bytes.saturating_add(literal.len());
                    literal_count = literal_count.saturating_add(1);
                    if literal_bytes > Self::MAX_LITERAL_BYTES || literal_count > 131_072 {
                        return None;
                    }
                    if fold_ascii {
                        folded_patterns.push(literal.iter().map(u8::to_ascii_lowercase).collect());
                        folded_targets.push((rule_index, string_index));
                    } else {
                        sensitive_patterns.push(literal);
                        sensitive_targets.push((rule_index, string_index));
                        sensitive_atom_offsets.push(atom_offset);
                    }
                }
            }
            fast_patterns.push(fast_for_rule);
        }

        let source_patterns = rules
            .iter()
            .zip(&fast_patterns)
            .map(|(rule, fast)| {
                rule.strings
                    .iter()
                    .zip(fast)
                    .map(|(pattern, accelerated)| accelerated.then(|| pattern.clone()))
                    .collect()
            })
            .collect();

        let mut pattern_starts = vec![0];
        for patterns in &fast_patterns {
            pattern_starts.push(pattern_starts.last().unwrap() + patterns.len());
        }
        Some(Self {
            source_patterns,
            fast_patterns,
            pattern_starts,
            sensitive: AhoCorasickMatcher::new(&sensitive_patterns),
            sensitive_targets,
            sensitive_atom_offsets,
            folded: AhoCorasickMatcher::new(&folded_patterns),
            folded_targets,
        })
    }

    fn matches_rules(&self, rules: &[Rule]) -> bool {
        rules.len() == self.source_patterns.len()
            && rules
                .iter()
                .zip(&self.source_patterns)
                .all(|(rule, sources)| {
                    rule.strings.len() == sources.len()
                        && rule
                            .strings
                            .iter()
                            .zip(sources)
                            .all(|(pattern, source)| source.as_ref().is_none_or(|s| pattern == s))
                })
    }
}

impl Default for RuleSet {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl PartialEq for RuleSet {
    fn eq(&self, other: &Self) -> bool {
        self.rules == other.rules
    }
}

impl Eq for RuleSet {}

impl RuleSet {
    pub fn new(rules: Vec<Rule>) -> Self {
        let compiled_literals = CompiledLiterals::new(&rules);
        Self {
            rules,
            compiled_literals,
        }
    }

    pub fn compile(source: &str) -> Result<Self, RuleError> {
        parse_rules(source)
    }

    pub fn scan(&self, data: &[u8]) -> Vec<RuleMatch> {
        self.scan_selected(data, false)
    }

    /// Match every supported condition exactly, retaining just the earliest hit
    /// and offsets required by anchored conditions. Repeated uploads cannot
    /// allocate one offset per repeated occurrence across a large rule pack.
    pub fn scan_summary(&self, data: &[u8]) -> Vec<RuleMatch> {
        self.scan_selected(data, true)
    }

    fn scan_selected(&self, data: &[u8], summary: bool) -> Vec<RuleMatch> {
        let Some(compiled) = self
            .compiled_literals
            .as_ref()
            .filter(|compiled| compiled.matches_rules(&self.rules))
        else {
            return self
                .rules
                .iter()
                .filter_map(|rule| rule.scan_selected(data, summary))
                .collect();
        };

        let anchors: Vec<_> = self
            .rules
            .iter()
            .map(|r| summary.then(|| condition_anchors(&r.condition, data)))
            .collect();
        // Address hot-path hits by compiled indices. Identifiers are allocated
        // only once when producing evidence, even for millions of occurrences.
        // One allocation also keeps clean, small-file scans from paying for
        // a separate per-rule buffer when the entire pack has no matches.
        let mut offsets = vec![Vec::new(); compiled.pattern_starts[self.rules.len()]];
        compiled
            .sensitive
            .for_each_pair_hit(&compiled.folded, data, |folded, pattern, offset| {
                if folded {
                    let (rule_index, string_index) = compiled.folded_targets[pattern];
                    retain_hit(
                        &mut offsets[compiled.pattern_starts[rule_index] + string_index],
                        offset,
                        anchors[rule_index].as_ref(),
                    );
                } else {
                    let (rule_index, string_index) = compiled.sensitive_targets[pattern];
                    let offset = if let Some(atom) = compiled.sensitive_atom_offsets[pattern] {
                        let Some(start) = offset.checked_sub(atom) else {
                            return;
                        };
                        let hits = &offsets[compiled.pattern_starts[rule_index] + string_index];
                        if anchors[rule_index].as_ref().is_some_and(|anchors| {
                            hits.first().is_some_and(|first| *first <= start)
                                && !anchors.contains(&start)
                        }) {
                            return;
                        }
                        let PatternKind::Hex(tokens) =
                            &self.rules[rule_index].strings[string_index].kind
                        else {
                            return;
                        };
                        if !fixed_hex_matches(tokens, data, start) {
                            return;
                        }
                        start
                    } else {
                        offset
                    };
                    retain_hit(
                        &mut offsets[compiled.pattern_starts[rule_index] + string_index],
                        offset,
                        anchors[rule_index].as_ref(),
                    );
                }
            });

        self.rules
            .iter()
            .enumerate()
            .filter_map(|(rule_index, rule)| {
                let mut rule_offsets = BTreeMap::new();
                for (string_index, pattern) in rule.strings.iter().enumerate() {
                    let hits = &mut offsets[compiled.pattern_starts[rule_index] + string_index];
                    if !compiled.fast_patterns[rule_index][string_index] {
                        *hits = pattern.offsets_selected(data, anchors[rule_index].as_ref());
                    }
                    if !hits.is_empty() {
                        // ASCII/wide variants can overlap or finish out of order.
                        hits.sort_unstable();
                        hits.dedup();
                        rule_offsets.insert(pattern.identifier.clone(), std::mem::take(hits));
                    }
                }
                rule.scan_offsets(data, rule_offsets)
            })
            .collect()
    }

    pub fn rule(&self, name: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.name == name)
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl FromStr for RuleSet {
    type Err = RuleError;
    fn from_str(source: &str) -> Result<Self, Self::Err> {
        Self::compile(source)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RuleParser;

impl RuleParser {
    pub fn parse(source: &str) -> Result<RuleSet, RuleError> {
        RuleSet::compile(source)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RuleCompiler;

impl RuleCompiler {
    pub fn compile(source: &str) -> Result<RuleSet, RuleError> {
        RuleSet::compile(source)
    }
}

#[derive(Clone, Debug)]
pub struct RuleEngine {
    rules: RuleSet,
}

impl RuleEngine {
    pub fn new(rules: RuleSet) -> Self {
        Self { rules }
    }
    pub fn from_source(source: &str) -> Result<Self, RuleError> {
        Ok(Self::new(RuleSet::compile(source)?))
    }
    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }
    pub fn scan(&self, data: &[u8]) -> Vec<RuleMatch> {
        self.rules.scan(data)
    }
}

/// A literal multi-pattern matcher. It is an Aho-Corasick trie with failure links;
/// callers can use it independently for large rule packs or inspect all hit offsets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AhoCorasickMatcher {
    nodes: Vec<AcNode>,
    lengths: Vec<usize>,
    // Root transitions are exercised for most bytes in ordinary files. Keep
    // this small, fixed table hot instead of traversing a tree on every miss.
    root_next: Box<[usize; 256]>,
    // Cache only shallow states: a fixed 64 KiB ceiling per matcher, rather
    // than a dense table for every byte in a large rule pack.
    dense: Vec<[u32; 256]>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AcNode {
    // Most trie states have only one or two outgoing edges. A sorted compact
    // vector avoids a tree allocation per state while keeping lookup bounded.
    next: Vec<(u8, usize)>,
    fail: usize,
    // Nearest terminal failure ancestor. Sharing suffixes avoids quadratic
    // inherited output lists for adversarial packs such as A, AA, AAA, ... .
    output_link: usize,
    // Zero means sparse; other values are one-based dense row indices.
    dense_row: usize,
    outputs: Vec<usize>,
}

impl AcNode {
    fn child(&self, byte: u8) -> Option<usize> {
        if self.next.len() <= 4 {
            self.next
                .iter()
                .find(|(edge, _)| *edge == byte)
                .map(|(_, child)| *child)
        } else {
            self.next
                .binary_search_by_key(&byte, |(edge, _)| *edge)
                .ok()
                .map(|edge| self.next[edge].1)
        }
    }
}

impl Default for AhoCorasickMatcher {
    fn default() -> Self {
        Self::new(&[])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatternHit {
    pub pattern: usize,
    pub offset: usize,
}

impl AhoCorasickMatcher {
    pub fn new(patterns: &[Vec<u8>]) -> Self {
        let mut matcher = Self {
            nodes: vec![AcNode::default()],
            lengths: patterns.iter().map(Vec::len).collect(),
            root_next: Box::new([0; 256]),
            dense: Vec::new(),
        };
        for (index, pattern) in patterns.iter().enumerate() {
            if pattern.is_empty() {
                continue;
            }
            let mut node = 0;
            for &byte in pattern {
                let edge = matcher.nodes[node]
                    .next
                    .binary_search_by_key(&byte, |(edge, _)| *edge);
                node = if let Ok(edge) = edge {
                    matcher.nodes[node].next[edge].1
                } else {
                    let edge = edge.unwrap_err();
                    let child = matcher.nodes.len();
                    matcher.nodes.push(AcNode::default());
                    matcher.nodes[node].next.insert(edge, (byte, child));
                    child
                };
            }
            matcher.nodes[node].outputs.push(index);
        }
        for &(byte, child) in &matcher.nodes[0].next {
            matcher.root_next[usize::from(byte)] = child;
        }
        let mut queue = VecDeque::new();
        for &child in matcher.root_next.iter() {
            if child != 0 {
                queue.push_back(child);
            }
        }
        let mut shallow = Vec::new();
        while let Some(node) = queue.pop_front() {
            if shallow.len() < 64 {
                shallow.push(node);
            }
            for edge in 0..matcher.nodes[node].next.len() {
                let (byte, child) = matcher.nodes[node].next[edge];
                let fail = matcher.transition(matcher.nodes[node].fail, byte);
                matcher.nodes[child].fail = fail;
                matcher.nodes[child].output_link = if matcher.nodes[fail].outputs.is_empty() {
                    matcher.nodes[fail].output_link
                } else {
                    fail
                };
                queue.push_back(child);
            }
        }
        if u32::try_from(matcher.nodes.len()).is_ok() {
            for node in shallow {
                let row = std::array::from_fn(|byte| matcher.transition(node, byte as u8) as u32);
                matcher.dense.push(row);
                matcher.nodes[node].dense_row = matcher.dense.len();
            }
        }
        matcher
    }

    pub fn find(&self, data: &[u8]) -> Vec<PatternHit> {
        let mut result = Vec::new();
        self.for_each_hit(data, false, |pattern, offset| {
            result.push(PatternHit { pattern, offset });
        });
        result.sort_by_key(|hit| (hit.offset, hit.pattern));
        result
    }

    fn transition(&self, mut node: usize, byte: u8) -> usize {
        loop {
            if node == 0 {
                return self.root_next[usize::from(byte)];
            }
            let row = self.nodes[node].dense_row;
            if row != 0 {
                return self.dense[row - 1][usize::from(byte)] as usize;
            }
            if let Some(child) = self.nodes[node].child(byte) {
                return child;
            }
            node = self.nodes[node].fail;
        }
    }

    fn for_each_hit(&self, data: &[u8], fold_ascii: bool, mut visit: impl FnMut(usize, usize)) {
        if self.nodes.len() == 1 {
            return;
        }
        let mut node = 0;
        for (position, &byte) in data.iter().enumerate() {
            let byte = if fold_ascii {
                byte.to_ascii_lowercase()
            } else {
                byte
            };
            node = self.transition(node, byte);
            self.visit_outputs(node, position, &mut visit);
        }
    }

    /// Traverse case-sensitive and ASCII-folded automata together so a rule
    /// pack reads each input byte once for both literal sets.
    fn for_each_pair_hit(
        &self,
        folded: &Self,
        data: &[u8],
        mut visit: impl FnMut(bool, usize, usize),
    ) {
        let sensitive_enabled = self.nodes.len() != 1;
        let folded_enabled = folded.nodes.len() != 1;
        if !sensitive_enabled && !folded_enabled {
            return;
        }
        let (mut sensitive_node, mut folded_node) = (0, 0);
        for (position, &byte) in data.iter().enumerate() {
            if sensitive_enabled {
                sensitive_node = self.transition(sensitive_node, byte);
                self.visit_outputs_tagged(sensitive_node, position, false, &mut visit);
            }
            if folded_enabled {
                folded_node = folded.transition(folded_node, byte.to_ascii_lowercase());
                folded.visit_outputs_tagged(folded_node, position, true, &mut visit);
            }
        }
    }

    fn visit_outputs(&self, node: usize, position: usize, visit: &mut impl FnMut(usize, usize)) {
        if node == 0 {
            return;
        }
        let mut output = node;
        loop {
            for &pattern in &self.nodes[output].outputs {
                visit(pattern, position + 1 - self.lengths[pattern]);
            }
            output = self.nodes[output].output_link;
            if output == 0 {
                break;
            }
        }
    }

    fn visit_outputs_tagged(
        &self,
        node: usize,
        position: usize,
        folded: bool,
        visit: &mut impl FnMut(bool, usize, usize),
    ) {
        if node == 0 {
            return;
        }
        let mut output = node;
        loop {
            for &pattern in &self.nodes[output].outputs {
                visit(folded, pattern, position + 1 - self.lengths[pattern]);
            }
            output = self.nodes[output].output_link;
            if output == 0 {
                break;
            }
        }
    }
}

pub type MultiPatternMatcher = AhoCorasickMatcher;

// YARA uint32 reads an unsigned little-endian offset from the scanned bytes.
fn read_uint32_offset(data: &[u8], address: usize) -> Option<usize> {
    let bytes = data.get(address..)?.first_chunk::<4>()?;
    usize::try_from(u32::from_le_bytes(*bytes)).ok()
}

fn evaluate(
    condition: &Condition,
    data: &[u8],
    offsets: &BTreeMap<String, Vec<usize>>,
    patterns: &[StringPattern],
) -> bool {
    let size = data.len() as u64;
    match condition {
        Condition::True => true,
        Condition::False => false,
        Condition::Pattern(name) => offsets.get(name).is_some_and(|v| !v.is_empty()),
        Condition::PatternAt { pattern, offset } => offsets
            .get(pattern)
            .is_some_and(|hits| hits.contains(offset)),
        Condition::PatternAtUint32 { pattern, address } => read_uint32_offset(data, *address)
            .is_some_and(|at| offsets.get(pattern).is_some_and(|hits| hits.contains(&at))),
        Condition::FileSize { operator, value } => match operator {
            SizeOperator::Lt => size < *value,
            SizeOperator::Le => size <= *value,
            SizeOperator::Eq => size == *value,
            SizeOperator::Ne => size != *value,
            SizeOperator::Ge => size >= *value,
            SizeOperator::Gt => size > *value,
        },
        Condition::Count { minimum, selector } => {
            // Select declared identifiers once: overlapping wildcards must not
            // count the same string twice, and "all" applies to the subset.
            let selected: BTreeSet<_> = patterns
                .iter()
                .filter_map(|pattern| {
                    let selected = match selector {
                        PatternSelector::All => true,
                        PatternSelector::Names(names) => names.iter().any(|name| {
                            name.strip_suffix('*').map_or_else(
                                || name == &pattern.identifier,
                                |prefix| pattern.identifier.starts_with(prefix),
                            )
                        }),
                    };
                    selected.then_some(pattern.identifier.as_str())
                })
                .collect();
            let matched = selected
                .iter()
                .filter(|name| offsets.contains_key(**name))
                .count();
            if *minimum == usize::MAX {
                matched == selected.len() && !selected.is_empty()
            } else if *minimum == 0 {
                true
            } else {
                matched >= *minimum
            }
        }
        Condition::Not(inner) => !evaluate(inner, data, offsets, patterns),
        Condition::And(left, right) => {
            evaluate(left, data, offsets, patterns) && evaluate(right, data, offsets, patterns)
        }
        Condition::Or(left, right) => {
            evaluate(left, data, offsets, patterns) || evaluate(right, data, offsets, patterns)
        }
    }
}

fn condition_anchors(condition: &Condition, data: &[u8]) -> BTreeSet<usize> {
    fn collect(condition: &Condition, data: &[u8], out: &mut BTreeSet<usize>) {
        match condition {
            Condition::PatternAt { offset, .. } => {
                out.insert(*offset);
            }
            Condition::PatternAtUint32 { address, .. } => {
                if let Some(offset) = read_uint32_offset(data, *address) {
                    out.insert(offset);
                }
            }
            Condition::Not(inner) => collect(inner, data, out),
            Condition::And(a, b) | Condition::Or(a, b) => {
                collect(a, data, out);
                collect(b, data, out);
            }
            _ => {}
        }
    }
    let mut anchors = BTreeSet::new();
    collect(condition, data, &mut anchors);
    anchors
}

fn retain_hit(hits: &mut Vec<usize>, offset: usize, anchors: Option<&BTreeSet<usize>>) {
    let Some(anchors) = anchors else {
        hits.push(offset);
        return;
    };
    if hits.is_empty() {
        hits.push(offset);
    } else if offset < hits[0] {
        let previous = std::mem::replace(&mut hits[0], offset);
        if anchors.contains(&previous) && !hits[1..].contains(&previous) {
            hits.push(previous);
        }
    } else if anchors.contains(&offset) && !hits.contains(&offset) {
        hits.push(offset);
    }
}

/// A two-byte minimum avoids turning ubiquitous single-byte atoms into more
/// candidate verification work than the reference search. Jumps retain their
/// existing state-machine semantics, including zero-width matches.
fn longest_hex_atom(tokens: &[HexToken]) -> Option<(usize, Vec<u8>)> {
    let (mut best_start, mut best_len, mut run) = (0, 0, 0);
    for (index, token) in tokens.iter().enumerate() {
        if matches!(token, HexToken::Byte(_)) {
            run += 1;
            if run > best_len {
                best_start = index + 1 - run;
                best_len = run;
            }
        } else {
            run = 0;
        }
    }
    (best_len >= 2).then(|| {
        let literal = tokens[best_start..best_start + best_len]
            .iter()
            .filter_map(|token| match token {
                HexToken::Byte(byte) => Some(*byte),
                _ => None,
            })
            .collect();
        (best_start, literal)
    })
}

fn fixed_hex_matches(tokens: &[HexToken], data: &[u8], start: usize) -> bool {
    data.get(start..)
        .and_then(|tail| tail.get(..tokens.len()))
        .is_some_and(|window| {
            tokens.iter().zip(window).all(|(token, byte)| match token {
                HexToken::Byte(expected) => expected == byte,
                HexToken::Wildcard => true,
                HexToken::Jump { .. } => false,
            })
        })
}

fn find_hex_offsets(
    tokens: &[HexToken],
    data: &[u8],
    anchors: Option<&BTreeSet<usize>>,
) -> Vec<usize> {
    let mut result = Vec::new();
    if tokens.is_empty() {
        return result;
    }

    if tokens
        .iter()
        .all(|token| matches!(token, HexToken::Byte(_) | HexToken::Wildcard))
    {
        let width = tokens.len();
        if width > data.len() {
            return result;
        }
        let first_byte = match tokens.first() {
            Some(HexToken::Byte(byte)) => Some(*byte),
            _ => None,
        };
        for start in 0..=data.len() - width {
            if first_byte.is_some_and(|byte| data[start] != byte) {
                continue;
            }
            if tokens
                .iter()
                .zip(&data[start..start + width])
                .all(|(token, byte)| {
                    matches!(token, HexToken::Wildcard)
                        || matches!(token, HexToken::Byte(expected) if expected == byte)
                })
            {
                retain_hit(&mut result, start, anchors);
            }
        }
        return result;
    }

    let first_byte = match tokens.first() {
        Some(HexToken::Byte(byte)) => Some(*byte),
        _ => None,
    };
    let mut ends = Vec::new();
    let mut next = Vec::new();
    for start in 0..data.len() {
        if first_byte.is_some_and(|byte| data[start] != byte) {
            continue;
        }
        ends.clear();
        ends.push(start);
        for token in tokens {
            next.clear();
            let mut covered = None;
            for &position in &ends {
                match token {
                    HexToken::Byte(byte) if data.get(position) == Some(byte) => {
                        next.push(position + 1)
                    }
                    HexToken::Wildcard if position < data.len() => next.push(position + 1),
                    HexToken::Jump { min, max } => {
                        let max = (*max).min(data.len().saturating_sub(position));
                        if *min <= max {
                            // Sorted, unique states let overlapping jump ranges
                            // merge instead of multiplying exponentially.
                            let first = position + *min;
                            let last = position + max;
                            let first = covered.map_or(first, |end: usize| first.max(end + 1));
                            next.extend(first..=last);
                            covered = Some(last);
                        }
                    }
                    _ => {}
                }
            }
            std::mem::swap(&mut ends, &mut next);
            if ends.is_empty() {
                break;
            }
        }
        if !ends.is_empty() {
            retain_hit(&mut result, start, anchors);
        }
    }
    result
}

fn parse_rules(source: &str) -> Result<RuleSet, RuleError> {
    let source = strip_comments(source)?;
    let mut rules = Vec::new();
    let mut names = BTreeSet::new();
    let mut cursor = 0;
    loop {
        skip_ws(&source, &mut cursor);
        if cursor == source.len() {
            break;
        }
        if find_word(&source[cursor..], "rule") != Some(0) {
            return Err(RuleError::new(cursor, "expected rule declaration"));
        }
        let start = cursor;
        let mut position = start + 4;
        skip_ws(&source, &mut position);
        let name_start = position;
        while source
            .as_bytes()
            .get(position)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            position += 1;
        }
        if name_start == position {
            return Err(RuleError::new(position, "expected rule name"));
        }
        let name = source[name_start..position].to_owned();
        if !names.insert(name.clone()) {
            return Err(RuleError::new(name_start, "duplicate rule name"));
        }
        skip_ws(&source, &mut position);
        let mut tags = Vec::new();
        if source.as_bytes().get(position) == Some(&b':') {
            position += 1;
            loop {
                skip_ws(&source, &mut position);
                if source.as_bytes().get(position) == Some(&b'{') {
                    break;
                }
                let tag_start = position;
                while source
                    .as_bytes()
                    .get(position)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    position += 1;
                }
                if tag_start == position {
                    return Err(RuleError::new(
                        position,
                        crate::masked!([
                            63, 34, 42, 63, 57, 46, 63, 62, 122, 40, 47, 54, 63, 122, 46, 59, 61,
                            122, 53, 40, 122, 125, 33, 125
                        ]),
                    ));
                }
                tags.push(source[tag_start..position].to_owned());
            }
        }
        if source.as_bytes().get(position) != Some(&b'{') {
            return Err(RuleError::new(position, "expected '{' after rule name"));
        }
        let body_start = position + 1;
        let body_end = matching_brace(&source, position)
            .ok_or_else(|| RuleError::new(position, "unterminated rule body"))?;
        let body = &source[body_start..body_end];
        let mut rule = parse_rule_body(name, body, body_start)?;
        if !tags.is_empty() {
            rule.meta.entry("tags".to_owned()).or_insert(tags.join(" "));
        }
        rules.push(rule);
        cursor = body_end + 1;
    }
    if rules.is_empty() {
        return Err(RuleError::new(0, "no rule declarations found"));
    }
    Ok(RuleSet::new(rules))
}

fn parse_rule_body(name: String, body: &str, offset: usize) -> Result<Rule, RuleError> {
    let sections = find_sections(body);
    let mut meta = BTreeMap::new();
    let mut strings = Vec::new();
    let mut condition = None;
    let mut seen = BTreeSet::new();
    for (index, (section, _, start)) in sections.iter().enumerate() {
        if !seen.insert(section.as_str()) {
            return Err(RuleError::new(offset + *start, "duplicate rule section"));
        }
        let end = sections
            .get(index + 1)
            .map_or(body.len(), |(_, start, _)| *start);
        let content = &body[*start..end];
        match section.as_str() {
            "meta" => parse_meta(content, &mut meta, offset + *start)?,
            "strings" => parse_strings(content, &mut strings, offset + *start)?,
            "condition" => condition = Some(parse_condition(content, offset + *start)?),
            _ => {}
        }
    }
    let condition =
        condition.ok_or_else(|| RuleError::new(offset, "rule is missing a condition section"))?;
    Ok(Rule {
        name,
        meta,
        strings,
        condition,
    })
}

fn find_sections(body: &str) -> Vec<(String, usize, usize)> {
    let mut result = Vec::new();
    let mut depth = 0usize;
    let mut quote = false;
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && quote {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            quote = !quote;
            i += 1;
            continue;
        }
        if quote {
            i += 1;
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && (i == 0 || !is_word(bytes[i - 1])) {
            for section in ["meta", "strings", "condition"] {
                if bytes[i..].starts_with(section.as_bytes()) {
                    let mut end = i + section.len();
                    while end < bytes.len() && bytes[end].is_ascii_whitespace() {
                        end += 1;
                    }
                    if bytes.get(end) == Some(&b':') {
                        result.push((section.to_owned(), i, end + 1));
                        i = end;
                        break;
                    }
                }
            }
        }
        i += 1;
    }
    result
}

fn parse_meta(
    content: &str,
    output: &mut BTreeMap<String, String>,
    offset: usize,
) -> Result<(), RuleError> {
    let mut i = 0;
    while i < content.len() {
        skip_ws(content, &mut i);
        if i >= content.len() {
            break;
        }
        let start = i;
        while content
            .as_bytes()
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            i += 1;
        }
        if start == i {
            return Err(RuleError::new(offset + i, "expected metadata key"));
        }
        let key = content[start..i].to_owned();
        skip_ws(content, &mut i);
        if content.as_bytes().get(i) != Some(&b'=') {
            return Err(RuleError::new(
                offset + i,
                "expected '=' after metadata key",
            ));
        }
        i += 1;
        skip_ws(content, &mut i);
        let value = if content.as_bytes().get(i) == Some(&b'"') {
            parse_quoted(content, &mut i, offset)?
        } else {
            let start = i;
            while i < content.len()
                && content.as_bytes()[i] != b';'
                && content.as_bytes()[i] != b'\n'
            {
                i += 1;
            }
            content[start..i].trim().to_owned()
        };
        output.insert(key, value);
        while content
            .as_bytes()
            .get(i)
            .is_some_and(|b| *b == b';' || b.is_ascii_whitespace())
        {
            i += 1;
        }
    }
    Ok(())
}

fn parse_strings(
    content: &str,
    output: &mut Vec<StringPattern>,
    offset: usize,
) -> Result<(), RuleError> {
    let mut i = 0;
    while i < content.len() {
        skip_ws_and_separators(content, &mut i);
        if i >= content.len() {
            break;
        }
        if content.as_bytes()[i] != b'$' {
            return Err(RuleError::new(offset + i, "expected string identifier"));
        }
        i += 1;
        let start = i;
        while content
            .as_bytes()
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            i += 1;
        }
        if start == i {
            return Err(RuleError::new(
                offset + i,
                "expected string identifier after '$'",
            ));
        }
        let identifier = content[start..i].to_owned();
        skip_ws(content, &mut i);
        if content.as_bytes().get(i) != Some(&b'=') {
            return Err(RuleError::new(
                offset + i,
                "expected '=' after string identifier",
            ));
        }
        i += 1;
        skip_ws(content, &mut i);
        let kind = if content.as_bytes().get(i) == Some(&b'"') {
            PatternKind::Text(parse_quoted(content, &mut i, offset)?)
        } else if content.as_bytes().get(i) == Some(&b'{') {
            let end = matching_brace(content, i)
                .ok_or_else(|| RuleError::new(offset + i, "unterminated hex string"))?;
            let tokens = parse_hex(&content[i + 1..end], offset + i + 1)?;
            i = end + 1;
            PatternKind::Hex(tokens)
        } else {
            return Err(RuleError::new(offset + i, "expected quoted or hex string"));
        };
        let mut ascii = false;
        let mut wide = false;
        let mut nocase = false;
        loop {
            skip_ws_and_separators(content, &mut i);
            let start = i;
            while content
                .as_bytes()
                .get(i)
                .is_some_and(|b| b.is_ascii_alphabetic())
            {
                i += 1;
            }
            if start == i {
                break;
            }
            match &content[start..i] {
                "ascii" => ascii = true,
                "wide" => wide = true,
                "nocase" => nocase = true,
                _ => {
                    i = start;
                    break;
                }
            }
        }
        if !ascii && !wide {
            ascii = true;
        }
        output.push(StringPattern {
            identifier,
            kind,
            nocase,
            ascii,
            wide,
        });
    }
    Ok(())
}

fn parse_hex(text: &str, offset: usize) -> Result<Vec<HexToken>, RuleError> {
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < text.len() {
        while text
            .as_bytes()
            .get(i)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b',')
        {
            i += 1;
        }
        if i >= text.len() {
            break;
        }
        if text.as_bytes()[i] == b'[' {
            let end = text[i + 1..]
                .find(']')
                .map(|n| i + 1 + n)
                .ok_or_else(|| RuleError::new(offset + i, "unterminated jump"))?;
            let range = text[i + 1..end].trim();
            let (min, max) = if let Some((a, b)) = range.split_once('-') {
                (
                    a.trim()
                        .parse()
                        .map_err(|_| RuleError::new(offset + i, "invalid jump minimum"))?,
                    b.trim()
                        .parse()
                        .map_err(|_| RuleError::new(offset + i, "invalid jump maximum"))?,
                )
            } else {
                let n = range
                    .parse()
                    .map_err(|_| RuleError::new(offset + i, "invalid jump"))?;
                (n, n)
            };
            if min > max {
                return Err(RuleError::new(offset + i, "jump minimum exceeds maximum"));
            }
            tokens.push(HexToken::Jump { min, max });
            i = end + 1;
            continue;
        }
        let end = (i + 2).min(text.len());
        let token = text
            .get(i..end)
            .ok_or_else(|| RuleError::new(offset + i, "invalid hex byte"))?;
        if token == "??" || token == "?" {
            tokens.push(HexToken::Wildcard);
            i += token.len();
            continue;
        }
        if token.len() != 2 || !token.as_bytes().iter().all(u8::is_ascii_hexdigit) {
            return Err(RuleError::new(
                offset + i,
                "expected two-digit hex byte, ??, or [min-max]",
            ));
        }
        let byte = u8::from_str_radix(token, 16)
            .map_err(|_| RuleError::new(offset + i, "invalid hex byte"))?;
        tokens.push(HexToken::Byte(byte));
        i += 2;
    }
    if tokens.is_empty() {
        return Err(RuleError::new(offset, "hex string cannot be empty"));
    }
    Ok(tokens)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CondToken {
    Word(String),
    Pattern(String),
    Number(u64),
    Op(String),
    LParen,
    RParen,
    Comma,
}

fn parse_condition(text: &str, offset: usize) -> Result<Condition, RuleError> {
    let tokens = lex_condition(text, offset)?;
    let mut parser = ConditionParser {
        tokens,
        index: 0,
        offset,
    };
    let condition = parser.parse_or()?;
    if parser.index != parser.tokens.len() {
        return Err(RuleError::new(offset, "unexpected tokens after condition"));
    }
    Ok(condition)
}

const MAX_CONDITION_TOKENS: usize = 256;

fn lex_condition(text: &str, offset: usize) -> Result<Vec<CondToken>, RuleError> {
    let mut result = Vec::new();
    let mut i = 0;
    while i < text.len() {
        if text.as_bytes()[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // A size suffix folds into the preceding number rather than adding a
        // token. Inspect at most three bytes at the ceiling; an untrusted next
        // identifier must not be scanned or allocated before rejecting it.
        if result.len() == MAX_CONDITION_TOKENS {
            let size_suffix = matches!(result.last(), Some(CondToken::Number(_)))
                && text.as_bytes().get(i..i + 2).is_some_and(|suffix| {
                    [b"kb", b"mb", b"gb"]
                        .iter()
                        .any(|unit| suffix.eq_ignore_ascii_case(*unit))
                })
                && text
                    .as_bytes()
                    .get(i + 2)
                    .is_none_or(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_');
            if !size_suffix {
                return Err(RuleError::new(offset, "condition exceeds 256 tokens"));
            }
        }
        match text.as_bytes()[i] {
            b'(' => {
                result.push(CondToken::LParen);
                i += 1;
            }
            b')' => {
                result.push(CondToken::RParen);
                i += 1;
            }
            b',' => {
                result.push(CondToken::Comma);
                i += 1;
            }
            b'$' => {
                i += 1;
                let start = i;
                while text
                    .as_bytes()
                    .get(i)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'*')
                {
                    i += 1;
                }
                if start == i {
                    return Err(RuleError::new(offset + i, "expected pattern name"));
                }
                result.push(CondToken::Pattern(text[start..i].to_owned()));
            }
            b'<' | b'>' | b'=' | b'!' => {
                let start = i;
                i += 1;
                if text.as_bytes().get(i) == Some(&b'=') {
                    i += 1;
                }
                result.push(CondToken::Op(text[start..i].to_owned()));
            }
            byte if byte.is_ascii_digit() => {
                let hex = text[i..].starts_with("0x") || text[i..].starts_with("0X");
                if hex {
                    i += 2;
                }
                let start = i;
                while text.as_bytes().get(i).is_some_and(|byte| {
                    if hex {
                        byte.is_ascii_hexdigit()
                    } else {
                        byte.is_ascii_digit()
                    }
                }) {
                    i += 1;
                }
                let number = u64::from_str_radix(&text[start..i], if hex { 16 } else { 10 })
                    .map_err(|_| RuleError::new(offset + start, "invalid number"))?;
                result.push(CondToken::Number(number));
            }
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                let start = i;
                while text
                    .as_bytes()
                    .get(i)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    i += 1;
                }
                let mut word = text[start..i].to_ascii_lowercase();
                if matches!(word.as_str(), "kb" | "mb" | "gb") {
                    if let Some(CondToken::Number(number)) = result.pop() {
                        let factor = match word.as_str() {
                            "kb" => 1024,
                            "mb" => 1024 * 1024,
                            _ => 1024 * 1024 * 1024,
                        };
                        let value = number.checked_mul(factor).ok_or_else(|| {
                            RuleError::new(offset + start, "file-size literal overflow")
                        })?;
                        result.push(CondToken::Number(value));
                    } else {
                        return Err(RuleError::new(offset + start, "size suffix without number"));
                    }
                } else {
                    result.push(CondToken::Word(std::mem::take(&mut word)));
                }
            }
            _ => {
                return Err(RuleError::new(
                    offset + i,
                    "unexpected character in condition",
                ));
            }
        }
    }
    Ok(result)
}

struct ConditionParser {
    tokens: Vec<CondToken>,
    index: usize,
    offset: usize,
}

impl ConditionParser {
    fn peek(&self) -> Option<&CondToken> {
        self.tokens.get(self.index)
    }
    fn take(&mut self) -> Option<CondToken> {
        let token = self.tokens.get(self.index).cloned();
        self.index += usize::from(token.is_some());
        token
    }
    fn word(&mut self, expected: &str) -> bool {
        matches!(self.peek(), Some(CondToken::Word(word)) if word == expected) && {
            self.index += 1;
            true
        }
    }
    fn parse_or(&mut self) -> Result<Condition, RuleError> {
        let mut expr = self.parse_and()?;
        while self.word("or") {
            expr = Condition::Or(Box::new(expr), Box::new(self.parse_and()?));
        }
        Ok(expr)
    }
    fn parse_and(&mut self) -> Result<Condition, RuleError> {
        let mut expr = self.parse_unary()?;
        while self.word("and") {
            expr = Condition::And(Box::new(expr), Box::new(self.parse_unary()?));
        }
        Ok(expr)
    }
    fn parse_unary(&mut self) -> Result<Condition, RuleError> {
        if self.word("not") {
            Ok(Condition::Not(Box::new(self.parse_unary()?)))
        } else {
            self.parse_primary()
        }
    }
    fn parse_primary(&mut self) -> Result<Condition, RuleError> {
        if matches!(self.peek(), Some(CondToken::LParen)) {
            self.take();
            let result = self.parse_or()?;
            if !matches!(self.take(), Some(CondToken::RParen)) {
                return Err(RuleError::new(self.offset, "missing ')'"));
            }
            return Ok(result);
        }
        if matches!(self.peek(), Some(CondToken::Pattern(_)))
            && let Some(CondToken::Pattern(name)) = self.take()
        {
            if self.word("at") {
                if self.word("uint32") {
                    let (
                        Some(CondToken::LParen),
                        Some(CondToken::Number(address)),
                        Some(CondToken::RParen),
                    ) = (self.take(), self.take(), self.take())
                    else {
                        return Err(RuleError::new(self.offset, "expected uint32(address)"));
                    };
                    return Ok(Condition::PatternAtUint32 {
                        pattern: name,
                        address: usize::try_from(address).map_err(|_| {
                            RuleError::new(self.offset, "uint32 address is too large")
                        })?,
                    });
                }
                let offset = match self.take() {
                    Some(CondToken::Number(number)) => usize::try_from(number)
                        .map_err(|_| RuleError::new(self.offset, "string offset is too large"))?,
                    _ => return Err(RuleError::new(self.offset, "expected string offset")),
                };
                return Ok(Condition::PatternAt {
                    pattern: name,
                    offset,
                });
            }
            return Ok(Condition::Pattern(name));
        }
        if self.word("true") {
            return Ok(Condition::True);
        }
        if self.word("false") {
            return Ok(Condition::False);
        }
        if self.word("filesize") {
            return self.parse_size();
        }
        let minimum = match self.take() {
            Some(CondToken::Number(number)) => usize::try_from(number)
                .map_err(|_| RuleError::new(self.offset, "quantifier is too large"))?,
            Some(CondToken::Word(word)) if word == "any" => 1,
            Some(CondToken::Word(word)) if word == "all" => usize::MAX,
            _ => {
                return Err(RuleError::new(
                    self.offset,
                    "expected pattern or quantifier",
                ));
            }
        };
        if !self.word("of") {
            return Err(RuleError::new(self.offset, "expected 'of'"));
        }
        let selector = if self.word("them") {
            PatternSelector::All
        } else {
            self.parse_selector()?
        };
        Ok(Condition::Count { minimum, selector })
    }
    fn parse_selector(&mut self) -> Result<PatternSelector, RuleError> {
        if !matches!(self.take(), Some(CondToken::LParen)) {
            return Err(RuleError::new(self.offset, "expected '(' after 'of'"));
        }
        let mut names = Vec::new();
        loop {
            match self.take() {
                Some(CondToken::Pattern(name)) => names.push(name),
                Some(CondToken::Comma) => {}
                Some(CondToken::RParen) => break,
                _ => return Err(RuleError::new(self.offset, "expected pattern list")),
            }
        }
        Ok(PatternSelector::Names(names))
    }
    fn parse_size(&mut self) -> Result<Condition, RuleError> {
        let operator = match self.take() {
            Some(CondToken::Op(op)) => match op.as_str() {
                "<" => SizeOperator::Lt,
                "<=" => SizeOperator::Le,
                "=" | "==" => SizeOperator::Eq,
                "!=" => SizeOperator::Ne,
                ">=" => SizeOperator::Ge,
                ">" => SizeOperator::Gt,
                _ => return Err(RuleError::new(self.offset, "invalid file-size operator")),
            },
            _ => return Err(RuleError::new(self.offset, "expected file-size operator")),
        };
        let value = match self.take() {
            Some(CondToken::Number(n)) => n,
            _ => return Err(RuleError::new(self.offset, "expected file-size value")),
        };
        Ok(Condition::FileSize { operator, value })
    }
}

fn strip_comments(source: &str) -> Result<String, RuleError> {
    let mut result = source.as_bytes().to_vec();
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut quote = false;
    while i < bytes.len() {
        if quote && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            quote = !quote;
            i += 1;
            continue;
        }
        if !quote && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                result[i] = b' ';
                i += 1;
            }
            continue;
        }
        if !quote && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= bytes.len() {
                return Err(RuleError::new(start, "unterminated block comment"));
            }
            i += 2;
            for byte in &mut result[start..i] {
                if *byte != b'\n' && *byte != b'\r' {
                    *byte = b' ';
                }
            }
            continue;
        }
        i += 1;
    }
    String::from_utf8(result).map_err(|_| RuleError::new(0, "invalid rule encoding"))
}
fn parse_quoted(text: &str, i: &mut usize, offset: usize) -> Result<String, RuleError> {
    *i += 1;
    let mut out = String::new();
    while *i < text.len() {
        let byte = text.as_bytes()[*i];
        *i += 1;
        if byte == b'"' {
            return Ok(out);
        }
        if byte == b'\\' {
            let escaped = *text
                .as_bytes()
                .get(*i)
                .ok_or_else(|| RuleError::new(offset + *i, "unterminated escape"))?;
            *i += 1;
            match escaped {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'x' => {
                    let end = *i + 2;
                    let hex = text
                        .get(*i..end)
                        .ok_or_else(|| RuleError::new(offset + *i, "incomplete hex escape"))?;
                    out.push(char::from(u8::from_str_radix(hex, 16).map_err(|_| {
                        RuleError::new(offset + *i, "invalid hex escape")
                    })?));
                    *i = end;
                }
                _ if !escaped.is_ascii() => {
                    return Err(RuleError::new(offset + *i, "non-ASCII escape"));
                }
                _ => out.push(escaped as char),
            }
        } else {
            let ch = text[*i - 1..]
                .chars()
                .next()
                .ok_or_else(|| RuleError::new(offset + *i, "invalid text"))?;
            out.push(ch);
            *i += ch.len_utf8() - 1;
        }
    }
    Err(RuleError::new(offset + *i, "unterminated quoted string"))
}
fn matching_brace(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote = false;
    let bytes = text.as_bytes();
    let mut i = open;
    while i < bytes.len() {
        if quote && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            quote = !quote;
        }
        if quote {
            i += 1;
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
        } else if bytes[i] == b'}' {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}
fn find_word(text: &str, word: &str) -> Option<usize> {
    text.match_indices(word)
        .find(|(i, _)| {
            (*i == 0 || !is_word(text.as_bytes()[*i - 1]))
                && (*i + word.len() == text.len() || !is_word(text.as_bytes()[*i + word.len()]))
        })
        .map(|(i, _)| i)
}
fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}
fn skip_ws(text: &str, i: &mut usize) {
    while text.as_bytes().get(*i).is_some_and(u8::is_ascii_whitespace) {
        *i += 1;
    }
}
fn skip_ws_and_separators(text: &str, i: &mut usize) {
    while text
        .as_bytes()
        .get(*i)
        .is_some_and(|b| b.is_ascii_whitespace() || *b == b',' || *b == b';')
    {
        *i += 1;
    }
}

// Keep indicator text out of the executable's plaintext sections. Rule sources
// remain reviewable as modular files and the generated resource is decoded only
// when the built-in pack is requested.
static BUILTIN_SOURCE: OnceLock<String> = OnceLock::new();

fn builtin_source() -> &'static str {
    BUILTIN_SOURCE
        .get_or_init(|| {
            let bytes = crate::masked::decode(include_bytes!("../../rules/builtin.pack.xor"));
            String::from_utf8(bytes).expect("encoded built-in rules are UTF-8")
        })
        .as_str()
}

pub fn builtin_rule_source() -> &'static str {
    builtin_source()
}

pub fn builtin_rules() -> RuleSet {
    RuleSet::compile(builtin_source()).expect("built-in rules are valid")
}

pub struct BuiltinRulePack;
impl BuiltinRulePack {
    pub fn source() -> &'static str {
        builtin_source()
    }
    pub fn compile() -> RuleSet {
        builtin_rules()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_selectors_count_unique_identifiers_and_all_uses_the_subset() {
        let rules = RuleSet::compile(crate::masked!([
            80, 40, 47, 54, 63, 122, 53, 44, 63, 40, 54, 59, 42, 122, 33, 122, 41, 46, 40, 51, 52,
            61, 41, 96, 122, 126, 59, 59, 103, 120, 59, 54, 42, 50, 59, 120, 122, 126, 59, 56, 103,
            120, 56, 63, 46, 59, 120, 122, 126, 57, 103, 120, 61, 59, 55, 55, 59, 120, 80, 57, 53,
            52, 62, 51, 46, 51, 53, 52, 96, 122, 104, 122, 53, 60, 122, 114, 126, 59, 112, 118,
            122, 126, 59, 59, 115, 122, 39, 80, 40, 47, 54, 63, 122, 41, 47, 56, 41, 63, 46, 122,
            33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 59, 103, 120, 59, 54, 42, 50,
            59, 120, 122, 126, 59, 56, 103, 120, 56, 63, 46, 59, 120, 122, 126, 57, 103, 120, 61,
            59, 55, 55, 59, 120, 80, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 59, 54, 54, 122,
            53, 60, 122, 114, 126, 59, 112, 115, 122, 39, 80
        ]))
        .unwrap();
        assert!(!rules.rules[0].matches(b"alpha"));
        assert!(rules.rules[0].matches(b"alpha beta"));
        assert!(rules.rules[1].matches(b"alpha beta"));
        assert!(!rules.rules[1].matches(b"alpha gamma"));
    }

    #[test]
    fn unicode_literals_comments_and_escaped_backslashes_are_preserved() {
        let source = crate::masked!([
            117, 112, 122, 153, 243, 122, 170, 197, 194, 218, 122, 112, 117, 122, 40, 47, 54, 63,
            122, 47, 52, 51, 57, 53, 62, 63, 122, 33, 122, 55, 63, 46, 59, 122, 96, 122, 42, 59,
            46, 50, 122, 103, 122, 120, 25, 96, 6, 6, 120, 80, 122, 122, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 122, 41, 46, 40, 51, 52, 61, 41, 122, 96, 122, 126, 59, 122, 103,
            122, 120, 57, 59, 60, 153, 243, 120, 122, 126, 56, 122, 103, 122, 120, 170, 197, 194,
            218, 120, 122, 45, 51, 62, 63, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122,
            122, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 122, 96, 122, 126, 59, 122, 53, 40, 122,
            126, 56, 122, 39, 122, 117, 117, 122, 188, 205, 255, 188, 198, 246, 178, 240, 196, 80,
            122, 122, 122, 122, 122, 122, 122, 122
        ]);
        let a = RuleSet::compile(source).unwrap();
        assert_eq!(a.rules[0].meta["path"], "C:\\");
        assert!(a.rules[0].matches("café".as_bytes()));
        let wide: Vec<_> = "😀".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(a.rules[0].matches(&wide));
        assert!(!a.rules[0].matches(b"cafe"));
    }

    #[test]
    fn malformed_rules_and_unicode_hex_return_errors_instead_of_panics() {
        for source in [
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126,
                59, 103, 33, 153, 243, 39, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126,
                59, 122, 39
            ]),
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126,
                59, 103, 33, 110, 170, 197, 194, 218, 39, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52,
                96, 122, 126, 59, 122, 39
            ]),
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126,
                59, 103, 120, 6, 153, 243, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
                126, 59, 122, 39
            ]),
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126,
                59, 103, 120, 6, 170, 197, 194, 218, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52,
                96, 122, 126, 59, 122, 39
            ]),
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
                46, 40, 47, 63, 122, 39, 122, 61, 59, 40, 56, 59, 61, 63
            ]),
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
                46, 40, 47, 63, 122, 39, 122, 40, 47, 54, 63, 122, 34, 122, 33, 122, 57, 53, 52,
                62, 51, 46, 51, 53, 52, 96, 122, 46, 40, 47, 63, 122, 39
            ]),
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
                46, 40, 47, 63, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 60, 59, 54, 41,
                63, 122, 39
            ]),
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
                46, 40, 47, 63, 122, 39, 122, 117, 112, 122, 47, 52, 46, 63, 40, 55, 51, 52, 59,
                46, 63, 62
            ]),
            crate::masked!([
                40, 47, 54, 63, 122, 34, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
                60, 51, 54, 63, 41, 51, 32, 63, 122, 102, 122, 107, 98, 110, 110, 108, 109, 110,
                110, 106, 109, 105, 109, 106, 99, 111, 111, 107, 108, 107, 111, 29, 24, 122, 39
            ]),
        ] {
            assert!(RuleSet::compile(source).is_err(), "{source}");
        }
    }

    #[test]
    fn deep_and_long_conditions_are_rejected_before_recursive_ast_building() {
        for condition in [
            format!("{}true{}", "(".repeat(4096), ")".repeat(4096)),
            format!("{}true", "not ".repeat(4096)),
            vec!["true"; 4096].join(" and "),
        ] {
            assert!(
                RuleSet::compile(&format!(
                    "{0}{1}{2}{condition}{3}{4}",
                    crate::masked!([40, 47, 54, 63, 122, 62, 63, 63, 42, 122]),
                    crate::masked!([33]),
                    crate::masked!([122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122]),
                    crate::masked!([122]),
                    crate::masked!([39])
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn repeated_hex_jumps_merge_states_and_preserve_overlapping_offsets() {
        let rules = RuleSet::compile(crate::masked!([
            40, 47, 54, 63, 122, 48, 47, 55, 42, 41, 122, 33, 80, 122, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 122, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 103, 33,
            110, 107, 122, 1, 106, 119, 107, 108, 7, 122, 1, 106, 119, 107, 108, 7, 122, 1, 106,
            119, 107, 108, 7, 122, 1, 106, 119, 107, 108, 7, 122, 1, 106, 119, 107, 108, 7, 122, 1,
            106, 119, 107, 108, 7, 122, 110, 104, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39
        ]))
        .unwrap();
        let mut data = vec![b'A'; 64];
        data.push(b'B');
        let hits = rules.scan(&data);
        assert_eq!(hits[0].offsets["a"], (0..64).collect::<Vec<_>>());
    }

    #[test]
    fn rule_parser_deterministic_unicode_mutations_do_not_panic() {
        let source = crate::masked!([
            40, 47, 54, 63, 122, 41, 59, 55, 42, 54, 63, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41,
            96, 122, 126, 59, 103, 120, 57, 59, 60, 153, 243, 120, 122, 126, 56, 103, 33, 110, 107,
            122, 101, 101, 122, 1, 107, 119, 104, 7, 122, 110, 104, 39, 122, 57, 53, 52, 62, 51,
            46, 51, 53, 52, 96, 122, 59, 52, 35, 122, 53, 60, 122, 46, 50, 63, 55, 122, 39
        ]);
        for seed in 0..2048usize {
            let mut bytes = source.as_bytes().to_vec();
            let at = seed.wrapping_mul(17) % bytes.len();
            bytes[at] = seed as u8;
            bytes.truncate(seed % bytes.len() + 1);
            let text = String::from_utf8_lossy(&bytes);
            let _ = RuleSet::compile(&text);
        }
    }

    #[test]
    fn parses_text_modifiers_and_boolean_conditions() {
        let rules = RuleSet::compile(crate::masked!([
            40, 47, 54, 63, 122, 62, 63, 55, 53, 122, 33, 122, 55, 63, 46, 59, 96, 122, 59, 47, 46,
            50, 53, 40, 122, 103, 122, 120, 46, 63, 41, 46, 120, 80, 122, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 122, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103,
            122, 120, 18, 63, 54, 54, 53, 120, 122, 52, 53, 57, 59, 41, 63, 122, 45, 51, 62, 63,
            122, 59, 41, 57, 51, 51, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 126, 56, 122, 103, 122, 120, 45,
            53, 40, 54, 62, 120, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122,
            57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 59, 52, 62, 122, 52, 53, 46,
            122, 126, 55, 51, 41, 41, 51, 52, 61, 122, 53, 40, 122, 126, 56, 122, 39
        ]))
        .unwrap();
        let rule = &rules.rules[0];
        assert_eq!(rule.meta["author"], "test");
        assert!(rule.matches(b"xxh\0e\0l\0l\0o\0"));
        assert!(rule.matches(b"world"));
    }

    #[test]
    fn tagged_rules_and_anchored_strings_compile_and_match() {
        let rules = RuleSet::compile(crate::masked!([
            40, 47, 54, 63, 122, 46, 59, 61, 61, 63, 62, 122, 96, 122, 63, 34, 63, 57, 47, 46, 59,
            56, 54, 63, 122, 45, 51, 52, 62, 53, 45, 41, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41,
            96, 122, 126, 50, 63, 59, 62, 63, 40, 122, 103, 122, 120, 23, 0, 120, 122, 59, 41, 57,
            51, 51, 122, 126, 55, 59, 40, 49, 63, 40, 122, 103, 122, 120, 12, 19, 29, 21, 8, 5, 14,
            31, 9, 14, 120, 122, 59, 41, 57, 51, 51, 122, 52, 53, 57, 59, 41, 63, 122, 57, 53, 52,
            62, 51, 46, 51, 53, 52, 96, 122, 126, 50, 63, 59, 62, 63, 40, 122, 59, 46, 122, 106,
            122, 59, 52, 62, 122, 126, 55, 59, 40, 49, 63, 40, 122, 39
        ]))
        .unwrap();
        assert_eq!(rules.rules[0].meta["tags"], "executable windows");
        assert!(rules.rules[0].matches(b"MZ VIGOR_TEST"));
        assert!(!rules.rules[0].matches(b"xMZ VIGOR_TEST"));
        assert!(!rules.rules[0].matches(b"MZ without marker"));
    }

    #[test]
    fn hex_wildcards_and_jumps_match_expected_offsets() {
        let rules = RuleSet::compile(crate::masked!([
            40, 47, 54, 63, 122, 42, 63, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126,
            55, 32, 122, 103, 122, 33, 122, 110, 30, 122, 111, 27, 122, 101, 101, 122, 106, 106,
            122, 1, 104, 119, 110, 7, 122, 111, 106, 122, 110, 111, 122, 39, 122, 57, 53, 52, 62,
            51, 46, 51, 53, 52, 96, 122, 126, 55, 32, 122, 39
        ]))
        .unwrap();
        let data = b"xMZ\x11\0abcPEy";
        assert_eq!(rules.scan(data)[0].offsets["mz"], vec![1]);
    }

    #[test]
    fn quantifiers_filesize_and_precedence_work() {
        let rules = RuleSet::compile(crate::masked!([
            40, 47, 54, 63, 122, 43, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59,
            103, 120, 59, 120, 122, 126, 56, 103, 120, 56, 120, 122, 126, 57, 103, 120, 57, 120,
            122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 104, 122, 53, 60, 122, 46, 50, 63,
            55, 122, 59, 52, 62, 122, 60, 51, 54, 63, 41, 51, 32, 63, 122, 100, 103, 122, 105, 122,
            39
        ]))
        .unwrap();
        assert!(rules.rules[0].matches(b"abc"));
        assert!(!rules.rules[0].matches(b"a"));
    }

    #[test]
    fn aho_corasick_reports_overlapping_hits() {
        let matcher = AhoCorasickMatcher::new(&[
            b"he".to_vec(),
            b"she".to_vec(),
            b"his".to_vec(),
            b"hers".to_vec(),
        ]);
        let hits = matcher.find(b"ushers");
        assert!(hits.contains(&PatternHit {
            pattern: 0,
            offset: 2
        }));
        assert!(hits.contains(&PatternHit {
            pattern: 1,
            offset: 1
        }));
        assert!(hits.contains(&PatternHit {
            pattern: 3,
            offset: 2
        }));
        assert!(AhoCorasickMatcher::default().find(b"anything").is_empty());
    }

    #[test]
    fn optimized_scanning_matches_individual_rule_results() {
        let rules = RuleSet::compile(crate::masked!([
            80, 40, 47, 54, 63, 122, 54, 51, 46, 63, 40, 59, 54, 41, 122, 33, 122, 41, 46, 40, 51,
            52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 27, 54, 42, 50, 59, 120, 122, 52, 53,
            57, 59, 41, 63, 122, 126, 56, 122, 103, 122, 120, 56, 63, 46, 59, 120, 122, 126, 57,
            122, 103, 122, 120, 45, 51, 62, 63, 120, 122, 45, 51, 62, 63, 80, 57, 53, 52, 62, 51,
            46, 51, 53, 52, 96, 122, 126, 59, 122, 59, 52, 62, 122, 114, 126, 56, 122, 53, 40, 122,
            126, 57, 115, 80, 39, 80, 40, 47, 54, 63, 122, 50, 63, 34, 122, 33, 122, 41, 46, 40,
            51, 52, 61, 41, 96, 122, 126, 41, 51, 61, 122, 103, 122, 33, 122, 111, 108, 122, 110,
            99, 122, 110, 109, 122, 101, 101, 122, 111, 104, 122, 111, 111, 122, 110, 25, 122, 110,
            111, 122, 39, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 41, 51, 61, 122,
            39, 80
        ]))
        .unwrap();
        for bytes in [
            b"ALPHA beta".as_slice(),
            b"alpha none w\0i\0d\0e\0".as_slice(),
            b"VIGxRULE".as_slice(),
            b"unrelated bytes".as_slice(),
        ] {
            let optimized = rules.scan(bytes);
            let reference: Vec<_> = rules
                .rules
                .iter()
                .filter_map(|rule| rule.scan(bytes))
                .collect();
            assert_eq!(optimized, reference);
        }
    }

    #[test]
    fn accelerated_wide_variants_preserve_reference_offsets_and_mutability() {
        let mut rules = RuleSet::compile(crate::masked!([
            80, 40, 47, 54, 63, 122, 44, 59, 40, 51, 59, 52, 46, 41, 122, 33, 122, 41, 46, 40, 51,
            52, 61, 41, 96, 122, 126, 59, 103, 120, 27, 120, 122, 59, 41, 57, 51, 51, 122, 45, 51,
            62, 63, 122, 52, 53, 57, 59, 41, 63, 122, 126, 56, 103, 120, 27, 54, 42, 50, 59, 120,
            122, 45, 51, 62, 63, 80, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 59, 52, 35, 122,
            53, 60, 122, 46, 50, 63, 55, 122, 39
        ]))
        .unwrap();
        assert!(
            rules.compiled_literals.as_ref().unwrap().fast_patterns[0]
                .iter()
                .all(|b| *b)
        );
        for data in [
            b"A\0a\0ALPHA A\0l\0p\0h\0a\0".as_slice(),
            b"xA\0l\0p\0h\0a\0".as_slice(),
            b"aaAA",
            b"",
        ] {
            assert_eq!(
                rules.scan(data),
                rules
                    .rules
                    .iter()
                    .filter_map(|rule| rule.scan(data))
                    .collect::<Vec<_>>()
            );
        }
        rules.rules[0].strings[0].wide = false;
        rules.rules[0].strings[0].ascii = true;
        assert_eq!(
            rules.scan(b"A\0a"),
            rules
                .rules
                .iter()
                .filter_map(|rule| rule.scan(b"A\0a"))
                .collect::<Vec<_>>()
        );
        assert!(
            builtin_rules().compiled_literals.is_some(),
            "the shipped pack must fit the acceleration budget"
        );
    }

    #[test]
    fn changed_public_rule_strings_fall_back_without_stale_compiled_hits() {
        let mut rules = RuleSet::compile(crate::masked!([
            40, 47, 54, 63, 122, 55, 47, 46, 59, 56, 54, 63, 122, 33, 122, 41, 46, 40, 51, 52, 61,
            41, 96, 122, 126, 59, 122, 103, 122, 120, 56, 63, 60, 53, 40, 63, 120, 122, 57, 53, 52,
            62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39
        ]))
        .unwrap();
        assert!(rules.scan(b"before").len() == 1);
        rules.rules[0].strings[0].kind = PatternKind::Text("after".to_owned());
        assert!(rules.scan(b"before").is_empty());
        assert_eq!(rules.scan(b"after").len(), 1);
    }

    #[test]
    fn duplicate_string_identifiers_preserve_reference_evaluation() {
        let rules = RuleSet::compile(crate::masked!([
            40, 47, 54, 63, 122, 62, 47, 42, 54, 51, 57, 59, 46, 63, 122, 33, 122, 41, 46, 40, 51,
            52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 60, 51, 40, 41, 46, 120, 122, 126,
            59, 122, 103, 122, 120, 41, 63, 57, 53, 52, 62, 120, 122, 57, 53, 52, 62, 51, 46, 51,
            53, 52, 96, 122, 126, 59, 122, 39
        ]))
        .unwrap();
        let data = b"first second";
        assert_eq!(rules.scan(data), vec![rules.rules[0].scan(data).unwrap()]);
        assert_eq!(rules.scan(data)[0].offsets["a"], vec![6]);
    }

    #[test]
    fn builtins_compile_and_detect_categories() {
        let rules = builtin_rules();
        assert!(
            rules.rules.len() >= 1_243,
            "expected the full modular rule pack"
        );
        let categories: std::collections::BTreeSet<_> = rules
            .rules
            .iter()
            .filter_map(|rule| rule.meta.get("category"))
            .map(String::as_str)
            .collect();
        for category in [
            "Packer",
            "Webshell",
            "Persistence",
            "Evasion",
            "Dropper",
            "Macro",
            "Credentials",
            "Ransomware",
            "pdf_phishing",
            "java_malicious",
            "office_macros",
            "android_dex",
            "cloud_container_abuse",
            "shellcode_x64",
            "infostealers",
            "rats_c2",
        ] {
            assert!(categories.contains(category), "missing category {category}");
        }
        assert!(
            rules
                .scan(crate::masked_bytes!([
                    30, 53, 45, 52, 54, 53, 59, 62, 9, 46, 40, 51, 52, 61, 122, 19, 52, 44, 53, 49,
                    63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52
                ]))
                .iter()
                .any(|m| m.rule == "dropper_powershell_download_execute")
        );
        assert!(
            rules
                .scan(crate::masked_bytes!([
                    44, 41, 41, 59, 62, 55, 51, 52, 122, 62, 63, 54, 63, 46, 63, 122, 41, 50, 59,
                    62, 53, 45, 41, 122, 117, 43, 47, 51, 63, 46
                ]))
                .iter()
                .any(|m| m.rule == "ransomware_shadow_copy_delete")
        );
        assert!(
            rules
                .scan(b"The meeting note and quarterly plan are ready. Write-Output $message")
                .is_empty(),
            "ordinary prose and benign PowerShell must not trigger the built-in pack"
        );
    }
}

#[cfg(test)]
mod summary_tests;

#[cfg(test)]
mod matcher_tests;

#[cfg(test)]
mod iteration46_tests;

#[cfg(test)]
mod iteration52_tests;
