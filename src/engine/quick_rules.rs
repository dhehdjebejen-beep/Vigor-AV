//! Small streaming indicator set for fast scan profiles. The encoded patterns
//! are decoded once and evaluated from the primary read without retaining file
//! contents or opening the file a second time.

use std::{collections::VecDeque, sync::OnceLock};

use super::{FileVerdict, Finding, ScanProfile, Severity};

struct QuickRule {
    id: &'static str,
    pattern: &'static [u8],
    score: u8,
    explanation: &'static str,
}

fn rules() -> &'static [QuickRule] {
    static RULES: OnceLock<Vec<QuickRule>> = OnceLock::new();
    RULES
        .get_or_init(|| {
            vec![
                QuickRule {
                    id: "triage.script.encoded_data",
                    pattern: crate::masked_bytes!([
                        28, 40, 53, 55, 24, 59, 41, 63, 108, 110, 9, 46, 40, 51, 52, 61
                    ]),
                    score: 65,
                    explanation: "Observed an encoded-data script capability string",
                },
                QuickRule {
                    id: "triage.script.dynamic_eval",
                    pattern: crate::masked_bytes!([
                        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52
                    ]),
                    score: 65,
                    explanation: "Observed a dynamic-evaluation script capability string",
                },
                QuickRule {
                    id: "triage.script.remote_content",
                    pattern: crate::masked_bytes!([
                        30, 53, 45, 52, 54, 53, 59, 62, 9, 46, 40, 51, 52, 61
                    ]),
                    score: 55,
                    explanation: "Observed a remote-content script capability string",
                },
                QuickRule {
                    id: "triage.process.remote_thread",
                    pattern: crate::masked_bytes!([
                        25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62
                    ]),
                    score: 70,
                    explanation: "Observed a process thread-creation capability string",
                },
                QuickRule {
                    id: "triage.process.remote_write",
                    pattern: crate::masked_bytes!([
                        13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                    ]),
                    score: 70,
                    explanation: "Observed a process memory-write capability string",
                },
                QuickRule {
                    id: "triage.process.remote_allocation",
                    pattern: crate::masked_bytes!([
                        12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34
                    ]),
                    score: 65,
                    explanation: "Observed a process allocation capability string",
                },
                QuickRule {
                    id: "triage.java.process_launch",
                    pattern: crate::masked_bytes!([
                        8, 47, 52, 46, 51, 55, 63, 116, 61, 63, 46, 8, 47, 52, 46, 51, 55, 63
                    ]),
                    score: 60,
                    explanation: "Observed a Java process-launch capability string",
                },
                QuickRule {
                    id: "triage.java.dynamic_loader",
                    pattern: crate::masked_bytes!([
                        15, 8, 22, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40
                    ]),
                    score: 55,
                    explanation: "Observed a Java dynamic-loading capability string",
                },
            ]
        })
        .as_slice()
}

const RULE_COUNT: usize = 8;

#[derive(Default)]
struct Automaton {
    transitions: Vec<[u16; 256]>,
    outputs: Vec<u8>,
}

fn automaton() -> &'static Automaton {
    static AUTOMATON: OnceLock<Automaton> = OnceLock::new();
    AUTOMATON.get_or_init(|| {
        // Build ASCII failure transitions first, then expand both letter cases
        // into the shared byte table. The hot loop needs no ASCII test or case
        // conversion; all non-ASCII bytes still reset the state.
        let mut dfa = Automaton::default();
        dfa.transitions.push([0; 256]);
        dfa.outputs.push(0);
        for (index, rule) in rules().iter().enumerate() {
            let mut state = 0;
            for byte in rule.pattern {
                let byte = usize::from(byte.to_ascii_lowercase());
                if dfa.transitions[state][byte] == 0 {
                    let next =
                        u16::try_from(dfa.transitions.len()).expect("curated DFA state limit");
                    dfa.transitions[state][byte] = next;
                    dfa.transitions.push([0; 256]);
                    dfa.outputs.push(0);
                }
                state = usize::from(dfa.transitions[state][byte]);
            }
            dfa.outputs[state] |= 1 << index;
        }
        let mut failures = vec![0usize; dfa.transitions.len()];
        let mut pending = VecDeque::new();
        for next in dfa.transitions[0] {
            if next != 0 {
                pending.push_back(usize::from(next));
            }
        }
        while let Some(state) = pending.pop_front() {
            for byte in 0..128 {
                let next = usize::from(dfa.transitions[state][byte]);
                let fallback = dfa.transitions[failures[state]][byte];
                if next == 0 {
                    dfa.transitions[state][byte] = fallback;
                } else {
                    failures[next] = usize::from(fallback);
                    dfa.outputs[next] |= dfa.outputs[usize::from(fallback)];
                    pending.push_back(next);
                }
            }
        }
        for transitions in &mut dfa.transitions {
            for byte in b'A'..=b'Z' {
                transitions[usize::from(byte)] =
                    transitions[usize::from(byte.to_ascii_lowercase())];
            }
        }
        dfa
    })
}

pub(super) struct QuickRuleMatcher {
    offsets: [Option<u64>; RULE_COUNT],
    state: usize,
    matched: u8,
    bytes_seen: u64,
    prefix: [u8; 4],
    prefix_len: usize,
}

impl QuickRuleMatcher {
    pub(super) fn new() -> Self {
        Self {
            offsets: [None; RULE_COUNT],
            state: 0,
            matched: 0,
            bytes_seen: 0,
            prefix: [0; 4],
            prefix_len: 0,
        }
    }

    pub(super) fn update(&mut self, chunk: &[u8]) {
        let keep = chunk.len().min(self.prefix.len() - self.prefix_len);
        self.prefix[self.prefix_len..self.prefix_len + keep].copy_from_slice(&chunk[..keep]);
        self.prefix_len += keep;
        if chunk.is_empty() || self.matched == u8::MAX {
            return;
        }
        let dfa = automaton();
        for (position, byte) in chunk.iter().enumerate() {
            self.state = usize::from(dfa.transitions[self.state][usize::from(*byte)]);
            let mut found = dfa.outputs[self.state] & !self.matched;
            self.matched |= found;
            while found != 0 {
                let index = found.trailing_zeros() as usize;
                self.offsets[index] = Some(
                    self.bytes_seen + position as u64 + 1 - rules()[index].pattern.len() as u64,
                );
                found &= found - 1;
            }
        }
        self.bytes_seen = self.bytes_seen.saturating_add(chunk.len() as u64);
    }

    pub(super) fn apply(self, verdict: &mut FileVerdict, profile: ScanProfile) {
        if !matches!(profile, ScanProfile::QuickTriage | ScanProfile::SmartScan) {
            return;
        }
        // API imports and Java capabilities occur in browsers, collaboration
        // apps and debuggers. Presence alone cannot establish harmful behavior.
        // Never infer publisher trust from a filename or certificate presence.
        let script = verdict
            .path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|extension| {
                matches!(
                    extension.to_ascii_lowercase().as_str(),
                    "ps1"
                        | "psm1"
                        | "vbs"
                        | "vbe"
                        | "js"
                        | "jse"
                        | "hta"
                        | "bat"
                        | "cmd"
                        | "py"
                        | "sh"
                )
            })
            && !self.prefix.starts_with(b"MZ")
            && !self.prefix.starts_with(b"\x7fELF")
            && !self.prefix.starts_with(&[0xca, 0xfe, 0xba, 0xbe]);
        let correlated_script = script
            && self.offsets[1].is_some()
            && (self.offsets[0].is_some() || self.offsets[2].is_some());
        for (index, offset) in self.offsets.into_iter().enumerate() {
            let Some(offset) = offset else { continue };
            let rule = &rules()[index];
            if index < 3 && correlated_script {
                verdict.score = verdict.score.max(rule.score);
                verdict.threat_family = verdict
                    .threat_family
                    .max(Some(crate::ThreatFamily::Heuristic));
            }
            verdict.severity = Severity::from_score(verdict.score);
            verdict.findings.push(Finding {
                engine: "fast-indicators".into(),
                rule_id: rule.id.into(),
                offset: Some(offset),
                explanation: if index < 3 && correlated_script { format!("{}; correlated with dynamic evaluation and encoded/remote content in script input", rule.explanation) }
                    else { format!("{}; capability observation only, without sufficient independent context for an alert", rule.explanation) },
            });
        }
    }
}

#[cfg(test)]
fn equal_case_insensitive(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileStatus, ScanConfig, Scanner};
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn synthetic(index: usize) -> Vec<u8> {
        rules()[index].pattern.to_vec()
    }

    #[test]
    fn matches_case_insensitively_across_stream_chunk_boundaries() {
        let pattern = synthetic(0);
        let mut input = vec![b'x'; 11];
        input.extend(pattern.iter().map(u8::to_ascii_uppercase));
        input.extend_from_slice(b"ordinary");
        assert!(equal_case_insensitive(&input[11..15], &pattern[..4]));
        assert!(equal_case_insensitive(&input[15..27], &pattern[4..]));
        let mut matcher = QuickRuleMatcher::new();
        matcher.update(&input[..15]);
        matcher.update(&input[15..]);
        assert_eq!(matcher.offsets[0], Some(11));
        let mut verdict = super::super::FileVerdict::new(
            PathBuf::from("fixture.txt"),
            input.len() as u64,
            FileStatus::Scanned,
        );
        matcher.apply(&mut verdict, ScanProfile::QuickTriage);
        assert_eq!(verdict.findings.len(), 1);
        assert_eq!(verdict.findings[0].offset, Some(11));
        assert_eq!(verdict.score, 0);
    }

    #[test]
    fn streaming_dfa_matches_reference_at_every_chunk_size_and_keeps_first_offsets() {
        let mut bytes = vec![0x80, b'?', b'!'];
        for rule in rules() {
            // Partial prefixes exercise failure transitions before each match.
            bytes.extend_from_slice(&rule.pattern[..rule.pattern.len() - 1]);
            bytes.push(0xff);
            bytes.extend(rule.pattern.iter().map(u8::to_ascii_uppercase));
            bytes.extend_from_slice(rule.pattern);
        }
        let expected: Vec<_> = rules()
            .iter()
            .map(|rule| {
                bytes
                    .windows(rule.pattern.len())
                    .position(|window| equal_case_insensitive(window, rule.pattern))
                    .map(|offset| offset as u64)
            })
            .collect();
        for chunk_size in 1..=bytes.len() {
            let mut matcher = QuickRuleMatcher::new();
            matcher.update(&[]);
            for chunk in bytes.chunks(chunk_size) {
                matcher.update(chunk);
            }
            assert_eq!(
                matcher.offsets.as_slice(),
                expected,
                "chunk size {chunk_size}"
            );
        }
    }

    #[test]
    fn boundary_match_precedes_a_duplicate_wholly_inside_the_next_chunk() {
        let pattern = synthetic(0);
        let mut bytes = pattern.clone();
        bytes.extend_from_slice(&pattern);
        let mut matcher = QuickRuleMatcher::new();
        matcher.update(&bytes[..5]);
        matcher.update(&bytes[5..]);
        assert_eq!(matcher.offsets[0], Some(0));
    }

    #[test]
    fn byte_table_preserves_all_case_variants_and_non_ascii_reset_boundaries() {
        for (index, rule) in rules().iter().enumerate() {
            for separator in 0..=u8::MAX {
                let mut bytes = rule.pattern[..rule.pattern.len() - 1].to_vec();
                bytes.push(separator);
                bytes.extend(rule.pattern.iter().enumerate().map(|(position, byte)| {
                    if position % 2 == 0 {
                        byte.to_ascii_uppercase()
                    } else {
                        byte.to_ascii_lowercase()
                    }
                }));
                let expected = bytes
                    .windows(rule.pattern.len())
                    .position(|window| equal_case_insensitive(window, rule.pattern))
                    .map(|offset| offset as u64);
                let mut matcher = QuickRuleMatcher::new();
                for byte in &bytes {
                    matcher.update(std::slice::from_ref(byte));
                }
                assert_eq!(
                    matcher.offsets[index], expected,
                    "rule {index}, byte {separator}"
                );
            }
        }
    }

    #[test]
    fn quick_file_scan_matches_during_primary_read() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!(
                "quick-rules-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("note.txt");
        let mut bytes = b"ordinary ".to_vec();
        bytes.extend(synthetic(1));
        let rule_text = String::from_utf8(synthetic(1)).unwrap();
        let custom_source = [
            "rule ",
            "inert_fast_marker",
            " { ",
            "strings: ",
            "$a = ",
            "\"",
            &rule_text,
            "\" ",
            "condition: ",
            "$a }",
        ]
        .concat();
        let custom_rules = crate::RuleSet::compile(&custom_source).unwrap();
        let report = Scanner::new(ScanConfig {
            profile: ScanProfile::QuickTriage,
            ..ScanConfig::default()
        })
        .unwrap()
        .with_rules(custom_rules)
        .scan_bytes(&path.to_string_lossy(), &bytes)
        .unwrap();
        assert_eq!(report.summary.scanned, 1);
        assert!(
            report.files[0]
                .findings
                .iter()
                .any(|finding| finding.rule_id == "triage.script.dynamic_eval")
        );
        assert!(
            report.files[0]
                .findings
                .iter()
                .any(|finding| finding.rule_id == "yara.inert_fast_marker")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ordinary_capabilities_are_informational_and_correlated_script_evidence_survives() {
        let scanner = Scanner::new(ScanConfig {
            profile: ScanProfile::QuickTriage,
            threads: 1,
            ..Default::default()
        })
        .unwrap();
        for index in 0..RULE_COUNT {
            let report = scanner
                .scan_bytes("ordinary.txt", &synthetic(index))
                .unwrap();
            assert_eq!(report.files[0].score, 0);
            assert_eq!(report.files[0].findings.len(), 1);
        }
        let script = [synthetic(0), b"; ".to_vec(), synthetic(1)].concat();
        for extension in ["ps1", "js"] {
            let report = scanner
                .scan_bytes(&format!("review.{extension}"), &script)
                .unwrap();
            assert!(report.files[0].score >= 60);
            assert_eq!(report.files[0].findings.len(), 2);
        }
        let executable = [b"MZ".to_vec(), script].concat();
        for name in [
            "browser.exe",
            "teams.exe",
            "debugger.exe",
            "claude.exe",
            "renamed.ps1",
        ] {
            let report = scanner.scan_bytes(name, &executable).unwrap();
            assert_eq!(report.files[0].score, 0, "{name}");
            assert_eq!(report.files[0].findings.len(), 2);
        }
    }
}
