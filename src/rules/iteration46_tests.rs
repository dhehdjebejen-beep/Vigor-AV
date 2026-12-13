use super::*;

fn exact_rule(index: usize, bytes: &[u8]) -> Rule {
    Rule {
        name: format!("binary_{index}"),
        meta: BTreeMap::new(),
        strings: vec![StringPattern {
            identifier: "a".into(),
            kind: PatternKind::Hex(bytes.iter().copied().map(HexToken::Byte).collect()),
            nocase: false,
            ascii: false,
            wide: false,
        }],
        condition: Condition::Pattern("a".into()),
    }
}

fn reference(rules: &RuleSet, data: &[u8], summary: bool) -> Vec<RuleMatch> {
    rules
        .rules
        .iter()
        .filter_map(|rule| rule.scan_selected(data, summary))
        .collect()
}

#[test]
fn exact_hex_shares_the_trie_and_preserves_binary_overlaps_and_anchors() {
    let mut patterns = vec![Vec::new(), vec![0], vec![255], vec![0, 255, 0], vec![b'A']];
    patterns.extend((1..=16).map(|width| vec![0; width]));
    patterns.extend((0..=255).map(|byte| vec![byte, 255 - byte]));
    let mut rules: Vec<_> = patterns
        .iter()
        .enumerate()
        .map(|(i, bytes)| exact_rule(i, bytes))
        .collect();
    let mut anchored = exact_rule(rules.len(), &[0, 255, 0]);
    anchored.condition = Condition::PatternAt {
        pattern: "a".into(),
        offset: 19,
    };
    rules.push(anchored);
    // Hex semantics ignore text modifiers even for programmatic inputs.
    for rule in &mut rules {
        rule.strings[0].nocase = true;
        rule.strings[0].wide = true;
        rule.strings[0].ascii = true;
    }
    let set = RuleSet::new(rules);
    let compiled = set.compiled_literals.as_ref().unwrap();
    assert!(compiled.folded_targets.is_empty());
    assert_eq!(compiled.sensitive_targets.len(), patterns.len());
    assert!(!compiled.fast_patterns[0][0]);
    assert!(
        compiled.fast_patterns[1..]
            .iter()
            .all(|patterns| patterns[0])
    );

    let mut data = vec![0; 19];
    data.extend_from_slice(&[0, 255, 0, 255, 0, b'a', b'A']);
    data.extend((0..=255).flat_map(|byte| [byte, 255 - byte]));
    for end in 0..=data.len() {
        for summary in [false, true] {
            assert_eq!(
                set.scan_selected(&data[..end], summary),
                reference(&set, &data[..end], summary)
            );
        }
    }
}

#[test]
fn mixed_hex_text_wildcards_jumps_and_mutations_keep_reference_semantics() {
    let mut set = RuleSet::compile(crate::masked!([
        80, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 56, 51, 52, 59, 40, 35,
        122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 33, 122, 110,
        107, 122, 106, 106, 122, 110, 104, 122, 39, 122, 126, 56, 122, 103, 122, 33, 122, 106, 106,
        122, 28, 28, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 57,
        53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 59, 46, 122, 104, 122, 53, 40, 122,
        126, 56, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 55, 51,
        34, 63, 62, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120,
        27, 56, 120, 122, 59, 41, 57, 51, 51, 122, 45, 51, 62, 63, 122, 52, 53, 57, 59, 41, 63,
        122, 126, 56, 122, 103, 122, 33, 122, 110, 107, 122, 101, 101, 122, 1, 106, 119, 104, 7,
        122, 110, 104, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 57,
        53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 59, 54, 54, 122, 53, 60, 122, 46, 50, 63, 55, 122,
        39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 59, 56, 41, 63, 52,
        46, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 33, 122,
        108, 107, 122, 106, 106, 122, 108, 104, 122, 39, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52,
        96, 122, 52, 53, 46, 122, 126, 59, 122, 39, 80, 122, 122, 122, 122
    ]))
    .unwrap();
    for change in 0..5 {
        match change {
            1 => set.rules[0].strings[0].kind = PatternKind::Hex(vec![HexToken::Byte(0)]),
            2 => set.rules[0].strings[0].kind = PatternKind::Hex(vec![HexToken::Wildcard]),
            3 => set.rules[0].strings[0].identifier = "different".into(),
            4 => {
                set.rules.reverse();
            }
            _ => {}
        }
        let mut state = 47u64;
        for _ in 0..64 {
            let data: Vec<_> = (0..96)
                .map(|_| {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    [0, 255, b'A', b'B', b'a', b'b'][(state >> 32) as usize % 6]
                })
                .collect();
            for summary in [false, true] {
                assert_eq!(
                    set.scan_selected(&data, summary),
                    reference(&set, &data, summary)
                );
            }
        }
    }
}

#[test]
fn exact_hex_compile_budget_falls_back_without_losing_hits() {
    let set = RuleSet::new(vec![exact_rule(
        0,
        &vec![0; CompiledLiterals::MAX_LITERAL_BYTES + 1],
    )]);
    assert!(set.compiled_literals.is_none());
    assert_eq!(set.scan_summary(&[0; 16]), reference(&set, &[0; 16], true));
}

#[test]
fn exact_hex_profile_compares_shared_scan_with_individual_byte_searches() {
    use std::{hint::black_box, time::Instant};
    let rules = RuleSet::new(
        (0..128)
            .map(|i| exact_rule(i, format!("binary_marker_{i:04}").as_bytes()))
            .collect(),
    );
    let data = b"ordinary synthetic documentation and metadata. ".repeat(1536);
    let mut expected = None;
    for accelerated in [false, true] {
        let started = Instant::now();
        let mut count = 0;
        for _ in 0..4 {
            let hits = if accelerated {
                rules.scan_summary(black_box(&data))
            } else {
                reference(&rules, black_box(&data), true)
            };
            count += black_box(hits.len());
        }
        assert_eq!(*expected.get_or_insert(count), count);
        println!(
            "exact hex {}: {:.2} MiB/s",
            if accelerated { "shared" } else { "reference" },
            data.len() as f64 * 4.0 / (1024.0 * 1024.0) / started.elapsed().as_secs_f64()
        );
    }
}
