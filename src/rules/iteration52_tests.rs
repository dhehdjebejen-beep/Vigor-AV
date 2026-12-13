use super::*;

fn hex_rule(index: usize, tokens: Vec<HexToken>) -> Rule {
    Rule {
        name: format!("synthetic_{index}"),
        meta: BTreeMap::new(),
        strings: vec![StringPattern {
            identifier: "a".into(),
            kind: PatternKind::Hex(tokens),
            // Hex semantics must stay independent of text modifiers.
            nocase: true,
            ascii: true,
            wide: true,
        }],
        condition: Condition::Pattern("a".into()),
    }
}

fn reference(set: &RuleSet, data: &[u8], summary: bool) -> Vec<RuleMatch> {
    set.rules
        .iter()
        .filter_map(|rule| rule.scan_selected(data, summary))
        .collect()
}

#[test]
fn wildcard_atoms_verify_prefix_suffix_overlaps_truncations_and_anchored_conditions() {
    use HexToken::{Byte as B, Wildcard as W};
    let mut rules = Vec::new();
    for tokens in [
        vec![W, B(0), B(255), W],
        vec![B(0), B(255), W, B(0), B(255), B(0), W],
        vec![W, W, B(0), B(255)],
        vec![B(0), B(255), W, W],
        vec![W, W],
        vec![B(0), W, B(255)],
        vec![B(0), B(255), HexToken::Jump { min: 0, max: 2 }, B(0)],
    ] {
        rules.push(hex_rule(rules.len(), tokens));
    }
    let mut anchored = rules[0].clone();
    anchored.name = "anchored".into();
    anchored.condition = Condition::And(
        Box::new(Condition::PatternAt {
            pattern: "a".into(),
            offset: 7,
        }),
        Box::new(Condition::Not(Box::new(Condition::FileSize {
            operator: SizeOperator::Lt,
            value: 11,
        }))),
    );
    rules.push(anchored);
    let set = RuleSet::new(rules);
    let compiled = set.compiled_literals.as_ref().unwrap();
    assert!(compiled.fast_patterns[..4].iter().all(|fast| fast[0]));
    assert!(compiled.fast_patterns[4..7].iter().all(|fast| !fast[0]));
    assert_eq!(
        compiled.sensitive_atom_offsets[..4],
        [Some(1), Some(3), Some(2), Some(0)]
    );
    let data = [0, 255, 0, 255, 0, 255, 0, 0, 0, 255, 0, 255, 0, 255, 0];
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
fn mixed_wildcard_pack_and_public_mutations_match_individual_rule_searches() {
    use HexToken::{Byte as B, Wildcard as W};
    let mut rules: Vec<_> = (0..48)
        .map(|index| hex_rule(index, vec![W, B(index as u8 % 4), B(255), W, B(0)]))
        .collect();
    let mut text = rules[0].clone();
    text.name = "text".into();
    text.strings[0].kind = PatternKind::Text("Ab".into());
    rules.push(text);
    let mut set = RuleSet::new(rules);
    let mut state = 52u64;
    for mutation in 0..5 {
        match mutation {
            1 => set.rules[0].strings[0].kind = PatternKind::Hex(vec![B(255), B(0), W]),
            2 => set.rules[1].strings[0].kind = PatternKind::Hex(vec![W]),
            3 => set.rules[2].strings[0].identifier = "renamed".into(),
            4 => set.rules.reverse(),
            _ => {}
        }
        for _ in 0..64 {
            let data: Vec<_> = (0..128)
                .map(|_| {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    [0, 1, 2, 3, 255, b'A', b'b'][(state >> 32) as usize % 7]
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
fn wildcard_verification_storage_respects_the_compile_budget() {
    let mut tokens = vec![HexToken::Wildcard; CompiledLiterals::MAX_LITERAL_BYTES];
    tokens[..2].fill(HexToken::Byte(0));
    let set = RuleSet::new(vec![hex_rule(0, tokens)]);
    assert!(set.compiled_literals.is_none());
    assert_eq!(set.scan_summary(&[0; 32]), reference(&set, &[0; 32], true));
}

#[test]
fn wildcard_profile_compares_shared_atoms_with_individual_byte_searches() {
    use std::{hint::black_box, time::Instant};
    let rules = RuleSet::new(
        (0..128)
            .map(|index| {
                let mut tokens = vec![HexToken::Wildcard; 2];
                tokens.extend(
                    format!("synthetic_marker_{index:04}")
                        .bytes()
                        .map(HexToken::Byte),
                );
                tokens.push(HexToken::Wildcard);
                hex_rule(index, tokens)
            })
            .collect(),
    );
    let data = b"ordinary synthetic documentation and metadata. ".repeat(1536);
    for shared in [false, true] {
        let start = Instant::now();
        for _ in 0..4 {
            let matches = if shared {
                rules.scan_summary(black_box(&data))
            } else {
                reference(&rules, black_box(&data), true)
            };
            assert!(black_box(matches).is_empty());
        }
        println!(
            "wildcard {}: {:.2} MiB/s",
            if shared { "shared" } else { "reference" },
            data.len() as f64 * 4.0 / (1024.0 * 1024.0) / start.elapsed().as_secs_f64()
        );
    }
}
