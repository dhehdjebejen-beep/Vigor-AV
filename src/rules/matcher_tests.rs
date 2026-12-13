use super::*;

fn oracle(patterns: &[Vec<u8>], data: &[u8]) -> Vec<PatternHit> {
    let mut hits = Vec::new();
    for (pattern, needle) in patterns.iter().enumerate() {
        if !needle.is_empty() {
            for (offset, window) in data.windows(needle.len()).enumerate() {
                if window == needle {
                    hits.push(PatternHit { pattern, offset });
                }
            }
        }
    }
    hits.sort_by_key(|hit| (hit.offset, hit.pattern));
    hits
}

fn text_rule(name: &str, text: &str, nocase: bool, ascii: bool, wide: bool) -> Rule {
    Rule {
        name: name.into(),
        meta: BTreeMap::new(),
        strings: vec![StringPattern {
            identifier: "text".into(),
            kind: PatternKind::Text(text.into()),
            nocase,
            ascii,
            wide,
        }],
        condition: Condition::Pattern("text".into()),
    }
}

fn rule_reference(set: &RuleSet, data: &[u8]) -> Vec<RuleMatch> {
    set.rules
        .iter()
        .filter_map(|rule| rule.scan(data))
        .collect()
}

#[test]
fn unicode_literals_use_shared_matching_without_changing_text_or_wide_case_semantics() {
    let cases = [
        (
            text_rule("utf8_exact", "雪🙂", false, true, false),
            "prefix 雪🙂 suffix".as_bytes().to_vec(),
            true,
        ),
        (
            text_rule("utf8_nocase", "café", true, true, false),
            "CAFé cafÉ".as_bytes().to_vec(),
            true,
        ),
        (
            text_rule("wide_exact", "雪🙂", false, false, true),
            "prefix 雪🙂 suffix"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
            true,
        ),
        // U+4100 and U+6100 differ only in the UTF-16 high byte. The
        // reference semantics fold low bytes only, so this remains a fallback.
        (
            text_rule("wide_nocase_high_byte", "䄀", true, false, true),
            "愀".encode_utf16().flat_map(u16::to_le_bytes).collect(),
            false,
        ),
    ];

    for (rule, bytes, accelerated) in cases {
        let set = RuleSet::new(vec![rule]);
        assert_eq!(
            set.compiled_literals.as_ref().unwrap().fast_patterns[0][0],
            accelerated,
            "{}",
            set.rules[0].name
        );
        assert_eq!(set.scan(&bytes), rule_reference(&set, &bytes));
        if set.rules[0].name == "utf8_nocase" {
            assert_eq!(set.scan(&bytes)[0].offsets["text"], vec![0]);
        } else if set.rules[0].name == "wide_nocase_high_byte" {
            assert!(set.scan(&bytes).is_empty());
        }
    }

    let wide = text_rule("wide_nocase_high_byte", "䄀", true, false, true);
    let set = RuleSet::new(vec![wide]);
    let matching: Vec<_> = "䄀".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(set.scan(&matching), rule_reference(&set, &matching));
    assert_eq!(set.scan(&matching)[0].offsets["text"], vec![0]);
}

#[test]
fn matcher_agrees_with_naive_search_for_binary_suffixes_duplicates_and_empty_patterns() {
    let mut state = 71u64;
    for case in 0..128 {
        let mut bytes = vec![0; 160];
        for byte in &mut bytes {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *byte = if case % 2 == 0 {
                (state >> 32) as u8
            } else {
                (state >> 32) as u8 % 4
            };
        }
        let mut patterns = vec![Vec::new(), vec![0], vec![255]];
        for start in 0..24 {
            patterns.push(bytes[start..start + 1 + start % 12].to_vec());
        }
        patterns.push(patterns[4].clone());
        assert_eq!(
            AhoCorasickMatcher::new(&patterns).find(&bytes),
            oracle(&patterns, &bytes)
        );
        let folded: Vec<Vec<u8>> = patterns
            .iter()
            .map(|pattern| pattern.iter().map(u8::to_ascii_lowercase).collect())
            .collect();
        let matcher = AhoCorasickMatcher::new(&folded);
        let mut actual = Vec::new();
        matcher.for_each_hit(&bytes, true, |pattern, offset| {
            actual.push(PatternHit { pattern, offset })
        });
        actual.sort_by_key(|hit| (hit.offset, hit.pattern));
        assert_eq!(actual, oracle(&folded, &bytes.to_ascii_lowercase()));
    }
}

#[test]
fn paired_matcher_agrees_with_independent_exact_and_folded_scans() {
    let sensitive = vec![b"ABA".to_vec(), b"BA".to_vec(), b"ABA".to_vec()];
    let folded = vec![b"ab".to_vec(), b"bab".to_vec(), Vec::new()];
    let data = b"xABabaBABAx";
    let mut actual_sensitive = Vec::new();
    let mut actual_folded = Vec::new();
    AhoCorasickMatcher::new(&sensitive).for_each_pair_hit(
        &AhoCorasickMatcher::new(&folded),
        data,
        |is_folded, pattern, offset| {
            let hit = PatternHit { pattern, offset };
            if is_folded {
                actual_folded.push(hit);
            } else {
                actual_sensitive.push(hit);
            }
        },
    );
    actual_sensitive.sort_by_key(|hit| (hit.offset, hit.pattern));
    actual_folded.sort_by_key(|hit| (hit.offset, hit.pattern));
    assert_eq!(actual_sensitive, oracle(&sensitive, data));
    assert_eq!(actual_folded, oracle(&folded, &data.to_ascii_lowercase()));
}

#[test]
fn reference_text_search_collects_dense_overlaps_in_one_pass() {
    let rule = text_rule("dense", &"a".repeat(64), true, true, false);
    let data = vec![b'A'; 8192];
    let matched = rule.scan(&data).unwrap();
    assert_eq!(
        matched.offsets["text"],
        (0..=data.len() - 64).collect::<Vec<_>>()
    );
}

#[test]
fn matcher_profile_covers_binary_text_and_repeated_prefix_misses() {
    use std::{hint::black_box, time::Instant};
    let patterns: Vec<_> = (0..512)
        .map(|index| format!("marker_{index:04}_end").into_bytes())
        .collect();
    let matcher = AhoCorasickMatcher::new(&patterns);
    let mut state = 71u64;
    let binary: Vec<_> = (0..1024 * 1024)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 32) as u8
        })
        .collect();
    for (label, bytes) in [
        ("binary", binary),
        (
            "text",
            b"ordinary manual with many repeated words and metadata. ".repeat(20_000),
        ),
        ("prefix", b"marker_zzzz".repeat(95_000)),
    ] {
        let started = Instant::now();
        let mut count = 0;
        for _ in 0..8 {
            matcher.for_each_hit(black_box(&bytes), false, |_, _| count += 1);
        }
        assert_eq!(count, 0);
        println!(
            "matcher {label}: {:.2} MiB/s",
            bytes.len() as f64 * 8.0 / (1024.0 * 1024.0) / started.elapsed().as_secs_f64()
        );
    }
}

#[test]
fn suffix_outputs_stay_linear_and_dense_rows_have_a_fixed_memory_ceiling() {
    let patterns: Vec<_> = (1..=1024).map(|width| vec![b'A'; width]).collect();
    let matcher = AhoCorasickMatcher::new(&patterns);
    assert_eq!(
        matcher
            .nodes
            .iter()
            .map(|node| node.outputs.len())
            .sum::<usize>(),
        patterns.len()
    );
    assert!(std::mem::size_of_val(matcher.dense.as_slice()) <= 64 * 1024);
    assert_eq!(matcher.find(&[b'A'; 64]), oracle(&patterns, &[b'A'; 64]));

    let patterns: Vec<_> = (0..=255).map(|byte| vec![byte, 255 - byte, byte]).collect();
    let matcher = AhoCorasickMatcher::new(&patterns);
    let data: Vec<_> = patterns.iter().flatten().copied().collect();
    assert_eq!(matcher.dense.len(), 64);
    assert_eq!(matcher.find(&data), oracle(&patterns, &data));
    for node in 0..matcher.nodes.len() {
        for byte in 0..=255u8 {
            let mut reference = node;
            while reference != 0 && matcher.nodes[reference].child(byte).is_none() {
                reference = matcher.nodes[reference].fail;
            }
            let expected = matcher.nodes[reference].child(byte).unwrap_or(0);
            assert_eq!(matcher.transition(node, byte), expected);
        }
    }
}
