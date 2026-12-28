use super::*;

#[test]
fn summary_retains_earliest_and_anchored_hits_without_occurrence_amplification() {
    let rules = RuleSet::compile(crate::masked!([
        80, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 40, 63, 42, 63, 59, 46,
        63, 62, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 27,
        120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39, 80, 122, 122, 122,
        122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 59, 52, 57, 50, 53, 40, 63, 62, 122, 33, 122,
        41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 27, 120, 122, 59, 41, 57,
        51, 51, 122, 45, 51, 62, 63, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59,
        122, 59, 46, 122, 99, 99, 99, 99, 99, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122,
        40, 47, 54, 63, 122, 52, 63, 61, 59, 46, 51, 44, 63, 122, 33, 122, 41, 46, 40, 51, 52, 61,
        41, 96, 122, 126, 59, 122, 103, 122, 120, 24, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52,
        96, 122, 52, 53, 46, 122, 126, 59, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 40,
        47, 54, 63, 122, 45, 51, 54, 62, 57, 59, 40, 62, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41,
        96, 122, 126, 59, 122, 103, 122, 33, 122, 110, 107, 122, 101, 101, 122, 39, 122, 57, 53,
        52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 59, 46, 122, 107, 106, 106, 122, 39, 80,
        122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 48, 47, 55, 42, 122, 33, 122,
        41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 33, 122, 110, 107, 122, 1,
        107, 119, 105, 7, 122, 110, 107, 122, 39, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
        126, 59, 122, 59, 46, 122, 99, 99, 99, 99, 111, 122, 39, 80, 122, 122, 122, 122
    ]))
    .unwrap();
    let summary = rules.scan_summary(&vec![b'A'; 100_000]);
    assert_eq!(summary.len(), 5);
    for rule in &summary {
        for hits in rule.offsets.values() {
            assert!(hits.len() <= 2);
            assert_eq!(hits[0], 0);
        }
    }
    assert_eq!(summary[1].offsets["a"], [0, 99999]);
    assert_eq!(summary[3].offsets["a"], [0, 100]);
}

#[test]
fn summary_matches_reference_conditions_including_fallback_mutations() {
    let mut rules = RuleSet::compile(crate::masked!([
        80, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 41, 63, 54, 63, 57, 46,
        53, 40, 41, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120,
        27, 120, 122, 59, 41, 57, 51, 51, 122, 45, 51, 62, 63, 122, 52, 53, 57, 59, 41, 63, 122,
        126, 56, 122, 103, 122, 33, 122, 110, 104, 122, 101, 101, 122, 1, 106, 119, 104, 7, 122,
        110, 105, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 57, 53,
        52, 62, 51, 46, 51, 53, 52, 96, 122, 114, 126, 59, 122, 59, 46, 122, 109, 122, 53, 40, 122,
        126, 56, 122, 59, 46, 122, 99, 115, 122, 59, 52, 62, 122, 59, 52, 35, 122, 53, 60, 122, 46,
        50, 63, 55, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 59,
        56, 41, 63, 52, 57, 63, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122,
        103, 122, 120, 30, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 52, 53, 46, 122,
        126, 59, 122, 59, 52, 62, 122, 60, 51, 54, 63, 41, 51, 32, 63, 122, 102, 122, 108, 106,
        122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 59, 54, 54, 122,
        33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 27, 120, 122,
        126, 56, 122, 103, 122, 120, 24, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 59,
        54, 54, 122, 53, 60, 122, 46, 50, 63, 55, 122, 39, 80, 122, 122, 122, 122
    ]))
    .unwrap();
    for fallback in [false, true] {
        if fallback {
            rules.rules[0].strings[0].wide = false;
        }
        for seed in 0..128_u64 {
            let mut state = seed + 1;
            let data: Vec<_> = (0..48)
                .map(|_| {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    [b'A', b'B', b'C', b'D', 0][((state >> 32) % 5) as usize]
                })
                .collect();
            let full = rules.scan(&data);
            let short = rules.scan_summary(&data);
            assert_eq!(
                full.iter()
                    .map(|r| (&r.rule, &r.meta, &r.matched_strings))
                    .collect::<Vec<_>>(),
                short
                    .iter()
                    .map(|r| (&r.rule, &r.meta, &r.matched_strings))
                    .collect::<Vec<_>>()
            );
            for (full, short) in full.iter().zip(&short) {
                for (name, hits) in &short.offsets {
                    assert_eq!(hits.first(), full.offsets[name].first());
                    assert!(hits.iter().all(|hit| full.offsets[name].contains(hit)));
                }
            }
        }
    }
}

#[test]
fn indirect_anchor_requires_a_complete_pointer_and_retains_later_hits() {
    let rules = RuleSet::compile(crate::masked!([
        40, 47, 54, 63, 122, 51, 52, 62, 51, 40, 63, 57, 46, 122, 33, 122, 41, 46, 40, 51, 52, 61,
        41, 96, 122, 126, 59, 122, 103, 122, 120, 0, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52,
        96, 122, 126, 59, 122, 59, 46, 122, 47, 51, 52, 46, 105, 104, 114, 106, 34, 105, 57, 115,
        122, 39
    ]))
    .unwrap();
    let rule = &rules.rules[0];
    let mut data = vec![0; 320];
    data[1] = 90;
    data[300] = data[1];
    data[60..64].copy_from_slice(&300_u32.to_le_bytes());
    let expected = rule.scan(&data).unwrap();
    assert_eq!(expected.offsets["a"], [1, 300]);
    assert_eq!(rules.scan_summary(&data), rules.scan(&data));
    assert_eq!(rule.scan_selected(&data, true), Some(expected));

    for address in [1_u32, 299, 320, u32::MAX] {
        data[60..64].copy_from_slice(&address.to_le_bytes());
        for len in [60, 61, 62, 63, data.len()] {
            let input = &data[..len];
            let matched = len >= 64 && address == 1;
            assert_eq!(rule.matches(input), matched);
            assert_eq!(!rules.scan_summary(input).is_empty(), matched);
        }
    }
    assert_eq!(read_uint32_offset(&data, usize::MAX), None);
}
