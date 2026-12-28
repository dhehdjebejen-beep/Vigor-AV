#[path = "support/rule_cases.rs"]
mod fixtures;

use vigor_scanner::rules::builtin_rules;

#[test]
fn new_rules_detect_every_combination_in_ascii_wide_and_mixed_case() {
    let rules = builtin_rules();
    assert_eq!(rules.rules.len(), 1_243);
    assert!(fixtures::CASES.len() >= 35);
    for (name, atoms) in fixtures::CASES.iter() {
        let text = atoms.join(" ; ");
        let folded = text.to_ascii_lowercase();
        let wide: Vec<u8> = folded.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for bytes in [text.as_bytes(), folded.as_bytes(), wide.as_slice()] {
            let matched = rules.scan(bytes);
            let hit = matched
                .iter()
                .find(|m| m.rule == *name)
                .unwrap_or_else(|| panic!("missing {name}: {matched:?}"));
            assert_eq!(hit.matched_strings.len(), atoms.len(), "{name}");
            for offsets in hit.offsets.values() {
                assert!(!offsets.is_empty());
            }
        }
    }
}

#[test]
fn every_new_rule_requires_each_of_its_corroborating_indicators() {
    let rules = builtin_rules();
    for (name, atoms) in fixtures::CASES.iter() {
        let rule = rules.rule(name).unwrap();
        for missing in 0..atoms.len() {
            let bytes = atoms
                .iter()
                .enumerate()
                .filter_map(|(i, atom)| (i != missing).then_some(atom.as_str()))
                .collect::<Vec<_>>()
                .join(" ; ");
            assert!(!rule.matches(bytes.as_bytes()), "{name}, missing {missing}");
        }
        // Individual API/tool mentions do not match any of the new rules.
        for atom in atoms {
            assert!(
                rules
                    .scan(atom.as_bytes())
                    .iter()
                    .all(|hit| !fixtures::CASES.iter().any(|(name, _)| *name == hit.rule)),
                "{atom}"
            );
        }
    }
}
