use super::*;

#[test]
fn iteration56_wide_nocase_folds_ascii_without_aliasing_unicode_code_units() {
    for (literal, different) in [("Ł", "š"), ("š", "Ł"), ("Ё", "и")] {
        let source = format!(
            "{0}{1}{2}{literal}{3}{4}",
            crate::masked!([40, 47, 54, 63, 122, 15, 52, 51, 57, 53, 62, 63, 122]),
            crate::masked!([33]),
            crate::masked!([
                122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120
            ]),
            crate::masked!([
                120, 122, 45, 51, 62, 63, 122, 52, 53, 57, 59, 41, 63, 122, 57, 53, 52, 62, 51, 46,
                51, 53, 52, 96, 122, 126, 59, 122
            ]),
            crate::masked!([39])
        );
        let rules = RuleSet::compile(&source).unwrap();
        let exact: Vec<_> = literal.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let other: Vec<_> = different
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(rules.scan(&exact).len(), 1);
        assert!(
            rules.scan(&other).is_empty(),
            "{literal} falsely matched {different}"
        );
        assert!(rules.rules[0].scan(&other).is_none());
    }
    let rules = RuleSet::compile(crate::masked!([
        40, 47, 54, 63, 122, 27, 41, 57, 51, 51, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122,
        126, 59, 122, 103, 122, 120, 29, 47, 51, 62, 63, 120, 122, 59, 41, 57, 51, 51, 122, 45, 51,
        62, 63, 122, 52, 53, 57, 59, 41, 63, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126,
        59, 122, 39
    ]))
    .unwrap();
    for bytes in [
        b"gUiDe".to_vec(),
        "gUiDe".encode_utf16().flat_map(u16::to_le_bytes).collect(),
    ] {
        assert_eq!(rules.scan(&bytes).len(), 1);
    }
}

#[test]
fn iteration56_rule_numeric_extremes_are_rejected_or_bounded_during_matching() {
    for condition in [
        "filesize < 18446744073709551616",
        "filesize < 18446744073709551615 KB",
        "filesize < 18446744073709551615 GB",
        "999999999999999999999999999 of them",
    ] {
        let source = format!(
            "{0}{1}{2}{condition}{3}{4}",
            crate::masked!([40, 47, 54, 63, 122, 24, 53, 47, 52, 62, 41, 122]),
            crate::masked!([33]),
            crate::masked!([
                122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 61, 47, 51,
                62, 63, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122
            ]),
            crate::masked!([122]),
            crate::masked!([39])
        );
        assert!(RuleSet::compile(&source).is_err(), "{condition}");
    }
    for jump in [
        format!("[{}]", usize::MAX),
        format!("[0-{}]", usize::MAX),
        format!("[1-{}] [0-{}]", usize::MAX, usize::MAX),
    ] {
        let source = format!(
            "{0}{1}{2}{3}{4}{jump}{5}{6}{7}{8}",
            crate::masked!([40, 47, 54, 63, 122, 16, 47, 55, 42, 41, 122]),
            crate::masked!([33]),
            crate::masked!([
                122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122
            ]),
            crate::masked!([33]),
            crate::masked!([122, 110, 107, 122]),
            crate::masked!([122, 110, 104, 122]),
            crate::masked!([39]),
            crate::masked!([
                122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122
            ]),
            crate::masked!([39])
        );
        let rules = RuleSet::compile(&source).unwrap();
        for bytes in [b"".as_slice(), b"A", b"AB", b"AAB", b"AAAA"] {
            assert_eq!(
                rules.scan(bytes),
                rules
                    .rules
                    .iter()
                    .filter_map(|rule| rule.scan(bytes))
                    .collect::<Vec<_>>()
            );
        }
    }
    assert!(
        RuleSet::compile(&format!(
            "{0}{1}{2}{3}{4}{9}{5}{6}{7}{8}",
            crate::masked!([40, 47, 54, 63, 122, 24, 59, 62, 122]),
            crate::masked!([33]),
            crate::masked!([
                122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122
            ]),
            crate::masked!([33]),
            crate::masked!([122, 110, 107, 122, 1]),
            crate::masked!([106, 7, 122, 110, 104, 122]),
            crate::masked!([39]),
            crate::masked!([
                122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122
            ]),
            crate::masked!([39]),
            usize::MAX
        ))
        .is_err()
    );
}

#[test]
fn iteration56_rule_source_mutations_keep_compiled_and_scalar_matcher_parity() {
    let source = crate::masked!([
        40, 47, 54, 63, 122, 20, 53, 46, 63, 41, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122,
        126, 59, 122, 103, 122, 120, 29, 47, 51, 62, 63, 122, 188, 204, 221, 120, 122, 52, 53, 57,
        59, 41, 63, 122, 45, 51, 62, 63, 122, 59, 41, 57, 51, 51, 122, 126, 56, 122, 103, 122, 33,
        122, 110, 107, 122, 101, 101, 122, 1, 106, 119, 110, 7, 122, 110, 104, 122, 39, 122, 57,
        53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 114, 126, 59, 122, 53, 40, 122, 126, 56, 115, 122,
        59, 52, 62, 122, 60, 51, 54, 63, 41, 51, 32, 63, 122, 102, 122, 110, 122, 17, 24, 122, 39
    ]);
    for step in 0..source.len() + 128 {
        let mut bytes = source.as_bytes().to_vec();
        if step < source.len() {
            bytes.truncate(step);
        } else {
            let at = step.wrapping_mul(31) % bytes.len();
            bytes[at] ^= ((step - source.len()) as u8) | 1;
        }
        let source = String::from_utf8_lossy(&bytes);
        if let Ok(rules) = RuleSet::compile(&source) {
            for data in [
                b"Guide".as_slice(),
                "Guide 文".as_bytes(),
                b"A.B",
                b"ordinary note",
            ] {
                assert_eq!(
                    rules.scan(data),
                    rules
                        .rules
                        .iter()
                        .filter_map(|rule| rule.scan(data))
                        .collect::<Vec<_>>(),
                    "{source}"
                );
            }
        }
    }
    let nested = format!(
        "{0}{1}{2}{6}{3}{7}{4}{5}",
        crate::masked!([40, 47, 54, 63, 122, 30, 63, 63, 42, 122]),
        crate::masked!([33]),
        crate::masked!([122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122]),
        crate::masked!([46, 40, 47, 63]),
        crate::masked!([122]),
        crate::masked!([39]),
        "(".repeat(512),
        ")".repeat(512)
    );
    assert!(RuleSet::compile(&nested).is_err());
}
