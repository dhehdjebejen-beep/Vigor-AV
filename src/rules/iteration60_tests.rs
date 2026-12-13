use super::*;

#[test]
fn iteration60_condition_lexer_stops_at_the_token_limit_before_the_untrusted_suffix() {
    let oversized = format!("{}@", "true ".repeat(65_536));
    let error = lex_condition(&oversized, 37).unwrap_err();
    assert_eq!(error.message, "condition exceeds 256 tokens");
    assert_eq!(error.position, 37);
    assert_eq!(lex_condition(&"true ".repeat(256), 0).unwrap().len(), 256);
    assert_eq!(
        lex_condition(&format!("{}1 KB", "true ".repeat(255)), 0)
            .unwrap()
            .len(),
        256
    );
    assert!(lex_condition(&format!("{}true", "true ".repeat(256)), 0).is_err());
}

#[test]
fn iteration60_token_ceiling_checks_untrusted_tokens_before_lexing_them() {
    let words = "true ".repeat(MAX_CONDITION_TOKENS);
    let number = format!("{}1 ", "true ".repeat(MAX_CONDITION_TOKENS - 1));
    for prefix in [&words, &number] {
        for suffix in [
            "@".to_owned(),
            "$".to_owned(),
            "\u{2603}".to_owned(),
            "9".repeat(65_536),
            format!("kb{}", "_".repeat(65_536)),
        ] {
            let error = lex_condition(&format!("{prefix}{suffix}"), 19).unwrap_err();
            assert_eq!(error.position, 19);
            assert_eq!(error.message, "condition exceeds 256 tokens");
        }
    }
    for (suffix, expected) in [
        ("kB", 1024),
        ("Mb", 1024 * 1024),
        ("GB", 1024 * 1024 * 1024),
    ] {
        let tokens = lex_condition(&format!("{number}{suffix} \t\r\n"), 0).unwrap();
        assert_eq!(tokens.len(), MAX_CONDITION_TOKENS);
        assert!(matches!(tokens.last(), Some(CondToken::Number(value)) if *value == expected));
        let error = lex_condition(&format!("{number}{suffix} @"), 19).unwrap_err();
        assert_eq!(error.message, "condition exceeds 256 tokens");
    }
    let overflow = format!(
        "{}{} GB",
        "true ".repeat(MAX_CONDITION_TOKENS - 1),
        u64::MAX
    );
    assert_eq!(
        lex_condition(&overflow, 0).unwrap_err().message,
        "file-size literal overflow"
    );
}
