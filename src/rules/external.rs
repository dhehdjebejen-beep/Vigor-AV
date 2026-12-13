//! Conservative interoperability with external YARA packs. A rule is compiled
//! with its entire original condition or skipped with a diagnostic. Unsupported
//! modules are never replaced by true/false predicates or partial conditions.
use std::collections::BTreeSet;

use super::{RuleError, RuleSet, parse_quoted, skip_ws};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SkippedRule {
    pub name: String,
    pub position: usize,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ExternalRulePack {
    pub rules: RuleSet,
    pub skipped: Vec<SkippedRule>,
    /// Merging this source into a shared namespace would require global guards.
    pub has_global_rules: bool,
}

impl ExternalRulePack {
    pub fn compile(source: &str) -> Result<Self, RuleError> {
        let (clean, view) = lexical_views(source)?;
        let mut cursor = 0;
        let mut compiled = Vec::new();
        let mut skipped = Vec::new();
        let mut names = BTreeSet::new();
        let mut global = false;
        while cursor < source.len() {
            skip_ws(&view, &mut cursor);
            if cursor == source.len() {
                break;
            }
            let mut token = word(&view, &mut cursor)?;
            if token == "import" {
                skip_ws(&clean, &mut cursor);
                if clean.as_bytes().get(cursor) != Some(&b'"') {
                    return Err(RuleError::new(cursor, "expected module name"));
                }
                parse_quoted(&clean, &mut cursor, 0)?;
                continue;
            }
            let mut private = false;
            while token == "global" || token == "private" {
                global |= token == "global";
                private |= token == "private";
                skip_ws(&view, &mut cursor);
                token = word(&view, &mut cursor)?;
            }
            if token != "rule" {
                return Err(RuleError::new(
                    cursor,
                    "expected rule or import declaration (includes are unsupported)",
                ));
            }
            let start = cursor - 4;
            skip_ws(&view, &mut cursor);
            let name = word(&view, &mut cursor)?.to_owned();
            if !names.insert(name.clone()) {
                return Err(RuleError::new(start, "duplicate external rule name"));
            }
            // Only identifier tags and a colon may precede the opening brace.
            while view.as_bytes().get(cursor).is_some_and(|byte| {
                byte.is_ascii_whitespace()
                    || byte.is_ascii_alphanumeric()
                    || matches!(byte, b'_' | b':')
            }) {
                cursor += 1;
            }
            if view.as_bytes().get(cursor) != Some(&b'{') {
                return Err(RuleError::new(cursor, "expected external rule body"));
            }
            let mut depth = 1usize;
            cursor += 1;
            while cursor < view.len() && depth != 0 {
                match view.as_bytes()[cursor] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                cursor += 1;
            }
            if depth != 0 {
                return Err(RuleError::new(start, "unterminated external rule"));
            }
            if private {
                skipped.push(SkippedRule {
                    name,
                    position: start,
                    reason: "private rule references are unsupported".into(),
                });
                continue;
            }
            let declaration = &clean[start..cursor];
            if non_ascii_byte_escape(declaration) {
                skipped.push(SkippedRule {
                    name,
                    position: start,
                    reason: "non-ASCII byte escapes are unsupported".into(),
                });
                continue;
            }
            match RuleSet::compile(declaration) {
                Ok(rules) if rules.rules.iter().flat_map(|rule| &rule.strings).any(|pattern| pattern.wide && matches!(&pattern.kind, super::PatternKind::Text(text) if !text.is_ascii())) => {
                    skipped.push(SkippedRule { name, position: start, reason: "non-ASCII YARA wide strings are unsupported".into() });
                }
                Ok(rules) => compiled.extend(rules.rules),
                Err(error) => skipped.push(SkippedRule {
                    name,
                    position: start + error.position,
                    reason: error.message,
                }),
            }
        }
        if names.is_empty() {
            return Err(RuleError::new(0, "no external rule declarations found"));
        }
        // Global rules gate every other rule in the same namespace. If these
        // semantics cannot be honored, enabling only other rules would broaden
        // detections. Fail closed for the complete source namespace instead.
        if global {
            for rule in compiled.drain(..) {
                skipped.push(SkippedRule {
                    name: rule.name,
                    position: 0,
                    reason: "source contains unsupported global rule semantics".into(),
                });
            }
        }
        Ok(Self {
            rules: RuleSet::new(compiled),
            skipped,
            has_global_rules: global,
        })
    }
}

fn non_ascii_byte_escape(source: &str) -> bool {
    let bytes = source.as_bytes();
    let mut quoted = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            quoted = !quoted;
        }
        if quoted && bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'x')
                && bytes
                    .get(i + 2)
                    .is_some_and(|byte| matches!(byte, b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F'))
            {
                return true;
            }
            i += 1;
        }
        i += 1;
    }
    false
}

fn word<'a>(text: &'a str, cursor: &mut usize) -> Result<&'a str, RuleError> {
    let start = *cursor;
    while text
        .as_bytes()
        .get(*cursor)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        *cursor += 1;
    }
    if start == *cursor {
        return Err(RuleError::new(start, "expected identifier"));
    }
    Ok(&text[start..*cursor])
}

/// Preserve byte positions while masking comments in `clean` and comments,
/// quoted strings and regex bodies in `view`. Regex braces/quotes/comment-like
/// bytes must never split a rule or consume a following declaration.
fn lexical_views(source: &str) -> Result<(String, String), RuleError> {
    let bytes = source.as_bytes();
    let mut clean = bytes.to_vec();
    let mut view = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            if i >= bytes.len() {
                return Err(RuleError::new(start, "unterminated external string"));
            }
            i += 1;
            view[start..i].fill(b' ');
            // Leave a marker so top-level code cannot mistake quotes for tags.
            view[start] = b'"';
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            clean[start..i].fill(b' ');
            view[start..i].fill(b' ');
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && &bytes[i..i + 2] != b"*/" {
                i += 1;
            }
            if i + 1 >= bytes.len() {
                return Err(RuleError::new(start, "unterminated external comment"));
            }
            i += 2;
            for position in start..i {
                if !matches!(bytes[position], b'\n' | b'\r') {
                    clean[position] = b' ';
                    view[position] = b' ';
                }
            }
            continue;
        }
        if bytes[i] == b'/' {
            let prefix = source[..i].trim_end();
            // Division is unsupported but is not a regex delimiter.
            if prefix.ends_with('=') || prefix.ends_with("matches") {
                i += 1;
                let mut class = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            i += 2;
                            continue;
                        }
                        b'[' => class = true,
                        b']' => class = false,
                        b'/' if !class => break,
                        b'\n' | b'\r' => {
                            return Err(RuleError::new(start, "unterminated external regex"));
                        }
                        _ => {}
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(RuleError::new(start, "unterminated external regex"));
                }
                i += 1;
                view[start..i].fill(b' ');
                view[start] = b'/';
                continue;
            }
        }
        i += 1;
    }
    Ok((
        String::from_utf8(clean)
            .map_err(|_| RuleError::new(0, "invalid external source encoding"))?,
        String::from_utf8(view)
            .map_err(|_| RuleError::new(0, "invalid external source encoding"))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn byte_escape_and_wide_semantics_are_never_silently_reinterpreted() {
        let source = crate::masked!([
            80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122,
            56, 35, 46, 63, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 103, 120,
            59, 6, 34, 98, 106, 56, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59,
            122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54,
            63, 122, 47, 52, 51, 57, 53, 62, 63, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122,
            126, 59, 103, 120, 57, 59, 60, 153, 243, 120, 122, 45, 51, 62, 63, 122, 57, 53, 52, 62,
            51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 63, 41, 57, 59, 42, 63, 62, 122, 33, 122,
            41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 103, 120, 59, 6, 6, 34, 98, 106, 56, 120,
            122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39, 80, 122, 122, 122,
            122, 122, 122, 122, 122
        ]);
        let pack = ExternalRulePack::compile(source).unwrap();
        assert_eq!(pack.skipped.len(), 2);
        assert_eq!(pack.rules.rules.len(), 1);
        assert_eq!(pack.rules.scan(br"a\x80b")[0].rule, "escaped");
    }

    #[test]
    fn deterministic_external_source_mutations_preserve_bounded_parsing() {
        let source = crate::masked_bytes!([
            51, 55, 42, 53, 40, 46, 122, 120, 42, 63, 120, 122, 40, 47, 54, 63, 122, 41, 59, 55,
            42, 54, 63, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 103, 117, 1,
            33, 39, 7, 117, 122, 126, 56, 103, 120, 34, 6, 120, 35, 120, 122, 57, 53, 52, 62, 51,
            46, 51, 53, 52, 96, 122, 59, 52, 35, 122, 53, 60, 122, 46, 50, 63, 55, 122, 39, 122,
            40, 47, 54, 63, 122, 46, 59, 51, 54, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52,
            96, 122, 60, 59, 54, 41, 63, 122, 39
        ]);
        for seed in 0..1024usize {
            let mut bytes = source.to_vec();
            let at = seed.wrapping_mul(17) % bytes.len();
            bytes[at] = seed as u8;
            bytes.truncate(seed % bytes.len() + 1);
            let _ = ExternalRulePack::compile(&String::from_utf8_lossy(&bytes));
        }
    }

    #[test]
    fn unsupported_rules_and_imports_do_not_disable_supported_neighbors() {
        let source = crate::masked!([
            80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 51, 55, 42, 53, 40, 46,
            122, 120, 42, 63, 120, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122,
            51, 55, 42, 53, 40, 46, 122, 120, 55, 59, 46, 50, 120, 80, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 44, 59, 54, 51, 62, 122, 33,
            122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 41, 35, 52, 46,
            50, 63, 46, 51, 57, 119, 55, 59, 40, 49, 63, 40, 120, 122, 57, 53, 52, 62, 51, 46, 51,
            53, 52, 96, 122, 126, 59, 122, 59, 52, 62, 122, 60, 51, 54, 63, 41, 51, 32, 63, 122,
            102, 122, 107, 17, 24, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122,
            122, 122, 40, 47, 54, 63, 122, 55, 53, 62, 47, 54, 63, 122, 33, 122, 57, 53, 52, 62,
            51, 46, 51, 53, 52, 96, 122, 42, 63, 116, 51, 41, 5, 42, 63, 122, 59, 52, 62, 122, 55,
            59, 46, 50, 116, 63, 52, 46, 40, 53, 42, 35, 114, 106, 118, 122, 60, 51, 54, 63, 41,
            51, 32, 63, 115, 122, 100, 122, 109, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 40, 63, 61, 63, 34, 122, 33, 122, 41, 46,
            40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 117, 1, 33, 39, 120, 117, 7, 33,
            104, 39, 6, 117, 60, 53, 53, 117, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
            126, 59, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 40,
            47, 54, 63, 122, 46, 59, 51, 54, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122,
            126, 59, 122, 103, 122, 33, 122, 110, 107, 122, 101, 101, 122, 110, 104, 122, 39, 122,
            57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39, 80, 122, 122, 122, 122,
            122, 122, 122, 122
        ]);
        let pack = ExternalRulePack::compile(source).unwrap();
        assert_eq!(pack.rules.rules.len(), 2);
        assert_eq!(pack.skipped.len(), 2);
        assert_eq!(pack.rules.scan(b"synthetic-marker")[0].rule, "valid");
        assert!(pack.rules.scan(b"ordinary content").is_empty());
        assert_eq!(pack.rules.scan(b"A!B")[0].rule, "tail");
    }
    #[test]
    fn globals_fail_closed_and_malformed_sources_are_reported() {
        let pack = ExternalRulePack::compile(crate::masked!([
            61, 54, 53, 56, 59, 54, 122, 40, 47, 54, 63, 122, 61, 59, 46, 63, 122, 33, 122, 57, 53,
            52, 62, 51, 46, 51, 53, 52, 96, 122, 60, 59, 54, 41, 63, 122, 39, 122, 40, 47, 54, 63,
            122, 53, 46, 50, 63, 40, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 46,
            40, 47, 63, 122, 39
        ]))
        .unwrap();
        assert!(pack.rules.is_empty());
        assert_eq!(pack.skipped.len(), 2);
        for source in [
            "include \"outside.yar\"",
            crate::masked!([40, 47, 54, 63, 122, 56, 59, 62, 122, 33]),
            "/* missing",
            crate::masked!([
                40, 47, 54, 63, 122, 59, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122,
                46, 40, 47, 63, 122, 39, 122, 40, 47, 54, 63, 122, 59, 122, 33, 122, 57, 53, 52,
                62, 51, 46, 51, 53, 52, 96, 122, 46, 40, 47, 63, 122, 39
            ]),
        ] {
            assert!(ExternalRulePack::compile(source).is_err());
        }
    }
}
