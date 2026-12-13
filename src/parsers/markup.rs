//! Small streaming tag reader for static XML/HTML indicators, not a renderer.
//! It skips comments and declarations, respects quoted delimiters, and decodes
//! XML's predefined and numeric entities without expanding custom entities.
use std::collections::BTreeMap;

pub(super) struct Tag<'a> {
    pub name: &'a str,
    pub attributes: BTreeMap<String, String>,
    pub content: &'a str,
    pub offset: usize,
    pub closing: bool,
    pub empty: bool,
}

pub(super) fn tags(text: &str) -> impl Iterator<Item = Tag<'_>> {
    events(text).filter(|tag| !tag.closing)
}

/// Include closing tags when a caller needs to keep evidence in one XML scope.
pub(super) fn events(mut text: &str) -> impl Iterator<Item = Tag<'_>> {
    let original_len = text.len();
    std::iter::from_fn(move || {
        loop {
            let start = text.find('<')?;
            text = &text[start..];
            if text.starts_with("<!--") {
                text = &text[text.find("-->")? + 3..];
                continue;
            }
            if text.starts_with("<![CDATA[") {
                text = &text[text.find("]]>")? + 3..];
                continue;
            }
            if text.starts_with("<!") {
                text = &text[declaration_end(text.as_bytes())?..];
                continue;
            }
            if text.starts_with("<?") {
                text = &text[text.find("?>")? + 2..];
                continue;
            }
            let offset = original_len - text.len();
            let mut quote = None;
            let end = text
                .as_bytes()
                .iter()
                .enumerate()
                .skip(1)
                .find_map(|(i, b)| {
                    match (quote, *b) {
                        (Some(q), b) if q == b => quote = None,
                        (None, b'\'' | b'"') => quote = Some(*b),
                        (None, b'>') => return Some(i),
                        _ => {}
                    }
                    None
                })?;
            let inside = text[1..end].trim();
            text = &text[end + 1..];
            if inside.starts_with(['!', '?']) {
                continue;
            }
            let closing = inside.starts_with('/');
            let inside = inside.strip_prefix('/').unwrap_or(inside);
            let name_end = inside
                .find(|c: char| c.is_whitespace() || c == '/')
                .unwrap_or(inside.len());
            let name = inside[..name_end].rsplit(':').next()?;
            let mut attributes = BTreeMap::new();
            let mut rest = &inside[name_end..];
            while !rest.trim_start().is_empty() {
                rest = rest.trim_start();
                let key_end = rest
                    .find(|c: char| c.is_whitespace() || c == '=' || c == '/')
                    .unwrap_or(rest.len());
                if key_end == 0 {
                    break;
                }
                let key = rest[..key_end].to_ascii_lowercase();
                rest = rest[key_end..].trim_start();
                if !rest.starts_with('=') {
                    break;
                }
                rest = rest[1..].trim_start();
                let Some(quote) = rest.chars().next().filter(|c| matches!(c, '\'' | '"')) else {
                    break;
                };
                rest = &rest[1..];
                let Some(end) = rest.find(quote) else {
                    break;
                };
                attributes
                    .entry(key)
                    .or_insert_with(|| unescape(&rest[..end]));
                rest = &rest[end + 1..];
            }
            let content = &text[..text.find('<').unwrap_or(text.len())];
            return Some(Tag {
                name,
                attributes,
                content,
                offset,
                closing,
                empty: inside.ends_with('/'),
            });
        }
    })
}

/// A declaration can contain a DTD subset with quoted markup, comments and
/// processing instructions. None of those bytes are document elements. Walk
/// it iteratively without allocating or expanding entity definitions.
pub(super) fn declaration_end(bytes: &[u8]) -> Option<usize> {
    let mut cursor = 2;
    let mut quote = None;
    let mut subset_depth = 0usize;
    while let Some(&byte) = bytes.get(cursor) {
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
        } else if bytes[cursor..].starts_with(b"<!--") {
            cursor += 4;
            cursor += bytes[cursor..].windows(3).position(|part| part == b"-->")? + 3;
            continue;
        } else if bytes[cursor..].starts_with(b"<?") {
            cursor += 2;
            cursor += bytes[cursor..].windows(2).position(|part| part == b"?>")? + 2;
            continue;
        } else {
            match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'[' => subset_depth += 1,
                b']' => subset_depth = subset_depth.checked_sub(1)?,
                b'>' if subset_depth == 0 => return Some(cursor + 1),
                _ => {}
            }
        }
        cursor += 1;
    }
    None
}

/// Stop Office analysis before walking adversarially deep XML. This is a
/// structural work limit, not a well-formedness check; malformed XML remains
/// inert and is handled conservatively by individual analyzers.
pub(super) fn exceeds_nesting_limit(text: &str, limit: usize) -> bool {
    let mut stack = Vec::with_capacity(limit.min(64));
    for tag in events(text) {
        if tag.closing {
            if stack.last() == Some(&tag.name) {
                stack.pop();
            }
        } else if !tag.empty {
            if stack.len() >= limit {
                return true;
            }
            stack.push(tag.name);
        }
    }
    false
}

pub(super) fn unescape(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        result.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.as_bytes().iter().take(13).position(|b| *b == b';') else {
            result.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            value if value.starts_with("#x") => u32::from_str_radix(&value[2..], 16)
                .ok()
                .and_then(char::from_u32),
            value if value.starts_with('#') => value[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        if let Some(ch) = decoded {
            result.push(ch);
        } else {
            result.push_str(&rest[..=end]);
        }
        rest = &rest[end + 1..];
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iteration60_declarations_and_processing_instructions_cannot_fabricate_elements() {
        for declaration in [
            "<!DOCTYPE document [<!ELEMENT document ANY><!ENTITY sample '<shadow/>'>]>",
            "<!DOCTYPE document [<!-- ]> <shadow/> --><!ENTITY sample '<shadow/>'>]>",
            "<?note <ignored/> <shadow/> ?>",
        ] {
            let xml = format!("{declaration}<document><note>ordinary text</note></document>");
            assert_eq!(
                tags(&xml).map(|tag| tag.name).collect::<Vec<_>>(),
                ["document", "note"],
                "{declaration}"
            );
        }
        let xml = format!(
            "<!DOCTYPE document [<!ELEMENT document ANY><!ENTITY sample '{}'>]><document/>",
            "<shadow>".repeat(256)
        );
        assert!(!exceeds_nesting_limit(&xml, 1));
        for xml in [
            "<!DOCTYPE document [<!ELEMENT document ANY><shadow/>",
            "<?note <ignored/> <shadow/>",
        ] {
            assert!(tags(xml).next().is_none(), "{xml}");
        }
    }

    #[test]
    fn events_preserve_closing_scope_and_tags_keep_the_opening_only_contract() {
        let xml = "<?xml version='1.0'?><x:template><!-- <ignored/> --><![CDATA[<ignored/>]]><field value='a>b &amp; c'/></x:template>";
        let events: Vec<_> = events(xml).collect();
        assert_eq!(events.len(), 3);
        assert_eq!(
            (events[0].name, events[0].closing, events[0].empty),
            ("template", false, false)
        );
        assert_eq!(
            (events[1].name, events[1].closing, events[1].empty),
            ("field", false, true)
        );
        assert_eq!(events[1].attributes["value"], "a>b & c");
        assert_eq!(
            (events[2].name, events[2].closing, events[2].empty),
            ("template", true, false)
        );
        assert_eq!(
            tags(xml).map(|tag| tag.name).collect::<Vec<_>>(),
            ["template", "field"]
        );
        for event in events {
            assert!(xml[event.offset..].starts_with('<'));
        }
    }

    #[test]
    fn nesting_guard_stops_at_the_configured_depth_and_ignores_comments() {
        assert!(!exceeds_nesting_limit("<a><b/></a>", 1));
        assert!(exceeds_nesting_limit("<a><b><c/></b></a>", 1));
        assert!(!exceeds_nesting_limit("<!-- <a><b><c> -->", 1));
        assert!(!exceeds_nesting_limit("<a><b></a>", 2));
        assert!(exceeds_nesting_limit("<a><b></a><c><d>", 2));
    }
}
