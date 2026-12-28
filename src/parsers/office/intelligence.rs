use super::{OfficeAnalysis, finding, markup};

pub(super) fn inspect_declarations(name: &str, text: &str, result: &mut OfficeAnalysis) {
    if has_external_entity(text) {
        finding(
            result,
            "office.xml_external_entity",
            30,
            None,
            format!(
                "OOXML part {name} declares an external XML entity that could expose local or remote resources to an unsafe consumer"
            ),
        );
    }
}

pub(super) fn inspect_xml(name: &str, text: &str, result: &mut OfficeAnalysis) {
    let lower_name = name.to_ascii_lowercase();
    inspect_declarations(name, text, result);
    if lower_name.starts_with("xl/externallinks/") && lower_name.ends_with(".xml") {
        inspect_excel_dde(name, text, result);
    }
    if lower_name.starts_with("word/") {
        inspect_word_fields(name, text, result);
    }
    for tag in markup::tags(text) {
        if lower_name.ends_with(".rels") && tag.name == "Relationship" {
            let attrs = &tag.attributes;
            if !attrs
                .get("targetmode")
                .is_some_and(|s| s.eq_ignore_ascii_case("external"))
            {
                continue;
            }
            let Some(target) = attrs.get("target") else {
                continue;
            };
            let kind = attrs
                .get("type")
                .and_then(|s| s.rsplit('/').next())
                .unwrap_or("");
            if kind == "image" && crate::parsers::network::is_network_path(target) {
                finding(
                    result,
                    "office.network_image",
                    30,
                    None,
                    format!(
                        "OOXML external image relationship in {name} at XML byte {} references a network file resource that may expose authentication credentials",
                        tag.offset
                    ),
                );
            }
            if result.urls.len() < 128 && !result.urls.contains(target) {
                result.urls.push(target.clone());
            }
            if kind
                == crate::masked!([
                    59, 46, 46, 59, 57, 50, 63, 62, 14, 63, 55, 42, 54, 59, 46, 63
                ])
            {
                result.has_external_template = true;
                finding(
                    result,
                    "office.external_template",
                    30,
                    None,
                    format!(
                        "OOXML external template relationship in {name} at XML byte {} targets {target}",
                        tag.offset
                    ),
                );
            }
            if matches!(kind, "oleObject" | "package") {
                finding(
                    result,
                    "office.remote_ole_relationship",
                    35,
                    None,
                    format!(
                        "OOXML external embedded-object relationship in {name} targets {target}"
                    ),
                );
            }
            if kind.eq_ignore_ascii_case("aFChunk") {
                finding(
                    result,
                    "office.remote_altchunk",
                    30,
                    None,
                    format!(
                        "OOXML document imports an external alternate-format chunk in {name} to {target}"
                    ),
                );
            }
            let lower = target.to_ascii_lowercase();
            let risky_handlers = [
                decode(&[55, 50, 46, 55, 54, 96]),
                decode(&[55, 41, 119, 55, 41, 62, 46, 96]),
                decode(&[41, 63, 59, 40, 57, 50, 119, 55, 41, 96]),
            ];
            if risky_handlers
                .iter()
                .any(|handler| lower.starts_with(handler))
            {
                finding(
                    result,
                    "office.external_handler",
                    35,
                    None,
                    format!(
                        "OOXML relationship in {name} targets a compound or diagnostic protocol handler"
                    ),
                );
            }
        }
        if tag.name == "f" {
            let content = markup::unescape(tag.content);
            let upper = content.trim().to_ascii_uppercase();
            let formula = upper.trim_start_matches('=').trim_start();
            if lower_name.starts_with("xl/worksheets/") && lower_name.ends_with(".xml") {
                inspect_dde_formula(name, formula, result);
            }
            if [
                &[31, 2, 31, 25, 114][..],
                &[25, 27, 22, 22, 114],
                &[8, 31, 29, 19, 9, 14, 31, 8, 114],
            ]
            .iter()
            .any(|encoded| formula.starts_with(&decode(encoded)))
            {
                result.has_formula_execution = true;
                finding(
                    result,
                    "office.formula_execution",
                    30,
                    None,
                    format!("OOXML formula in {name} invokes an external execution function"),
                );
            }
        }
    }
}

/// Recognize external XML subsets and external general/parameter entities while
/// ignoring comments, quoted text and ordinary declarations. Nothing is
/// resolved; the check records only a statically declared external capability.
fn has_external_entity(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        if bytes[cursor..].starts_with(b"<!--") {
            cursor = bytes[cursor + 4..]
                .windows(3)
                .position(|window| window == b"-->")
                .map_or(bytes.len(), |end| cursor + 4 + end + 3);
            continue;
        }
        if bytes[cursor..].starts_with(b"<![CDATA[") {
            cursor = bytes[cursor + 9..]
                .windows(3)
                .position(|window| window == b"]]>")
                .map_or(bytes.len(), |end| cursor + 9 + end + 3);
            continue;
        }
        if bytes[cursor..].starts_with(b"<?") {
            cursor = bytes[cursor + 2..]
                .windows(2)
                .position(|part| part == b"?>")
                .map_or(bytes.len(), |at| cursor + 2 + at + 2);
            continue;
        }
        if !bytes[cursor..].starts_with(b"<!DOCTYPE")
            || !bytes.get(cursor + 9).is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
            continue;
        }
        let Some(end) = markup::declaration_end(&bytes[cursor..]).map(|size| cursor + size - 1)
        else {
            return false;
        };
        if doctype_has_external_subset(bytes, cursor + 9, end)
            || internal_subset_has_external_entity(bytes, cursor + 9, end)
        {
            return true;
        }
        cursor = end + 1;
    }
    false
}

fn doctype_has_external_subset(bytes: &[u8], mut cursor: usize, end: usize) -> bool {
    skip_xml_space(bytes, &mut cursor, end);
    while cursor < end
        && !bytes[cursor].is_ascii_whitespace()
        && !matches!(bytes[cursor], b'[' | b'>')
    {
        cursor += 1;
    }
    skip_xml_space(bytes, &mut cursor, end);
    starts_xml_keyword(bytes, cursor, end, b"SYSTEM")
        || starts_xml_keyword(bytes, cursor, end, b"PUBLIC")
}

fn internal_subset_has_external_entity(bytes: &[u8], start: usize, end: usize) -> bool {
    let Some(open) = bytes[start..end]
        .iter()
        .position(|byte| *byte == b'[')
        .map(|at| start + at)
    else {
        return false;
    };
    let mut cursor = open + 1;
    while cursor < end {
        if bytes[cursor..end].starts_with(b"<!--") {
            cursor = bytes[cursor + 4..end]
                .windows(3)
                .position(|window| window == b"-->")
                .map_or(end, |at| cursor + 4 + at + 3);
            continue;
        }
        if bytes[cursor..end].starts_with(b"<?") {
            cursor = bytes[cursor + 2..end]
                .windows(2)
                .position(|part| part == b"?>")
                .map_or(end, |at| cursor + 2 + at + 2);
            continue;
        }
        if !bytes[cursor..end].starts_with(b"<!") {
            cursor += 1;
            continue;
        }
        let declaration_start = cursor;
        let Some(declaration_finish) =
            markup::declaration_end(&bytes[cursor..end]).map(|size| cursor + size)
        else {
            return false;
        };
        if !bytes[cursor..end].starts_with(b"<!ENTITY")
            || !bytes.get(cursor + 8).is_some_and(u8::is_ascii_whitespace)
        {
            cursor = declaration_finish;
            continue;
        }
        let declaration_end = declaration_finish - 1;
        let mut token_cursor = declaration_start + b"<!ENTITY".len();
        skip_xml_space(bytes, &mut token_cursor, declaration_end);
        if bytes.get(token_cursor) == Some(&b'%') {
            token_cursor += 1;
            skip_xml_space(bytes, &mut token_cursor, declaration_end);
        }
        // Consume the entity name before examining its definition. A SYSTEM or
        // PUBLIC word in a quoted internal value is data, not an external ID.
        if read_xml_token(bytes, &mut token_cursor, declaration_end).is_none() {
            cursor = declaration_finish;
            continue;
        }
        skip_xml_space(bytes, &mut token_cursor, declaration_end);
        let entity_kind = read_xml_token(bytes, &mut token_cursor, declaration_end);
        if entity_kind.is_some_and(|token| {
            token.eq_ignore_ascii_case(b"SYSTEM") || token.eq_ignore_ascii_case(b"PUBLIC")
        }) {
            return true;
        }
        cursor = declaration_finish;
    }
    false
}

fn starts_xml_keyword(bytes: &[u8], cursor: usize, end: usize, keyword: &[u8]) -> bool {
    bytes
        .get(cursor..cursor.saturating_add(keyword.len()))
        .is_some_and(|value| value.eq_ignore_ascii_case(keyword))
        && bytes
            .get(cursor + keyword.len())
            .is_none_or(u8::is_ascii_whitespace)
        && cursor + keyword.len() < end
}

fn skip_xml_space(bytes: &[u8], cursor: &mut usize, end: usize) {
    while *cursor < end && bytes[*cursor].is_ascii_whitespace() {
        *cursor += 1;
    }
}

fn read_xml_token<'a>(bytes: &'a [u8], cursor: &mut usize, end: usize) -> Option<&'a [u8]> {
    skip_xml_space(bytes, cursor, end);
    let start = *cursor;
    while *cursor < end
        && !bytes[*cursor].is_ascii_whitespace()
        && !matches!(bytes[*cursor], b'[' | b']' | b'>' | b'\'' | b'"')
    {
        *cursor += 1;
    }
    (*cursor > start).then_some(&bytes[start..*cursor])
}

fn decode(encoded: &[u8]) -> String {
    encoded.iter().map(|b| char::from(b ^ 0x5a)).collect()
}

fn inspect_excel_dde(name: &str, text: &str, result: &mut OfficeAnalysis) {
    for tag in markup::tags(text).filter(|tag| tag.name == "ddeLink") {
        let (Some(service), Some(topic)) = (
            tag.attributes.get("ddeservice"),
            tag.attributes.get("ddetopic"),
        ) else {
            continue;
        };
        // DDE topics for routine applications and command names in ordinary
        // cell text do not establish a process-launching external data link.
        if command_interpreter(service) && !topic.trim().is_empty() {
            result.has_dde = true;
            finding(
                result,
                "office.excel_dde_command",
                35,
                None,
                format!(
                    "Excel external data link in {name} names a command interpreter as its DDE service and supplies a topic"
                ),
            );
        }
    }
}

fn command_interpreter(service: &str) -> bool {
    let service = service
        .trim()
        .trim_matches('"')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let launchers = [
        crate::masked!([57, 55, 62]),
        crate::masked!([57, 55, 62, 116, 63, 34, 63]),
        crate::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54]),
        crate::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63]),
        crate::masked!([42, 45, 41, 50]),
        crate::masked!([42, 45, 41, 50, 116, 63, 34, 63]),
    ];
    launchers.contains(&service.as_str())
}

fn inspect_dde_formula(name: &str, formula: &str, result: &mut OfficeAnalysis) {
    let Some((service, rest)) = split_dde_term(formula, '|') else {
        return;
    };
    let Some((topic, item)) = split_dde_term(rest, '!') else {
        return;
    };
    // Excel DDE terms use apostrophes. Double-quoted text is a string literal,
    // even when its contents happen to resemble an executable service.
    if !service.contains('"')
        && command_interpreter(unquote_dde_term(service))
        && !unquote_dde_term(topic).trim().is_empty()
        && !item.trim().is_empty()
        && !item.contains(['|', '!'])
    {
        result.has_dde = true;
        finding(
            result,
            "office.excel_dde_formula",
            35,
            None,
            format!(
                "Excel worksheet formula in {name} names a command interpreter as its DDE service with a topic and item"
            ),
        );
    }
}

fn unquote_dde_term(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
        .unwrap_or(value)
}

/// Delimiters inside single-quoted DDE terms (including doubled quotes) are
/// literal text. Do not search arbitrary function arguments for command names.
fn split_dde_term(value: &str, delimiter: char) -> Option<(&str, &str)> {
    let mut quoted = false;
    let mut chars = value.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if c == '\'' {
            if quoted && chars.peek().is_some_and(|(_, c)| *c == '\'') {
                chars.next();
            } else {
                quoted = !quoted;
            }
        } else if !quoted && c == delimiter {
            return Some((&value[..at], &value[at + c.len_utf8()..]));
        }
    }
    None
}

pub(super) fn inspect_simple_fields(name: &str, text: &str, result: &mut OfficeAnalysis) {
    for tag in markup::tags(text).filter(|tag| tag.empty && tag.name == "fldSimple") {
        if let Some((_, instruction)) = tag
            .attributes
            .iter()
            .find(|(key, _)| key.rsplit(':').next() == Some("instr"))
        {
            inspect_dde_instruction(name, instruction, result);
        }
    }
}

// Field instructions can be split over multiple Word runs. Bound nesting and
// retained text, and commit only at a real field separator/end. Overflowed or
// unterminated fields cannot join unrelated text into an execution command.
fn inspect_word_fields(name: &str, text: &str, result: &mut OfficeAnalysis) {
    const MAX_DEPTH: usize = 32;
    const MAX_INSTRUCTION: usize = 4096;
    let mut fields: Vec<Option<String>> = Vec::new();
    let mut overflow = 0usize;
    for tag in markup::tags(text) {
        let attribute = |name: &str| {
            tag.attributes
                .iter()
                .find(|(key, _)| key.rsplit(':').next() == Some(name))
                .map(|(_, value)| value.as_str())
        };
        if tag.name == "fldSimple" {
            if let Some(parent) = fields.last_mut() {
                *parent = None;
            }
            if let Some(instruction) = attribute("instr") {
                inspect_dde_instruction(name, instruction, result);
            }
        } else if tag.name == "fldChar" {
            match attribute("fldchartype") {
                Some("begin") => {
                    if let Some(parent) = fields.last_mut() {
                        *parent = None;
                    }
                    if overflow > 0 || fields.len() == MAX_DEPTH {
                        overflow += 1;
                    } else {
                        fields.push(Some(String::new()));
                    }
                }
                Some("end") if overflow > 0 => overflow -= 1,
                Some("separate" | "end") if overflow == 0 => {
                    if let Some(instruction) = fields.last_mut().and_then(Option::take) {
                        inspect_dde_instruction(name, &instruction, result);
                    }
                    if attribute("fldchartype") == Some("end") {
                        fields.pop();
                    }
                }
                _ => {}
            }
        } else if tag.name == "instrText" && fields.is_empty() && overflow == 0 {
            inspect_dde_instruction(name, &markup::unescape(tag.content), result);
        } else if tag.name == "instrText"
            && overflow == 0
            && let Some(field) = fields.last_mut()
            && let Some(instruction) = field
        {
            let fragment = markup::unescape(tag.content);
            if instruction.len().saturating_add(fragment.len()) <= MAX_INSTRUCTION {
                instruction.push_str(&fragment);
            } else {
                *field = None;
            }
        }
    }
}

fn inspect_dde_instruction(name: &str, instruction: &str, result: &mut OfficeAnalysis) {
    let command = instruction.split_whitespace().next().unwrap_or_default();
    if command.eq_ignore_ascii_case(crate::masked!([30, 30, 31, 27, 15, 14, 21]))
        || command.eq_ignore_ascii_case("DDE")
    {
        result.has_dde = true;
        finding(
            result,
            "office.dde",
            30,
            None,
            format!("OOXML field instruction in {name} contains a DDE command"),
        );
    }
}
