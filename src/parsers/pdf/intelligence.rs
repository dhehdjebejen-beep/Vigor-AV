//! Corroborated action-graph and script checks over already bounded PDF objects.
use std::collections::{BTreeMap, BTreeSet};

use super::{AnalysisErrorKind, Object, PdfAnalysis, Value, word_u32};

pub(super) const MAX_GRAPH_WORK: usize = 65_536;

pub(super) fn analyze(objects: &[Object], result: &mut PdfAnalysis) {
    let index: BTreeMap<_, _> = objects
        .iter()
        .map(|o| ((o.number, o.generation), o))
        .collect();
    let mut work = 0usize;
    let mut submission_cache = BTreeMap::new();
    let launches: BTreeSet<_> = objects
        .iter()
        .filter(|o| has_name(o, "Launch"))
        .map(|o| (o.number, o.generation))
        .collect();
    let submissions: BTreeSet<_> = objects
        .iter()
        .filter(|o| has_name(o, "SubmitForm"))
        .map(|o| (o.number, o.generation))
        .collect();
    let mut inspected_streams = BTreeSet::new();
    let mut inspected_xfa = BTreeSet::new();
    let mut script_bytes = 0usize;
    for object in objects {
        let password = object.tokens.windows(2).any(|pair| {
            matches!(&pair[0].value, Value::Name(n) if n == "Ff")
                && word_u32(&pair[1]).is_some_and(|flags| flags & (1 << 13) != 0)
        }) && object.tokens.windows(2).any(|pair| {
            matches!(&pair[0].value, Value::Name(n) if n == "FT")
                && matches!(&pair[1].value, Value::Name(n) if n == "Tx")
        });
        let automatic: Vec<_> = object
            .tokens
            .iter()
            .enumerate()
            .filter(|(_, t)| {
                matches!(&t.value, Value::Name(n) if matches!(n.as_str(), "OpenAction" | "AA"))
            })
            .map(|(at, _)| at)
            .collect();
        if password || !automatic.is_empty() {
            let action_roots: Vec<_> = automatic
                .iter()
                .flat_map(|&at| action_references(object, at, &index, &mut work))
                .collect();
            if work > MAX_GRAPH_WORK {
                result.issue(
                    object.offset as u64,
                    AnalysisErrorKind::LimitExceeded,
                    "PDF action-graph work limit reached",
                );
                break;
            }
            let reachable = if password {
                reachable(object, &index, &mut work)
            } else {
                reachable_many(&action_roots, &index, &mut work)
            };
            if work > MAX_GRAPH_WORK {
                result.issue(
                    object.offset as u64,
                    AnalysisErrorKind::LimitExceeded,
                    "PDF action-graph work limit reached",
                );
                break;
            }
            if password {
                // Follow the field's actions to a submission, then only that
                // action's file-spec references to an external destination.
                for action in &reachable {
                    if !submissions.contains(&(action.number, action.generation)) {
                        continue;
                    }
                    let external = *submission_cache
                        .entry((action.number, action.generation))
                        .or_insert_with(|| external_submission(action, &index));
                    if external {
                        result.finding("credential_submission", 35, Some(object.offset as u64),
                            "A password text field links to a form action that submits to an external web destination");
                    }
                }
            }
            let automatic_launch = !automatic.is_empty()
                && (reachable
                    .iter()
                    .any(|o| launches.contains(&(o.number, o.generation)))
                    || automatic
                        .iter()
                        .any(|&at| has_launch_in_action_value(object, at, &mut work)));
            if work > MAX_GRAPH_WORK {
                result.issue(
                    object.offset as u64,
                    AnalysisErrorKind::LimitExceeded,
                    "PDF action-graph work limit reached",
                );
                break;
            }
            if !automatic.is_empty() && automatic_launch {
                result.finding("automatic_launch", 25, Some(object.offset as u64),
                    "An automatic or additional document action reaches an external-launch action through the object graph");
            }
        }
        for (i, token) in object.tokens.iter().enumerate() {
            if matches!(&token.value, Value::Name(n) if n == "XFA")
                && !inspect_xfa_value(
                    object,
                    i + 1,
                    &index,
                    &mut inspected_xfa,
                    &mut work,
                    &mut script_bytes,
                    result,
                )
            {
                return;
            }
            if !matches!(&token.value, Value::Name(n) if n == "JS") {
                continue;
            }
            if let Some(super::Token {
                value: Value::Text(value),
                ..
            }) = object.tokens.get(i + 1)
            {
                if !script_budget(value.len(), &mut script_bytes, result, token.offset) {
                    return;
                }
                inspect_script(value, Some(token.offset as u64), result);
            } else if let Some(target) = reference_at(object, i + 1).and_then(|key| index.get(&key))
            {
                if !inspected_streams.insert((target.number, target.generation)) {
                    continue;
                }
                // Unfiltered streams also populate `decoded`. Raw bytes from
                // failed/unsupported filters cannot establish active content.
                if let Some(bytes) = target.decoded.as_deref() {
                    if !script_budget(bytes.len(), &mut script_bytes, result, token.offset) {
                        return;
                    }
                    inspect_script(&String::from_utf8_lossy(bytes), None, result);
                }
            }
        }
    }
    if work <= MAX_GRAPH_WORK {
        super::navigation::analyze(objects, &index, &mut work, result);
    }
}

fn script_budget(length: usize, used: &mut usize, result: &mut PdfAnalysis, offset: usize) -> bool {
    *used = used.saturating_add(length);
    if *used > super::MAX_TOTAL_DECODED {
        result.issue(
            offset as u64,
            AnalysisErrorKind::LimitExceeded,
            "PDF active-content analysis byte budget reached",
        );
        return false;
    }
    true
}

fn has_name(object: &Object, name: &str) -> bool {
    object
        .tokens
        .iter()
        .any(|t| matches!(&t.value, Value::Name(n) if n == name))
}

fn reachable<'a>(
    start: &'a Object,
    index: &BTreeMap<(u32, u16), &'a Object>,
    work: &mut usize,
) -> Vec<&'a Object> {
    reachable_many(&[start], index, work)
}

fn reachable_many<'a>(
    starts: &[&'a Object],
    index: &BTreeMap<(u32, u16), &'a Object>,
    work: &mut usize,
) -> Vec<&'a Object> {
    let mut pending = starts.to_vec();
    let mut seen = BTreeSet::new();
    let mut objects = Vec::new();
    while let Some(object) = pending.pop() {
        *work += 1;
        if *work > MAX_GRAPH_WORK {
            break;
        }
        if !seen.insert((object.number, object.generation)) {
            continue;
        }
        objects.push(object);
        for key in &object.references {
            *work += 1;
            if *work > MAX_GRAPH_WORK {
                return objects;
            }
            if let Some(target) = index.get(key)
                && !seen.contains(key)
            {
                pending.push(*target);
            }
        }
    }
    objects
}

fn action_references<'a>(
    object: &'a Object,
    key_index: usize,
    index: &BTreeMap<(u32, u16), &'a Object>,
    work: &mut usize,
) -> Vec<&'a Object> {
    if let Some(reference) = reference_at(object, key_index + 1) {
        return index.get(&reference).copied().into_iter().collect();
    }
    let Some((start, end)) = dictionary_value_range(object, key_index + 1, work) else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    let mut seen = BTreeSet::new();
    for at in start..end {
        *work += 1;
        if *work > MAX_GRAPH_WORK {
            break;
        }
        if let Some(reference) = reference_at(object, at)
            && seen.insert(reference)
            && let Some(target) = index.get(&reference)
        {
            roots.push(*target);
        }
    }
    roots
}

fn has_launch_in_action_value(object: &Object, key_index: usize, work: &mut usize) -> bool {
    let Some((start, end)) = dictionary_value_range(object, key_index + 1, work) else {
        return false;
    };
    for pair in object.tokens[start..end].windows(2) {
        *work += 1;
        if *work > MAX_GRAPH_WORK {
            break;
        }
        if matches!(&pair[0].value, Value::Name(key) if key == "S")
            && matches!(&pair[1].value, Value::Name(value) if value == "Launch")
        {
            return true;
        }
    }
    false
}

fn dictionary_value_range(
    object: &Object,
    start: usize,
    work: &mut usize,
) -> Option<(usize, usize)> {
    if !matches!(&object.tokens.get(start)?.value, Value::DictionaryStart) {
        return None;
    }
    let mut depth = 0usize;
    for at in start..object.tokens.len() {
        *work += 1;
        if *work > MAX_GRAPH_WORK {
            return None;
        }
        match &object.tokens[at].value {
            Value::DictionaryStart => depth += 1,
            Value::DictionaryEnd => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some((start, at + 1));
                }
            }
            _ => {}
        }
    }
    None
}

fn reference_at(object: &Object, at: usize) -> Option<(u32, u16)> {
    let number = word_u32(object.tokens.get(at)?)?;
    let generation = u16::try_from(word_u32(object.tokens.get(at + 1)?)?).ok()?;
    matches!(&object.tokens.get(at + 2)?.value, Value::Word(w) if w == "R")
        .then_some((number, generation))
}

fn external_submission(action: &Object, index: &BTreeMap<(u32, u16), &Object>) -> bool {
    for (i, token) in action.tokens.iter().enumerate() {
        if !matches!(&token.value, Value::Name(n) if n == "F") {
            continue;
        }
        if action.tokens.get(i + 1).is_some_and(web_target) {
            return true;
        }
        if let Some(file) = reference_at(action, i + 1).and_then(|key| index.get(&key)) {
            for pair in file.tokens.windows(2) {
                if matches!(&pair[0].value, Value::Name(n) if n == "F" || n == "UF")
                    && web_target(&pair[1])
                {
                    return true;
                }
            }
        }
    }
    false
}

fn web_target(token: &super::Token) -> bool {
    matches!(&token.value, Value::Text(value) | Value::Name(value)
        if super::super::network::is_web_destination(value))
}

fn inspect_script(script: &str, offset: Option<u64>, result: &mut PdfAnalysis) {
    let lower = script.to_ascii_lowercase();
    let unescape: String = [47, 52, 63, 41, 57, 59, 42, 63]
        .iter()
        .map(|b| char::from(b ^ 0x5a))
        .collect();
    // Encoded word sprays need a decoding primitive in the actual JS payload;
    // percent escapes in page text and isolated decoder calls stay unscored.
    if lower.contains(&unescape)
        && lower
            .as_bytes()
            .windows(6)
            .filter(|w| w[0] == b'%' && w[1] == b'u' && w[2..].iter().all(u8::is_ascii_hexdigit))
            .take(32)
            .count()
            == 32
    {
        result.finding(
            "javascript_encoded_spray",
            30,
            offset,
            "A JavaScript action combines an escape decoder with a large sequence of encoded words",
        );
    }
    if has_dynamic_charcode_execution(&lower) {
        result.finding(
            "javascript_dynamic_charcode_execution",
            35,
            offset,
            "A JavaScript action passes a long numeric character-code sequence to a dynamic evaluator",
        );
    }
}

fn has_dynamic_charcode_execution(script: &str) -> bool {
    const MIN_CODE_POINTS: usize = 16;
    const MAX_CODE_POINTS: usize = 128;
    const MAX_CHAIN_BYTES: usize = 512;
    let bytes = script.as_bytes();
    let code = javascript_code_mask(bytes);
    let eval_name = crate::masked!([63, 44, 59, 54]);
    let decoder_name = crate::masked!([
        41, 46, 40, 51, 52, 61, 116, 60, 40, 53, 55, 25, 50, 59, 40, 25, 53, 62, 63
    ]);
    let eval_calls = javascript_calls(bytes, &code, eval_name);
    let decoder_calls = javascript_calls(bytes, &code, decoder_name);
    if eval_calls.is_empty() || decoder_calls.is_empty() {
        return false;
    }
    for decoder_open in decoder_calls {
        let eval_index = eval_calls.partition_point(|&open| open < decoder_open);
        let Some(&eval_open) = eval_index
            .checked_sub(1)
            .and_then(|index| eval_calls.get(index))
        else {
            continue;
        };
        if decoder_open.saturating_sub(eval_open) > MAX_CHAIN_BYTES {
            continue;
        }
        let Some(eval_end) =
            matching_call_end(bytes, &code, eval_open, MAX_CHAIN_BYTES.min(bytes.len()))
        else {
            continue;
        };
        if decoder_open < eval_end
            && numeric_argument_count(bytes, &code, decoder_open + 1)
                .is_some_and(|count| (MIN_CODE_POINTS..=MAX_CODE_POINTS).contains(&count))
        {
            return true;
        }
    }
    false
}

fn javascript_calls(bytes: &[u8], code: &[bool], name: &str) -> Vec<usize> {
    let needle = name.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return Vec::new();
    }
    let mut calls = Vec::new();
    for (start, window) in bytes.windows(needle.len()).enumerate() {
        if !window.eq_ignore_ascii_case(needle)
            || !code[start..start + needle.len()].iter().all(|value| *value)
            || start > 0 && is_js_identifier(bytes[start - 1])
        {
            continue;
        }
        let mut next = start + needle.len();
        while bytes.get(next).is_some_and(u8::is_ascii_whitespace) {
            next += 1;
        }
        if bytes.get(next) == Some(&b'(') && code[next] {
            calls.push(next);
            if calls.len() == 4096 {
                break;
            }
        }
    }
    calls
}

fn numeric_argument_count(bytes: &[u8], code: &[bool], mut cursor: usize) -> Option<usize> {
    let mut count = 0usize;
    loop {
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        let start = cursor;
        let hexadecimal = bytes
            .get(cursor..cursor + 2)
            .is_some_and(|prefix| prefix[0] == b'0' && matches!(prefix[1], b'x' | b'X'));
        if hexadecimal {
            cursor += 2;
            let digits = cursor;
            while bytes.get(cursor).is_some_and(u8::is_ascii_hexdigit) {
                cursor += 1;
            }
            if cursor == digits {
                return None;
            }
        } else {
            while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
                cursor += 1;
            }
            if cursor == start {
                return None;
            }
        }
        if !code[start..cursor].iter().all(|value| *value) {
            return None;
        }
        count += 1;
        if count > 128 {
            return None;
        }
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        match bytes.get(cursor) {
            Some(b',') if code[cursor] => cursor += 1,
            Some(b')') if code[cursor] => return Some(count),
            _ => return None,
        }
    }
}

fn matching_call_end(bytes: &[u8], code: &[bool], open: usize, max_bytes: usize) -> Option<usize> {
    let mut depth = 0usize;
    let end = open.saturating_add(max_bytes).min(bytes.len());
    for (at, byte) in bytes.iter().enumerate().take(end).skip(open) {
        if !code[at] {
            continue;
        }
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

fn javascript_code_mask(bytes: &[u8]) -> Vec<bool> {
    const CODE: u8 = 0;
    const SINGLE: u8 = 1;
    const DOUBLE: u8 = 2;
    const TEMPLATE: u8 = 3;
    const LINE_COMMENT: u8 = 4;
    const BLOCK_COMMENT: u8 = 5;
    let mut mask = vec![false; bytes.len()];
    let mut state = CODE;
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let byte = bytes[cursor];
        match state {
            CODE if byte == b'/' && bytes.get(cursor + 1) == Some(&b'/') => {
                state = LINE_COMMENT;
                cursor += 2;
            }
            CODE if byte == b'/' && bytes.get(cursor + 1) == Some(&b'*') => {
                state = BLOCK_COMMENT;
                cursor += 2;
            }
            CODE if byte == b'\'' => {
                state = SINGLE;
                cursor += 1;
            }
            CODE if byte == b'"' => {
                state = DOUBLE;
                cursor += 1;
            }
            CODE if byte == b'`' => {
                state = TEMPLATE;
                cursor += 1;
            }
            CODE => {
                mask[cursor] = true;
                cursor += 1;
            }
            SINGLE | DOUBLE | TEMPLATE if byte == b'\\' => {
                cursor = (cursor + 2).min(bytes.len());
            }
            SINGLE if byte == b'\'' => {
                state = CODE;
                cursor += 1;
            }
            DOUBLE if byte == b'"' => {
                state = CODE;
                cursor += 1;
            }
            TEMPLATE if byte == b'`' => {
                state = CODE;
                cursor += 1;
            }
            LINE_COMMENT if byte == b'\n' || byte == b'\r' => {
                state = CODE;
                cursor += 1;
            }
            BLOCK_COMMENT if byte == b'*' && bytes.get(cursor + 1) == Some(&b'/') => {
                state = CODE;
                cursor += 2;
            }
            _ => cursor += 1,
        }
    }
    mask
}

fn is_js_identifier(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')
}

// Inspect only XFA's template packet, never detached XML or user datasets.
// Decoded stream locations have no direct file-byte mapping.
fn inspect_xfa_value(
    object: &Object,
    at: usize,
    index: &BTreeMap<(u32, u16), &Object>,
    inspected: &mut BTreeSet<(u32, u16)>,
    work: &mut usize,
    used_bytes: &mut usize,
    result: &mut PdfAnalysis,
) -> bool {
    let mut inspect = |reference: (u32, u16)| {
        if !inspected.insert(reference) {
            return true;
        }
        let Some(target) = index.get(&reference) else {
            return true;
        };
        if let Some(bytes) = target.decoded.as_deref() {
            if !script_budget(bytes.len(), used_bytes, result, object.offset) {
                return false;
            }
            inspect_xfa_template(&String::from_utf8_lossy(bytes), result);
        }
        true
    };
    if let Some(reference) = reference_at(object, at) {
        return inspect(reference);
    }
    if !matches!(
        object.tokens.get(at).map(|t| &t.value),
        Some(Value::ArrayStart)
    ) {
        return true;
    }
    for position in at + 1..object.tokens.len() {
        *work += 1;
        if *work > MAX_GRAPH_WORK {
            result.issue(
                object.offset as u64,
                AnalysisErrorKind::LimitExceeded,
                "PDF XFA graph work limit reached",
            );
            return false;
        }
        match &object.tokens[position].value {
            Value::ArrayStart | Value::ArrayEnd => break,
            Value::Text(name) if name == "template" => {
                if let Some(reference) = reference_at(object, position + 1)
                    && !inspect(reference)
                {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn inspect_xfa_template(xml: &str, result: &mut PdfAnalysis) {
    use super::super::markup::{Stop, validate_xml};
    if let Err(stop) = validate_xml(xml, 64) {
        let (kind, message) = match stop {
            Stop::Depth => (
                AnalysisErrorKind::LimitExceeded,
                "PDF XFA XML nesting limit reached",
            ),
            Stop::Budget => (
                AnalysisErrorKind::LimitExceeded,
                "PDF XFA XML budget reached",
            ),
            _ => (
                AnalysisErrorKind::Malformed,
                "Malformed or unsupported PDF XFA XML",
            ),
        };
        result.issue(0, kind, message);
        return;
    }
    let mut path = Vec::new();
    let mut template_depth = None;
    let mut password = false;
    let mut external_submit = false;
    let mut submission = false;
    for tag in super::super::markup::events(xml) {
        if tag.closing {
            if path.pop() != Some(tag.name) {
                result.issue(0, AnalysisErrorKind::Malformed, "unbalanced PDF XFA XML");
                return;
            }
            if template_depth == Some(path.len()) {
                submission |= tag.name == "template" && password && external_submit;
                template_depth = None;
            }
            continue;
        }
        if tag.name == "template" && template_depth.is_none() && !tag.empty {
            template_depth = Some(path.len());
            password = false;
            external_submit = false;
        }
        if template_depth.is_some() {
            password |= tag.name == "passwordEdit";
            external_submit |= tag.name == "submit"
                && tag
                    .attributes
                    .get("target")
                    .is_some_and(|target| super::super::network::is_web_destination(target.trim()));
        }
        if !tag.empty {
            path.push(tag.name);
        }
    }
    if !path.is_empty() {
        result.issue(0, AnalysisErrorKind::Malformed, "unterminated PDF XFA XML");
    } else if submission {
        result.finding(
            "xfa_credential_submission",
            35,
            None,
            "An XFA template combines a password input with an external web form submission",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::pdf::{PdfAnalyzer, Token};

    fn fresh_result() -> PdfAnalysis {
        PdfAnalyzer::analyze(&crate::parsers::test_support::deep::pdf(&[b"<<>>"])).unwrap()
    }

    #[test]
    fn dynamic_character_code_execution_requires_a_large_live_argument_chain() {
        let script = String::from_utf8(
            crate::masked_bytes!([
                63, 44, 59, 54, 114, 9, 46, 40, 51, 52, 61, 116, 60, 40, 53, 55, 25, 50, 59, 40,
                25, 53, 62, 63, 114, 107, 118, 104, 118, 105, 118, 110, 118, 111, 118, 108, 118,
                109, 118, 98, 118, 99, 118, 107, 106, 118, 107, 107, 118, 107, 104, 118, 107, 105,
                118, 107, 110, 118, 107, 111, 118, 107, 108, 115, 115
            ])
            .to_vec(),
        )
        .unwrap();
        let mut result = fresh_result();
        inspect_script(&script, Some(17), &mut result);
        assert_eq!(
            result
                .findings
                .iter()
                .filter(|finding| finding.rule_id == "pdf.javascript_dynamic_charcode_execution")
                .count(),
            1
        );
        assert_eq!(result.findings[0].offset, Some(17));

        for encoded in [
            crate::masked_bytes!([
                63, 44, 59, 54, 114, 9, 46, 40, 51, 52, 61, 116, 60, 40, 53, 55, 25, 50, 59, 40,
                25, 53, 62, 63, 114, 107, 118, 104, 118, 105, 115, 115
            ]),
            crate::masked_bytes!([
                117, 112, 122, 63, 44, 59, 54, 114, 9, 46, 40, 51, 52, 61, 116, 60, 40, 53, 55, 25,
                50, 59, 40, 25, 53, 62, 63, 114, 107, 118, 104, 118, 105, 118, 110, 118, 111, 118,
                108, 118, 109, 118, 98, 118, 99, 118, 107, 106, 118, 107, 107, 118, 107, 104, 118,
                107, 105, 118, 107, 110, 118, 107, 111, 118, 107, 108, 115, 115, 122, 112, 117
            ]),
        ] {
            let script = String::from_utf8(encoded.to_vec()).unwrap();
            let mut result = fresh_result();
            inspect_script(&script, None, &mut result);
            assert!(
                !result.findings.iter().any(|finding| {
                    finding.rule_id == "pdf.javascript_dynamic_charcode_execution"
                })
            );
        }
    }

    #[test]
    fn xfa_references_share_active_content_budget_and_are_inspected_once() {
        let mut result =
            PdfAnalyzer::analyze(&crate::parsers::test_support::deep::pdf(&[b"<<>>"])).unwrap();
        let target = Object {
            number: 1,
            generation: 0,
            offset: 0,
            tokens: Vec::new(),
            references: Vec::new(),
            stream: Some((0, b"<template/>".to_vec())),
            decoded: Some(b"<template/>".to_vec()),
            decoded_stream: true,
        };
        let index = BTreeMap::from([((1, 0), &target)]);
        let mut source = target.clone();
        source.number = 2;
        source.tokens = ["1", "0", "R"]
            .into_iter()
            .map(|word| Token {
                value: Value::Word(word.into()),
                offset: 0,
            })
            .collect();
        let mut seen = BTreeSet::new();
        let mut work = 0;
        let mut bytes = super::super::MAX_TOTAL_DECODED - 11;
        for _ in 0..1000 {
            assert!(inspect_xfa_value(
                &source,
                0,
                &index,
                &mut seen,
                &mut work,
                &mut bytes,
                &mut result
            ));
        }
        assert_eq!(bytes, super::super::MAX_TOTAL_DECODED);
        seen.clear();
        assert!(!inspect_xfa_value(
            &source,
            0,
            &index,
            &mut seen,
            &mut work,
            &mut bytes,
            &mut result
        ));
        assert!(!result.complete);
        assert_eq!(
            result.issues.last().unwrap().kind,
            AnalysisErrorKind::LimitExceeded
        );
    }
}
