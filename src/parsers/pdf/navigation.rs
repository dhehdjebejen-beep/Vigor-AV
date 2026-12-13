//! Follow only automatic action values and Next edges, never arbitrary object
//! references. File-spec keys are read at their own dictionary depth so sibling
//! dictionaries cannot contribute an unrelated network destination.
use crate::parsers::network::{is_network_path, is_web_destination};
use std::collections::{BTreeMap, BTreeSet};

use super::{
    AnalysisErrorKind, Object, PdfAnalysis, Value, intelligence::MAX_GRAPH_WORK, word_u32,
};

type ObjectIndex<'a> = BTreeMap<(u32, u16), &'a Object>;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Context {
    Action,
    Additional,
    Sequence,
}

pub(super) fn analyze<'a>(
    objects: &'a [Object],
    index: &ObjectIndex<'a>,
    work: &mut usize,
    result: &mut PdfAnalysis,
) {
    let mut pending = Vec::new();
    for object in objects {
        if !object.tokens.iter().any(|t| matches!(&t.value, Value::Name(name) if matches!(name.as_str(), "OpenAction" | "AA"))) {
            continue;
        }
        if let Some(entries) = dictionary(object, 0, work) {
            for (key, at) in entries {
                if matches!(key, "OpenAction" | "AA") {
                    pending.push((
                        object,
                        at,
                        if key == "AA" {
                            Context::Additional
                        } else {
                            Context::Action
                        },
                    ));
                }
            }
        }
        if *work > MAX_GRAPH_WORK {
            break;
        }
    }
    let mut seen = BTreeSet::new();
    while let Some((object, at, context)) = pending.pop() {
        if !tick(work) {
            break;
        }
        let Some((object, at)) = resolve(object, at, index) else {
            continue;
        };
        if !seen.insert((object.number, object.generation, at, context)) {
            continue;
        }
        if matches!(
            object.tokens.get(at).map(|t| &t.value),
            Some(Value::ArrayStart)
        ) {
            // OpenAction arrays are page destinations. Only Next accepts an
            // array of actions; traversing a destination would invent edges.
            if context != Context::Sequence {
                continue;
            }
            let Some(end) = value_end(object, at, work) else {
                continue;
            };
            let mut cursor = at + 1;
            while cursor < end - 1 && tick(work) {
                pending.push((object, cursor, Context::Action));
                let Some(next) = value_end(object, cursor, work) else {
                    break;
                };
                cursor = next;
            }
            continue;
        }
        let Some(entries) = dictionary(object, at, work) else {
            continue;
        };
        if context == Context::Additional {
            for (key, value) in entries {
                // ISO additional-action event names; a random custom key in
                // the dictionary cannot turn detached content into an action.
                if matches!(
                    key,
                    "O" | "C"
                        | "E"
                        | "X"
                        | "D"
                        | "U"
                        | "Fo"
                        | "Bl"
                        | "PO"
                        | "PC"
                        | "PV"
                        | "PI"
                        | "WC"
                        | "WS"
                        | "DS"
                        | "WP"
                        | "DP"
                        | "K"
                        | "F"
                        | "V"
                ) {
                    pending.push((object, value, Context::Action));
                }
            }
            continue;
        }
        let action = entries.iter().find_map(|(key, value)| {
            if *key != "S" {
                return None;
            }
            match &object.tokens[*value].value {
                Value::Name(name) => Some(name.as_str()),
                _ => None,
            }
        });
        if action.is_none() {
            continue;
        }
        if action == Some("SubmitForm") {
            let value = |key: &str| entries.iter().find(|(k, _)| *k == key).map(|(_, at)| *at);
            let flags = value("Flags")
                .and_then(|at| resolve(object, at, index))
                .and_then(|(o, at)| o.tokens.get(at))
                .and_then(word_u32);
            // SubmitPDF (bit 9) sends the whole document rather than routine
            // form fields. Require both automatic reachability and a typed
            // remote destination; ordinary interactive forms remain unscored.
            if flags.is_some_and(|flags| flags & 256 != 0)
                && value("F").is_some_and(|at| submission_destination(object, at, index, work))
            {
                result.finding(
                    "automatic_document_submission",
                    35,
                    Some(object.tokens[at].offset as u64),
                    "An automatic PDF action submits the entire document to an external web destination; this is a static disclosure capability",
                );
            }
        }
        for (key, value) in entries {
            if key == "Next" {
                pending.push((object, value, Context::Sequence));
            } else if key == "URI" && action == Some("URI") {
                let Some((target_object, target_at)) = resolve(object, value, index) else {
                    continue;
                };
                let Some(Value::Text(uri)) = target_object.tokens.get(target_at).map(|t| &t.value)
                else {
                    continue;
                };
                // Only short known schemes matter. Repeated references to a
                // large string must not rescan its entire contents per action.
                let scheme = uri
                    .as_bytes()
                    .iter()
                    .take(32)
                    .position(|&b| b == b':')
                    .and_then(|end| uri.get(..end))
                    .map(str::trim_start);
                if scheme.is_some_and(|scheme| {
                    [
                        crate::masked!([41, 63, 59, 40, 57, 50, 119, 55, 41]),
                        crate::masked!([55, 41, 119, 55, 41, 62, 46]),
                        crate::masked!([55, 50, 46, 55, 54]),
                    ]
                    .iter()
                    .any(|handler| scheme.eq_ignore_ascii_case(handler))
                }) {
                    result.finding(
                        "automatic_external_protocol",
                        35,
                        Some(object.tokens[at].offset as u64),
                        "An automatic PDF URI action invokes a diagnostic, shell-search or compound-document protocol handler",
                    );
                }
            } else if key == "F"
                && matches!(action, Some("GoToE" | "GoToR"))
                && network_file(object, value, index, work)
            {
                result.finding(
                    "automatic_unc_navigation",
                    30,
                    Some(object.tokens[at].offset as u64),
                    "An automatic PDF action navigates to a network file, potentially exposing network authentication credentials",
                );
            }
        }
    }
    if *work > MAX_GRAPH_WORK {
        result.issue(
            0,
            AnalysisErrorKind::LimitExceeded,
            "PDF action-graph work or nesting limit reached during network-navigation analysis",
        );
    }
}

fn tick(work: &mut usize) -> bool {
    *work = work.saturating_add(1);
    *work <= MAX_GRAPH_WORK
}

fn resolve<'a>(
    object: &'a Object,
    at: usize,
    index: &ObjectIndex<'a>,
) -> Option<(&'a Object, usize)> {
    if let Some(reference) = reference(object, at) {
        Some((*index.get(&reference)?, 0))
    } else {
        object.tokens.get(at)?;
        Some((object, at))
    }
}

fn reference(object: &Object, at: usize) -> Option<(u32, u16)> {
    let number = word_u32(object.tokens.get(at)?)?;
    let generation = u16::try_from(word_u32(object.tokens.get(at + 1)?)?).ok()?;
    matches!(&object.tokens.get(at + 2)?.value, Value::Word(w) if w == "R")
        .then_some((number, generation))
}

/// Return the end of one value, with a fixed stack for composite values.
fn value_end(object: &Object, at: usize, work: &mut usize) -> Option<usize> {
    let value = &object.tokens.get(at)?.value;
    let opening = match value {
        Value::DictionaryStart => true,
        Value::ArrayStart => false,
        Value::DictionaryEnd | Value::ArrayEnd => return None,
        _ => {
            return Some(
                at + if reference(object, at).is_some() {
                    3
                } else {
                    1
                },
            );
        }
    };
    let mut stack = [false; 64];
    stack[0] = opening;
    let mut depth = 1;
    for cursor in at + 1..object.tokens.len() {
        if !tick(work) {
            return None;
        }
        match &object.tokens[cursor].value {
            Value::DictionaryStart | Value::ArrayStart => {
                if depth == stack.len() {
                    // Reuse the shared explicit incomplete-analysis signal.
                    *work = MAX_GRAPH_WORK + 1;
                    return None;
                }
                stack[depth] = matches!(&object.tokens[cursor].value, Value::DictionaryStart);
                depth += 1;
            }
            Value::DictionaryEnd | Value::ArrayEnd => {
                let dictionary = matches!(&object.tokens[cursor].value, Value::DictionaryEnd);
                if stack[depth - 1] != dictionary {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    return Some(cursor + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn dictionary<'a>(
    object: &'a Object,
    at: usize,
    work: &mut usize,
) -> Option<Vec<(&'a str, usize)>> {
    if !matches!(
        object.tokens.get(at).map(|t| &t.value),
        Some(Value::DictionaryStart)
    ) {
        return None;
    }
    let mut cursor = at + 1;
    let mut entries = Vec::new();
    let mut keys = BTreeSet::new();
    while tick(work) {
        let token = object.tokens.get(cursor)?;
        if matches!(&token.value, Value::DictionaryEnd) {
            return Some(entries);
        }
        let Value::Name(key) = &token.value else {
            return None;
        };
        let value = cursor + 1;
        cursor = value_end(object, value, work)?;
        // Ambiguous duplicate keys cannot combine contradictory values.
        if !keys.insert(key.as_str()) {
            return None;
        }
        entries.push((key.as_str(), value));
    }
    None
}

fn network_file(object: &Object, at: usize, index: &ObjectIndex<'_>, work: &mut usize) -> bool {
    let Some((object, at)) = resolve(object, at, index) else {
        return false;
    };
    if let Some(token) = object.tokens.get(at)
        && let Value::Text(path) = &token.value
    {
        return is_network_path(path);
    }
    let Some(entries) = dictionary(object, at, work) else {
        return false;
    };
    // Unicode filenames take precedence over legacy filenames in a file spec.
    let file = entries
        .iter()
        .find(|(key, _)| *key == "UF")
        .or_else(|| entries.iter().find(|(key, _)| *key == "F"));
    file.is_some_and(|(_, value)| matches!(&object.tokens[*value].value, Value::Text(path) if is_network_path(path)))
}

fn submission_destination(
    object: &Object,
    at: usize,
    index: &ObjectIndex<'_>,
    work: &mut usize,
) -> bool {
    let Some((object, at)) = resolve(object, at, index) else {
        return false;
    };
    if let Some(Value::Text(target)) = object.tokens.get(at).map(|t| &t.value) {
        return is_web_destination(target);
    }
    let Some(entries) = dictionary(object, at, work) else {
        return false;
    };
    entries
        .iter()
        .find(|(key, _)| *key == "UF")
        .or_else(|| entries.iter().find(|(key, _)| *key == "F"))
        .and_then(|(_, at)| resolve(object, *at, index))
        .and_then(|(o, at)| o.tokens.get(at))
        .is_some_and(
            |token| matches!(&token.value, Value::Text(target) if is_web_destination(target)),
        )
}
