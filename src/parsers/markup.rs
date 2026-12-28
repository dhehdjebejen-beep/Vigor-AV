//! Bounded event readers for static evidence. No DOM or entity resolver.
use quick_xml::{Reader, events::Event};
use std::collections::BTreeMap;

const MAX_XML: usize = 16 * 1024 * 1024;
const MAX_EVENTS: usize = 131_072;
const MAX_ATTRIBUTES: usize = 128;
const MAX_TAG: usize = 64 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    Depth,
    Budget,
    Malformed,
    Entity,
}

pub(super) struct Tag<'a> {
    pub name: &'a str,
    pub attributes: BTreeMap<String, String>,
    pub content: &'a str,
    pub offset: usize,
    pub end: usize,
    pub closing: bool,
    pub empty: bool,
}

pub(super) fn tags(text: &str) -> impl Iterator<Item = Tag<'_>> {
    events(text).filter(|tag| !tag.closing)
}

pub(super) fn events(text: &str) -> impl Iterator<Item = Tag<'_>> {
    checked_events(text, MAX_DEPTH).map_while(Result::ok)
}

pub(super) fn validate_xml(text: &str, limit: usize) -> Result<(), Stop> {
    checked_events(text, limit).try_for_each(|event| event.map(drop))
}

pub(super) fn checked_events(
    text: &str,
    limit: usize,
) -> impl Iterator<Item = Result<Tag<'_>, Stop>> {
    let input = text.strip_prefix('\u{feff}').unwrap_or(text);
    let base = text.len() - input.len();
    let mut reader = Reader::from_str(input);
    // Keep a bounded stack of borrowed qualified names ourselves. A mismatched
    // end must never release depth for another opening tag.
    reader.config_mut().check_end_names = false;
    reader.config_mut().allow_unmatched_ends = true;
    let mut path = Vec::new();
    let mut mismatch = false;
    let mut budget = MAX_EVENTS;
    let mut next = move || -> Result<Option<Tag<'_>>, Stop> {
        if text.len() > MAX_XML {
            return Err(Stop::Budget);
        }
        loop {
            let offset = base + reader.buffer_position() as usize;
            let event = reader.read_event().map_err(|_| Stop::Malformed)?;
            let end = base + reader.buffer_position() as usize;
            if event == Event::Eof {
                return if mismatch || !path.is_empty() {
                    Err(Stop::Malformed)
                } else {
                    Ok(None)
                };
            }
            budget = budget.checked_sub(1).ok_or(Stop::Budget)?;
            let empty = matches!(event, Event::Empty(_));
            let closing = matches!(event, Event::End(_));
            let mut attributes = BTreeMap::new();
            let len = match event {
                Event::Start(tag) | Event::Empty(tag) => {
                    if end - offset > MAX_TAG {
                        return Err(Stop::Budget);
                    }
                    for (i, attr) in tag.attributes().enumerate() {
                        if i >= MAX_ATTRIBUTES {
                            return Err(Stop::Budget);
                        }
                        let attr = attr.map_err(|_| Stop::Malformed)?;
                        let value =
                            quick_xml::escape::unescape(&attr.value).map_err(|_| Stop::Entity)?;
                        if attributes
                            .insert(attr.key.0.to_ascii_lowercase(), value.into_owned())
                            .is_some()
                        {
                            return Err(Stop::Malformed);
                        }
                    }
                    tag.name().0.len()
                }
                Event::End(tag) => tag.name().0.len(),
                Event::GeneralRef(_) => {
                    // No DTD lookup. Unknown names are an explicit coverage gap.
                    quick_xml::escape::unescape(text.get(offset..end).ok_or(Stop::Malformed)?)
                        .map_err(|_| Stop::Entity)?;
                    continue;
                }
                _ => continue,
            };
            if end - offset > MAX_TAG {
                return Err(Stop::Budget);
            }
            let start = offset + 1 + usize::from(closing);
            let qualified = text
                .get(start..start + len)
                .filter(|v| !v.is_empty())
                .ok_or(Stop::Malformed)?;
            if closing {
                if path.last() == Some(&qualified) {
                    path.pop();
                } else {
                    mismatch = true;
                }
            } else if !empty {
                if path.len() >= limit.min(MAX_DEPTH) {
                    return Err(Stop::Depth);
                }
                path.push(qualified);
            }
            let rest = text.get(end..).ok_or(Stop::Malformed)?;
            let content = rest.split_once('<').map_or(rest, |(part, _)| part);
            let name = qualified
                .rsplit_once(':')
                .map_or(qualified, |(_, name)| name);
            return Ok(Some(Tag {
                name,
                attributes,
                content,
                offset,
                end,
                closing,
                empty,
            }));
        }
    };
    let mut done = false;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        let event = next().transpose();
        done = !matches!(event, Some(Ok(_)));
        event
    })
}

/// Accept only direct children of an execution action after XML validation.
#[cfg(windows)]
pub(crate) fn task_actions(text: &str) -> Result<Vec<(String, String)>, Stop> {
    let mut actions = Vec::new();
    let mut path = Vec::new();
    let mut command = String::new();
    let mut arguments = String::new();
    for event in checked_events(text, MAX_DEPTH) {
        let tag = event?;
        if tag.empty {
            continue;
        }
        if tag.closing {
            if path.pop() != Some(tag.name) {
                return Err(Stop::Malformed);
            }
            if tag.name == "Exec" && path == ["Task", "Actions"] {
                if !command.is_empty() {
                    if actions.len() >= 32 {
                        return Err(Stop::Budget);
                    }
                    actions.push((std::mem::take(&mut command), std::mem::take(&mut arguments)));
                }
                arguments.clear();
            }
        } else {
            if path == ["Task", "Actions", "Exec"] && matches!(tag.name, "Command" | "Arguments") {
                let raw = &text[tag.end..];
                let value = if let Some(data) = raw.trim_start().strip_prefix("<![CDATA[") {
                    data.split_once("]]>")
                        .ok_or(Stop::Malformed)?
                        .0
                        .trim()
                        .to_owned()
                } else {
                    unescape(tag.content.trim())
                };
                if value.len() > 32768 {
                    return Err(Stop::Budget);
                }
                if tag.name == "Command" {
                    command = value;
                } else {
                    arguments = value;
                }
            }
            path.push(tag.name);
        }
    }
    Ok(actions)
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct HtmlEvidence {
    smuggling: bool,
    download: bool,
    data_refresh: bool,
    web_refresh: bool,
    svg_active: bool,
}

impl HtmlEvidence {
    pub fn signals(&self) -> impl Iterator<Item = (&'static str, u8, &'static str)> {
        [
            (
                self.smuggling,
                "html.blob_delivery",
                35,
                "Script combines Base64 decoding with browser file construction",
            ),
            (
                self.download,
                "html.data_download",
                20,
                "Download anchor supplies its file through an inline data URI",
            ),
            (
                self.data_refresh,
                "html.data_refresh",
                25,
                "Refresh redirects to inline data",
            ),
            (
                self.web_refresh,
                "html.web_refresh",
                0,
                "Refresh redirects to a web destination",
            ),
            (
                self.svg_active,
                "html.svg_active",
                10,
                "SVG includes script or a load handler",
            ),
        ]
        .into_iter()
        .filter_map(|(present, id, score, reason)| present.then_some((id, score, reason)))
    }

    fn script(&mut self, source: &[u8]) {
        let text = String::from_utf8_lossy(source);
        let lower = super::script::mask_comments(&text, super::script::ScriptLanguage::JavaScript)
            .to_ascii_lowercase();
        let calls = |word: &str| {
            lower.match_indices(word).any(|(at, _)| {
                (at == 0
                    || !(lower.as_bytes()[at - 1].is_ascii_alphanumeric()
                        || lower.as_bytes()[at - 1] == b'_'))
                    && lower[at + word.len()..].trim_start().starts_with('(')
            })
        };
        self.smuggling |= (calls(crate::masked!([59, 46, 53, 56])) || lower.contains("base64"))
            && (calls(crate::masked!([56, 54, 53, 56]))
                || calls(crate::masked!([
                    47, 40, 54, 116, 57, 40, 63, 59, 46, 63, 53, 56, 48, 63, 57, 46, 47, 40, 54
                ]))
                || calls(crate::masked!([
                    55, 41, 41, 59, 44, 63, 53, 40, 53, 42, 63, 52, 56, 54, 53, 56
                ])));
    }
}

/// Bound callbacks and retain only attributes needed by the evidence checks.
pub(super) fn html(
    text: &str,
    mut anchor: impl FnMut(Option<&str>, &str),
) -> Result<HtmlEvidence, Stop> {
    use html5gum::{
        Span, Tokenizer,
        emitters::callback::{CallbackEmitter, CallbackEvent as Html},
    };
    if text.len() > 4 * 1024 * 1024 {
        return Err(Stop::Budget);
    }
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut budget = MAX_EVENTS;
    let mut attributes = 0;
    let mut tag = Vec::new();
    let mut target = None;
    let mut evidence = HtmlEvidence::default();
    let mut fields = BTreeMap::<Vec<u8>, String>::new();
    let mut field = None;
    let mut script = Vec::<u8>::new();
    let mut executable = false;
    let mut pending = false;
    let mut emitter = CallbackEmitter::new(|event: Html<'_>, _: Span<()>| {
        if budget == 0 {
            return Some(Stop::Budget);
        }
        budget -= 1;
        if pending {
            let display = match event {
                Html::String { value } => std::str::from_utf8(value).unwrap_or_default(),
                _ => "",
            };
            anchor(target.as_deref(), display);
            pending = false;
        }
        match event {
            Html::OpenStartTag { name } => {
                if name.len() > MAX_TAG {
                    return Some(Stop::Budget);
                }
                tag.clear();
                tag.extend_from_slice(name);
                attributes = 0;
                fields.clear();
                field = None;
                target = None;
            }
            Html::AttributeName { name } => {
                attributes += 1;
                if attributes > MAX_ATTRIBUTES || name.len() > MAX_TAG {
                    return Some(Stop::Budget);
                }
                field = None;
                if matches!(
                    name,
                    b"href" | b"download" | b"content" | b"http-equiv" | b"onload" | b"type"
                ) && !fields.contains_key(name)
                {
                    fields.insert(name.to_vec(), String::new());
                    field = Some(name.to_vec());
                }
            }
            Html::AttributeValue { value } => {
                if value.len() > MAX_TAG
                    && !(tag == b"a"
                        && field.as_deref() == Some(b"href")
                        && value
                            .get(..5)
                            .is_some_and(|p| p.eq_ignore_ascii_case(b"data:")))
                {
                    return Some(Stop::Budget);
                }
                if let Some(key) = &field {
                    let dest = fields.get_mut(key).expect("registered attribute");
                    if dest.len() + value.len() > MAX_TAG {
                        // Preserve the scheme only. Do not retain or report an inline file.
                        if !dest.is_empty() {
                            return Some(Stop::Budget);
                        }
                        dest.push_str("data:");
                    } else {
                        dest.push_str(&String::from_utf8_lossy(value));
                    }
                }
            }
            Html::String { value } if executable => script.extend_from_slice(value),
            Html::CloseStartTag { self_closing } => {
                let attr = |key: &[u8]| fields.get(key).map_or("", |s| s.trim());
                pending = tag == b"a";
                if pending {
                    evidence.download |= fields.contains_key(b"download".as_slice())
                        && attr(b"href")
                            .get(..5)
                            .is_some_and(|p| p.eq_ignore_ascii_case("data:"));
                    target = fields
                        .get(b"href".as_slice())
                        .filter(|href| {
                            !href
                                .trim_start()
                                .get(..5)
                                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("data:"))
                        })
                        .cloned();
                }
                if tag == b"meta"
                    && attr(b"http-equiv").eq_ignore_ascii_case("refresh")
                    && let Some((delay, dest)) = attr(b"content").split_once(';')
                    && delay.trim().parse::<u32>().is_ok()
                {
                    let dest = dest.trim().to_ascii_lowercase();
                    let url = dest
                        .strip_prefix("url")
                        .and_then(|s| s.trim_start().strip_prefix('='))
                        .unwrap_or(&dest)
                        .trim()
                        .trim_matches(['\'', '"']);
                    evidence.data_refresh |= url.starts_with("data:");
                    evidence.web_refresh |= super::network::is_web_destination(url);
                }
                let svg = tag == b"svg" || stack.iter().any(|name| name == b"svg");
                if tag == b"script" {
                    let mime = attr(b"type").to_ascii_lowercase();
                    executable = mime.is_empty()
                        || mime == "module"
                        || mime.contains("javascript")
                        || mime.contains("ecmascript")
                        || mime.contains("vbscript");
                    evidence.svg_active |= svg && executable;
                }
                evidence.svg_active |= svg && !attr(b"onload").is_empty();
                if !self_closing
                    && !matches!(
                        tag.as_slice(),
                        b"area"
                            | b"base"
                            | b"br"
                            | b"col"
                            | b"embed"
                            | b"hr"
                            | b"img"
                            | b"input"
                            | b"link"
                            | b"meta"
                            | b"param"
                            | b"source"
                            | b"track"
                            | b"wbr"
                    )
                {
                    if stack.len() == MAX_DEPTH {
                        return Some(Stop::Depth);
                    }
                    stack.push(std::mem::take(&mut tag));
                }
            }
            Html::EndTag { name } => {
                if name == b"script" && executable {
                    evidence.script(&script);
                    script.clear();
                    executable = false;
                }
                if let Some(index) = stack.iter().rposition(|open| open == name) {
                    stack.truncate(index);
                }
            }
            _ => (),
        }
        None
    });
    emitter.naively_switch_states(true);
    if let Some(Ok(stop)) = Tokenizer::new_with_emitter(text, emitter).next() {
        return Err(stop);
    }
    if pending {
        anchor(target.as_deref(), "");
    }
    if executable {
        evidence.script(&script);
    }
    Ok(evidence)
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

#[cfg(test)]
fn exceeds_nesting_limit(text: &str, limit: usize) -> bool {
    validate_xml(text, limit) == Err(Stop::Depth)
}

pub(super) fn unescape(text: &str) -> String {
    quick_xml::escape::unescape(text)
        .unwrap_or_else(|_| text.into())
        .into_owned()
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

    #[test]
    fn bounded_html_xml_and_attribute_floods_report_incomplete() {
        use crate::parsers::script::ScriptAnalyzer;
        let nested = "<div>".repeat(20_000);
        assert_eq!(validate_xml(&nested, 64), Err(Stop::Depth));
        for language in ["html", "hta", "svg"] {
            let report = ScriptAnalyzer::analyze(nested.as_bytes(), language);
            assert!(!report.complete);
            assert_eq!(report.score, 0);
        }
        let attrs = (0..=MAX_ATTRIBUTES)
            .map(|i| format!(" a{i}='v'"))
            .collect::<String>();
        let tag = format!("<a{attrs}/>");
        assert_eq!(validate_xml(&tag, 64), Err(Stop::Budget));
        assert_eq!(html(&tag, |_, _| {}), Err(Stop::Budget));
        assert_eq!(
            validate_xml(&"<n/>".repeat(MAX_EVENTS + 1), 64),
            Err(Stop::Budget)
        );
        assert_eq!(
            html(&"<br>".repeat(MAX_EVENTS / 2 + 1), |_, _| {}),
            Err(Stop::Budget)
        );
        assert_eq!(validate_xml("<x><n></x>", 64), Err(Stop::Malformed));
        assert_eq!(
            validate_xml("<x a='unterminated>", 64),
            Err(Stop::Malformed)
        );
    }

    #[test]
    fn html_raw_text_is_inert_and_unquoted_links_decode_once() {
        let mut links = Vec::new();
        html(
            "<script>'<a href=decoy>'</script><A HREF=note&amp;more>text&amp;more</A>",
            |href, text| {
                links.push((href.unwrap_or_default().to_owned(), text.to_owned()));
            },
        )
        .unwrap();
        assert_eq!(links, [("note&more".to_owned(), "text&more".to_owned())]);
        let xml = "\u{feff}<a>ab&amp;cd</a>";
        assert_eq!(validate_xml(xml, 64), Ok(()));
        let a = tags(xml).next().unwrap();
        assert_eq!(&xml[a.offset..a.end], "<a>");
    }

    #[test]
    fn billion_laughs_is_never_resolved_or_scored() {
        use crate::parsers::{
            office::OfficeAnalyzer,
            test_support::{ZipEntry, zip},
        };
        let mut xml = String::from("<!DOCTYPE r [<!ENTITY e0 'ha'>");
        for i in 1..=9 {
            xml.push_str(&format!(
                "<!ENTITY e{i} '{}'>",
                format!("&e{};", i - 1).repeat(10)
            ));
        }
        xml.push_str("]><r>&e9;</r>");
        assert_eq!(validate_xml(&xml, 64), Err(Stop::Entity));
        assert_eq!(validate_xml("<r x='&e9;'/>", 64), Err(Stop::Entity));
        let report = OfficeAnalyzer::analyze(&zip(&[ZipEntry::stored(
            "word/document.xml",
            xml.as_bytes(),
        )]))
        .unwrap();
        assert!(!report.complete);
        assert_eq!(report.score, 0);
        assert_eq!(report.findings[0].rule_id, "office.xml_entity");
    }
}
