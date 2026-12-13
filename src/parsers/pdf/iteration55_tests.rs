//! Inert object streams for bounded expansion and failure isolation.
use super::*;
use crate::parsers::test_support::deep;

fn stream(entries: &[(u32, &[u8])]) -> Vec<u8> {
    let mut header = String::new();
    let mut body = Vec::new();
    for (number, content) in entries {
        header.push_str(&format!("{number} {} ", body.len()));
        body.extend_from_slice(content);
        body.push(b'\n');
    }
    let first = header.len();
    let length = first + body.len();
    let mut bytes = format!(
        "{} {} {} {first} {} {length}{}",
        crate::masked!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 21, 56, 48, 9, 46, 55, 122, 117, 20
        ]),
        entries.len(),
        crate::masked!([117, 28, 51, 40, 41, 46]),
        crate::masked!([117, 22, 63, 52, 61, 46, 50]),
        crate::masked!([122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80]),
    )
    .into_bytes();
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend(body);
    bytes.extend_from_slice(crate::masked_bytes!([
        80, 63, 52, 62, 41, 46, 40, 63, 59, 55
    ]));
    bytes
}

#[test]
fn iteration55_failed_pdf_object_stream_does_not_shadow_later_valid_objects() {
    let body = crate::masked_bytes!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 31, 34, 59, 55, 42, 54, 63, 122, 100, 100
    ]);
    let broken = stream(&[(4, body), (4, body)]);
    let valid = stream(&[(4, body)]);
    let bytes = deep::pdf(&[
        crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 100, 100
        ]),
        &broken,
        &valid,
    ]);
    let mut parser = Parser::new(&bytes, &|| false);
    let objects = parser.parse_objects().unwrap();
    assert_eq!(objects.len(), 4);
    assert_eq!(
        objects.iter().filter(|object| object.number == 4).count(),
        1
    );
    assert_eq!(parser.issues.len(), 1);
    assert!(parser.issues[0].message.contains("duplicate"));
}

#[test]
fn iteration55_pdf_object_stream_budget_is_checked_before_ids_or_tokens() {
    let bytes = deep::pdf(&[&stream(&[(
        2,
        crate::masked_bytes!([102, 102, 122, 100, 100]),
    )])]);
    let mut parser = Parser::new(&bytes, &|| false);
    let objects = parser.parse_objects().unwrap();
    let container = &objects[0];
    let data = container.decoded.as_deref().unwrap();
    let known = std::collections::BTreeSet::from([(1, 0)]);
    let before = parser.token_count;
    let error = parser
        .parse_object_stream(container, data, &known, 0)
        .unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
    assert_eq!(parser.token_count, before);
    let parsed = parser
        .parse_object_stream(container, data, &known, 1)
        .unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].number, 2);
    assert_eq!(known.len(), 1);
}
