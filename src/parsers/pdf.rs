//! Bounded, read-only PDF structure and phishing analysis.
//!
//! This is a static triage parser, not a renderer. It indexes indirect objects,
//! follows references for link annotations, expands filtered object streams,
//! and treats every decoded byte as inert input.

use std::io::{Cursor, Read, Seek};

use crate::engine::{Finding, Severity};

mod intelligence;
mod navigation;

#[cfg(test)]
mod iteration57_tests;

use super::{AnalysisError, AnalysisErrorKind, deflate};

const MAX_PDF_BYTES: usize = 32 * 1024 * 1024;
const MAX_OBJECTS: usize = 16_384;
const MAX_TOKENS: usize = 1_000_000;
const MAX_STREAM_OUTPUT: usize = 8 * 1024 * 1024;
const MAX_TOTAL_DECODED: usize = 16 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;
const MAX_URLS: usize = 4096;
const MAX_FINDINGS: usize = 512;
const MAX_LITERAL_NESTING: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfObject {
    pub number: u32,
    pub generation: u16,
    pub offset: u64,
    pub references: Vec<(u32, u16)>,
    pub has_stream: bool,
    pub decoded_stream: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfUrl {
    pub value: String,
    pub offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfXrefEntry {
    pub object_number: u32,
    /// 0 = free, 1 = in-use, 2 = compressed in an object stream.
    pub kind: u8,
    /// Offset for classic entries; byte offset/object-stream number for xref streams.
    pub field2: u64,
    /// Generation for classic entries; generation/index for xref streams.
    pub field3: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfIssue {
    pub offset: u64,
    pub kind: AnalysisErrorKind,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfAnalysis {
    pub complete: bool,
    pub has_xref: bool,
    pub xref_entries: Vec<PdfXrefEntry>,
    pub objects: Vec<PdfObject>,
    pub object_streams: usize,
    pub urls: Vec<PdfUrl>,
    pub issues: Vec<PdfIssue>,
    pub score: u8,
    pub findings: Vec<Finding>,
}

impl PdfAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

pub struct PdfAnalyzer;

impl PdfAnalyzer {
    pub fn analyze(bytes: &[u8]) -> Result<PdfAnalysis, AnalysisError> {
        Self::analyze_reader(&mut Cursor::new(bytes), bytes.len() as u64)
    }

    pub fn analyze_reader(
        reader: &mut (impl Read + Seek),
        length: u64,
    ) -> Result<PdfAnalysis, AnalysisError> {
        Self::analyze_reader_with(reader, length, &|| false)
    }

    pub(crate) fn analyze_reader_with(
        reader: &mut (impl Read + Seek),
        length: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<PdfAnalysis, AnalysisError> {
        if cancelled() {
            return Err(AnalysisError::new(
                0,
                AnalysisErrorKind::Cancelled,
                "PDF analysis cancelled",
            ));
        }
        if length < 5 {
            return Err(not_pdf());
        }
        let prefix_len = length.min(1024) as usize;
        reader
            .seek(std::io::SeekFrom::Start(0))
            .map_err(|e| AnalysisError::new(0, AnalysisErrorKind::Io(e.kind()), e.to_string()))?;
        let mut prefix = vec![0; prefix_len];
        let mut prefix_filled = 0;
        while prefix_filled < prefix.len() {
            if cancelled() {
                return Err(AnalysisError::new(
                    prefix_filled as u64,
                    AnalysisErrorKind::Cancelled,
                    "PDF analysis cancelled",
                ));
            }
            match reader.read(&mut prefix[prefix_filled..]) {
                Ok(0) => break,
                Ok(count) => prefix_filled += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(AnalysisError::new(
                        prefix_filled as u64,
                        AnalysisErrorKind::Io(error.kind()),
                        error.to_string(),
                    ));
                }
            }
        }
        if !prefix[..prefix_filled]
            .windows(5)
            .any(|window| window == b"%PDF-")
        {
            return Err(not_pdf());
        }
        if length > MAX_PDF_BYTES as u64 {
            return Err(AnalysisError::limit(0, "PDF exceeds 32 MiB analysis limit"));
        }
        let mut bytes = vec![0; length as usize];
        reader
            .seek(std::io::SeekFrom::Start(0))
            .map_err(|e| AnalysisError::new(0, AnalysisErrorKind::Io(e.kind()), e.to_string()))?;
        let mut filled = 0;
        while filled < bytes.len() {
            if cancelled() {
                return Err(AnalysisError::new(
                    filled as u64,
                    AnalysisErrorKind::Cancelled,
                    "PDF analysis cancelled",
                ));
            }
            let end = bytes.len().min(filled + 16 * 1024);
            match reader.read(&mut bytes[filled..end]) {
                Ok(0) => {
                    return Err(AnalysisError::new(
                        filled as u64,
                        AnalysisErrorKind::Io(std::io::ErrorKind::UnexpectedEof),
                        "unexpected end of PDF input",
                    ));
                }
                Ok(count) => filled += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(AnalysisError::new(
                        filled as u64,
                        AnalysisErrorKind::Io(error.kind()),
                        error.to_string(),
                    ));
                }
            }
        }
        if cancelled() {
            return Err(AnalysisError::new(
                0,
                AnalysisErrorKind::Cancelled,
                "PDF analysis cancelled",
            ));
        }
        Self::analyze_bytes(&bytes, cancelled)
    }

    fn analyze_bytes(
        bytes: &[u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<PdfAnalysis, AnalysisError> {
        let header = bytes[..bytes.len().min(1024)]
            .windows(5)
            .position(|window| window == b"%PDF-");
        if header.is_none() {
            return Err(not_pdf());
        }

        let mut parser = Parser::new(bytes, cancelled);
        let parsed = parser.parse_objects()?;
        let xref = parse_xref(bytes, &parsed);
        let (xref_entries, xref_error) = match xref {
            Ok(entries) => (entries, None),
            Err(error) => (Vec::new(), Some(error)),
        };
        let mut result = PdfAnalysis {
            complete: true,
            has_xref: xref_error.is_none(),
            xref_entries,
            object_streams: parsed.iter().filter(|o| is_object_stream(o)).count(),
            objects: parsed
                .iter()
                .map(|object| PdfObject {
                    number: object.number,
                    generation: object.generation,
                    offset: object.offset as u64,
                    references: object.references.clone(),
                    has_stream: object.stream.is_some(),
                    decoded_stream: object.decoded_stream,
                })
                .collect(),
            urls: Vec::new(),
            issues: parser.issues,
            score: 0,
            findings: Vec::new(),
        };
        if let Some(error) = xref_error {
            result.issue(error.offset, error.kind, error.message);
        }

        let mut text = String::new();
        let mut indicators = Indicators::default();
        for object in &parsed {
            if cancelled() {
                return Err(AnalysisError::new(
                    object.offset as u64,
                    AnalysisErrorKind::Cancelled,
                    "PDF analysis cancelled",
                ));
            }
            collect_object_signals(object, &mut indicators, &mut result.urls, &mut text);
            // Object streams already contributed their individual parsed tokens.
            // Scanning the raw container again would interpret names in strings
            // and comments as actions and duplicate URL evidence.
            if let Some(stream) = &object.decoded
                && !is_object_stream(object)
            {
                if text.len() < MAX_TEXT_BYTES {
                    let available = MAX_TEXT_BYTES - text.len();
                    text.push_str(&String::from_utf8_lossy(
                        &stream[..stream.len().min(available)],
                    ));
                    text.push('\n');
                }
                collect_decoded_names(
                    stream,
                    object.offset,
                    &mut indicators,
                    &mut result.urls,
                    &mut text,
                );
            }
        }
        if let Err(error) = correlate_links(&parsed, &mut indicators, cancelled) {
            if error.kind == AnalysisErrorKind::Cancelled {
                return Err(error);
            }
            result.issue(error.offset, error.kind, error.message);
        }
        intelligence::analyze(&parsed, &mut result);
        inspect_embedded_executables(&parsed, &mut result, cancelled)?;
        result.urls.sort_by(|left, right| {
            left.offset
                .cmp(&right.offset)
                .then_with(|| left.value.cmp(&right.value))
        });
        result
            .urls
            .dedup_by(|left, right| left.value.eq_ignore_ascii_case(&right.value));
        if result.urls.len() > MAX_URLS {
            result.urls.truncate(MAX_URLS);
            result.issue(
                0,
                AnalysisErrorKind::LimitExceeded,
                "PDF URL count limit reached",
            );
        }
        let urls = result.urls.clone();
        analyze_phishing(&text, &urls, &indicators, &mut result);
        result.complete &= result.issues.is_empty();
        Ok(result)
    }
}

impl PdfAnalysis {
    fn issue(&mut self, offset: u64, kind: AnalysisErrorKind, message: impl Into<String>) {
        self.complete = false;
        self.issues.push(PdfIssue {
            offset,
            kind,
            message: message.into(),
        });
    }

    fn finding(
        &mut self,
        id: &str,
        weight: u8,
        offset: Option<u64>,
        explanation: impl Into<String>,
    ) {
        if self.findings.len() >= MAX_FINDINGS
            || self
                .findings
                .iter()
                .any(|f| f.rule_id == format!("pdf.{id}"))
        {
            return;
        }
        self.score = self.score.saturating_add(weight).min(100);
        self.findings.push(Finding {
            engine: "pdf".into(),
            rule_id: format!("pdf.{id}"),
            offset,
            explanation: explanation.into(),
        });
    }
}

fn not_pdf() -> AnalysisError {
    AnalysisError::new(0, AnalysisErrorKind::NotFormat, "not PDF")
}

/// Attachment names alone are not executable evidence. Require a file-spec's
/// own EF reference, a successfully decoded embedded-file stream and PE headers.
/// Duplicate object identities and dictionary keys cannot supply missing roles.
fn inspect_embedded_executables(
    objects: &[Object],
    result: &mut PdfAnalysis,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), AnalysisError> {
    let mut inspector = EmbeddedPdf {
        index: std::collections::BTreeMap::new(),
        remaining: MAX_TOKENS * 8,
    };
    for object in objects {
        inspector
            .index
            .entry((object.number, object.generation))
            .and_modify(|value| *value = None)
            .or_insert(Some(object));
    }
    for object in objects {
        if cancelled() {
            return Err(AnalysisError::new(
                object.offset as u64,
                AnalysisErrorKind::Cancelled,
                "PDF embedded-file analysis cancelled",
            ));
        }
        if inspector.index[&(object.number, object.generation)].is_none() {
            continue;
        }
        match inspector.disguised_attachment(&object.tokens) {
            Ok(Some(offset)) => result.finding(
                "disguised_embedded_executable", 40, Some(offset),
                "A PDF file specification disguises an embedded PE executable with a document/media extension or directional override; the correlated stream was decoded successfully",
            ),
            Err(error) if error.kind == AnalysisErrorKind::LimitExceeded => {
                result.issue(object.offset as u64, error.kind, error.message);
                break;
            }
            _ => {}
        }
        if !object
            .tokens
            .iter()
            .any(|token| matches!(&token.value, Value::Name(name) if name == "OpenAction"))
        {
            continue;
        }
        match inspector.launched_attachment(&object.tokens, cancelled) {
            Ok(Some(offset)) => result.finding(
                "automatic_embedded_executable", 40, Some(offset),
                "A catalog open action reaches a launch action whose exact file specification references a successfully decoded embedded PE executable; this is a static execution capability",
            ),
            Err(error) if error.kind == AnalysisErrorKind::Cancelled => return Err(error),
            Err(error) if error.kind == AnalysisErrorKind::LimitExceeded => {
                result.issue(object.offset as u64, error.kind, error.message);
                break;
            }
            _ => {}
        }
    }
    Ok(())
}

struct EmbeddedPdf<'a> {
    index: std::collections::BTreeMap<(u32, u16), Option<&'a Object>>,
    remaining: usize,
}

impl<'a> EmbeddedPdf<'a> {
    fn entry(
        &mut self,
        tokens: &'a [Token],
        key: &str,
    ) -> Result<Option<&'a [Token]>, AnalysisError> {
        self.remaining = self.remaining.checked_sub(tokens.len()).ok_or_else(|| {
            AnalysisError::limit(0, "PDF embedded-file dictionary work limit reached")
        })?;
        stream_entry(tokens, key)
    }

    fn resolve(&self, mut tokens: &'a [Token]) -> Option<&'a [Token]> {
        let mut seen = [(0, 0); 8];
        for depth in 0..8 {
            if tokens.len() != 3 || !is_word(&tokens[2], "R") {
                return Some(tokens);
            }
            let key = (word_u32(&tokens[0])?, word_u16(&tokens[1])?);
            if seen[..depth].contains(&key) {
                return None;
            }
            seen[depth] = key;
            tokens = &self.index.get(&key).copied().flatten()?.tokens;
        }
        None
    }

    fn disguised_attachment(&mut self, tokens: &'a [Token]) -> Result<Option<u64>, AnalysisError> {
        if !pdf_name(self.entry(tokens, "Type")?, "Filespec") {
            return Ok(None);
        }
        // A present Unicode filename takes precedence, even if it is invalid.
        let unicode = self.entry(tokens, "UF")?;
        let filename = if unicode.is_some() {
            unicode
        } else {
            self.entry(tokens, "F")?
        };
        let Some(
            [
                Token {
                    value: Value::Text(name),
                    offset,
                },
            ],
        ) = filename.and_then(|tokens| self.resolve(tokens))
        else {
            return Ok(None);
        };
        if name.len() > 4096
            || !crate::heuristics::filename::analyze_filename(name)
                .findings
                .iter()
                .any(|f| {
                    matches!(
                        f.rule_id.as_str(),
                        "filename.double_extension" | "filename.unicode_rlo"
                    )
                })
        {
            return Ok(None);
        }
        Ok(self.embedded_pe(tokens)?.then_some(*offset as u64))
    }

    fn embedded_pe(&mut self, tokens: &'a [Token]) -> Result<bool, AnalysisError> {
        let Some(ef) = self
            .entry(tokens, "EF")?
            .and_then(|tokens| self.resolve(tokens))
        else {
            return Ok(false);
        };
        let unicode_stream = self.entry(ef, "UF")?;
        let stream = if unicode_stream.is_some() {
            unicode_stream
        } else {
            self.entry(ef, "F")?
        };
        let Some(reference) = stream.filter(|tokens| tokens.len() == 3 && is_word(&tokens[2], "R"))
        else {
            return Ok(false);
        };
        let Some(key) = word_u32(&reference[0]).zip(word_u16(&reference[1])) else {
            return Ok(false);
        };
        let Some(object) = self.index.get(&key).copied().flatten() else {
            return Ok(false);
        };
        if !pdf_name(self.entry(&object.tokens, "Type")?, "EmbeddedFile") {
            return Ok(false);
        }
        Ok(object.decoded.as_deref().is_some_and(embedded_pe_header))
    }

    /// Follow typed open-action/Next edges only. Page destinations, unrelated
    /// references, cycles and duplicate object identities cannot supply roles.
    fn launched_attachment(
        &mut self,
        root: &'a [Token],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<u64>, AnalysisError> {
        if !pdf_name(self.entry(root, "Type")?, "Catalog") {
            return Ok(None);
        }
        let Some(open) = self.entry(root, "OpenAction")? else {
            return Ok(None);
        };
        // An OpenAction array denotes a page destination, not an action list.
        let Some(open) = self.resolve(open).filter(|tokens| {
            matches!(
                tokens.first().map(|t| &t.value),
                Some(Value::DictionaryStart)
            )
        }) else {
            return Ok(None);
        };
        let mut pending = vec![open];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(tokens) = pending.pop() {
            if cancelled() {
                return Err(AnalysisError::new(
                    0,
                    AnalysisErrorKind::Cancelled,
                    "PDF embedded launch analysis cancelled",
                ));
            }
            let Some(tokens) = self.resolve(tokens) else {
                continue;
            };
            let Some(first) = tokens.first() else {
                continue;
            };
            if !seen.insert(first.offset) {
                continue;
            }
            if seen.len() > 4096 {
                return Err(AnalysisError::limit(
                    0,
                    "PDF embedded launch action limit reached",
                ));
            }
            let Some(kind) = self.entry(tokens, "S")? else {
                continue;
            };
            let Some(
                [
                    Token {
                        value: Value::Name(kind),
                        ..
                    },
                ],
            ) = self.resolve(kind)
            else {
                continue;
            };
            if kind == "Launch"
                && let Some(file) = self.entry(tokens, "F")?.and_then(|t| self.resolve(t))
                && pdf_name(self.entry(file, "Type")?, "Filespec")
                && self.embedded_pe(file)?
            {
                return Ok(Some(first.offset as u64));
            }
            if let Some(next) = self.entry(tokens, "Next")?.and_then(|t| self.resolve(t)) {
                if matches!(next.first().map(|t| &t.value), Some(Value::ArrayStart)) {
                    if !matches!(next.last().map(|t| &t.value), Some(Value::ArrayEnd)) {
                        return Err(AnalysisError::malformed(0, "unterminated PDF action array"));
                    }
                    self.remaining = self.remaining.checked_sub(next.len()).ok_or_else(|| {
                        AnalysisError::limit(0, "PDF embedded-file dictionary work limit reached")
                    })?;
                    let mut at = 1;
                    while at < next.len() {
                        if matches!(next[at].value, Value::ArrayEnd) {
                            break;
                        }
                        let start = at;
                        let mut nesting = Vec::new();
                        loop {
                            let token = next.get(at).ok_or_else(|| {
                                AnalysisError::malformed(0, "unterminated PDF action array")
                            })?;
                            match token.value {
                                Value::DictionaryStart | Value::ArrayStart => {
                                    if nesting.len() == 64 {
                                        return Err(AnalysisError::limit(
                                            0,
                                            "PDF action array nesting limit",
                                        ));
                                    }
                                    nesting.push(matches!(token.value, Value::DictionaryStart));
                                }
                                Value::DictionaryEnd | Value::ArrayEnd => {
                                    if nesting.pop()
                                        != Some(matches!(token.value, Value::DictionaryEnd))
                                    {
                                        return Err(AnalysisError::malformed(
                                            0,
                                            "unbalanced PDF action array",
                                        ));
                                    }
                                }
                                _ => {}
                            }
                            at += 1;
                            if nesting.is_empty() {
                                break;
                            }
                        }
                        if at == start + 1
                            && next.get(start).and_then(word_u32).is_some()
                            && next.get(at).and_then(word_u16).is_some()
                            && next.get(at + 1).is_some_and(|t| is_word(t, "R"))
                        {
                            at += 2;
                        }
                        if pending.len() == 4096 {
                            return Err(AnalysisError::limit(
                                0,
                                "PDF embedded launch action limit reached",
                            ));
                        }
                        pending.push(&next[start..at]);
                    }
                    if at + 1 != next.len() {
                        return Err(AnalysisError::malformed(
                            0,
                            "trailing PDF action array values",
                        ));
                    }
                } else {
                    pending.push(next);
                }
            }
        }
        Ok(None)
    }
}

fn pdf_name(tokens: Option<&[Token]>, expected: &str) -> bool {
    matches!(tokens, Some([Token { value: Value::Name(name), .. }]) if name == expected)
}

fn embedded_pe_header(bytes: &[u8]) -> bool {
    if bytes.len() < 64 || !bytes.starts_with(b"MZ") {
        return false;
    }
    let pe = u32::from_le_bytes(bytes[60..64].try_into().expect("bounded DOS header")) as usize;
    let Some(header) = bytes.get(pe..).filter(|header| header.len() >= 26) else {
        return false;
    };
    let sections = usize::from(u16::from_le_bytes([header[6], header[7]]));
    let optional = usize::from(u16::from_le_bytes([header[20], header[21]]));
    pe >= 64
        && header.starts_with(b"PE\0\0")
        && sections != 0
        && optional >= 2
        && header.len() >= 24 + optional + sections * 40
        && matches!(u16::from_le_bytes([header[24], header[25]]), 0x10b | 0x20b)
}

#[derive(Clone, Debug)]
enum Value {
    Name(String),
    Text(String),
    Word(String),
    Other,
    ArrayStart,
    ArrayEnd,
    DictionaryStart,
    DictionaryEnd,
}

#[derive(Clone, Debug)]
struct Token {
    value: Value,
    offset: usize,
}

#[derive(Clone, Debug)]
struct Object {
    number: u32,
    generation: u16,
    offset: usize,
    tokens: Vec<Token>,
    references: Vec<(u32, u16)>,
    stream: Option<(usize, Vec<u8>)>,
    decoded: Option<Vec<u8>>,
    decoded_stream: bool,
}

// Evidence borrows the already bounded object graph. Repeated Contents keys
// must not copy an object's entire reference list or multiply long strings.
type DisplayLink<'a> = (u32, u16, &'a str, &'a [(u32, u16)]);

#[derive(Default)]
struct Indicators<'a> {
    javascript: Option<u64>,
    open_action: Option<u64>,
    additional_action: Option<u64>,
    launch: Option<u64>,
    embedded: Option<u64>,
    rich_media: Option<u64>,
    form_field: bool,
    displays: Vec<DisplayLink<'a>>,
    correlated_displays: Vec<(&'a str, &'a str)>,
    /// URI actions are retained separately from ordinary page text so active
    /// schemes and credential-bearing authorities cannot be confused with
    /// prose.
    action_urls: Vec<(String, u64)>,
    hidden_links: Vec<u64>,
}

fn is_object_stream(object: &Object) -> bool {
    stream_entry(&object.tokens, "Type")
        .ok()
        .flatten()
        .is_some_and(|value| pdf_name(Some(value), "ObjStm"))
}

struct Parser<'a> {
    bytes: &'a [u8],
    cancelled: &'a dyn Fn() -> bool,
    cursor: usize,
    token_count: usize,
    decoded_total: usize,
    issues: Vec<PdfIssue>,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8], cancelled: &'a dyn Fn() -> bool) -> Self {
        Self {
            bytes,
            cancelled,
            cursor: 0,
            token_count: 0,
            decoded_total: 0,
            issues: Vec::new(),
        }
    }

    fn parse_objects(&mut self) -> Result<Vec<Object>, AnalysisError> {
        let mut objects = Vec::new();
        let mut previous: Vec<Token> = Vec::with_capacity(2);
        while let Some(token) = self.next_token()? {
            if objects.len() >= MAX_OBJECTS {
                return Err(AnalysisError::limit(
                    token.offset as u64,
                    "PDF object-count limit reached",
                ));
            }
            if is_word(&token, "obj")
                && previous.len() == 2
                && let (Some(number), Some(generation)) =
                    (word_u32(&previous[0]), word_u16(&previous[1]))
            {
                let object = self.parse_object(number, generation, previous[0].offset)?;
                objects.push(object);
                previous.clear();
                continue;
            }
            previous.push(token);
            if previous.len() > 2 {
                previous.remove(0);
            }
        }
        if objects.is_empty() {
            return Err(AnalysisError::malformed(
                0,
                "PDF contains no indirect objects",
            ));
        }
        let expanded = self.expand_object_streams(&objects)?;
        objects.extend(expanded);
        Ok(objects)
    }

    /// Expand bounded PDF object streams so compressed dictionaries participate
    /// in the same reference graph and exploit checks as ordinary objects.
    fn expand_object_streams(&mut self, objects: &[Object]) -> Result<Vec<Object>, AnalysisError> {
        let mut expanded = Vec::new();
        let mut known: std::collections::BTreeSet<_> = objects
            .iter()
            .map(|object| (object.number, object.generation))
            .collect();
        for container in objects {
            if (self.cancelled)() {
                return Err(AnalysisError::new(
                    container.offset as u64,
                    AnalysisErrorKind::Cancelled,
                    "PDF object-stream analysis cancelled",
                ));
            }
            if !is_object_stream(container) {
                continue;
            }
            let Some(data) = container.decoded.as_deref() else {
                continue;
            };
            match self.parse_object_stream(
                container,
                data,
                &known,
                MAX_OBJECTS.saturating_sub(objects.len() + expanded.len()),
            ) {
                Ok(mut parsed) => {
                    known.extend(
                        parsed
                            .iter()
                            .map(|object| (object.number, object.generation)),
                    );
                    expanded.append(&mut parsed);
                }
                Err(error) if error.kind == AnalysisErrorKind::Cancelled => return Err(error),
                Err(error) => self.issues.push(PdfIssue {
                    offset: container.offset as u64,
                    kind: error.kind,
                    message: error.message,
                }),
            }
        }
        Ok(expanded)
    }

    fn parse_object_stream(
        &mut self,
        container: &Object,
        data: &[u8],
        known: &std::collections::BTreeSet<(u32, u16)>,
        remaining_objects: usize,
    ) -> Result<Vec<Object>, AnalysisError> {
        let count = number_value(&container.tokens, "N")?
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| *value > 0 && *value <= MAX_OBJECTS)
            .ok_or_else(|| {
                AnalysisError::malformed(container.offset as u64, "invalid PDF object-stream count")
            })?;
        if count > remaining_objects {
            return Err(AnalysisError::limit(
                container.offset as u64,
                "PDF expanded object-count limit reached",
            ));
        }
        let first = number_value(&container.tokens, "First")?
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| *value <= data.len())
            .ok_or_else(|| {
                AnalysisError::malformed(
                    container.offset as u64,
                    "invalid PDF object-stream header size",
                )
            })?;
        let header = &data[..first];
        let mut cursor = 0usize;
        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            if index % 256 == 0 && (self.cancelled)() {
                return Err(AnalysisError::new(
                    container.offset as u64,
                    AnalysisErrorKind::Cancelled,
                    "PDF object header analysis cancelled",
                ));
            }
            let number = next_pdf_field(header, &mut cursor)
                .and_then(parse_decimal)
                .and_then(|value| u32::try_from(value).ok())
                .filter(|number| *number != 0)
                .ok_or_else(|| {
                    AnalysisError::malformed(
                        container.offset as u64,
                        "invalid object number in PDF object-stream header",
                    )
                })?;
            let offset = next_pdf_field(header, &mut cursor)
                .and_then(parse_decimal)
                .and_then(|value| usize::try_from(value).ok())
                .filter(|offset| *offset < data.len().saturating_sub(first))
                .ok_or_else(|| {
                    AnalysisError::malformed(
                        container.offset as u64,
                        "invalid object offset in PDF object-stream header",
                    )
                })?;
            if entries
                .last()
                .is_some_and(|(_, previous_offset)| *previous_offset >= offset)
            {
                return Err(AnalysisError::malformed(
                    container.offset as u64,
                    "PDF object-stream offsets are not strictly increasing",
                ));
            }
            entries.push((number, offset));
        }
        if cursor > first || data[cursor..first].iter().any(|byte| !is_space(*byte)) {
            return Err(AnalysisError::malformed(
                container.offset as u64,
                "PDF object-stream header does not match its First boundary",
            ));
        }
        if entries.first().is_none_or(|(_, offset)| *offset != 0) {
            return Err(AnalysisError::malformed(
                container.offset as u64,
                "PDF object-stream data must start at offset zero",
            ));
        }

        let mut output = Vec::with_capacity(count);
        let mut local_numbers = std::collections::BTreeSet::new();
        for (index, &(number, relative)) in entries.iter().enumerate() {
            let start = first.checked_add(relative).ok_or_else(|| {
                AnalysisError::malformed(
                    container.offset as u64,
                    "PDF object-stream offset overflow",
                )
            })?;
            let end = entries
                .get(index + 1)
                .and_then(|(_, offset)| first.checked_add(*offset))
                .unwrap_or(data.len());
            if start >= end || end > data.len() {
                return Err(AnalysisError::malformed(
                    container.offset as u64,
                    "PDF object-stream object range is invalid",
                ));
            }
            // Commit identities only after the complete stream has parsed.
            // A malformed stream must not shadow a later valid stream.
            if known.contains(&(number, 0)) || !local_numbers.insert(number) {
                return Err(AnalysisError::malformed(
                    container.offset as u64,
                    "duplicate PDF object number in object streams",
                ));
            }
            let mut parser = Parser::new(&data[start..end], self.cancelled);
            let mut tokens = Vec::new();
            while let Some(mut token) = parser.next_token()? {
                self.token_count = self.token_count.checked_add(1).ok_or_else(|| {
                    AnalysisError::limit(container.offset as u64, "PDF token-count limit reached")
                })?;
                if self.token_count > MAX_TOKENS {
                    return Err(AnalysisError::limit(
                        container.offset as u64,
                        "PDF token-count limit reached",
                    ));
                }
                if tokens.len() >= 100_000 {
                    return Err(AnalysisError::limit(
                        container.offset as u64,
                        "PDF object-stream token limit reached",
                    ));
                }
                // Decoded offsets do not map reliably to compressed source bytes.
                // Anchor evidence to the containing stream object instead.
                token.offset = container.offset;
                tokens.push(token);
            }
            if tokens.is_empty() {
                return Err(AnalysisError::malformed(
                    container.offset as u64,
                    "empty compressed PDF object",
                ));
            }
            output.push(Object {
                number,
                generation: 0,
                offset: container.offset,
                references: references(&tokens),
                tokens,
                stream: None,
                decoded: None,
                decoded_stream: false,
            });
        }
        Ok(output)
    }

    fn parse_object(
        &mut self,
        number: u32,
        generation: u16,
        offset: usize,
    ) -> Result<Object, AnalysisError> {
        let mut tokens = Vec::new();
        let mut stream = None;
        let mut decoded = None;
        let mut decoded_stream = false;
        loop {
            if (self.cancelled)() {
                return Err(AnalysisError::new(
                    self.cursor as u64,
                    AnalysisErrorKind::Cancelled,
                    "PDF analysis cancelled",
                ));
            }
            let token = self.next_token()?.ok_or_else(|| {
                AnalysisError::malformed(self.cursor as u64, "unterminated PDF object")
            })?;
            if is_word(&token, "endobj") {
                break;
            }
            if is_word(&token, "stream") {
                if stream.is_some() {
                    return Err(AnalysisError::malformed(
                        token.offset as u64,
                        "PDF object contains more than one stream",
                    ));
                }
                let data_start = stream_data_start(self.bytes, self.cursor);
                let direct_length = direct_stream_length(&tokens)?;
                let (data_end, after_stream) =
                    stream_bounds(self.bytes, data_start, direct_length)?;
                let raw = self.bytes[data_start..data_end].to_vec();
                match decode_stream(&raw, &tokens, &mut self.decoded_total, self.cancelled) {
                    Ok(output) => {
                        decoded = Some(output);
                        decoded_stream = true;
                    }
                    Err(error) if error.kind == AnalysisErrorKind::Cancelled => return Err(error),
                    Err(error) => self.issues.push(PdfIssue {
                        // Intermediate decoding errors have no direct byte mapping.
                        offset: data_start as u64,
                        kind: error.kind,
                        message: error.message,
                    }),
                }
                stream = Some((data_start, raw));
                self.cursor = after_stream;
                continue;
            }
            tokens.push(token);
            if tokens.len() > 100_000 {
                return Err(AnalysisError::limit(
                    offset as u64,
                    "PDF object token limit reached",
                ));
            }
        }
        let references = references(&tokens);
        Ok(Object {
            number,
            generation,
            offset,
            tokens,
            references,
            stream,
            decoded,
            decoded_stream,
        })
    }

    fn next_token(&mut self) -> Result<Option<Token>, AnalysisError> {
        let bytes = self.bytes;
        let mut at = self.cursor;
        loop {
            while at < bytes.len() && is_space(bytes[at]) {
                at += 1;
            }
            if at < bytes.len() && bytes[at] == b'%' {
                while at < bytes.len() && !matches!(bytes[at], b'\r' | b'\n') {
                    at += 1;
                }
                continue;
            }
            break;
        }
        if at >= bytes.len() {
            self.cursor = at;
            return Ok(None);
        }
        if self.token_count >= MAX_TOKENS {
            return Err(AnalysisError::limit(
                at as u64,
                "PDF token-count limit reached",
            ));
        }
        self.token_count += 1;
        let start = at;
        let value = match bytes[at] {
            b'/' => {
                at += 1;
                let end = scan_regular(bytes, at);
                let name = decode_name(&bytes[at..end]);
                at = end;
                Value::Name(name)
            }
            b'(' => {
                let (text, end) = literal_string(bytes, at)?;
                at = end;
                Value::Text(text)
            }
            b'<' if bytes.get(at + 1) == Some(&b'<') => {
                at += 2;
                Value::DictionaryStart
            }
            b'>' if bytes.get(at + 1) == Some(&b'>') => {
                at += 2;
                Value::DictionaryEnd
            }
            b'<' => {
                let (text, end) = hex_string(bytes, at)?;
                at = end;
                Value::Text(text)
            }
            b'[' => {
                at += 1;
                Value::ArrayStart
            }
            b']' => {
                at += 1;
                Value::ArrayEnd
            }
            b'{' | b'}' => {
                at += 1;
                Value::Other
            }
            _ => {
                let end = scan_regular(bytes, at);
                if end == at {
                    at += 1;
                    Value::Other
                } else {
                    let word = String::from_utf8_lossy(&bytes[at..end]).into_owned();
                    at = end;
                    Value::Word(word)
                }
            }
        };
        self.cursor = at;
        Ok(Some(Token {
            value,
            offset: start,
        }))
    }
}

fn collect_object_signals<'a>(
    object: &'a Object,
    indicators: &mut Indicators<'a>,
    urls: &mut Vec<PdfUrl>,
    text: &mut String,
) {
    let tokens = &object.tokens;
    for (i, token) in tokens.iter().enumerate() {
        if let Value::Text(value) = &token.value {
            append_text(text, value);
            let key = i.checked_sub(1).and_then(|at| match &tokens[at].value {
                Value::Name(name) => Some(name.as_str()),
                _ => None,
            });
            match key {
                // URI values are handled at their key. File-spec destinations
                // also need whole-value validation: splitting malformed user
                // information at whitespace would invent a different host.
                Some("URI") => {}
                Some("F" | "UF") => add_url(urls, value.clone(), token.offset as u64),
                _ => extract_urls(value, token.offset as u64, urls),
            }
            continue;
        }
        let Value::Name(name) = &token.value else {
            continue;
        };
        let slot = match name.as_str() {
            "JavaScript" | "JS" => Some(&mut indicators.javascript),
            "OpenAction" => Some(&mut indicators.open_action),
            "AA" => Some(&mut indicators.additional_action),
            "Launch" => Some(&mut indicators.launch),
            "EmbeddedFile" => Some(&mut indicators.embedded),
            "RichMedia" => Some(&mut indicators.rich_media),
            _ => None,
        };
        if let Some(slot) = slot {
            slot.get_or_insert(token.offset as u64);
        }
        if name == "FT" || name == "AcroForm" {
            indicators.form_field = true;
        }
        if name == "URI"
            && let Some(value) = tokens.get(i + 1).and_then(token_text)
        {
            if indicators.action_urls.len() < MAX_URLS {
                indicators
                    .action_urls
                    .push((value.to_owned(), token.offset as u64));
            }
            add_url(urls, value, token.offset as u64);
        }
        if name == "Contents"
            && let Some(value) = tokens.get(i + 1).and_then(borrowed_token_text)
            && indicators.displays.len() < MAX_URLS
        {
            indicators
                .displays
                .push((object.number, object.generation, value, &object.references));
        }
    }
    if object_has_hidden_link(tokens) && indicators.hidden_links.len() < MAX_URLS {
        indicators.hidden_links.push(object.offset as u64);
    }
}

fn collect_decoded_names(
    bytes: &[u8],
    base: usize,
    indicators: &mut Indicators,
    urls: &mut Vec<PdfUrl>,
    text: &mut String,
) {
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor] == b'/' {
            let start = cursor;
            cursor += 1;
            let end = scan_regular(bytes, cursor);
            let name = decode_name(&bytes[cursor..end]);
            let slot = match name.as_str() {
                "JavaScript" | "JS" => Some(&mut indicators.javascript),
                "OpenAction" => Some(&mut indicators.open_action),
                "AA" => Some(&mut indicators.additional_action),
                "Launch" => Some(&mut indicators.launch),
                "EmbeddedFile" => Some(&mut indicators.embedded),
                "RichMedia" => Some(&mut indicators.rich_media),
                _ => None,
            };
            if let Some(slot) = slot {
                slot.get_or_insert((base + start) as u64);
            }
            if name == "URI"
                && let Some((value, _)) = next_text(bytes, end)
            {
                if indicators.action_urls.len() < MAX_URLS {
                    indicators
                        .action_urls
                        .push((value.clone(), (base + start) as u64));
                }
                add_url(urls, value, (base + start) as u64);
            }
            cursor = end;
        } else {
            cursor += 1;
        }
    }
    let decoded = String::from_utf8_lossy(bytes);
    append_text(text, &decoded);
    extract_urls(&decoded, base as u64, urls);
}

fn next_text(bytes: &[u8], mut cursor: usize) -> Option<(String, usize)> {
    while cursor < bytes.len() && is_space(bytes[cursor]) {
        cursor += 1;
    }
    match bytes.get(cursor).copied()? {
        b'(' => literal_string(bytes, cursor).ok(),
        b'<' if bytes.get(cursor + 1) != Some(&b'<') => hex_string(bytes, cursor).ok(),
        b'/' => {
            cursor += 1;
            let end = scan_regular(bytes, cursor);
            Some((decode_name(&bytes[cursor..end]), end))
        }
        _ => None,
    }
}

fn analyze_phishing(text: &str, urls: &[PdfUrl], signals: &Indicators, result: &mut PdfAnalysis) {
    if let Some(offset) = signals.javascript {
        result.finding(
            "javascript",
            20,
            Some(offset),
            "PDF contains a JavaScript action",
        );
    }
    // Opening a page destination or using routine additional actions alone is
    // not exploit evidence. Keep automatic-action context only when an active
    // capability corroborates it; typed navigation checks run separately.
    let active_content =
        signals.javascript.is_some() || signals.launch.is_some() || signals.rich_media.is_some();
    if let Some(offset) = signals.open_action
        && active_content
    {
        result.finding(
            "open_action",
            15,
            Some(offset),
            "PDF has an automatic OpenAction alongside active document content",
        );
    }
    if let Some(offset) = signals.additional_action
        && active_content
    {
        result.finding(
            "additional_action",
            10,
            Some(offset),
            "PDF has an additional action dictionary alongside active document content",
        );
    }
    if let Some(offset) = signals.launch {
        result.finding(
            "launch_action",
            35,
            Some(offset),
            "PDF contains a Launch action that can open an external payload",
        );
    }
    if let Some(offset) = signals.embedded
        && (signals.launch.is_some() || signals.javascript.is_some())
    {
        result.finding(
            "active_attachment",
            0,
            Some(offset),
            "Embedded file marker in a PDF containing active actions",
        );
    }
    // Attachments are routine PDF content. Executable-disguise checks above
    // require a typed file specification and a successfully decoded PE stream.
    if let Some(offset) = signals.rich_media {
        result.finding(
            "rich_media",
            10,
            Some(offset),
            "PDF contains RichMedia content",
        );
    }
    // Form submission is a normal PDF capability. Credential-field and
    // automatic whole-document disclosure checks require structured evidence
    // in the bounded action graph instead of scoring the name alone.

    let lowered = text.to_lowercase();
    let lure_terms = [
        "urgent",
        "invoice",
        "verify",
        "password",
        "bank",
        "banking",
        "account",
        "login",
        "sign in",
        "credential",
        "payment",
    ];
    let credential_terms = [
        "verify",
        "password",
        "bank",
        "banking",
        "account",
        "login",
        "sign in",
        "credential",
    ];
    let matched: Vec<&str> = lure_terms
        .iter()
        .copied()
        .filter(|term| contains_term(&lowered, term))
        .collect();
    let credential_count = credential_terms
        .iter()
        .filter(|term| contains_term(&lowered, term))
        .count();
    if matched.len() >= 2 && credential_count >= 1 && (!urls.is_empty() || signals.form_field) {
        result.finding(
            "credential_lure",
            25,
            None,
            format!(
                "PDF combines credential or banking language ({}) with a link or form",
                matched.join(", ")
            ),
        );
    }

    for url in urls {
        let Some(host) = url_host(&url.value) else {
            continue;
        };
        if is_ip_literal(host) {
            result.finding(
                "ip_url",
                20,
                Some(url.offset),
                "PDF link targets a numeric IPv4 or IPv6 address instead of a named host",
            );
        }
        if is_shortener(host) {
            result.finding(
                "shortener_url",
                15,
                Some(url.offset),
                "PDF link uses a URL-shortening service that obscures its destination",
            );
        }
        if is_lookalike(host) {
            result.finding(
                "lookalike_url",
                25,
                Some(url.offset),
                "PDF link uses a brand-like or homograph domain",
            );
        }
    }
    for (value, offset) in &signals.action_urls {
        let lower = value.trim().to_ascii_lowercase();
        let script_scheme = ["javascript:", "vbscript:", "data:"]
            .iter()
            .any(|scheme| lower.starts_with(scheme));
        if script_scheme || lower.starts_with("file:") && super::network::is_network_path(value) {
            result.finding(
                "active_uri",
                30,
                Some(*offset),
                "A PDF URI action uses a script, data or remote network-file scheme",
            );
        }
        if script_scheme {
            result.finding(
                "javascript_uri",
                20,
                Some(*offset),
                "A PDF link action contains a script-capable URI scheme",
            );
        }
        if authority_contains_userinfo(value) {
            result.finding(
                "url_userinfo",
                15,
                Some(*offset),
                "A PDF URI embeds user-information before the destination host",
            );
        }
        if let Some(host) = url_host(value)
            && !host.is_ascii()
        {
            result.finding(
                "homograph_url",
                25,
                Some(*offset),
                "A PDF URI uses a non-ASCII hostname that can visually impersonate a trusted domain",
            );
        }
    }
    for offset in &signals.hidden_links {
        result.finding(
            "hidden_link",
            20,
            Some(*offset),
            "A PDF link annotation uses a zero-area rectangle while carrying a URI action",
        );
    }
    for (display, target) in &signals.correlated_displays {
        if let (Some(shown), Some(target)) = (display_host(display), url_host(target))
            && !same_site(shown, target)
        {
            result.finding(
                "display_uri_mismatch",
                30,
                None,
                format!("Displayed destination {shown:?} differs from link target {target:?}"),
            );
        }
    }
}

fn authority_contains_userinfo(value: &str) -> bool {
    if !super::network::is_web_destination(value) {
        return false;
    }
    let Some(authority) = value.split_once("://").map(|(_, rest)| rest) else {
        return false;
    };
    let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
    authority.contains('@')
}

fn object_has_hidden_link(tokens: &[Token]) -> bool {
    let has_uri = tokens
        .iter()
        .any(|token| matches!(&token.value, Value::Name(name) if name == "URI"));
    if !has_uri {
        return false;
    }
    for (index, token) in tokens.iter().enumerate() {
        if !matches!(&token.value, Value::Name(name) if name == "Rect") {
            continue;
        }
        // A rectangle is exactly four numbers. Malformed repeated Rect keys
        // must not repeatedly collect the entire remaining object into a Vec.
        let Some(rect) = tokens.get(index + 1..index + 7) else {
            continue;
        };
        if matches!(rect[0].value, Value::ArrayStart)
            && matches!(rect[5].value, Value::ArrayEnd)
            && rect[1..5].iter().all(|token| {
                matches!(&token.value, Value::Word(value) if value.parse::<f64>() == Ok(0.0))
            })
        {
            return true;
        }
    }
    false
}

fn correlate_links<'a>(
    objects: &'a [Object],
    indicators: &mut Indicators<'a>,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), AnalysisError> {
    // Index once instead of scanning every URI for every display/reference.
    // Duplicate object identities cannot select an unambiguous link target.
    let mut index = std::collections::BTreeMap::new();
    for object in objects {
        index
            .entry((object.number, object.generation))
            .and_modify(|value| *value = None)
            .or_insert(Some(object));
    }
    let mut targets = std::collections::BTreeMap::<_, Vec<&str>>::new();
    let mut remaining_targets = MAX_URLS;
    for (key, object) in &index {
        let Some(object) = object else { continue };
        for pair in object.tokens.windows(2) {
            if cancelled() {
                return Err(AnalysisError::new(
                    object.offset as u64,
                    AnalysisErrorKind::Cancelled,
                    "PDF link analysis cancelled",
                ));
            }
            if matches!(&pair[0].value, Value::Name(name) if name == "URI")
                && let Value::Text(value) = &pair[1].value
            {
                remaining_targets = remaining_targets.checked_sub(1).ok_or_else(|| {
                    AnalysisError::limit(object.offset as u64, "PDF link target limit reached")
                })?;
                targets.entry(*key).or_default().push(value);
            }
        }
    }
    let mut remaining_work = MAX_TOKENS;
    let mut remaining_text = MAX_TEXT_BYTES * 4;
    for (number, generation, display, references) in &indicators.displays {
        if index
            .get(&(*number, *generation))
            .is_none_or(Option::is_none)
        {
            continue;
        }
        for key in std::iter::once(&(*number, *generation)).chain(references.iter()) {
            if cancelled() {
                return Err(AnalysisError::new(
                    0,
                    AnalysisErrorKind::Cancelled,
                    "PDF link analysis cancelled",
                ));
            }
            remaining_work = remaining_work.checked_sub(1).ok_or_else(|| {
                AnalysisError::limit(0, "PDF link correlation work limit reached")
            })?;
            let Some(values) = targets.get(key) else {
                continue;
            };
            for &target in values {
                remaining_text = remaining_text
                    .checked_sub(display.len().saturating_add(target.len()))
                    .ok_or_else(|| {
                        AnalysisError::limit(0, "PDF link correlation text limit reached")
                    })?;
                if indicators.correlated_displays.len() == MAX_URLS {
                    return Err(AnalysisError::limit(
                        0,
                        "PDF link correlation count limit reached",
                    ));
                }
                indicators.correlated_displays.push((display, target));
            }
        }
    }
    Ok(())
}

const MAX_XREF_ENTRIES: usize = 65_536;

fn parse_xref(bytes: &[u8], objects: &[Object]) -> Result<Vec<PdfXrefEntry>, AnalysisError> {
    let start = find_last(bytes, b"startxref")
        .ok_or_else(|| AnalysisError::malformed(0, "PDF startxref marker is missing"))?;
    let mut cursor = start + b"startxref".len();
    let pointer = next_pdf_field(bytes, &mut cursor)
        .and_then(parse_decimal)
        .ok_or_else(|| AnalysisError::malformed(start as u64, "PDF startxref offset is invalid"))?;
    let offset = usize::try_from(pointer)
        .ok()
        .filter(|offset| *offset < bytes.len())
        .ok_or_else(|| {
            AnalysisError::malformed(start as u64, "PDF xref offset is outside the file")
        })?;
    if bytes[offset..].starts_with(b"xref")
        && bytes
            .get(offset + 4)
            .is_none_or(|byte| is_space(*byte) || *byte == b'%')
    {
        return parse_classic_xref(bytes, offset);
    }
    let object = objects
        .iter()
        .find(|object| object.offset == offset)
        .ok_or_else(|| AnalysisError::malformed(offset as u64, "xref stream object is missing"))?;
    let type_is_xref = object.tokens.windows(2).any(|pair| {
        matches!(&pair[0].value, Value::Name(name) if name == "Type")
            && matches!(&pair[1].value, Value::Name(name) if name == "XRef")
    });
    if !type_is_xref {
        return Err(AnalysisError::malformed(
            offset as u64,
            "startxref does not point to an xref table or stream",
        ));
    }
    let stream = object
        .decoded
        .as_deref()
        .ok_or_else(|| AnalysisError::unsupported(offset as u64, "xref stream is not decoded"))?;
    parse_xref_stream(&object.tokens, stream, offset)
}

fn parse_classic_xref(bytes: &[u8], offset: usize) -> Result<Vec<PdfXrefEntry>, AnalysisError> {
    let mut cursor = offset + 4;
    let mut entries = Vec::new();
    loop {
        let field_offset = cursor;
        let field = next_pdf_field(bytes, &mut cursor).ok_or_else(|| {
            AnalysisError::malformed(field_offset as u64, "truncated classic xref table")
        })?;
        if field == b"trailer" {
            if entries.is_empty() {
                return Err(AnalysisError::malformed(
                    offset as u64,
                    "classic xref table has no entries",
                ));
            }
            return Ok(entries);
        }
        let first = parse_decimal(field).ok_or_else(|| {
            AnalysisError::malformed(field_offset as u64, "invalid xref subsection start")
        })?;
        let count_offset = cursor;
        let count = next_pdf_field(bytes, &mut cursor)
            .and_then(parse_decimal)
            .ok_or_else(|| {
                AnalysisError::malformed(count_offset as u64, "invalid xref subsection count")
            })?;
        let count = usize::try_from(count)
            .ok()
            .filter(|count| *count <= MAX_XREF_ENTRIES.saturating_sub(entries.len()))
            .ok_or_else(|| {
                AnalysisError::limit(count_offset as u64, "xref entry-count limit reached")
            })?;
        if first
            .checked_add(count as u64)
            .is_none_or(|end| end > u64::from(u32::MAX) + 1)
        {
            return Err(AnalysisError::malformed(
                field_offset as u64,
                "xref subsection object range overflows",
            ));
        }
        for relative in 0..count {
            let entry_offset = cursor;
            let file_offset = next_pdf_field(bytes, &mut cursor)
                .and_then(parse_decimal)
                .ok_or_else(|| {
                    AnalysisError::malformed(
                        entry_offset as u64,
                        "invalid classic xref file offset",
                    )
                })?;
            let generation = next_pdf_field(bytes, &mut cursor)
                .and_then(parse_decimal)
                .filter(|generation| *generation <= u64::from(u16::MAX))
                .ok_or_else(|| {
                    AnalysisError::malformed(entry_offset as u64, "invalid classic xref generation")
                })?;
            let state = next_pdf_field(bytes, &mut cursor).ok_or_else(|| {
                AnalysisError::malformed(entry_offset as u64, "missing classic xref entry state")
            })?;
            let kind = match state {
                b"n" => {
                    if file_offset >= bytes.len() as u64 {
                        return Err(AnalysisError::malformed(
                            entry_offset as u64,
                            "in-use xref offset is outside the file",
                        ));
                    }
                    1
                }
                b"f" => 0,
                _ => {
                    return Err(AnalysisError::malformed(
                        entry_offset as u64,
                        "invalid classic xref entry state",
                    ));
                }
            };
            entries.push(PdfXrefEntry {
                object_number: (first + relative as u64) as u32,
                kind,
                field2: file_offset,
                field3: generation,
            });
        }
    }
}

fn parse_xref_stream(
    tokens: &[Token],
    stream: &[u8],
    offset: usize,
) -> Result<Vec<PdfXrefEntry>, AnalysisError> {
    let widths = number_array(tokens, "W")?
        .ok_or_else(|| AnalysisError::malformed(offset as u64, "xref stream has no /W widths"))?;
    if widths.len() != 3 || widths.iter().any(|width| *width > 8) || widths.iter().sum::<u64>() == 0
    {
        return Err(AnalysisError::malformed(
            offset as u64,
            "xref stream /W widths are invalid",
        ));
    }
    let size = number_value(tokens, "Size")?
        .filter(|size| *size > 0 && *size <= u64::from(u32::MAX) + 1)
        .ok_or_else(|| AnalysisError::malformed(offset as u64, "xref stream /Size is invalid"))?;
    let ranges = number_array(tokens, "Index")?.unwrap_or_else(|| vec![0, size]);
    if ranges.is_empty() || !ranges.len().is_multiple_of(2) {
        return Err(AnalysisError::malformed(
            offset as u64,
            "xref stream /Index is invalid",
        ));
    }
    let stride = widths.iter().sum::<u64>() as usize;
    let mut total = 0usize;
    let mut previous_end = 0;
    for pair in ranges.chunks_exact(2) {
        let end = pair[0]
            .checked_add(pair[1])
            .filter(|end| *end <= size && pair[0] >= previous_end)
            .ok_or_else(|| {
                AnalysisError::malformed(
                    offset as u64,
                    "xref stream object ranges overflow, overlap or exceed /Size",
                )
            })?;
        previous_end = end;
        total = total
            .checked_add(usize::try_from(pair[1]).unwrap_or(usize::MAX))
            .filter(|count| *count <= MAX_XREF_ENTRIES)
            .ok_or_else(|| {
                AnalysisError::limit(offset as u64, "xref stream entry-count limit reached")
            })?;
    }
    let _required = total
        .checked_mul(stride)
        .filter(|length| *length <= stream.len())
        .ok_or_else(|| {
            AnalysisError::malformed(
                offset as u64,
                "xref stream is shorter than its declared entries",
            )
        })?;
    let mut entries = Vec::with_capacity(total);
    let mut cursor = 0usize;
    for pair in ranges.chunks_exact(2) {
        for object_number in pair[0]..pair[0] + pair[1] {
            let first = read_big_field(stream, &mut cursor, widths[0] as usize)?.unwrap_or(1); // A zero-width type field defaults to type 1.
            let second = read_big_field(stream, &mut cursor, widths[1] as usize)?.unwrap_or(0);
            let third = read_big_field(stream, &mut cursor, widths[2] as usize)?.unwrap_or(0);
            if first > 2 {
                return Err(AnalysisError::malformed(
                    offset as u64,
                    "xref stream has a reserved entry type",
                ));
            }
            entries.push(PdfXrefEntry {
                object_number: object_number as u32,
                kind: first as u8,
                field2: second,
                field3: third,
            });
        }
    }
    Ok(entries)
}

fn number_value(tokens: &[Token], name: &str) -> Result<Option<u64>, AnalysisError> {
    let Some(value) = stream_entry(tokens, name)? else {
        return Ok(None);
    };
    if let [
        Token {
            value: Value::Word(word),
            ..
        },
    ] = value
        && let Ok(number) = word.parse()
    {
        return Ok(Some(number));
    }
    Err(AnalysisError::malformed(
        value.first().map_or(0, |token| token.offset as u64),
        format!("PDF stream /{name} must be a nonnegative integer"),
    ))
}

fn number_array(tokens: &[Token], name: &str) -> Result<Option<Vec<u64>>, AnalysisError> {
    let Some(value) = stream_entry(tokens, name)? else {
        return Ok(None);
    };
    if let [
        Token {
            value: Value::ArrayStart,
            ..
        },
        contents @ ..,
        Token {
            value: Value::ArrayEnd,
            ..
        },
    ] = value
    {
        let values = contents
            .iter()
            .map(|token| match &token.value {
                Value::Word(word) => word.parse().ok(),
                _ => None,
            })
            .collect::<Option<Vec<u64>>>();
        if let Some(values) = values {
            return Ok(Some(values));
        }
    }
    Err(AnalysisError::malformed(
        value.first().map_or(0, |token| token.offset as u64),
        format!("PDF stream /{name} must be an array of nonnegative integers"),
    ))
}

fn read_big_field(
    bytes: &[u8],
    cursor: &mut usize,
    width: usize,
) -> Result<Option<u64>, AnalysisError> {
    if width == 0 {
        return Ok(None);
    }
    let end = cursor
        .checked_add(width)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| AnalysisError::malformed(*cursor as u64, "truncated xref stream entry"))?;
    let mut value = 0u64;
    for &byte in &bytes[*cursor..end] {
        value = (value << 8) | u64::from(byte);
    }
    *cursor = end;
    Ok(Some(value))
}

fn next_pdf_field<'a>(bytes: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    loop {
        while *cursor < bytes.len() && is_space(bytes[*cursor]) {
            *cursor += 1;
        }
        if bytes.get(*cursor) == Some(&b'%') {
            while *cursor < bytes.len() && !matches!(bytes[*cursor], b'\r' | b'\n') {
                *cursor += 1;
            }
            continue;
        }
        break;
    }
    if *cursor >= bytes.len() {
        return None;
    }
    let start = *cursor;
    while *cursor < bytes.len() && !is_space(bytes[*cursor]) && !is_delimiter(bytes[*cursor]) {
        *cursor += 1;
    }
    (*cursor > start).then_some(&bytes[start..*cursor])
}

fn parse_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

// Independent fixture checksum for the PDF stream tests.
#[cfg(test)]
fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in bytes.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn stream_data_start(bytes: &[u8], after_keyword: usize) -> usize {
    let mut at = after_keyword;
    if bytes.get(at) == Some(&b'\r') {
        at += 1;
        if bytes.get(at) == Some(&b'\n') {
            at += 1;
        }
    } else if bytes.get(at) == Some(&b'\n') {
        at += 1;
    }
    at
}

fn stream_bounds(
    bytes: &[u8],
    start: usize,
    declared: Option<usize>,
) -> Result<(usize, usize), AnalysisError> {
    if let Some(length) = declared {
        let end = start
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| {
                AnalysisError::malformed(start as u64, "PDF stream length exceeds file")
            })?;
        let mut after = end;
        if bytes.get(after) == Some(&b'\r') {
            after += 1;
            if bytes.get(after) == Some(&b'\n') {
                after += 1;
            }
        } else if bytes.get(after) == Some(&b'\n') {
            after += 1;
        }
        if bytes.get(after..after + 9) == Some(b"endstream")
            && bytes
                .get(after + 9)
                .is_none_or(|byte| is_delimiter_or_space(*byte))
        {
            return Ok((end, after + 9));
        }
        return Err(AnalysisError::malformed(
            end as u64,
            "PDF stream length does not match its endstream boundary",
        ));
    }
    let relative = bytes
        .get(start..)
        .and_then(|tail| find_word(tail, b"endstream"))
        .ok_or_else(|| {
            AnalysisError::malformed(start as u64, "PDF stream has no endstream marker")
        })?;
    let marker = start + relative;
    let mut end = marker;
    while end > start && matches!(bytes[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    Ok((end, marker + 9))
}

fn direct_stream_length(tokens: &[Token]) -> Result<Option<usize>, AnalysisError> {
    let Some(value) = stream_entry(tokens, "Length")? else {
        return Ok(None);
    };
    if value.len() == 3
        && value
            .first()
            .and_then(word_u32)
            .is_some_and(|number| number != 0)
        && value.get(1).and_then(word_u16).is_some()
        && is_word(&value[2], "R")
    {
        return Ok(None);
    }
    let [
        Token {
            value: Value::Word(length),
            offset,
        },
    ] = value
    else {
        return Err(AnalysisError::malformed(
            value.first().map_or(0, |token| token.offset as u64),
            "PDF stream length is not an integer or indirect reference",
        ));
    };
    let length = length.strip_prefix('+').unwrap_or(length);
    if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AnalysisError::malformed(
            *offset as u64,
            "PDF stream length is not a nonnegative integer",
        ));
    }
    length
        .parse::<usize>()
        .map(Some)
        .map_err(|_| AnalysisError::limit(*offset as u64, "PDF stream length integer overflow"))
}

/// Read key/value pairs at the stream dictionary's own depth. Name values and
/// keys inside metadata cannot masquerade as stream decoding instructions.
fn stream_entry<'a>(tokens: &'a [Token], key: &str) -> Result<Option<&'a [Token]>, AnalysisError> {
    if !matches!(
        tokens.first().map(|t| &t.value),
        Some(Value::DictionaryStart)
    ) {
        return Err(AnalysisError::malformed(0, "PDF stream lacks a dictionary"));
    }
    let mut found = None;
    let mut at = 1;
    while let Some(token) = tokens.get(at) {
        let name = match &token.value {
            Value::DictionaryEnd => return Ok(found),
            Value::Name(name) => name,
            _ => {
                return Err(AnalysisError::malformed(
                    token.offset as u64,
                    "invalid PDF stream dictionary key",
                ));
            }
        };
        let start = at + 1;
        at = start;
        let mut nesting = Vec::new();
        loop {
            let Some(value) = tokens.get(at) else {
                return Err(AnalysisError::malformed(
                    0,
                    "unterminated PDF stream dictionary value",
                ));
            };
            match value.value {
                Value::DictionaryStart | Value::ArrayStart => {
                    if nesting.len() == 64 {
                        return Err(AnalysisError::limit(
                            value.offset as u64,
                            "PDF stream dictionary nesting limit",
                        ));
                    }
                    nesting.push(matches!(value.value, Value::DictionaryStart));
                }
                Value::DictionaryEnd | Value::ArrayEnd => {
                    if nesting.pop() != Some(matches!(value.value, Value::DictionaryEnd)) {
                        return Err(AnalysisError::malformed(
                            value.offset as u64,
                            "unbalanced PDF stream dictionary value",
                        ));
                    }
                }
                _ => {}
            }
            at += 1;
            if nesting.is_empty() {
                break;
            }
        }
        if at == start + 1
            && tokens.get(start).and_then(word_u32).is_some()
            && tokens.get(at).and_then(word_u16).is_some()
            && tokens.get(at + 1).is_some_and(|t| is_word(t, "R"))
        {
            at += 2;
        }
        if name == key && found.replace(&tokens[start..at]).is_some() {
            return Err(AnalysisError::malformed(
                token.offset as u64,
                "duplicate PDF stream dictionary key",
            ));
        }
    }
    Err(AnalysisError::malformed(
        0,
        "unterminated PDF stream dictionary",
    ))
}

fn stream_filters(tokens: &[Token]) -> Result<Vec<&str>, AnalysisError> {
    let Some(value) = stream_entry(tokens, "Filter")? else {
        return Ok(Vec::new());
    };
    if value.len() == 1 && is_word(&value[0], "null") {
        return Ok(Vec::new());
    }
    if let [
        Token {
            value: Value::Name(name),
            ..
        },
    ] = value
    {
        return Ok(vec![name]);
    }
    if matches!(value.first().map(|t| &t.value), Some(Value::ArrayStart)) {
        let mut filters = Vec::new();
        for token in &value[1..] {
            match &token.value {
                Value::ArrayEnd => return Ok(filters),
                Value::Name(name) if filters.len() < 4 => filters.push(name.as_str()),
                _ => break,
            }
        }
    }
    Err(AnalysisError::unsupported(
        0,
        "PDF stream filter sequence is unsupported or exceeds four stages",
    ))
}

/// Every intermediate output shares the document budget. A failed pipeline is
/// never exposed as successfully decoded content to the exploit heuristics.
fn decode_stream(
    raw: &[u8],
    tokens: &[Token],
    used: &mut usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, AnalysisError> {
    let filters = stream_filters(tokens)?;
    let params = stream_entry(tokens, "DecodeParms")?;
    if params.is_some_and(|value| {
        !(value.len() == 1 && is_word(&value[0], "null")
            || matches!(
                value.first().map(|t| &t.value),
                Some(Value::DictionaryStart | Value::ArrayStart)
            ) && supported_decode_params(value))
    }) {
        return Err(AnalysisError::unsupported(
            0,
            "PDF stream predictors are unsupported",
        ));
    }
    let mut data = std::borrow::Cow::Borrowed(raw);
    for filter in &filters {
        let limit = MAX_STREAM_OUTPUT.min(MAX_TOTAL_DECODED.saturating_sub(*used));
        let output = match *filter {
            "FlateDecode" | "Fl" => deflate::decode_zlib(&data, limit, cancelled),
            "ASCIIHexDecode" | "AHx" => decode_ascii(&data, false, limit, cancelled),
            "ASCII85Decode" | "A85" => decode_ascii(&data, true, limit, cancelled),
            "RunLengthDecode" | "RL" => decode_run_length(&data, limit, cancelled),
            _ => {
                return Err(AnalysisError::unsupported(
                    0,
                    "unsupported PDF stream filter",
                ));
            }
        };
        let output = match output {
            Ok(output) => output,
            Err(error) => {
                // A corrupt compressed stream may consume its entire output
                // allowance before failing its checksum. Charge that allowance
                // so repeated failures cannot evade the shared work bound.
                *used += limit;
                return Err(error);
            }
        };
        *used += output.len();
        data = std::borrow::Cow::Owned(output);
    }
    if filters.is_empty() {
        if raw.len() > MAX_STREAM_OUTPUT.min(MAX_TOTAL_DECODED.saturating_sub(*used)) {
            return Err(AnalysisError::limit(
                0,
                "PDF decoded-stream budget exceeded",
            ));
        }
        *used += raw.len();
    }
    Ok(data.into_owned())
}

/// Decode only packet boundaries; a byte with value 128 inside a literal packet
/// is data. Reserve each packet against the same stream/document output caps.
fn decode_run_length(
    input: &[u8],
    limit: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, AnalysisError> {
    let mut output = Vec::new();
    let mut at = 0usize;
    while let Some(&control) = input.get(at) {
        if cancelled() {
            return Err(AnalysisError::new(
                at as u64,
                AnalysisErrorKind::Cancelled,
                "PDF stream decoding cancelled",
            ));
        }
        at += 1;
        if control == 128 {
            // PDF permits uninterpreted padding after the end-of-data marker.
            return Ok(output);
        }
        let length = if control < 128 {
            usize::from(control) + 1
        } else {
            257 - usize::from(control)
        };
        if length > limit.saturating_sub(output.len()) {
            return Err(AnalysisError::limit(
                at as u64 - 1,
                "PDF decoded-stream budget exceeded",
            ));
        }
        let stored = if control < 128 { length } else { 1 };
        let packet = input.get(at..at.saturating_add(stored)).ok_or_else(|| {
            AnalysisError::malformed(at as u64, "truncated PDF run-length packet")
        })?;
        if control < 128 {
            output.extend_from_slice(packet);
        } else {
            output.resize(output.len() + length, packet[0]);
        }
        at += stored;
    }
    Err(AnalysisError::malformed(
        at as u64,
        "missing PDF run-length end marker",
    ))
}

fn decode_ascii(
    input: &[u8],
    base85: bool,
    limit: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, AnalysisError> {
    let mut output = Vec::new();
    let mut group = [0u8; 5];
    let mut count = 0;
    let mut at = 0;
    let mut terminated = false;
    while at < input.len() {
        if at % 4096 == 0 && cancelled() {
            return Err(AnalysisError::new(
                at as u64,
                AnalysisErrorKind::Cancelled,
                "PDF stream decoding cancelled",
            ));
        }
        let byte = input[at];
        at += 1;
        if is_space(byte) {
            continue;
        }
        if (!base85 && byte == b'>') || (base85 && byte == b'~' && input.get(at) == Some(&b'>')) {
            at += usize::from(base85);
            terminated = true;
            break;
        }
        let mut decoded = [0u8; 4];
        let length;
        if base85 && byte == b'z' && count == 0 {
            length = 4;
        } else if base85 && (b'!'..=b'u').contains(&byte) {
            group[count] = byte - b'!';
            count += 1;
            if count != 5 {
                continue;
            }
            let value = group
                .iter()
                .fold(0u64, |v, &digit| v * 85 + u64::from(digit));
            let value = u32::try_from(value).map_err(|_| {
                AnalysisError::malformed(at as u64, "overflowing PDF ASCII85 group")
            })?;
            decoded = value.to_be_bytes();
            count = 0;
            length = 4;
        } else if !base85 && let Some(nibble) = hex_nibble(byte) {
            group[count] = nibble;
            count += 1;
            if count != 2 {
                continue;
            }
            decoded[0] = group[0] * 16 + group[1];
            count = 0;
            length = 1;
        } else {
            return Err(AnalysisError::malformed(
                at as u64 - 1,
                "invalid PDF ASCII stream encoding",
            ));
        }
        if length > limit.saturating_sub(output.len()) {
            return Err(AnalysisError::limit(
                at as u64,
                "PDF decoded-stream budget exceeded",
            ));
        }
        output.extend_from_slice(&decoded[..length]);
    }
    if !terminated || !input[at..].iter().all(|&b| is_space(b)) || base85 && count == 1 {
        return Err(AnalysisError::malformed(
            at as u64,
            "invalid PDF ASCII stream terminator or tail",
        ));
    }
    if count != 0 {
        let (decoded, length) = if base85 {
            group[count..].fill(84);
            let value = group
                .iter()
                .fold(0u64, |v, &digit| v * 85 + u64::from(digit));
            let value = u32::try_from(value)
                .map_err(|_| AnalysisError::malformed(at as u64, "overflowing PDF ASCII85 tail"))?;
            (value.to_be_bytes(), count - 1)
        } else {
            ([group[0] * 16, 0, 0, 0], 1)
        };
        if length > limit.saturating_sub(output.len()) {
            return Err(AnalysisError::limit(
                at as u64,
                "PDF decoded-stream budget exceeded",
            ));
        }
        output.extend_from_slice(&decoded[..length]);
    }
    Ok(output)
}

fn supported_decode_params(tokens: &[Token]) -> bool {
    // PNG/TIFF predictor transforms are deliberately left uninterpreted.
    !tokens.iter().enumerate().any(|(i, token)| {
        matches!(&token.value, Value::Name(name) if name == "Predictor")
            && tokens
                .get(i + 1)
                .and_then(word_u32)
                .is_some_and(|value| value > 1)
    })
}

fn references(tokens: &[Token]) -> Vec<(u32, u16)> {
    let mut found = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for triple in tokens.windows(3) {
        if let (Some(number), Some(generation), true) = (
            word_u32(&triple[0]),
            word_u16(&triple[1]),
            is_word(&triple[2], "R"),
        ) && found.len() < MAX_OBJECTS
            && seen.insert((number, generation))
        {
            found.push((number, generation));
        }
    }
    found
}

fn token_text(token: &Token) -> Option<String> {
    borrowed_token_text(token).map(str::to_owned)
}

fn borrowed_token_text(token: &Token) -> Option<&str> {
    match &token.value {
        Value::Text(text) | Value::Name(text) => Some(text),
        _ => None,
    }
}
fn word_u32(token: &Token) -> Option<u32> {
    if let Value::Word(word) = &token.value {
        word.parse().ok()
    } else {
        None
    }
}
fn word_u16(token: &Token) -> Option<u16> {
    if let Value::Word(word) = &token.value {
        word.parse().ok()
    } else {
        None
    }
}
fn is_word(token: &Token, expected: &str) -> bool {
    matches!(&token.value, Value::Word(word) if word == expected)
}

fn decode_name(raw: &[u8]) -> String {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#'
            && i + 2 < raw.len()
            && let (Some(high), Some(low)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2]))
        {
            decoded.push((high << 4) | low);
            i += 3;
            continue;
        }
        if raw[i] == b'\\'
            && i + 3 < raw.len()
            && raw[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            // As in literal strings, retain only the low eight bits of a
            // three-digit octal escape. Accumulate in u16 before narrowing.
            let value = u16::from(raw[i + 1] - b'0') * 64
                + u16::from(raw[i + 2] - b'0') * 8
                + u16::from(raw[i + 3] - b'0');
            decoded.push(value as u8);
            i += 4;
            continue;
        }
        decoded.push(raw[i]);
        i += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn literal_string(bytes: &[u8], start: usize) -> Result<(String, usize), AnalysisError> {
    let mut out = Vec::new();
    let mut at = start + 1;
    let mut depth = 1usize;
    while at < bytes.len() {
        let byte = bytes[at];
        at += 1;
        match byte {
            b'\\' => {
                let Some(&escaped) = bytes.get(at) else {
                    return Err(AnalysisError::malformed(
                        start as u64,
                        "truncated PDF string escape",
                    ));
                };
                at += 1;
                match escaped {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'\r' => {
                        if bytes.get(at) == Some(&b'\n') {
                            at += 1;
                        }
                    }
                    b'\n' => {}
                    b'0'..=b'7' => {
                        let mut value = escaped - b'0';
                        for _ in 0..2 {
                            if bytes.get(at).is_some_and(|b| (b'0'..=b'7').contains(b)) {
                                // PDF octal escapes retain their low eight bits.
                                value = value.wrapping_mul(8).wrapping_add(bytes[at] - b'0');
                                at += 1;
                            } else {
                                break;
                            }
                        }
                        out.push(value);
                    }
                    other => out.push(other),
                }
            }
            b'(' => {
                if depth >= MAX_LITERAL_NESTING {
                    return Err(AnalysisError::limit(
                        start as u64,
                        "PDF literal-string nesting limit reached",
                    ));
                }
                depth += 1;
                out.push(byte);
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((decode_pdf_text(&out, start)?, at));
                }
                out.push(byte);
            }
            other => out.push(other),
        }
        if out.len() > MAX_TEXT_BYTES {
            return Err(AnalysisError::limit(
                start as u64,
                "PDF literal string exceeds text limit",
            ));
        }
    }
    Err(AnalysisError::malformed(
        start as u64,
        "unterminated PDF literal string",
    ))
}

fn hex_string(bytes: &[u8], start: usize) -> Result<(String, usize), AnalysisError> {
    let mut nibbles = Vec::new();
    let mut at = start + 1;
    while at < bytes.len() {
        if bytes[at] == b'>' {
            if nibbles.len() % 2 != 0 {
                nibbles.push(0);
            }
            let decoded: Vec<u8> = nibbles
                .chunks_exact(2)
                .map(|pair| pair[0] << 4 | pair[1])
                .collect();
            return Ok((decode_pdf_text(&decoded, start)?, at + 1));
        }
        if !is_space(bytes[at]) {
            let nibble = hex_nibble(bytes[at]).ok_or_else(|| {
                AnalysisError::malformed(at as u64, "invalid hexadecimal PDF string")
            })?;
            nibbles.push(nibble);
            if nibbles.len() > MAX_TEXT_BYTES * 2 {
                return Err(AnalysisError::limit(
                    start as u64,
                    "PDF hex string exceeds text limit",
                ));
            }
        }
        at += 1;
    }
    Err(AnalysisError::malformed(
        start as u64,
        "unterminated PDF hex string",
    ))
}

fn scan_regular(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() && !is_space(bytes[at]) && !is_delimiter(bytes[at]) {
        at += 1;
    }
    at
}

fn decode_pdf_text(bytes: &[u8], offset: usize) -> Result<String, AnalysisError> {
    let big = bytes.starts_with(&[0xfe, 0xff]);
    let little = bytes.starts_with(&[0xff, 0xfe]);
    if big || little {
        if !bytes.len().is_multiple_of(2) {
            return Err(AnalysisError::malformed(
                offset as u64,
                "odd-length PDF Unicode string",
            ));
        }
        let units: Vec<_> = bytes[2..]
            .chunks_exact(2)
            .map(|pair| {
                if big {
                    u16::from_be_bytes([pair[0], pair[1]])
                } else {
                    u16::from_le_bytes([pair[0], pair[1]])
                }
            })
            .collect();
        String::from_utf16(&units)
            .map_err(|_| AnalysisError::malformed(offset as u64, "invalid PDF Unicode string"))
    } else {
        Ok(
            String::from_utf8_lossy(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes))
                .into_owned(),
        )
    }
}
fn is_space(byte: u8) -> bool {
    matches!(byte, 0 | 9 | 10 | 12 | 13 | 32)
}
fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn append_text(output: &mut String, value: &str) {
    let remaining = MAX_TEXT_BYTES.saturating_sub(output.len());
    if remaining == 0 {
        return;
    }
    let mut end = value.len().min(remaining);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    output.push_str(&value[..end]);
    output.push('\n');
}

fn add_url(urls: &mut Vec<PdfUrl>, value: String, offset: u64) {
    // PDF string delimiters have already been removed by the tokenizer.
    // Punctuation at the end of a typed path or fragment belongs to the URL.
    let value = value.trim();
    if value.len() > super::network::MAX_URL_BYTES || urls.len() >= MAX_URLS {
        return;
    }
    let mut value = value.to_owned();
    if !super::network::is_web_destination(&value) {
        // Defanged typed values remain useful inert evidence, provided the
        // complete value denotes one URL rather than prose or a broken target.
        let Some(candidate) = super::network::extract_urls(&value, 1).pop().filter(|url| {
            url.offset == 0
                && url.end == value.len()
                && super::network::is_web_destination(&url.value)
        }) else {
            return;
        };
        value = candidate.value;
    }
    if !urls
        .iter()
        .any(|url| url.value.eq_ignore_ascii_case(&value))
    {
        urls.push(PdfUrl { value, offset });
    }
}

fn extract_urls(text: &str, offset: u64, urls: &mut Vec<PdfUrl>) {
    for candidate in super::network::extract_urls(text, MAX_URLS.saturating_sub(urls.len())) {
        add_url(
            urls,
            candidate.value,
            offset.saturating_add(candidate.offset as u64),
        );
    }
}

fn contains_term(text: &str, term: &str) -> bool {
    text.match_indices(term).any(|(at, _)| {
        let ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-';
        let before = at == 0 || !ident(text.as_bytes()[at - 1]);
        let after = at + term.len() == text.len() || !ident(text.as_bytes()[at + term.len()]);
        before && after
    })
}

fn url_host(url: &str) -> Option<&str> {
    if !super::network::is_web_destination(url) {
        return None;
    }
    let authority = url.split_once("://")?.1.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let host = if let Some(literal) = authority.strip_prefix('[') {
        literal.split_once(']')?.0
    } else {
        authority.split(':').next()?
    }
    .trim_end_matches('.');
    (!host.is_empty()).then_some(host)
}

fn display_host(display: &str) -> Option<&str> {
    let start = display
        .find("https://")
        .or_else(|| display.find("http://"))?;
    let tail = &display[start..];
    url_host(tail)
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>().is_ok()
        || host.parse::<std::net::Ipv6Addr>().is_ok()
        || is_legacy_numeric_ipv4(host)
}

/// Browsers and URL libraries may interpret shortened, octal, or hexadecimal
/// IPv4 hosts as numeric addresses even though Rust's strict parser rejects
/// them. Treat only wholly numeric host spellings as IP destinations.
fn is_legacy_numeric_ipv4(host: &str) -> bool {
    let parts: Vec<_> = host.split('.').collect();
    !parts.is_empty()
        && parts.len() <= 4
        && parts.iter().all(|part| {
            if part.is_empty() {
                return false;
            }
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                return !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
            }
            if part.len() > 1 && part.starts_with('0') {
                return part.bytes().all(|byte| matches!(byte, b'0'..=b'7'));
            }
            part.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn is_shortener(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    [
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "rebrand.ly",
        "lnkd.in",
        "shorturl.at",
    ]
    .iter()
    .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

fn is_lookalike(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_lowercase();
    if host.starts_with("xn--") || host.split('.').any(|label| label.starts_with("xn--")) {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let domain = labels
        .get(labels.len().saturating_sub(2))
        .copied()
        .unwrap_or(&host);
    let compact: String = domain
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
    for brand in [
        "paypal",
        "microsoft",
        "google",
        "apple",
        "amazon",
        "facebook",
        "adobe",
    ] {
        if compact == brand
            || compact.starts_with(&format!("{brand}secure"))
            || compact.starts_with(&format!("{brand}login"))
        {
            continue;
        }
        if compact.contains(brand) || levenshtein_at_most_one(&compact, brand) {
            return true;
        }
    }
    false
}

fn levenshtein_at_most_one(left: &str, right: &str) -> bool {
    if left.len().abs_diff(right.len()) > 1 {
        return false;
    }
    let (mut i, mut j, mut edits) = (0, 0, 0);
    let a = left.as_bytes();
    let b = right.as_bytes();
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            i += 1;
            j += 1;
            continue;
        }
        edits += 1;
        if edits > 1 {
            return false;
        }
        if a.len() > b.len() {
            i += 1;
        } else if b.len() > a.len() {
            j += 1;
        } else {
            i += 1;
            j += 1;
        }
    }
    if i < a.len() || j < b.len() {
        edits += 1;
    }
    edits <= 1
}

fn same_site(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

fn find_last(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    bytes
        .windows(needle.len())
        .rposition(|window| window == needle)
}
fn find_word(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    bytes
        .windows(needle.len())
        .enumerate()
        .find_map(|(at, window)| {
            let before = at == 0 || is_delimiter_or_space(bytes[at - 1]);
            let after = bytes
                .get(at + needle.len())
                .is_none_or(|byte| is_delimiter_or_space(*byte));
            (window == needle && before && after).then_some(at)
        })
}
fn is_delimiter_or_space(byte: u8) -> bool {
    is_space(byte) || is_delimiter(byte)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod iteration55_tests;

#[cfg(test)]
mod iteration56_tests;

#[cfg(test)]
mod iteration60_tests;

#[cfg(test)]
mod attachment_tests {
    use super::*;

    #[test]
    fn every_three_digit_octal_escape_uses_its_low_byte_without_overflow() {
        for value in 0u16..512 {
            let mut bytes = crate::masked_bytes!([114, 6]).to_vec();
            for shift in [6, 3, 0] {
                bytes.push(b'0' + ((value >> shift) & 7) as u8);
            }
            bytes.push(b')');
            let (decoded, end) = literal_string(&bytes, 0).unwrap();
            assert_eq!(decoded, String::from_utf8_lossy(&[value as u8]));
            assert_eq!(end, bytes.len());
        }
    }

    #[test]
    fn embedded_file_pass_observes_cancellation_before_dictionary_work() {
        let bytes = super::super::test_support::deep::pdf(&[crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 100, 100
        ])]);
        let mut parser = Parser::new(&bytes, &|| false);
        let objects = parser.parse_objects().unwrap();
        let mut result = PdfAnalyzer::analyze(&bytes).unwrap();
        let error = inspect_embedded_executables(&objects, &mut result, &|| true).unwrap_err();
        assert_eq!(error.kind, AnalysisErrorKind::Cancelled);
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }
}

#[cfg(test)]
mod run_length_tests {
    use super::*;

    #[test]
    fn every_packet_width_obeys_exact_output_limits_and_literal_boundaries() {
        for length in 1..=128 {
            let mut encoded = vec![(length - 1) as u8];
            // An end marker occurring inside a literal packet is ordinary data.
            let literal = vec![128; length];
            encoded.extend_from_slice(&literal);
            encoded.push(128);
            assert_eq!(
                decode_run_length(&encoded, length, &|| false).unwrap(),
                literal
            );
            assert_eq!(
                decode_run_length(&encoded, length - 1, &|| false)
                    .unwrap_err()
                    .kind,
                AnalysisErrorKind::LimitExceeded
            );
        }
        for control in 129..=255 {
            let length = 257 - usize::from(control);
            let encoded = [control, 128, 128];
            assert_eq!(
                decode_run_length(&encoded, length, &|| false).unwrap(),
                vec![128; length]
            );
            assert_eq!(
                decode_run_length(&encoded, length - 1, &|| false)
                    .unwrap_err()
                    .kind,
                AnalysisErrorKind::LimitExceeded
            );
        }
        assert!(
            decode_run_length(&[128, 255], 0, &|| false)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn malformed_packets_cancellation_and_shared_document_budgets_are_explicit() {
        for encoded in [&[][..], &[255][..], &[1, 128][..], &[0, 128][..]] {
            assert_eq!(
                decode_run_length(encoded, 1024, &|| false)
                    .unwrap_err()
                    .kind,
                AnalysisErrorKind::Malformed
            );
        }
        let calls = std::cell::Cell::new(0);
        let cancelled = || {
            calls.set(calls.get() + 1);
            calls.get() == 2
        };
        assert_eq!(
            decode_run_length(&[255, 0, 255, 0, 128], 4, &cancelled)
                .unwrap_err()
                .kind,
            AnalysisErrorKind::Cancelled
        );
        let token = |value| Token { value, offset: 0 };
        let tokens = [
            token(Value::DictionaryStart),
            token(Value::Name("Filter".into())),
            token(Value::Name("RL".into())),
            token(Value::DictionaryEnd),
        ];
        let mut used = MAX_TOTAL_DECODED - 3;
        assert_eq!(
            decode_stream(&[254, 1, 128], &tokens, &mut used, &|| false).unwrap(),
            [1; 3]
        );
        assert_eq!(used, MAX_TOTAL_DECODED);
        assert_eq!(
            decode_stream(&[255, 1, 128], &tokens, &mut used, &|| false)
                .unwrap_err()
                .kind,
            AnalysisErrorKind::LimitExceeded
        );
        assert_eq!(used, MAX_TOTAL_DECODED);
    }
}

#[cfg(test)]
mod object_stream_tests {
    use super::*;

    fn object(bytes: &mut Vec<u8>, number: u32, body: &[u8]) -> usize {
        let offset = bytes.len();
        bytes.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(b"\nendobj\n");
        offset
    }

    fn xref_row(bytes: &mut Vec<u8>, kind: u8, offset: u32, generation: u16) {
        bytes.push(kind);
        bytes.extend_from_slice(&offset.to_be_bytes());
        bytes.extend_from_slice(&generation.to_be_bytes());
    }

    fn object_stream_pdf(payload: &[u8]) -> Vec<u8> {
        let mut bytes = b"%PDF-1.7\n".to_vec();
        let catalog = crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 21,
            42, 63, 52, 27, 57, 46, 51, 53, 52, 122, 111, 122, 106, 122, 8, 122, 100, 100
        ]);
        let mut contents = Vec::from(crate::masked_bytes!([
            102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 21, 56, 48, 9, 46, 55, 122, 117, 20, 122,
            107, 122, 117, 28, 51, 40, 41, 46, 122, 110, 122, 117, 22, 63, 52, 61, 46, 50, 122
        ]));
        contents.extend_from_slice(&(4 + payload.len()).to_string().into_bytes());
        contents.extend_from_slice(crate::masked_bytes!([
            122, 100, 100, 80, 41, 46, 40, 63, 59, 55, 80
        ]));
        contents.extend_from_slice(b"5 0 ");
        contents.extend_from_slice(payload);
        contents.extend_from_slice(b"\nendstream");
        let catalog_offset = object(&mut bytes, 1, catalog);
        let object_stream_offset = object(&mut bytes, 2, &contents);
        let xref_offset = bytes.len();
        let mut xref = Vec::with_capacity(42);
        xref_row(&mut xref, 0, 0, u16::MAX);
        xref_row(&mut xref, 1, catalog_offset as u32, 0);
        xref_row(&mut xref, 1, object_stream_offset as u32, 0);
        xref_row(&mut xref, 1, xref_offset as u32, 0);
        xref_row(&mut xref, 0, 0, 0);
        xref_row(&mut xref, 2, 2, 0);
        bytes.extend_from_slice(b"3 0 obj\n<< /Type /XRef /Size 6 /Root 1 0 R /W [1 4 2] /Index [0 6] /Length 42 >>\nstream\n");
        bytes.extend_from_slice(&xref);
        bytes.extend_from_slice(b"\nendstream\nendobj\n");
        bytes.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
        bytes
    }

    #[test]
    fn compressed_action_dictionaries_join_the_pdf_object_graph() {
        let active_name = crate::masked_bytes!([117, 16, 59, 44, 59, 9, 57, 40, 51, 42, 46]);
        let malicious = object_stream_pdf(active_name);
        let result = PdfAnalyzer::analyze(&malicious).unwrap();
        assert!(result.complete, "{:?}", result.issues);
        assert!(result.has_xref);
        assert!(result.objects.iter().any(|item| item.number == 5));
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.rule_id == "pdf.javascript")
        );
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.rule_id == "pdf.open_action")
        );

        let benign = object_stream_pdf(b"/Type /Page /Contents (annual report)");
        let result = PdfAnalyzer::analyze(&benign).unwrap();
        assert_eq!(result.object_streams, 1);
        assert!(result.complete, "{:?}", result.issues);
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }
}
