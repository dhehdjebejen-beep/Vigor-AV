//! Bounded, inert IOC candidate extraction. Presence alone never changes a score.
//! Wallet candidates are syntactic indicators, not checksum/ownership assertions.
use std::{
    borrow::Cow, collections::hash_map::RandomState, hash::BuildHasher, io::Write as _, net::IpAddr,
};

use crate::heuristics::assembly::{display_version, version as assembly_version};
use crate::parsers::script::{DecodedSource, MAX_SCRIPT_BYTES, ScriptAnalyzer, ScriptLanguage};

const MAX_INPUT: usize = 4 * 1024 * 1024;
const MAX_INDICATORS: usize = 256;
const MAX_VALUE: usize = 2048;
const MAX_DECODE_TEXT: usize = 256 * 1024;
const MAX_DECODE_SOURCES: usize = 128;
const MAX_BINARY_DECODE_RUNS: usize = 32;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum IndicatorKind {
    Url,
    Domain,
    Ip,
    Wallet,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
    /// `original`, `decoded`, or `document`; never an executable destination.
    pub source: &'static str,
    /// An index into `IocReport::decoded` for script transform records.
    pub decoded_source: Option<usize>,
    /// Original byte offset only when the source has an exact UTF-8 mapping.
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IocReport {
    pub indicators: Vec<Indicator>,
    pub decoded: Vec<DecodedSource>,
    /// False when input, normalized decoding, or output budgets limit coverage.
    pub complete: bool,
}

pub fn extract(bytes: &[u8]) -> IocReport {
    let input = &bytes[..bytes.len().min(MAX_INPUT)];
    // DOS headers resemble BOM-less UTF-16. Executable bytes are not one text
    // document: interpreting instruction words as Unicode invents domains and
    // sending the entire image to a script decoder wastes its shared budgets.
    if pe_image(input) {
        return extract_pe_strings(input, bytes.len() <= MAX_INPUT);
    }
    let (text, text_complete) = input_text(input);
    let original = complete_token_prefix(&text, bytes.len() <= MAX_INPUT && text_complete);
    // Lossy UTF-8 and wide text can expand beyond the decoder's own 4 MiB
    // UTF-8 ceiling. Apply that ceiling at a complete token boundary too;
    // letting the shared analyzer cut an encoded token can invent an endpoint.
    let mut decode_end = original.len().min(MAX_SCRIPT_BYTES);
    while !original.is_char_boundary(decode_end) {
        decode_end -= 1;
    }
    let terminal_complete = decode_end == original.len()
        || original[decode_end..].chars().next().is_some_and(separator);
    let decode_input = complete_token_prefix(&original[..decode_end], terminal_complete);
    // Unknown-language command scoring is unrelated to IOC candidates. Only
    // invoke the shared recursive analyzer when a supported transform can be
    // present; the preflight also runs on normalized UTF-16 text.
    // Never decode the partial token at the input ceiling: a cut base64/hex
    // value can otherwise decode into a plausible but incomplete endpoint.
    // Reuse normalized text instead of decoding wide input a second time.
    let script = may_decode(decode_input)
        .then(|| ScriptAnalyzer::analyze(decode_input.as_bytes(), ScriptLanguage::Unknown));
    let mut result = IocReport {
        complete: bytes.len() <= MAX_INPUT
            && text_complete
            && decode_end == original.len()
            && script.as_ref().is_none_or(|s| s.complete),
        ..IocReport::default()
    };
    let mut seen = Seen::new();
    extract_text(
        original,
        None,
        matches!(text, Cow::Borrowed(_)),
        &mut seen,
        &mut result,
    );
    let Some(script) = script else {
        return result;
    };
    let mut remaining = MAX_DECODE_TEXT;
    include_decoded(script.decoded_chain, &mut remaining, &mut seen, &mut result);
    result
}

fn include_decoded(
    sources: Vec<DecodedSource>,
    remaining: &mut usize,
    seen: &mut Seen,
    result: &mut IocReport,
) {
    let base = result.decoded.len();
    // The parent of an explicit XOR/inflate transform contains ciphertext or
    // compressed bytes, not a recovered text endpoint. Preserve its provenance
    // record while extracting from the resulting plaintext child.
    let mut binary_parents = [false; MAX_DECODE_SOURCES];
    for parent in sources
        .iter()
        .filter(|source| matches!(source.transform.as_str(), "xor" | "gzip"))
        .filter_map(|source| source.parent)
    {
        if let Some(flag) = binary_parents.get_mut(parent) {
            *flag = true;
        }
    }
    let available = MAX_DECODE_SOURCES - base;
    if sources.len() > available {
        result.complete = false;
    }
    for (local, mut source) in sources.into_iter().take(available).enumerate() {
        let index = base + local;
        // Each independently decoded binary string has its own local parents.
        // Rebase them only after checking that they refer to retained ancestors.
        if let Some(parent) = source.parent {
            if parent >= local {
                result.complete = false;
                break;
            }
            source.parent = Some(base + parent);
        }
        let size = source.text.len().min(8192).min(*remaining);
        let mut end = size;
        while !source.text.is_char_boundary(end) {
            end -= 1;
        }
        if end < source.text.len() {
            result.complete = false;
        }
        let terminal_token_complete =
            end == source.text.len() || source.text[end..].chars().next().is_some_and(separator);
        source.text.truncate(end);
        *remaining -= end;
        if !binary_parents[local] {
            extract_text(
                complete_token_prefix(&source.text, terminal_token_complete),
                Some(index),
                false,
                seen,
                result,
            );
        }
        result.decoded.push(source);
    }
}

fn pe_image(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
        && bytes.get(60..64).is_some_and(|offset| {
            let at = u32::from_le_bytes(offset.try_into().unwrap()) as usize;
            at.checked_add(4).and_then(|end| bytes.get(at..end)) == Some(b"PE\0\0".as_slice())
        })
}

// A printable run cannot turn arbitrary x86 words into Unicode host labels.
// ASCII and ASCII UTF-16 strings cover ordinary embedded network configs; no
// text is joined across binary separators or independently decoded strings.
fn printable(byte: u8) -> bool {
    byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// A bounded description of a printable PE run, without retaining/copying it.
struct PeDecodeCandidate {
    start: usize,
    end: usize,
    lane: Option<usize>,
    leading: usize,
    length: usize,
}

struct PeDecodeBudget {
    remaining: usize,
    input: usize,
    runs: usize,
}

impl PeDecodeBudget {
    fn include(&mut self, text: &str, seen: &mut Seen, result: &mut IocReport) {
        if self.runs >= MAX_BINARY_DECODE_RUNS
            || text.len() > MAX_DECODE_TEXT - self.input
            || result.decoded.len() >= MAX_DECODE_SOURCES
            || self.remaining == 0
        {
            result.complete = false;
            return;
        }
        self.runs += 1;
        self.input += text.len();
        let script = ScriptAnalyzer::analyze(text.as_bytes(), ScriptLanguage::Unknown);
        result.complete &= script.complete;
        include_decoded(script.decoded_chain, &mut self.remaining, seen, result);
    }
}

fn extract_pe_strings(input: &[u8], input_complete: bool) -> IocReport {
    let mut result = IocReport {
        complete: input_complete,
        ..IocReport::default()
    };
    let mut seen = Seen::new();
    let context = crate::heuristics::pe_context::StringContext::new(input);
    let mut budget = PeDecodeBudget {
        remaining: MAX_DECODE_TEXT,
        input: 0,
        runs: 0,
    };
    let mut speculative = Vec::new();
    let mut wide_text = String::new();
    let mut at = 0;
    while at < input.len() {
        if !printable(input[at]) {
            let Some(next) = input[at..].iter().position(|&byte| printable(byte)) else {
                break;
            };
            // Retain the byte before a printable run: it can start a big-endian
            // UTF-16 string. Padding needs no wide-string test at every byte.
            at += next.saturating_sub(1);
        }
        let start = at;
        let wide = input.get(at..at + 8).and_then(|prefix| {
            [0, 1].into_iter().find(|&lane| {
                prefix
                    .chunks_exact(2)
                    .all(|pair| printable(pair[lane]) && pair[1 - lane] == 0)
            })
        });
        let text = if let Some(lane) = wide {
            while input
                .get(at..at + 2)
                .is_some_and(|pair| printable(pair[lane]) && pair[1 - lane] == 0)
            {
                at += 2;
            }
            wide_text.clear();
            wide_text.extend(
                input[start..at]
                    .chunks_exact(2)
                    .map(|pair| char::from(pair[lane])),
            );
            wide_text.as_str()
        } else if printable(input[at]) {
            while at < input.len() && printable(input[at]) {
                at += 1;
            }
            std::str::from_utf8(&input[start..at]).expect("ASCII run")
        } else {
            at += 1;
            continue;
        };
        // An incomplete UTF-16 code unit or a non-ASCII continuation can be
        // part of the same host. Only an actual separator (or complete EOF)
        // proves that the final ASCII token ended here.
        let terminal_complete = if at == input.len() {
            input_complete
        } else if let Some(lane) = wide {
            input.get(at..at + 2).is_some_and(|pair| {
                let unit = u16::from_le_bytes([pair[lane], pair[1 - lane]]);
                char::from_u32(u32::from(unit)).is_some_and(separator)
                    // ASCII wide strings can have two plausible alignments in
                    // zero padding. In the big-endian interpretation the last
                    // ASCII padding byte plus U+0100's low byte looks like a
                    // NUL. Check the adjacent little-endian unit too, so that
                    // ambiguity cannot turn a Unicode host into a shorter URL.
                    && (lane == 0
                        || input.get(at + 1..at + 3).is_none_or(|alternate| {
                            char::from_u32(u32::from(u16::from_le_bytes([
                                alternate[0], alternate[1],
                            ])))
                            .is_some_and(separator)
                        }))
            })
        } else {
            input[at].is_ascii() && separator(char::from(input[at]))
        };
        let text = complete_token_prefix(text, terminal_complete);
        // The other end of a run also needs a real token boundary. A Unicode
        // label or instruction fragment can precede an ASCII host-like suffix;
        // neither a non-ASCII byte nor an incomplete UTF-16 unit proves a break.
        let initial_complete = if start == 0 {
            true
        } else if let Some(lane) = wide {
            start.checked_sub(2).is_some_and(|previous| {
                let pair = &input[previous..start];
                let unit = u16::from_le_bytes([pair[lane], pair[1 - lane]]);
                char::from_u32(u32::from(unit)).is_some_and(separator)
            })
        } else {
            input[start - 1].is_ascii() && ascii_separator(input[start - 1])
        };
        let leading = if initial_complete {
            0
        } else {
            text.find(separator).unwrap_or(text.len())
        };
        let text = &text[leading..];
        if text.len() < 4 {
            continue;
        }
        let first = result.indicators.len();
        let metadata = context
            .identifiers
            .as_ref()
            .is_some_and(|heap| heap.start <= start && at <= heap.end);
        // Wide runs can begin one zero byte before their little-endian value
        // when padding admits a big-endian interpretation of the same text.
        let version = context
            .versions
            .iter()
            .any(|value| value.start.saturating_sub(1) <= start && at <= value.end);
        // Tiny printable instruction fragments frequently resemble short DNS
        // names. Retain explicit URL/IP evidence while requiring a longer run
        // for a bare domain. CLR identifiers have a structural explanation.
        extract_text_with_context(
            text,
            None,
            wide.is_none(),
            if version {
                BareDomainPolicy::VersionValue
            } else if text.len() >= 8 && !metadata {
                BareDomainPolicy::PeString
            } else {
                BareDomainPolicy::None
            },
            &mut seen,
            &mut result,
        );
        for indicator in &mut result.indicators[first..] {
            if let Some(offset) = &mut indicator.offset {
                *offset += (start + leading) as u64;
            }
        }
        if metadata {
            continue;
        }
        match decode_hint(text, true) {
            DecodeHint::None => {}
            DecodeHint::Explicit => budget.include(text, &mut seen, &mut result),
            DecodeHint::Base64 => {
                // Export names, PDB paths and runtime metadata often resemble
                // base64. Defer these guesses so they cannot consume every
                // shared transform slot before an explicit XOR/hex/char-code
                // stager later in the image. Descriptors, work and output all
                // remain bounded; independently terminated runs never join.
                if speculative.len() >= MAX_BINARY_DECODE_RUNS || text.len() > MAX_DECODE_TEXT {
                    result.complete = false;
                } else {
                    speculative.push(PeDecodeCandidate {
                        start,
                        end: at,
                        lane: wide,
                        leading,
                        length: text.len(),
                    });
                }
            }
        }
    }
    for candidate in speculative {
        let bytes = &input[candidate.start..candidate.end];
        let text = if let Some(lane) = candidate.lane {
            wide_text.clear();
            wide_text.extend(bytes.chunks_exact(2).map(|pair| char::from(pair[lane])));
            wide_text.as_str()
        } else {
            std::str::from_utf8(bytes).expect("ASCII run")
        };
        budget.include(
            &text[candidate.leading..candidate.leading + candidate.length],
            &mut seen,
            &mut result,
        );
    }
    result
}

/// Fixed-storage index into retained indicators: each value is owned only by
/// the report. Randomized hashes select a slot, never establish equality.
/// At most 256 retained indicators leave this table at most half full.
struct Seen {
    slots: [usize; MAX_INDICATORS * 2],
    hash: RandomState,
}

impl Seen {
    fn new() -> Self {
        Self {
            slots: [usize::MAX; MAX_INDICATORS * 2],
            hash: RandomState::new(),
        }
    }

    fn vacancy(
        &self,
        kind: &IndicatorKind,
        source: Option<usize>,
        value: &str,
        indicators: &[Indicator],
    ) -> Option<usize> {
        let slot = self.hash.hash_one((kind, source, value)) as usize % self.slots.len();
        self.probe(slot, kind, source, value, indicators)
    }

    fn probe(
        &self,
        start: usize,
        kind: &IndicatorKind,
        source: Option<usize>,
        value: &str,
        indicators: &[Indicator],
    ) -> Option<usize> {
        for step in 0..self.slots.len() {
            let slot = (start + step) % self.slots.len();
            let Some(indicator) = indicators.get(self.slots[slot]) else {
                return Some(slot);
            };
            if indicator.kind == *kind
                && indicator.decoded_source == source
                && indicator.value == value
            {
                return None;
            }
        }
        None
    }
}

fn input_text(bytes: &[u8]) -> (Cow<'_, str>, bool) {
    let (payload, big_endian) = if bytes.starts_with(&[0xff, 0xfe]) {
        (&bytes[2..], false)
    } else if bytes.starts_with(&[0xfe, 0xff]) {
        (&bytes[2..], true)
    } else if bytes.len() >= 8 && bytes.chunks_exact(2).take(4).filter(|p| p[1] == 0).count() >= 3 {
        (bytes, false)
    } else if bytes.len() >= 8 && bytes.chunks_exact(2).take(4).filter(|p| p[0] == 0).count() >= 3 {
        (bytes, true)
    } else {
        return (String::from_utf8_lossy(bytes), true);
    };
    // Decode straight into UTF-8 rather than retaining a second input-sized
    // Vec<u16>. The standard iterator preserves lossy surrogate semantics.
    let units = payload.chunks_exact(2).map(|pair| {
        let pair = [pair[0], pair[1]];
        if big_endian {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }
    });
    let mut text = String::with_capacity(payload.len() / 2);
    text.extend(char::decode_utf16(units).map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)));
    // Dropping an incomplete code unit must not turn its preceding token into
    // a whole recovered endpoint. Its last byte could continue that same host.
    (Cow::Owned(text), payload.len().is_multiple_of(2))
}

fn may_decode(text: &str) -> bool {
    decode_hint(text, false) != DecodeHint::None
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DecodeHint {
    None,
    Base64,
    Explicit,
}

fn decode_hint(text: &str, prioritize_explicit: bool) -> DecodeHint {
    // A single lookup replaces repeated alphabet/case/digit classification
    // on the full input, including files that need no recursive decoding.
    const CLASSES: [u8; 256] = {
        let mut table = [0; 256];
        let mut byte = 0;
        while byte < table.len() {
            table[byte] = match byte as u8 {
                b'a'..=b'z' => 1,
                b'A'..=b'Z' => 2,
                b'0'..=b'9' => 4,
                b'+' | b'/' | b'=' => 8,
                b'-' | b'_' => 16,
                _ => 0,
            };
            byte += 1;
        }
        table
    };
    let bytes = text.as_bytes();
    let mut run = 0usize;
    let mut classes = 0;
    let mut quotes = false;
    let mut arrays = false;
    let mut escapes = 0;
    let mut base64 = false;
    // One shared pass handles common transform markers and base64 preflight.
    // Only quoted strings/arrays need a follow-up structural check; plain
    // endpoints and runtime metadata avoid seven independent full-text walks.
    for (at, &byte) in bytes.iter().enumerate() {
        let class = CLASSES[usize::from(byte)];
        if class != 0 {
            run += 1;
            classes |= class;
            // The decoder accepts unpadded lengths of 16, 18 and 19 as well.
            // Requiring 24 characters or a multiple of four loses compact
            // endpoint configurations before decoding can inspect them.
            if run >= 16 && (classes & 8 != 0 || classes & 7 == 7) {
                // Plain-text extraction only needs a yes/no preflight and can
                // return immediately. PE runs also need transform priority.
                if !prioritize_explicit {
                    return DecodeHint::Base64;
                }
                base64 = true;
            }
        } else {
            run = 0;
            classes = 0;
        }
        match byte {
            b'\'' | b'"' => quotes = true,
            b'[' => {
                arrays = true;
                if starts_ascii_case_insensitive(&bytes[at..], b"[char]") {
                    return DecodeHint::Explicit;
                }
            }
            b'(' => {
                arrays |= at != 0 && bytes[at - 1] == b'@';
                if bytes[..at]
                    .get(at.saturating_sub(3)..)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b"chr"))
                    || bytes[..at]
                        .get(at.saturating_sub(12)..)
                        .is_some_and(|s| s.eq_ignore_ascii_case(b"fromcharcode"))
                {
                    return DecodeHint::Explicit;
                }
            }
            b'-' if starts_ascii_case_insensitive(&bytes[at..], b"-bxor") => {
                return DecodeHint::Explicit;
            }
            b'\\' => {
                let width = match bytes.get(at + 1) {
                    Some(b'x' | b'X') => 2,
                    Some(b'u') => 4,
                    _ => continue,
                };
                if bytes
                    .get(at + 2..at + 2 + width)
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
                {
                    escapes += 1;
                    if escapes >= 2 {
                        return DecodeHint::Explicit;
                    }
                }
            }
            _ => {}
        }
    }
    if (quotes && (escapes != 0 || has_quoted_transform(text)))
        || (arrays && has_numeric_byte_array(bytes))
    {
        DecodeHint::Explicit
    } else if base64 {
        DecodeHint::Base64
    } else {
        DecodeHint::None
    }
}

fn has_quoted_transform(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let quote = bytes[at];
        if !matches!(quote, b'\'' | b'"') {
            at += 1;
            continue;
        }
        let start = at + 1;
        let mut end = start;
        while end < bytes.len() {
            if bytes[end] == b'\\' {
                end = (end + 2).min(bytes.len());
            } else if bytes[end] == quote {
                break;
            } else {
                end += 1;
            }
        }
        if end == bytes.len() {
            return false;
        }
        let value = &bytes[start..end];
        if value.len() >= 16
            && value
                .iter()
                .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
            && value.iter().filter(|b| b.is_ascii_hexdigit()).count() >= 16
        {
            return true;
        }
        // The shared concatenation decoder trims Unicode whitespace around
        // operators. Match that grammar without allocating normalized text;
        // an ASCII-only skip would hide otherwise supported transforms.
        let join = text[end + 1..].trim_start();
        if matches!(join.as_bytes().first(), Some(b'+' | b'&' | b'.'))
            && matches!(
                join[1..].trim_start().as_bytes().first(),
                Some(b'\'' | b'"')
            )
        {
            return true;
        }
        at = end + 1;
    }
    false
}

fn has_numeric_byte_array(bytes: &[u8]) -> bool {
    let mut closing = None;
    let mut commas = 0;
    let mut has_digit = false;
    for (at, &byte) in bytes.iter().enumerate() {
        if byte == b'[' || (byte == b'(' && at != 0 && bytes[at - 1] == b'@') {
            closing = Some(if byte == b'[' { b']' } else { b')' });
            commas = 0;
            has_digit = false;
        } else if closing.is_none() {
            continue;
        } else if Some(byte) == closing {
            if commas >= 5 && has_digit {
                return true;
            }
            closing = None;
        } else if byte.is_ascii_digit() {
            has_digit = true;
        } else if byte == b',' {
            commas += 1;
        } else if !(byte.is_ascii_hexdigit()
            || byte.is_ascii_whitespace()
            || matches!(byte, b'x' | b'X'))
        {
            closing = None;
        }
    }
    false
}

fn starts_ascii_case_insensitive(bytes: &[u8], needle: &[u8]) -> bool {
    bytes
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle))
}

/// A byte/preview limit can cut through a host or URL. Keep the bounded preview
/// as evidence, but extract only whole tokens so a partial endpoint is never
/// presented as one recovered from the input.
fn complete_token_prefix(text: &str, terminal_token_complete: bool) -> &str {
    if terminal_token_complete {
        text
    } else {
        text.rfind(separator).map_or("", |end| &text[..end])
    }
}

/// Include URLs recovered by format-aware parsers (including PDF streams).
/// Their container/decoded offsets are not claimed as exact URL byte offsets.
pub(crate) fn include_document_urls(out: &mut IocReport, urls: &[crate::PhishingIoc]) {
    let mut seen = Seen::new();
    for (index, indicator) in out.indicators.iter().take(MAX_INDICATORS).enumerate() {
        if let Some(slot) = seen.vacancy(
            &indicator.kind,
            indicator.decoded_source,
            &indicator.value,
            &out.indicators,
        ) {
            seen.slots[slot] = index;
        }
    }
    for url in urls {
        if url.value.len() > MAX_VALUE {
            out.complete = false;
            continue;
        }
        // Format parsers supply whole values, unlike the tokenized text path.
        // A valid authority cannot make whitespace/control-bearing document
        // data a complete URL; retain only unambiguous endpoint spellings.
        if url
            .value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            continue;
        }
        let Some(host) = url_host(&url.value) else {
            continue;
        };
        let first = out.indicators.len();
        add(IndicatorKind::Url, &url.value, None, None, &mut seen, out);
        host_indicator(&host, true, None, None, &mut seen, out);
        for indicator in &mut out.indicators[first..] {
            indicator.source = "document";
        }
    }
}

fn add(
    kind: IndicatorKind,
    value: &str,
    source: Option<usize>,
    offset: Option<u64>,
    seen: &mut Seen,
    out: &mut IocReport,
) {
    if value.is_empty() {
        return;
    }
    if value.len() > MAX_VALUE {
        out.complete = false;
        return;
    }
    let mut normalized = [0; 253];
    let value = if matches!(kind, IndicatorKind::Domain)
        && !value
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        if value.is_ascii() && value.len() <= normalized.len() {
            // Case variants in endpoint logs can miss the raw-token cache.
            // Normalize before lookup without allocating for every duplicate.
            let lower = &mut normalized[..value.len()];
            lower.copy_from_slice(value.as_bytes());
            lower.make_ascii_lowercase();
            Cow::Borrowed(std::str::from_utf8(lower).expect("ASCII domain"))
        } else {
            Cow::Owned(value.to_lowercase())
        }
    } else {
        Cow::Borrowed(value)
    };
    let Some(slot) = seen.vacancy(&kind, source, &value, &out.indicators) else {
        return;
    };
    if out.indicators.len() >= MAX_INDICATORS {
        out.complete = false;
        return;
    }
    let value = value.into_owned();
    seen.slots[slot] = out.indicators.len();
    out.indicators.push(Indicator {
        kind,
        value,
        source: if source.is_some() {
            "decoded"
        } else {
            "original"
        },
        decoded_source: source,
        offset,
    });
}

fn extract_text(
    text: &str,
    source: Option<usize>,
    exact: bool,
    seen: &mut Seen,
    out: &mut IocReport,
) {
    extract_text_with_context(text, source, exact, BareDomainPolicy::Any, seen, out);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BareDomainPolicy {
    Any,
    /// PE strings include namespaces, resource identifiers and filenames that
    /// look like multi-label hosts. Restrict bare candidates to common public
    /// or reserved suffixes with lowercase labels; explicit URLs and IP evidence
    /// remain unrestricted.
    PeString,
    /// A structurally validated FileVersion/ProductVersion string explains
    /// only a bare dotted quad; explicit network URLs still retain evidence.
    VersionValue,
    None,
}

impl BareDomainPolicy {
    fn allows_domain(self, host: &str) -> bool {
        match self {
            Self::Any => true,
            Self::PeString => {
                !host.bytes().any(|byte| byte.is_ascii_uppercase())
                    && has_common_network_suffix(host)
            }
            Self::None | Self::VersionValue => false,
        }
    }
}

fn extract_text_with_context(
    text: &str,
    source: Option<usize>,
    exact: bool,
    bare_domains: BareDomainPolicy,
    seen: &mut Seen,
    out: &mut IocReport,
) {
    // Find schemes within tokens as script assignments and HTML attributes may
    // precede a URL. Keep query delimiters (including '=' and '&') intact.
    // Repeated configuration/log tokens have identical candidates within this
    // source and context. A small borrowed cache avoids revalidating them.
    // The sampled slot is only an index: full equality is always required,
    // collisions merely evict entries, and no input-sized storage is retained.
    let mut recent = [None; 32];
    for (start, raw) in tokens(text) {
        // DNS, IPv4 and URLs require a dot or colon; wallet spellings need at
        // least 26 bytes. Ordinary PE/runtime words can skip authority parsing
        // and the duplicate cache entirely. Assignments remain intact here.
        if raw.len() < 26 && !raw.as_bytes().iter().any(|b| matches!(b, b'.' | b':')) {
            continue;
        }
        // PE assembly metadata supplies context for this exact token only.
        // Parse its bounded tag once, before duplicate lookup: a
        // later bare endpoint with the same spelling must remain observable.
        let identity = (bare_domains != BareDomainPolicy::Any)
            .then(|| pe_metadata_attribute(text, start, raw))
            .flatten();
        if raw.len() >= 4 {
            let bytes = raw.as_bytes();
            let head = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            let tail = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
            let slot = ((head ^ tail.rotate_left(11) ^ bytes.len() as u32)
                .wrapping_mul(0x9e37_79b9)
                >> 27) as usize;
            if recent[slot] == Some(raw) {
                continue;
            }
            if identity.is_none() {
                recent[slot] = Some(raw);
            }
        }
        if let Some(colon) = raw.find("://") {
            // A URI owns its query and fragment as well as its path. Falling
            // through on an unsupported scheme would reinterpret the last
            // `=host` query field as an independent bare endpoint.
            let Some(at) = url_start(raw, colon) else {
                continue;
            };
            let url = raw[at..].trim_end_matches(['.', ',', ';']);
            if url.len() > MAX_VALUE {
                out.complete = false;
                continue;
            }
            let Some(host) = url_host(url) else {
                continue;
            };
            let offset = exact.then_some((start + at) as u64);
            add(IndicatorKind::Url, url, source, offset, seen, out);
            let host_offset = exact.then_some((start + at + host.offset) as u64);
            host_indicator(&host, true, source, host_offset, seen, out);
            continue;
        }
        let token = raw.trim_matches('.');
        if token.is_empty() {
            continue;
        }
        let assigned = if let Some((prefix, host)) = token.rsplit_once('=') {
            // The last assignment can belong to a filename or a local URI's
            // query/fragment. Its path does not establish a new host boundary.
            // Explicit network URLs were handled above and own their queries.
            if local_path_prefix(prefix) {
                continue;
            }
            host
        } else {
            token
        };
        let candidate = if let Some((userinfo, host)) = assigned.rsplit_once('@') {
            if !valid_userinfo(userinfo) {
                continue;
            }
            host
        } else {
            assigned
        };
        let leading = raw.len() - raw.trim_start_matches('.').len();
        let offset = exact.then(|| (start + leading + token.len() - candidate.len()) as u64);
        // A raw IPv6 address has colons without a port delimiter. Bracketed
        // addresses and ordinary host:port tokens share authority validation.
        let ipv6 = (candidate.contains(':') && !candidate.starts_with('['))
            .then(|| candidate.parse::<std::net::Ipv6Addr>().ok())
            .flatten();
        let host = if let Some(ip) = ipv6 {
            Some(Host {
                value: candidate,
                offset: 0,
                kind: HostKind::Ip(IpAddr::V6(ip)),
            })
        } else {
            split_host_port(candidate, false, bare_domains)
        };
        if let Some(host) = host.filter(|host| match host.kind {
            HostKind::Ip(IpAddr::V4(_)) => {
                bare_domains != BareDomainPolicy::VersionValue
                    && identity != Some(IdentityAttribute::DisplayVersion)
                    && (identity != Some(IdentityAttribute::Version) || host.value != raw)
            }
            HostKind::Ip(_) => true,
            HostKind::Domain => identity != Some(IdentityAttribute::Name) || host.value != raw,
            HostKind::Local => false,
        }) {
            host_indicator(
                &host,
                false,
                source,
                offset.map(|at| at + host.offset as u64),
                seen,
                out,
            );
        }
        if is_wallet(candidate) {
            add(IndicatorKind::Wallet, candidate, source, offset, seen, out);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IdentityAttribute {
    Name,
    Version,
    DisplayVersion,
}

/// Dotted assembly names and versions resemble DNS names and IPv4 addresses.
/// Complete, bounded assembly display names and assemblyIdentity/bindingRedirect
/// tags explain only their exact values. Explicit URLs and unrelated attributes
/// retain their candidates; no publisher names or paths are trusted.
fn pe_metadata_attribute(text: &str, start: usize, raw: &str) -> Option<IdentityAttribute> {
    if display_version(text, start, raw) {
        return Some(IdentityAttribute::DisplayVersion);
    }
    pe_xml_attribute(text, start, raw)
}

fn pe_xml_attribute(text: &str, start: usize, raw: &str) -> Option<IdentityAttribute> {
    let before = &text[..start];
    let Some(quote @ (b'\'' | b'"')) = before.as_bytes().last().copied() else {
        return None;
    };
    if text.as_bytes().get(start + raw.len()) != Some(&quote) {
        return None;
    }
    let assignment = before[..before.len() - 1].trim_end().strip_suffix('=')?;
    let assignment = assignment.trim_end();
    let (attribute_name, element) = ["version", "name", "oldVersion", "newVersion"]
        .into_iter()
        .find_map(|name| assignment.strip_suffix(name).map(|element| (name, element)))?;
    let attribute = if attribute_name == "name" {
        IdentityAttribute::Name
    } else {
        IdentityAttribute::Version
    };
    if !element
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_whitespace)
    {
        return None;
    }
    // Untrusted input can repeat version assignments without any XML tag.
    // Bound the backward context scan rather than walking a growing prefix for
    // every token. Oversized/ambiguous elements simply retain their candidates.
    let distance = element
        .as_bytes()
        .iter()
        .rev()
        .take(4096)
        .position(|&byte| matches!(byte, b'<' | b'>'))?;
    let open = element.len() - distance - 1;
    if element.as_bytes()[open] != b'<' {
        return None;
    }
    let element = &element[open + 1..];
    let name_end = element.find([' ', '\t', '\r', '\n'])?;
    let name = &element[..name_end];
    // Windows manifests may qualify this element with an XML namespace
    // prefix. Accept exactly one syntactically valid prefix; suffix/substring
    // matches or malformed QNames cannot explain away network evidence.
    let local_name = if let Some((prefix, local_name)) = name.split_once(':') {
        if !prefix
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
            || !prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return None;
        }
        local_name
    } else {
        name
    };
    let redirect = local_name == "bindingRedirect";
    if !matches!(
        (local_name, attribute_name),
        ("assemblyIdentity", "name" | "version") | ("bindingRedirect", "oldVersion" | "newVersion")
    ) {
        return None;
    }
    // Validate the entire bounded start tag, including attributes after the
    // candidate. An unfinished tag or a later duplicate cannot explain an IP.
    // No XML expansion, publisher names or path allowlists are involved.
    let bounded_end = text.len().min(open + 4096);
    let mut end = bounded_end;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let tag_end = end;
    let mut remaining = &text[open + 1 + name_end..end];
    let mut names = [""; 32];
    let mut used = 0;
    let mut found = false;
    let mut old_version = None;
    let mut new_version = None;
    loop {
        let trimmed = remaining.trim_start_matches([' ', '\t', '\r', '\n']);
        if trimmed.starts_with('>') || trimmed.starts_with("/>") {
            return (found && (!redirect || old_version.is_some() && new_version.is_some()))
                .then_some(attribute);
        }
        if trimmed.len() == remaining.len() {
            return None;
        }
        if trimmed.is_empty() {
            return None;
        }
        let first = trimmed.as_bytes()[0];
        if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b':')) {
            return None;
        }
        let name_end = trimmed
            .bytes()
            .position(|byte| !(byte.is_ascii_alphanumeric() || b"_:.-".contains(&byte)))
            .unwrap_or(trimmed.len());
        let name = &trimmed[..name_end];
        if used == names.len() || names[..used].contains(&name) {
            return None;
        }
        names[used] = name;
        used += 1;
        let value = trimmed[name_end..]
            .trim_start_matches([' ', '\t', '\r', '\n'])
            .strip_prefix('=')?;
        let value = value.trim_start_matches([' ', '\t', '\r', '\n']);
        let Some(quote @ (b'\'' | b'"')) = value.as_bytes().first() else {
            return None;
        };
        let end = value.as_bytes()[1..]
            .iter()
            .position(|byte| byte == quote)?;
        let content = &value[1..end + 1];
        if content.contains('<') {
            return None;
        }
        if redirect {
            match name {
                "oldVersion" => old_version = Some(assembly_version_range(content)?),
                "newVersion" => new_version = Some(assembly_version(content)?),
                _ => {}
            }
        }
        if name == attribute_name {
            // Equal text in a different attribute is insufficient. Match the
            // precise value span that the tokenizer supplied to this call.
            found = content == raw && tag_end - value.len() + 1 == start;
        }
        remaining = &value[end + 2..];
    }
}

fn assembly_version_range(value: &str) -> Option<([u16; 4], [u16; 4])> {
    let (low, high) = value.split_once('-').unwrap_or((value, value));
    let low = assembly_version(low)?;
    let high = assembly_version(high)?;
    (low <= high).then_some((low, high))
}

fn has_common_network_suffix(host: &str) -> bool {
    // This favors precision for unqualified PE strings. Explicit URLs are
    // handled earlier and remain eligible for any host accepted by the parser.
    // Reserved suffixes retain deterministic synthetic IOC coverage.
    const SUFFIXES: &[&str] = &[
        "ac", "academy", "agency", "ai", "app", "asia", "at", "au", "be", "biz", "blog", "br",
        "ca", "cc", "ch", "cl", "cloud", "club", "cn", "co", "com", "company", "de", "dev", "dk",
        "edu", "email", "es", "eu", "example", "fi", "fm", "fr", "fun", "games", "global", "gov",
        "gr", "hk", "hu", "id", "ie", "in", "info", "int", "invalid", "io", "ir", "is", "it", "jp",
        "kr", "life", "live", "local", "me", "media", "mil", "mobi", "mx", "name", "net", "news",
        "nl", "no", "online", "org", "page", "pe", "pl", "pro", "pt", "pub", "py", "re", "ro",
        "rs", "ru", "sa", "se", "shop", "site", "sk", "space", "store", "tech", "test", "tk",
        "today", "top", "tr", "travel", "tv", "tw", "ua", "uk", "us", "xyz", "za", "zip",
    ];
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    suffix_in(suffix, SUFFIXES)
}

fn separator(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '"' | '\'' | '<' | '>' | '`' | ',' | ';' | '(' | ')' | '{' | '}'
        )
}

fn tokens(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        let mut start = offset;
        while offset < text.len() {
            let byte = text.as_bytes()[offset];
            let (split, width) = if byte.is_ascii() {
                (ascii_separator(byte), 1)
            } else {
                let ch = text[offset..].chars().next().unwrap();
                (separator(ch), ch.len_utf8())
            };
            if split && start < offset {
                let end = offset;
                offset += width;
                return Some((start, &text[start..end]));
            }
            offset += width;
            if split {
                start = offset;
            }
        }
        (start < offset).then(|| (start, &text[start..offset]))
    })
}

fn ascii_separator(byte: u8) -> bool {
    byte <= b' '
        || byte == 0x7f
        || matches!(
            byte,
            b'"' | b'\'' | b'<' | b'>' | b'`' | b',' | b';' | b'(' | b')' | b'{' | b'}'
        )
}

fn host_indicator(
    host: &Host<'_>,
    explicit_url: bool,
    source: Option<usize>,
    offset: Option<u64>,
    seen: &mut Seen,
    out: &mut IocReport,
) {
    match host.kind {
        // The standard IPv4 parser already requires canonical decimal octets.
        // Borrow those bytes so duplicate addresses do not allocate a String.
        HostKind::Ip(IpAddr::V4(_)) => {
            add(IndicatorKind::Ip, host.value, source, offset, seen, out);
        }
        HostKind::Ip(ip) => {
            // Even an IPv4-mapped IPv6 spelling fits in 45 ASCII bytes. Format
            // into fixed storage before the borrowed deduplication lookup.
            let mut buffer = [0; 45];
            let capacity = buffer.len();
            let mut available = buffer.as_mut_slice();
            write!(available, "{ip}").expect("IP address fits in 45 bytes");
            let length = capacity - available.len();
            let value = std::str::from_utf8(&buffer[..length]).expect("IP address is ASCII");
            add(IndicatorKind::Ip, value, source, offset, seen, out);
        }
        HostKind::Domain if explicit_url || !is_file_suffix(host.value) => {
            add(IndicatorKind::Domain, host.value, source, offset, seen, out);
        }
        _ => {}
    }
}

fn parse_ip(host: &str) -> Option<IpAddr> {
    // DNS labels overwhelmingly begin with letters and contain no colon.
    // Avoid running both IP parsers for every ordinary word or domain.
    (host.contains(':') || host.as_bytes().first().is_some_and(u8::is_ascii_digit))
        .then(|| host.parse().ok())
        .flatten()
}

struct Host<'a> {
    value: &'a str,
    offset: usize,
    kind: HostKind,
}

#[derive(Clone, Copy)]
enum HostKind {
    Ip(IpAddr),
    Domain,
    Local,
}

fn url_host(url: &str) -> Option<Host<'_>> {
    let (scheme, rest) = url.split_once("://")?;
    if !network_scheme(scheme) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    // Backslashes are path separators for browser-style network URLs, but
    // other clients treat them literally. In particular, `host\@other` must
    // not assert `other` as the endpoint. Keep ambiguous authorities inert.
    // Validate userinfo too: dropping everything before the last '@' used to
    // turn malformed configs and Windows paths into plausible host evidence.
    if authority.contains('\\') {
        return None;
    }
    let host_port = if let Some((userinfo, host_port)) = authority.rsplit_once('@') {
        if !valid_userinfo(userinfo) {
            return None;
        }
        host_port
    } else {
        authority
    };
    let mut host = split_host_port(host_port, true, BareDomainPolicy::Any)?;
    host.offset += scheme.len() + 3 + authority.len() - host_port.len();
    Some(host)
}

fn valid_userinfo(userinfo: &str) -> bool {
    let mut bytes = userinfo.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !(byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&byte)) {
            return false;
        }
    }
    true
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn split_host_port(
    authority: &str,
    allow_local: bool,
    bare_domains: BareDomainPolicy,
) -> Option<Host<'_>> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']')?;
        let ip = host.parse::<std::net::Ipv6Addr>().ok()?;
        if !(suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port)) {
            return None;
        }
        return Some(Host {
            value: host,
            offset: 1,
            kind: HostKind::Ip(IpAddr::V6(ip)),
        });
    }
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') || !valid_port(port) {
            return None;
        }
        host
    } else {
        authority
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    // Validate and classify once. URL parsing and indicator insertion share
    // this result instead of repeating IP parsing and DNS label validation.
    let kind = if let Some(ip) = parse_ip(host) {
        HostKind::Ip(ip)
    // Most PE identifier strings fail their context's cheap suffix/case gate.
    // Avoid validating all DNS labels only to discard the same candidate later.
    // Explicit URLs use Any, so their hosts retain the full syntax validation.
    } else if bare_domains.allows_domain(host) && is_domain(host) {
        HostKind::Domain
    } else if allow_local
        && !host.is_empty()
        && host.len() <= 63
        && !host.starts_with('-')
        && !host.ends_with('-')
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && host.bytes().any(|b| b.is_ascii_alphabetic())
    {
        HostKind::Local
    } else {
        return None;
    };
    Some(Host {
        value: host,
        offset: 0,
        kind,
    })
}

fn url_start(token: &str, colon: usize) -> Option<usize> {
    // Search the delimiter first, so ordinary tokens do not repeatedly test
    // scheme prefixes. Every returned index remains a UTF-8 boundary.
    // The first URI scheme owns this token. A nested network-looking string in
    // an unsupported URI's path cannot establish a separate endpoint.
    // Socket and WebSocket endpoints also occur in static beacon configs.
    // Their presence remains unscored, just like HTTP URLs.
    let prefix = &token[..colon];
    let at = prefix
        .rfind(|ch: char| !(ch.is_alphanumeric() || matches!(ch, '+' | '-' | '.' | '_')))
        .map_or(0, |at| at + prefix[at..].chars().next().unwrap().len_utf8());
    // A local path can contain a network-looking suffix. Its separators do
    // not establish a new endpoint, even after an assignment in the filename.
    if local_path_prefix(&token[..at]) {
        return None;
    }
    network_scheme(&token[at..colon]).then_some(at)
}

fn local_path_prefix(prefix: &str) -> bool {
    // Drive-relative paths (C:filename) need no slash. An assignment in such
    // a filename, including path=C:filename=host, cannot establish a beacon.
    // Inspect assignment components without allocating or rejecting ordinary
    // endpoint: and config= URL prefixes.
    prefix.contains(['/', '\\'])
        || prefix.contains(':')
            && (prefix.split('=').any(|component| {
                let Some((owner, _)) = component.split_once(':') else {
                    return false;
                };
                // NTFS stream names may contain assignments even when their
                // owning filename has no directory or drive prefix. Only
                // known file suffixes supply this context; .com/.net hosts
                // remain eligible for explicit network configurations.
                (owner.len() == 1 && owner.as_bytes()[0].is_ascii_alphabetic())
                    || (owner.contains('.') && is_file_suffix(owner))
            }) || uri_owns_parameters(prefix))
}

fn uri_owns_parameters(prefix: &str) -> bool {
    // A URI owns its query/fragment without requiring // (for example a
    // Windows resource URI). Inspect the whole prefix before the delimiter:
    // '=' inside an opaque resource name must not sever that ownership. Each
    // byte is visited a fixed number of times even for adversarial input.
    let Some((before, _)) = prefix.rsplit_once(['?', '#']) else {
        return false;
    };
    before.split('=').any(|component| {
        component
            .split_once(':')
            .is_some_and(|(owner, _)| uri_scheme(owner))
    })
}

fn uri_scheme(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn network_scheme(scheme: &str) -> bool {
    let known: &[&str] = match scheme.len() {
        2 => &["ws"],
        3 => &["ftp", "wss", "tcp", "udp"],
        4 => &["http"],
        5 => &["https"],
        _ => return false,
    };
    known.iter().any(|known| scheme.eq_ignore_ascii_case(known))
}

fn is_file_suffix(host: &str) -> bool {
    // These are common PE/.NET/build filenames, not delegated domain suffixes.
    // Real TLDs also used as extensions (.com/.net/.rs/.py/.zip) stay eligible.
    const SUFFIXES: &[&str] = &[
        "bak",
        "bin",
        "cache",
        "class",
        "config",
        "cpl",
        "cpp",
        "cs",
        "csproj",
        "csv",
        "cxx",
        "dat",
        "dex",
        "dll",
        "drv",
        "editorconfig",
        "exe",
        "exp",
        "hpp",
        "hta",
        "hxx",
        "idb",
        "ilk",
        "ini",
        "iobj",
        "ipdb",
        "js",
        "jse",
        "json",
        "lib",
        "lock",
        "log",
        "manifest",
        "mui",
        "natvis",
        "nupkg",
        "nuspec",
        "obj",
        "ocx",
        "pch",
        "pdb",
        "props",
        "res",
        "resources",
        "resx",
        "rlib",
        "rmeta",
        "scr",
        "sln",
        "snupkg",
        "suo",
        "sys",
        "targets",
        "tlog",
        "tmp",
        "toml",
        "ts",
        "tsv",
        "txt",
        "vbe",
        "vbs",
        "vsix",
        "wasm",
        "wixobj",
        "wixpdb",
        "wsf",
        "wsh",
        "xaml",
        "xml",
        "yaml",
        "yml",
    ];
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    suffix_in(suffix, SUFFIXES)
}

fn suffix_in(suffix: &str, sorted: &[&str]) -> bool {
    let mut buffer = [0; 12];
    let Some(lower) = buffer.get_mut(..suffix.len()).filter(|_| suffix.is_ascii()) else {
        return false;
    };
    lower.copy_from_slice(suffix.as_bytes());
    lower.make_ascii_lowercase();
    sorted
        .binary_search(&std::str::from_utf8(lower).expect("ASCII suffix"))
        .is_ok()
}

fn is_domain(value: &str) -> bool {
    if value.len() > 253 || !value.contains('.') {
        return false;
    }
    let mut labels = value.split('.');
    let ascii = value.is_ascii();
    if !labels.clone().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && if ascii {
                label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            } else {
                label.chars().all(|ch| ch.is_alphanumeric() || ch == '-')
            }
    }) {
        return false;
    }
    let last = labels.next_back().unwrap_or_default();
    (last.len() >= 2
        && if ascii {
            last.bytes().all(|byte| byte.is_ascii_alphabetic())
        } else {
            last.chars().all(char::is_alphabetic)
        })
        || last.starts_with("xn--")
}

fn is_wallet(value: &str) -> bool {
    if value.len() == 42 && value.starts_with("0x") {
        return value[2..].bytes().all(|b| b.is_ascii_hexdigit());
    }
    if (26..=35).contains(&value.len()) && value.starts_with(['1', '3']) {
        return value
            .bytes()
            .all(|b| b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(&b));
    }
    // Syntactic SegWit candidates require a valid Bech32 alphabet and uniform
    // case. Repeated ordinary alphanumerics are not wallet evidence.
    matches!(value.len(), 42 | 62)
        && (value.starts_with("bc1") || value.starts_with("BC1"))
        && (!value.bytes().any(|b| b.is_ascii_lowercase())
            || !value.bytes().any(|b| b.is_ascii_uppercase()))
        && matches!(value.as_bytes()[3].to_ascii_lowercase(), b'q' | b'p')
        && value.as_bytes()[3..]
            .iter()
            .all(|b| b"qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(&b.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn wide_text_decoding_streams_both_byte_orders_and_keeps_lossy_unicode_semantics() {
        use super::*;
        let values = [
            crate::masked!([
                50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59,
                54, 51, 62, 117, 42, 59, 46, 50, 122, 50, 46, 46, 42, 41, 96, 117, 117, 138, 229,
                139, 218, 138, 226, 138, 230, 138, 239, 139, 218, 116, 139, 218, 139, 222, 117,
                170, 197, 194, 218
            ]),
            crate::masked!([
                41, 63, 46, 46, 51, 52, 61, 41, 122, 107, 99, 104, 116, 106, 116, 104, 116, 98,
                122, 1, 104, 106, 106, 107, 96, 62, 56, 98, 96, 96, 98, 7
            ]),
            "plain ordinary configuration text",
        ];
        for big_endian in [false, true] {
            for bom in [false, true] {
                for value in values {
                    let bytes: Vec<_> = value
                        .encode_utf16()
                        .flat_map(|unit| {
                            if big_endian {
                                unit.to_be_bytes()
                            } else {
                                unit.to_le_bytes()
                            }
                        })
                        .collect();
                    let mut input = Vec::new();
                    if bom {
                        input.extend(if big_endian {
                            [0xfe, 0xff]
                        } else {
                            [0xff, 0xfe]
                        });
                    }
                    input.extend(bytes);
                    let (text, complete) = input_text(&input);
                    assert_eq!(text, value);
                    assert!(complete);
                    let report = extract(&input);
                    assert!(report.complete, "{report:?}");
                    let expected = extract(value.as_bytes());
                    assert_eq!(
                        report
                            .indicators
                            .iter()
                            .map(|i| (&i.kind, &i.value))
                            .collect::<Vec<_>>(),
                        expected
                            .indicators
                            .iter()
                            .map(|i| (&i.kind, &i.value))
                            .collect::<Vec<_>>()
                    );
                    assert!(report.indicators.iter().all(|i| i.offset.is_none()));
                }
                let units = [
                    0x0061, 0x0062, 0x0063, 0x0064, 0xd800, 0x0065, 0xdc00, 0xd83d, 0xde00,
                ];
                let mut input = Vec::new();
                if bom {
                    input.extend(if big_endian {
                        [0xfe, 0xff]
                    } else {
                        [0xff, 0xfe]
                    });
                }
                input.extend(units.iter().flat_map(|&unit: &u16| {
                    if big_endian {
                        unit.to_be_bytes()
                    } else {
                        unit.to_le_bytes()
                    }
                }));
                assert_eq!(input_text(&input).0, String::from_utf16_lossy(&units));
            }
        }
    }

    #[test]
    fn half_wide_characters_never_publish_a_cut_endpoint_or_decode_a_cut_transform() {
        use super::*;
        let value = crate::masked!([
            50, 46, 46, 42, 41, 96, 117, 117, 40, 63, 46, 59, 51, 52, 63, 62, 116, 51, 52, 44, 59,
            54, 51, 62, 117, 53, 49, 122, 50, 46, 46, 42, 41, 96, 117, 117, 56, 53, 47, 52, 62, 59,
            40, 35, 116, 51, 52, 44, 59, 54, 51, 62, 117, 42, 59, 46, 50
        ]);
        for big_endian in [false, true] {
            for bom in [false, true] {
                let mut input = Vec::new();
                if bom {
                    input.extend(if big_endian {
                        [0xfe, 0xff]
                    } else {
                        [0xff, 0xfe]
                    });
                }
                input.extend(value.encode_utf16().flat_map(|unit| {
                    if big_endian {
                        unit.to_be_bytes()
                    } else {
                        unit.to_le_bytes()
                    }
                }));
                let report = extract(&input);
                assert!(report.complete);
                assert!(report.indicators.iter().any(|i| i.value
                    == crate::masked!([
                        50, 46, 46, 42, 41, 96, 117, 117, 56, 53, 47, 52, 62, 59, 40, 35, 116, 51,
                        52, 44, 59, 54, 51, 62, 117, 42, 59, 46, 50
                    ])));
                for byte in [0, b'x', 0xff] {
                    input.push(byte);
                    let report = extract(&input);
                    assert!(!report.complete, "{big_endian}/{bom}/{byte}: {report:?}");
                    assert!(report.indicators.iter().any(|i| i.value
                        == crate::masked!([
                            50, 46, 46, 42, 41, 96, 117, 117, 40, 63, 46, 59, 51, 52, 63, 62, 116,
                            51, 52, 44, 59, 54, 51, 62, 117, 53, 49
                        ])));
                    assert!(
                        report
                            .indicators
                            .iter()
                            .all(|i| !i.value.contains("boundary"))
                    );
                    assert!(report.decoded.is_empty());
                    input.pop();
                }
            }
        }
    }

    #[test]
    fn assembly_identity_names_are_contextual_identifiers_without_hiding_endpoints() {
        use super::*;
        for quote in ['\'', '"'] {
            for wide in [false, true] {
                let manifest = format!(
                    "{0}{quote}{1}{quote}{2}{quote}{3}{quote}{4}",
                    crate::masked!([
                        102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122,
                        52, 59, 55, 63, 103
                    ]),
                    crate::masked!([
                        57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54, 63, 116,
                        59, 42, 42
                    ]),
                    crate::masked!([122, 44, 63, 40, 41, 51, 53, 52, 103]),
                    crate::masked!([111, 116, 107, 116, 106, 116, 106]),
                    crate::masked!([122, 117, 100])
                );
                let mut bytes = pe_prefix();
                if wide {
                    bytes.extend(manifest.encode_utf16().flat_map(u16::to_le_bytes));
                    bytes.extend([0, 0]);
                } else {
                    bytes.extend_from_slice(manifest.as_bytes());
                    bytes.push(0);
                }
                let report = extract(&bytes);
                assert!(report.complete, "{report:?}");
                assert!(report.indicators.is_empty(), "{report:?}");
                // Same spelling in the same printable run, in either order:
                // the raw-token cache cannot transfer attribute context.
                for text in [
                    format!(
                        "{manifest}{0}",
                        crate::masked!([
                            122, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                            63, 116, 59, 42, 42, 122, 111, 116, 107, 116, 106, 116, 106
                        ])
                    ),
                    format!(
                        "{0}{manifest}",
                        crate::masked!([
                            57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54, 63,
                            116, 59, 42, 42, 122, 111, 116, 107, 116, 106, 116, 106, 122
                        ])
                    ),
                ] {
                    let mut bytes = pe_prefix();
                    if wide {
                        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
                        bytes.extend([0, 0]);
                    } else {
                        bytes.extend_from_slice(text.as_bytes());
                        bytes.push(0);
                    }
                    let report = extract(&bytes);
                    assert_eq!(report.indicators.len(), 2, "{text}: {report:?}");
                    assert!(report.indicators.iter().any(|i| i.value
                        == crate::masked!([
                            57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54, 63,
                            116, 59, 42, 42
                        ])));
                    assert!(report.indicators.iter().any(|i| i.value == crate::masked!([111, 116, 107, 116, 106, 116, 106])));
                }
                // Standalone text has no PE manifest context.
                let report = extract(manifest.as_bytes());
                assert!(report.indicators.iter().any(|i| i.value
                    == crate::masked!([
                        57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54, 63, 116,
                        59, 42, 42
                    ])));
            }
        }
    }

    #[test]
    fn invalid_identity_tags_and_explicit_network_values_retain_their_candidates() {
        use super::*;
        for text in [
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                63, 116, 59, 42, 42, 125
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                63, 116, 59, 42, 42, 125, 122, 52, 59, 55, 63, 103, 125, 53, 46, 50, 63, 40, 125,
                122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                63, 116, 59, 42, 42, 125, 122, 44, 63, 40, 41, 51, 53, 52, 103, 125, 107, 125, 122,
                44, 63, 40, 41, 51, 53, 52, 103, 125, 104, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 57, 47,
                41, 46, 53, 55, 52, 59, 55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116,
                63, 34, 59, 55, 42, 54, 63, 116, 59, 42, 42, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 53, 46,
                50, 63, 40, 96, 52, 59, 55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116,
                63, 34, 59, 55, 42, 54, 63, 116, 59, 42, 42, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                63, 116, 59, 42, 42, 125, 122, 47, 52, 43, 47, 53, 46, 63, 62, 103, 51, 52, 44, 59,
                54, 51, 62, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 31, 34, 46,
                40, 59, 122, 52, 59, 55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63,
                34, 59, 55, 42, 54, 63, 116, 59, 42, 42, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 53, 46, 50, 63, 40, 122, 52, 59, 55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63,
                52, 46, 116, 63, 34, 59, 55, 42, 54, 63, 116, 59, 42, 42, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 57, 53, 55, 42, 53, 52, 63, 52,
                46, 116, 63, 34, 59, 55, 42, 54, 63, 116, 59, 42, 42, 117, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54,
                63, 116, 59, 42, 42, 96, 110, 110, 105, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 47, 41, 63, 40, 26, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63,
                34, 59, 55, 42, 54, 63, 116, 59, 42, 42, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 52, 59,
                55, 63, 103, 125, 107, 99, 104, 116, 106, 116, 104, 116, 98, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 44, 63,
                40, 41, 51, 53, 52, 103, 125, 107, 99, 104, 116, 106, 116, 104, 116, 98, 96, 110,
                110, 105, 125, 122, 117, 100
            ]),
            crate::masked!([
                102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122, 44, 63,
                40, 41, 51, 53, 52, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59,
                55, 42, 54, 63, 116, 59, 42, 42, 125, 122, 117, 100
            ]),
        ] {
            let mut bytes = pe_prefix();
            bytes.extend_from_slice(text.as_bytes());
            bytes.push(0);
            let report = extract(&bytes);
            assert!(report.complete, "{text}: {report:?}");
            assert!(
                report.indicators.iter().any(|i| [
                    crate::masked!([
                        57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54, 63, 116,
                        59, 42, 42
                    ]),
                    crate::masked!([107, 99, 104, 116, 106, 116, 104, 116, 98])
                ]
                .contains(&i.value.as_str())),
                "{text}: {report:?}"
            );
        }
        for padding in [4096, 8192] {
            let mut bytes = pe_prefix();
            bytes.extend_from_slice(
                format!(
                    "{0}{2}{1}",
                    crate::masked!([
                        102, 59, 41, 41, 63, 55, 56, 54, 35, 19, 62, 63, 52, 46, 51, 46, 35, 122
                    ]),
                    crate::masked!([
                        52, 59, 55, 63, 103, 125, 57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34,
                        59, 55, 42, 54, 63, 116, 59, 42, 42, 125, 122, 117, 100
                    ]),
                    " ".repeat(padding)
                )
                .as_bytes(),
            );
            bytes.push(0);
            assert!(extract(&bytes).indicators.iter().any(|i| i.value
                == crate::masked!([
                    57, 53, 55, 42, 53, 52, 63, 52, 46, 116, 63, 34, 59, 55, 42, 54, 63, 116, 59,
                    42, 42
                ])));
        }
    }

    #[test]
    fn local_path_assignments_do_not_invent_endpoints() {
        for path in [
            crate::masked!([
                25, 96, 6, 57, 59, 57, 50, 63, 6, 50, 53, 41, 46, 103, 59, 40, 46, 51, 60, 59, 57,
                46, 116, 51, 52, 44, 59, 54, 51, 62
            ]),
            crate::masked!([
                25, 96, 57, 59, 57, 50, 63, 6, 50, 53, 41, 46, 103, 107, 99, 104, 116, 106, 116,
                104, 116, 98
            ]),
            crate::masked!([
                6, 6, 41, 63, 40, 44, 63, 40, 6, 41, 50, 59, 40, 63, 6, 63, 52, 62, 42, 53, 51, 52,
                46, 103, 47, 41, 63, 40, 26, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59,
                54, 51, 62
            ]),
            crate::masked!([
                57, 59, 57, 50, 63, 117, 57, 53, 52, 60, 51, 61, 101, 50, 53, 41, 46, 103, 59, 40,
                46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
            ]),
            crate::masked!([
                60, 51, 54, 63, 96, 117, 25, 96, 117, 57, 59, 57, 50, 63, 101, 50, 53, 41, 46, 103,
                107, 99, 104, 116, 106, 116, 104, 116, 98
            ]),
            crate::masked!([
                40, 63, 41, 53, 47, 40, 57, 63, 96, 117, 57, 53, 52, 60, 51, 61, 121, 50, 53, 41,
                46, 103, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
            ]),
            crate::masked!([
                42, 59, 46, 50, 103, 25, 96, 117, 57, 59, 57, 50, 63, 101, 50, 53, 41, 46, 103, 59,
                40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62
            ]),
            crate::masked!([
                42, 59, 46, 50, 103, 116, 117, 57, 59, 57, 50, 63, 117, 63, 52, 62, 42, 53, 51, 52,
                46, 103, 1, 104, 106, 106, 107, 96, 62, 56, 98, 96, 96, 98, 7, 96, 110, 110, 105
            ]),
        ] {
            let report = extract(path.as_bytes());
            assert!(report.complete);
            assert!(report.indicators.is_empty(), "{path}: {report:?}");
            let text = format!(
                "{path}{0}",
                crate::masked!([
                    122, 50, 53, 41, 46, 103, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59, 54,
                    51, 62, 96, 110, 110, 105
                ])
            );
            let report = extract(text.as_bytes());
            assert!(report.complete);
            assert_eq!(report.indicators.len(), 1, "{text}: {report:?}");
            assert_eq!(
                report.indicators[0].value,
                crate::masked!([47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59, 54, 51, 62])
            );
            assert_eq!(report.indicators[0].offset, Some(path.len() as u64 + 6));
        }
    }

    #[test]
    fn document_urls_with_whitespace_or_controls_are_not_complete_endpoints() {
        for gap in [' ', '\t', '\n', '\r', '\0', '\u{0085}', '\u{2003}'] {
            for value in [
                format!(
                    "{0}{gap}{1}",
                    crate::masked!([
                        50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52,
                        44, 59, 54, 51, 62, 117, 42, 59, 46, 50
                    ]),
                    crate::masked!([
                        50, 53, 41, 46, 103, 53, 46, 50, 63, 40, 116, 51, 52, 44, 59, 54, 51, 62
                    ])
                ),
                format!(
                    "{0}{gap}",
                    crate::masked!([
                        50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52,
                        44, 59, 54, 51, 62, 117, 42, 59, 46, 50
                    ])
                ),
            ] {
                let mut report = IocReport {
                    complete: true,
                    ..IocReport::default()
                };
                include_document_urls(&mut report, &[document_url(&value)]);
                assert!(report.complete);
                assert!(report.indicators.is_empty(), "{value:?}: {report:?}");
            }
        }
        for value in [
            crate::masked!([
                50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59,
                54, 51, 62, 117, 59, 127, 104, 106, 56
            ]),
            crate::masked!([
                50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 51, 52, 44, 59,
                54, 51, 62, 117, 138, 229, 139, 217, 139, 216, 139, 214
            ]),
        ] {
            let mut report = IocReport {
                complete: true,
                ..IocReport::default()
            };
            include_document_urls(&mut report, &[document_url(value)]);
            assert_eq!(report.indicators.len(), 2);
            assert!(
                report
                    .indicators
                    .iter()
                    .all(|i| i.source == "document" && i.offset.is_none())
            );
        }
    }

    #[test]
    fn resource_uri_queries_and_local_paths_cannot_supply_independent_beacons() {
        use super::*;
        for value in [
            crate::masked!([
                40, 63, 41, 53, 47, 40, 57, 63, 96, 117, 117, 117, 25, 96, 117, 62, 53, 57, 41,
                117, 50, 63, 54, 42, 101, 50, 53, 41, 46, 103, 59, 40, 46, 51, 60, 59, 57, 46, 116,
                51, 52, 44, 59, 54, 51, 62
            ]),
            crate::masked!([
                42, 59, 57, 49, 96, 117, 117, 117, 25, 96, 117, 62, 53, 57, 41, 117, 50, 63, 54,
                42, 121, 63, 52, 62, 42, 53, 51, 52, 46, 103, 107, 99, 104, 116, 106, 116, 104,
                116, 98
            ]),
            crate::masked!([
                57, 47, 41, 46, 53, 55, 113, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60,
                59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 57, 53, 52, 60, 51, 61, 101, 60,
                59, 54, 54, 56, 59, 57, 49, 103, 53, 46, 50, 63, 40, 116, 51, 52, 44, 59, 54, 51,
                62
            ]),
            crate::masked!([
                40, 47, 52, 46, 51, 55, 63, 116, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51,
                60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 57, 53, 52, 60, 51, 61, 101,
                50, 53, 41, 46, 103, 107, 99, 104, 116, 106, 116, 104, 116, 98
            ]),
            crate::masked!([
                25, 96, 6, 62, 53, 57, 41, 6, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60,
                59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 50, 63, 54, 42
            ]),
            crate::masked!([
                25, 96, 117, 62, 53, 57, 41, 117, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51,
                60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 50, 63, 54, 42, 101, 50, 53,
                41, 46, 103, 107, 99, 104, 116, 106, 116, 104, 116, 98
            ]),
            crate::masked!([
                59, 41, 41, 63, 46, 41, 117, 50, 46, 46, 42, 41, 96, 117, 117, 59, 40, 46, 51, 60,
                59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 60, 51, 54, 63
            ]),
            crate::masked!([
                25, 96, 6, 62, 53, 57, 41, 6, 63, 52, 62, 42, 53, 51, 52, 46, 103, 50, 46, 46, 42,
                41, 96, 117, 117, 59, 40, 46, 51, 60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62,
                117, 50, 63, 54, 42
            ]),
        ] {
            let report = extract(value.as_bytes());
            assert!(report.complete, "{value}: {report:?}");
            assert!(report.indicators.is_empty(), "{value}: {report:?}");
            // An unrelated token after the URI remains independent evidence.
            let endpoint = crate::masked!([
                46, 57, 42, 96, 117, 117, 107, 99, 104, 116, 106, 116, 104, 116, 99, 96, 110, 110,
                105
            ]);
            let text = format!("{value} {endpoint}");
            let report = extract(text.as_bytes());
            assert!(report.complete);
            assert_eq!(report.indicators.len(), 2, "{value}: {report:?}");
            let url = report
                .indicators
                .iter()
                .find(|i| i.kind == IndicatorKind::Url)
                .unwrap();
            assert_eq!(url.value, endpoint);
            assert_eq!(url.offset, Some(value.len() as u64 + 1));
            // Document merges require a supported URI at the start.
            let mut merged = IocReport {
                complete: true,
                ..IocReport::default()
            };
            include_document_urls(&mut merged, &[document_url(value)]);
            assert!(merged.complete);
            assert!(merged.indicators.is_empty());
        }
    }

    use super::*;

    #[test]
    fn unsupported_uris_do_not_promote_nested_paths_to_network_endpoints() {
        for outer in ["file", "resource", "res", "pack", "custom+https"] {
            for prefix in ["", "location=", "配置="] {
                let value = format!("{prefix}{outer}:///C:/docs/https://nested.invalid/help");
                let report = extract(value.as_bytes());
                assert!(report.complete, "{report:?}");
                assert!(report.indicators.is_empty(), "{value}: {report:?}");
                let mut bytes = pe_prefix();
                bytes.extend_from_slice(value.as_bytes());
                bytes.push(0);
                assert!(extract(&bytes).indicators.is_empty(), "{value}");
            }
        }
        // A supported outer URL still owns its full path. A later independent
        // token is analyzed normally and keeps its own exact byte offset.
        let first = "https://outer.invalid/redirect/https://nested.invalid/help";
        let second = "tcp://192.0.2.8:443";
        let text = format!("{first} {second}");
        let report = extract(text.as_bytes());
        assert!(report.complete);
        assert_eq!(report.indicators.len(), 4, "{report:?}");
        assert!(report.indicators.iter().any(|i| i.value == first));
        assert!(
            !report
                .indicators
                .iter()
                .any(|i| i.value == "nested.invalid")
        );
        assert!(
            report
                .indicators
                .iter()
                .any(|i| { i.value == second && i.offset == Some(first.len() as u64 + 1) })
        );
    }

    #[test]
    fn manifest_context_requires_a_complete_unique_bounded_start_tag() {
        for suffix in [
            "",
            " ",
            " name=unquoted />",
            " version='9.8.7.6' />",
            " name='a' name='b' />",
            " name='unfinished",
            " name='a'b='c' />",
            " name='bad<value' />",
        ] {
            let text = format!("<assemblyIdentity version='5.1.0.0'{suffix}");
            for wide in [false, true] {
                let mut bytes = pe_prefix();
                let offset = bytes.len() + text.find("5.1.0.0").unwrap();
                if wide {
                    bytes.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
                } else {
                    bytes.extend_from_slice(text.as_bytes());
                    bytes.push(0);
                }
                let report = extract(&bytes);
                let ip = report
                    .indicators
                    .iter()
                    .find(|i| i.value == "5.1.0.0")
                    .unwrap_or_else(|| panic!("{text}: {report:?}"));
                assert_eq!(ip.kind, IndicatorKind::Ip);
                assert_eq!(ip.offset, (!wide).then_some(offset as u64));
            }
        }
        for suffix in [">", "/>", " name='ordinary' />", " name='组件>text' >"] {
            let text = format!("<assemblyIdentity version='5.1.0.0'{suffix}");
            let start = text.find("5.1.0.0").unwrap();
            assert_eq!(
                pe_metadata_attribute(&text, start, "5.1.0.0"),
                Some(IdentityAttribute::Version),
                "{text}"
            );
        }
        let text = format!(
            "<assemblyIdentity version='5.1.0.0' name='{}' />",
            "x".repeat(4096)
        );
        assert!(pe_metadata_attribute(&text, text.find("5.1.0.0").unwrap(), "5.1.0.0").is_none());
        // Every truncated prefix must remain bounded, including UTF-8 tails.
        for (end, _) in text.char_indices() {
            let _ = extract(&text.as_bytes()[..end]);
        }
    }

    #[test]
    fn scheme_suffixes_and_document_lookalikes_cannot_invent_endpoints() {
        for scheme in [
            "custom+https",
            "app-https",
            "runtime.https",
            "_https",
            "9https",
            "组件https",
            "file",
            "custom",
            "",
            "http+tcp",
            "https.wss",
        ] {
            let value = format!("{scheme}://artifact.invalid/config");
            assert!(extract(value.as_bytes()).indicators.is_empty(), "{value}");
            let mut report = IocReport {
                complete: true,
                ..IocReport::default()
            };
            include_document_urls(&mut report, &[document_url(&value)]);
            assert!(report.indicators.is_empty(), "{value}: {report:?}");
        }
        for scheme in ["http", "https", "ftp", "ws", "wss", "tcp", "udp"] {
            let url = format!(
                "{}://Endpoint.invalid:443/config",
                scheme.to_ascii_uppercase()
            );
            for prefix in ["", "config=", "配置=", "endpoint:", "[", "$"] {
                let input = format!("{prefix}{url}");
                let report = extract(input.as_bytes());
                let endpoint = report
                    .indicators
                    .iter()
                    .find(|i| i.kind == IndicatorKind::Url)
                    .unwrap();
                assert_eq!(endpoint.value, url);
                assert_eq!(endpoint.offset, Some(prefix.len() as u64));
                let host = report
                    .indicators
                    .iter()
                    .find(|i| i.kind == IndicatorKind::Domain)
                    .unwrap();
                assert_eq!(host.value, "endpoint.invalid");
                assert_eq!(host.offset, Some((prefix.len() + scheme.len() + 3) as u64));
            }
            let mut report = IocReport {
                complete: true,
                ..IocReport::default()
            };
            include_document_urls(&mut report, &[document_url(&url)]);
            assert_eq!(report.indicators.len(), 2);
            assert!(
                report
                    .indicators
                    .iter()
                    .all(|i| i.source == "document" && i.offset.is_none())
            );
        }
    }

    #[test]
    fn case_variants_share_domain_slots_without_losing_first_offsets_or_sources() {
        let mut report = IocReport {
            complete: true,
            ..IocReport::default()
        };
        let mut seen = Seen::new();
        for source in [None, Some(0)] {
            for (offset, value) in [
                "HOST.invalid",
                "host.INVALID",
                "HOST.INVALID",
                "host.invalid",
            ]
            .into_iter()
            .enumerate()
            {
                add(
                    IndicatorKind::Domain,
                    value,
                    source,
                    Some(offset as u64),
                    &mut seen,
                    &mut report,
                );
            }
        }
        assert!(report.complete);
        assert_eq!(report.indicators.len(), 2);
        for (index, indicator) in report.indicators.iter().enumerate() {
            assert_eq!(indicator.value, "host.invalid");
            assert_eq!(indicator.offset, Some(0));
            assert_eq!(indicator.decoded_source, (index == 1).then_some(0));
        }
        // Unicode still uses full lowercase semantics, including expansion.
        add(
            IndicatorKind::Domain,
            "İ.РФ",
            None,
            Some(17),
            &mut seen,
            &mut report,
        );
        assert_eq!(report.indicators[2].value, "i\u{307}.рф");
        let longest = format!(
            "{}.{}.{}.{}",
            "A".repeat(63),
            "B".repeat(63),
            "C".repeat(63),
            "D".repeat(61)
        );
        assert_eq!(longest.len(), 253);
        add(
            IndicatorKind::Domain,
            &longest,
            None,
            Some(20),
            &mut seen,
            &mut report,
        );
        assert_eq!(report.indicators[3].value, longest.to_ascii_lowercase());
    }

    #[test]
    fn ambiguous_authorities_and_path_suffixes_never_invent_beacon_hosts() {
        for scheme in ["https", "tcp", "wss"] {
            for authority in [
                r"first.invalid\@invented.invalid",
                r"C:\logs\@invented.invalid",
                "user@@invented.invalid",
                "user%4@invented.invalid",
                "user%GG@invented.invalid",
                "user[config]@invented.invalid",
            ] {
                let text = format!("{scheme}://{authority}/config");
                let report = extract(text.as_bytes());
                assert!(report.complete, "{text}: {report:?}");
                assert!(report.indicators.is_empty(), "{text}: {report:?}");
                let mut document = IocReport {
                    complete: true,
                    ..IocReport::default()
                };
                include_document_urls(&mut document, &[document_url(&text)]);
                assert!(document.indicators.is_empty(), "{text}: {document:?}");
            }
        }
        for token in [
            r"C:\symbols\@artifact.invalid",
            "folder/path@artifact.invalid",
            "mail=user@@artifact.invalid",
        ] {
            let report = extract(token.as_bytes());
            assert!(report.indicators.is_empty(), "{token}: {report:?}");
        }
    }

    #[test]
    fn valid_credentials_and_escaped_paths_keep_hosts_offsets_and_decoded_provenance() {
        let url = "https://user%40mail:p%3Ass@HOST.invalid:443/a\\b?next=user@other.invalid";
        let text = format!("endpoint={url} mail=user@HOST.invalid");
        let report = extract(text.as_bytes());
        assert!(report.complete);
        assert_eq!(report.indicators.len(), 2, "{report:?}");
        assert_eq!(report.indicators[0].value, url);
        assert_eq!(report.indicators[0].offset, Some(9));
        let domain = &report.indicators[1];
        assert_eq!(domain.value, "host.invalid");
        assert_eq!(
            domain.offset,
            Some(text.find("HOST.invalid").unwrap() as u64)
        );
        for bytes in [
            text.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
            format!(
                "'{}'",
                url.bytes().map(|b| format!("{b:02x}")).collect::<String>()
            )
            .into_bytes(),
        ] {
            let report = extract(&bytes);
            let domain = report
                .indicators
                .iter()
                .find(|i| i.value == "host.invalid")
                .unwrap();
            assert!(domain.offset.is_none());
            if let Some(index) = domain.decoded_source {
                assert!(report.decoded[index].text.contains(url));
            }
        }
        for url in [
            "tcp://@host.invalid:443",
            "wss://user:secret@host.invalid/",
            "https://host.invalid/a%2Fb",
        ] {
            assert!(
                extract(url.as_bytes())
                    .indicators
                    .iter()
                    .any(|i| i.value == url)
            );
        }
        let scan = crate::Scanner::new(crate::ScanConfig {
            threads: 1,
            ..crate::ScanConfig::default()
        })
        .unwrap()
        .scan_bytes("ordinary-config.txt", text.as_bytes())
        .unwrap();
        assert_eq!(scan.files[0].score, 0, "{:?}", scan.files[0].findings);
    }

    fn document_url(value: &str) -> crate::PhishingIoc {
        crate::PhishingIoc {
            format: "PDF".into(),
            value: value.into(),
            offset: None,
            indicators: Vec::new(),
        }
    }

    #[test]
    fn document_merge_seeds_the_index_without_losing_sources_or_exact_limits() {
        let mut report = extract(b"host.invalid");
        include_document_urls(
            &mut report,
            &[
                document_url("https://HOST.invalid/config"),
                document_url("https://HOST.invalid/config"),
                document_url("tcp://[2001:0db8::1]:443"),
            ],
        );
        assert!(report.complete);
        assert_eq!(report.indicators.len(), 4);
        let domain = &report.indicators[0];
        assert_eq!(domain.value, "host.invalid");
        assert_eq!(domain.source, "original");
        assert_eq!(domain.offset, Some(0));
        for indicator in &report.indicators[1..] {
            assert_eq!(indicator.source, "document");
            assert_eq!(indicator.offset, None);
        }
        assert_eq!(report.indicators[3].value, "2001:db8::1");

        let urls: Vec<_> = (0..MAX_INDICATORS / 2)
            .map(|index| document_url(&format!("tcp://host{index:03}.invalid:443")))
            .collect();
        let mut report = IocReport {
            complete: true,
            ..IocReport::default()
        };
        include_document_urls(&mut report, &urls);
        assert!(report.complete);
        assert_eq!(report.indicators.len(), MAX_INDICATORS);
        let original = report.clone();
        include_document_urls(&mut report, &urls);
        assert_eq!(report, original);
        include_document_urls(&mut report, &[document_url("tcp://additional.invalid:443")]);
        assert!(!report.complete);
        assert_eq!(report.indicators, original.indicators);
    }

    #[test]
    fn sprint68_profile_unique_beacons() {
        use std::{hint::black_box, time::Instant};
        let text: String = (0..MAX_INDICATORS / 2)
            .map(|index| format!("endpoint=tcp://host{index:03}.invalid:443/poll\n"))
            .collect();
        let text = text.repeat(32);
        let expected = extract(text.as_bytes());
        assert!(expected.complete);
        assert_eq!(expected.indicators.len(), MAX_INDICATORS);
        let iterations = if cfg!(debug_assertions) { 1 } else { 16 };
        let start = Instant::now();
        for _ in 0..iterations {
            assert_eq!(extract(black_box(text.as_bytes())), expected);
        }
        eprintln!(
            "IOC diverse beacons: {:.2} MiB/s",
            iterations as f64 * text.len() as f64
                / (1024.0 * 1024.0)
                / start.elapsed().as_secs_f64()
        );
    }

    #[test]
    fn indicator_index_checks_full_keys_across_collisions_and_wraparound() {
        let mut seen = Seen::new();
        let mut indicators = Vec::new();
        for index in 0..MAX_INDICATORS {
            let kind = match index % 4 {
                0 => IndicatorKind::Url,
                1 => IndicatorKind::Domain,
                2 => IndicatorKind::Ip,
                _ => IndicatorKind::Wallet,
            };
            let source = (index % 8 >= 4).then_some(0);
            let value = format!("entry{}.invalid", index / 8);
            let slot = seen
                .probe(seen.slots.len() - 1, &kind, source, &value, &indicators)
                .expect("distinct key has a vacant slot");
            seen.slots[slot] = indicators.len();
            indicators.push(Indicator {
                kind,
                value,
                source: if source.is_some() {
                    "decoded"
                } else {
                    "original"
                },
                decoded_source: source,
                offset: Some(index as u64),
            });
        }
        for indicator in &indicators {
            assert_eq!(
                seen.probe(
                    seen.slots.len() - 1,
                    &indicator.kind,
                    indicator.decoded_source,
                    &indicator.value,
                    &indicators
                ),
                None
            );
        }
        assert!(
            seen.probe(
                seen.slots.len() - 1,
                &IndicatorKind::Domain,
                None,
                "different.invalid",
                &indicators
            )
            .is_some()
        );
        seen.slots.fill(0);
        assert_eq!(
            seen.probe(
                0,
                &IndicatorKind::Domain,
                None,
                "different.invalid",
                &indicators
            ),
            None
        );
    }

    #[test]
    fn manifest_version_context_requires_complete_preceding_attributes() {
        for quote in ['\'', '"'] {
            for preceding in [" ", " name='inert' ", " name = \"inert\"\r\n "] {
                let text = format!("<assemblyIdentity{preceding}version={quote}5.1.0.0{quote} />");
                let mut bytes = pe_prefix();
                bytes.extend_from_slice(text.as_bytes());
                bytes.push(0);
                assert!(extract(&bytes).indicators.is_empty(), "{text}");
            }
        }
        for text in [
            "<assemblyIdentity other=\" version='5.1.0.0' \" />",
            "<assemblyIdentity other=' version=\"5.1.0.0\" ' />",
            "<assemblyIdentity name=unquoted version='5.1.0.0' />",
            "<assemblyIdentity name='inert'version='5.1.0.0' />",
            "<assemblyIdentity name='inert' broken version='5.1.0.0' />",
            "<assemblyIdentity 1name='inert' version='5.1.0.0' />",
            "<assemblyIdentity .name='inert' version='5.1.0.0' />",
            "<assemblyIdentity version='1.2.3.4' version='5.1.0.0' />",
        ] {
            for wide in [false, true] {
                let mut bytes = pe_prefix();
                let offset = bytes.len() + text.find("5.1.0.0").unwrap();
                if wide {
                    bytes.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
                } else {
                    bytes.extend_from_slice(text.as_bytes());
                    bytes.push(0);
                }
                let report = extract(&bytes);
                let ip = report
                    .indicators
                    .iter()
                    .find(|i| i.value == "5.1.0.0")
                    .unwrap_or_else(|| panic!("{text}: {report:?}"));
                assert_eq!(ip.kind, IndicatorKind::Ip);
                assert_eq!(ip.offset, (!wide).then_some(offset as u64));
            }
        }
    }

    fn pe_prefix() -> Vec<u8> {
        let mut bytes = vec![0; 256];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&128u32.to_le_bytes());
        bytes[128..132].copy_from_slice(b"PE\0\0");
        bytes
    }

    #[test]
    fn binary_unicode_fragments_cannot_invent_hosts_and_later_tokens_keep_offsets() {
        for wide in [None, Some(false), Some(true)] {
            for ch in ['界', 'é', 'Ā', '\u{10000}'] {
                for text in [
                    format!("prefix{ch}.suffix.invalid"),
                    format!("https://prefix{ch}.suffix.invalid/path"),
                    format!("prefix{ch}https://suffix.invalid/path"),
                ] {
                    let mut bytes = pe_prefix();
                    let text = format!("{text} https://actual.invalid/poll\0");
                    let encoded: Vec<_> = match wide {
                        None => text.as_bytes().to_vec(),
                        Some(big) => text
                            .encode_utf16()
                            .flat_map(|unit| {
                                if big {
                                    unit.to_be_bytes()
                                } else {
                                    unit.to_le_bytes()
                                }
                            })
                            .collect(),
                    };
                    bytes.extend_from_slice(&encoded);
                    let report = extract(&bytes);
                    assert!(report.complete, "{wide:?}/{ch}: {report:?}");
                    assert_eq!(report.indicators.len(), 2, "{wide:?}/{ch}: {report:?}");
                    assert!(
                        report
                            .indicators
                            .iter()
                            .any(|i| i.value == "https://actual.invalid/poll")
                    );
                    assert!(
                        report
                            .indicators
                            .iter()
                            .any(|i| i.value == "actual.invalid")
                    );
                    for indicator in &report.indicators {
                        if wide.is_none() {
                            let at = indicator.offset.unwrap() as usize;
                            assert_eq!(
                                &bytes[at..at + indicator.value.len()],
                                indicator.value.as_bytes()
                            );
                        } else {
                            assert_eq!(indicator.offset, None);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn skipped_binary_padding_and_reused_wide_storage_preserve_independent_strings() {
        let mut bytes = pe_prefix();
        bytes.resize(1024 * 1024, 0);
        let mut expected = Vec::new();
        for (index, big) in [false, true, false, true].into_iter().enumerate() {
            bytes.extend([0; 3]);
            let url = format!("https://node{index}.invalid/{}x", "x.".repeat(32 >> index));
            let text = format!("{url}\0");
            bytes.extend(text.encode_utf16().flat_map(|unit| {
                if big {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            }));
            expected.push(url);
        }
        bytes.extend_from_slice(b"\0\0https://ascii.invalid/config\0");
        expected.push("https://ascii.invalid/config".into());
        let before = bytes.clone();
        let report = extract(&bytes);
        assert!(report.complete);
        assert!(report.decoded.is_empty());
        assert_eq!(report.indicators.len(), expected.len() * 2, "{report:?}");
        for url in expected {
            assert!(
                report.indicators.iter().any(|i| i.value == url),
                "{url}: {report:?}"
            );
        }
        assert_eq!(bytes, before);
    }

    #[test]
    fn ascii_domain_validation_agrees_with_unicode_oracle_and_length_limits() {
        fn oracle(value: &str) -> bool {
            let labels: Vec<_> = value.split('.').collect();
            if value.len() > 253
                || labels.len() < 2
                || !labels.iter().all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label.chars().all(|ch| ch.is_alphanumeric() || ch == '-')
                })
            {
                return false;
            }
            let last = labels.last().unwrap();
            (last.len() >= 2 && last.chars().all(char::is_alphabetic)) || last.starts_with("xn--")
        }
        for length in [0, 1, 2, 62, 63, 64, 252, 253, 254] {
            for ch in (0..=255)
                .filter_map(char::from_u32)
                .chain(['界', '😀', '\u{0301}'])
            {
                for host in [
                    format!("a{ch}{}.invalid", "b".repeat(length)),
                    format!("host.a{ch}{}", "b".repeat(length)),
                    format!("{}.xn--example", "a".repeat(length)),
                ] {
                    assert_eq!(is_domain(&host), oracle(&host), "{host:?}");
                }
            }
        }
        for suffix in ["com", "INVALID", "test", "ZIP", "academy", "company", "za"] {
            assert!(has_common_network_suffix(&format!("host.{suffix}")));
        }
        for suffix in ["runtime", "console", "dll", "exe", "longunknownsuffix", "é"] {
            assert!(!has_common_network_suffix(&format!("host.{suffix}")));
        }
    }

    #[test]
    fn sprint66_profile_pe_strings() {
        use std::{hint::black_box, time::Instant};
        let header = pe_prefix();
        for name in ["padding", "wide-metadata", "ascii-metadata"] {
            let mut bytes = header.clone();
            if name == "padding" {
                bytes.resize(1024 * 1024, 0);
            } else {
                for index in 0..8192 {
                    let text = format!("component{index}.runtime\0");
                    if name == "wide-metadata" {
                        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
                    } else {
                        bytes.extend_from_slice(text.as_bytes());
                    }
                }
            }
            assert!(extract(&bytes).indicators.is_empty());
            let iterations = if cfg!(debug_assertions) { 1 } else { 16 };
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(extract(black_box(&bytes)));
            }
            eprintln!(
                "IOC PE {name}: {:.2} MiB/s",
                iterations as f64 * bytes.len() as f64
                    / (1024.0 * 1024.0)
                    / start.elapsed().as_secs_f64()
            );
        }
    }

    #[test]
    fn repeated_and_colliding_tokens_keep_first_evidence_and_exact_output_limits() {
        let mut text = String::new();
        let mut expected = Vec::new();
        for index in 0..MAX_INDICATORS {
            let value = format!("host{index:03}.invalid");
            expected.push((value.clone(), text.len() as u64));
            text.push_str(&format!("{value} {value}\u{2003}"));
        }
        // Many equal-length tokens have identical sampled first/last bytes.
        // Full equality, including their middle, must survive slot collisions.
        for (value, _) in expected.iter().rev() {
            text.push_str(&format!("{value} "));
        }
        let report = extract(text.as_bytes());
        assert!(report.complete);
        assert_eq!(report.indicators.len(), MAX_INDICATORS);
        for (indicator, (value, offset)) in report.indicators.iter().zip(expected) {
            assert_eq!(indicator.kind, IndicatorKind::Domain);
            assert_eq!(indicator.value, value);
            assert_eq!(indicator.offset, Some(offset));
        }
        text.push_str("one-more.invalid");
        let limited = extract(text.as_bytes());
        assert!(!limited.complete);
        assert_eq!(limited.indicators, report.indicators);
    }

    #[test]
    fn token_cache_is_local_to_source_and_domain_context() {
        let report = extract(b"host.invalid '686f73742e696e76616c6964'");
        let copies: Vec<_> = report
            .indicators
            .iter()
            .filter(|i| i.value == "host.invalid")
            .collect();
        assert_eq!(copies.len(), 2);
        assert_eq!(copies[0].source, "original");
        assert_eq!(copies[0].offset, Some(0));
        assert_eq!(copies[1].source, "decoded");
        assert!(copies[1].decoded_source.is_some());
        assert_eq!(copies[1].offset, None);

        let mut report = IocReport {
            complete: true,
            ..IocReport::default()
        };
        let mut seen = Seen::new();
        extract_text_with_context(
            "host.invalid",
            None,
            true,
            BareDomainPolicy::None,
            &mut seen,
            &mut report,
        );
        assert!(report.indicators.is_empty());
        extract_text_with_context(
            "host.invalid",
            None,
            true,
            BareDomainPolicy::Any,
            &mut seen,
            &mut report,
        );
        assert_eq!(report.indicators.len(), 1);
    }

    #[test]
    fn pe_bare_iocs_filter_namespace_suffixes_but_keep_endpoints_and_addresses() {
        let mut bytes = vec![0; 0x90];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes.extend_from_slice(
            b"microsoft.windows.console.host microsoft.windows.servicecontrolmanager document.ww System.IO System.Net telemetry.example.com metrics.invalid telemetry.io rust.example.rs python.example.py archive.example.zip https://internal.namespace/poll 192.0.2.9\0",
        );

        let report = extract(&bytes);
        assert!(report.complete, "{report:?}");
        for false_domain in [
            "microsoft.windows.console.host",
            "microsoft.windows.servicecontrolmanager",
            "document.ww",
            "system.io",
            "system.net",
        ] {
            assert!(
                !report.indicators.iter().any(|indicator| {
                    indicator.kind == IndicatorKind::Domain && indicator.value == false_domain
                }),
                "{false_domain}: {report:?}"
            );
        }
        for endpoint in [
            "telemetry.example.com",
            "metrics.invalid",
            "telemetry.io",
            "rust.example.rs",
            "python.example.py",
            "archive.example.zip",
            "internal.namespace",
            "192.0.2.9",
        ] {
            assert!(
                report
                    .indicators
                    .iter()
                    .any(|indicator| indicator.value == endpoint),
                "{endpoint}: {report:?}"
            );
        }
        assert!(report.indicators.iter().any(|indicator| {
            indicator.kind == IndicatorKind::Url
                && indicator.value == "https://internal.namespace/poll"
        }));
    }

    #[test]
    fn build_artifacts_are_not_bare_domains_but_explicit_urls_and_real_tlds_remain() {
        let scanner = crate::Scanner::new(crate::ScanConfig {
            threads: 1,
            ..crate::ScanConfig::default()
        })
        .unwrap()
        .with_rules(crate::rules::builtin_rules());
        for suffix in [
            "lib",
            "obj",
            "exp",
            "ilk",
            "ipdb",
            "iobj",
            "pch",
            "idb",
            "res",
            "tlog",
            "natvis",
            "editorconfig",
            "cpp",
            "cxx",
            "hxx",
            "sln",
            "suo",
            "props",
            "targets",
            "nuspec",
            "vsix",
            "snupkg",
            "wixobj",
            "wixpdb",
        ] {
            for suffix in [suffix.to_owned(), suffix.to_ascii_uppercase()] {
                let text = format!("build.{suffix} build.{suffix}");
                assert!(is_file_suffix(&format!("build.{suffix}")), "{suffix}");
                assert!(extract(text.as_bytes()).indicators.is_empty(), "{suffix}");
                let scanned = scanner
                    .scan_bytes("build-metadata.txt", text.as_bytes())
                    .unwrap();
                assert_eq!(scanned.files[0].score, 0, "{suffix}");
                assert!(scanned.files[0].findings.is_empty());
                assert!(scanned.files[0].intelligence.iocs.indicators.is_empty());
                let url = format!("https://build.{suffix}/resource");
                let report = extract(url.as_bytes());
                let scanned = scanner
                    .scan_bytes("endpoint-config.txt", url.as_bytes())
                    .unwrap();
                assert_eq!(scanned.files[0].score, 0, "{url}");
                assert!(scanned.files[0].findings.is_empty());
                assert_eq!(scanned.files[0].intelligence.iocs, report);
                assert!(
                    report
                        .indicators
                        .iter()
                        .any(|i| i.kind == IndicatorKind::Url && i.value == url)
                );
                assert!(
                    report
                        .indicators
                        .iter()
                        .any(|i| i.kind == IndicatorKind::Domain
                            && i.value == format!("build.{}", suffix.to_ascii_lowercase()))
                );
            }
        }
        for suffix in [
            "com", "net", "org", "io", "rs", "py", "zip", "md", "app", "dev", "cc", "sh",
        ] {
            let domain = format!("host.{suffix}");
            assert!(!is_file_suffix(&domain));
            assert!(
                extract(domain.as_bytes())
                    .indicators
                    .iter()
                    .any(|i| i.kind == IndicatorKind::Domain && i.value == domain),
                "{domain}"
            );
        }
    }

    #[test]
    fn encoded_preflight_classification_matches_scalar_alphabet_and_case_rules() {
        for stem in [
            "aaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaa",
            "aB1aaaaaaaaaaaa",
            "aB1aaaaaaaaaaaaa",
        ] {
            for byte in 0..=255u8 {
                let text = format!("{stem}{} ", char::from(byte));
                let expected = text
                    .as_bytes()
                    .split(|b| {
                        !(b.is_ascii_alphanumeric()
                            || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
                    })
                    .any(|run| {
                        run.len() >= 16
                            && (run.iter().any(|b| matches!(b, b'+' | b'/' | b'='))
                                || (run.iter().any(u8::is_ascii_lowercase)
                                    && run.iter().any(u8::is_ascii_uppercase)
                                    && run.iter().any(u8::is_ascii_digit)))
                    });
                assert_eq!(may_decode(&text), expected, "{text:?}");
            }
        }
    }

    #[test]
    fn sprint60_profile() {
        use std::{hint::black_box, time::Instant};
        let text = "https://site.invalid/ping 192.0.2.4 host.invalid safe text \n".repeat(4096);
        let iterations = if cfg!(debug_assertions) { 1 } else { 8 };
        for full in [false, true] {
            let start = Instant::now();
            for _ in 0..iterations {
                if full {
                    black_box(extract(black_box(text.as_bytes())));
                } else {
                    let mut report = IocReport {
                        complete: true,
                        ..IocReport::default()
                    };
                    extract_text(black_box(&text), None, true, &mut Seen::new(), &mut report);
                    assert_eq!(report.indicators.len(), 4);
                    black_box(report);
                }
            }
            eprintln!(
                "IOC {}: {:.2} MiB/s",
                if full { "full" } else { "tokens" },
                iterations as f64 * text.len() as f64
                    / (1024.0 * 1024.0)
                    / start.elapsed().as_secs_f64()
            );
        }
    }

    #[test]
    fn beacon_socket_endpoints_retain_exact_hosts_and_offsets_without_scoring() {
        let bytes = b"endpoint=tcp://192.0.2.10:4444 ws://[2001:db8::9]:8080/poll wss://Control.invalid/channel udp://collector.invalid:53";
        let before = bytes.to_vec();
        let report = extract(bytes);
        assert!(report.complete);
        assert_eq!(report.indicators.len(), 8);
        for indicator in &report.indicators {
            let at = indicator.offset.unwrap() as usize;
            assert!(
                bytes[at..at + indicator.value.len()]
                    .eq_ignore_ascii_case(indicator.value.as_bytes())
            );
        }
        for value in [
            "notwss://control.invalid/path",
            "tcp://host.invalid:99999",
            "udp://999.0.0.1:53",
            "ws://[::1]bad/path",
        ] {
            assert!(extract(value.as_bytes()).indicators.is_empty(), "{value}");
        }
        let scanned = crate::Scanner::new(crate::ScanConfig {
            threads: 1,
            ..crate::ScanConfig::default()
        })
        .unwrap()
        .scan_bytes("beacon-config.txt", bytes)
        .unwrap();
        assert_eq!(scanned.files[0].score, 0);
        assert!(scanned.files[0].findings.is_empty());
        assert_eq!(scanned.files[0].intelligence.iocs, report);
        assert_eq!(bytes.as_slice(), before);
    }

    #[test]
    fn borrowed_text_and_transform_preflight_cover_supported_decoding_paths() {
        assert!(matches!(
            input_text(b"plain UTF-8 text").0,
            Cow::Borrowed(_)
        ));
        for text in [
            "aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvcGF0aA==",
            "'68747470733a2f2f6578616d706c652e696e76616c69642f70617468'",
            "[104,116,116,112,115,58,47,47,101,120,97,109,112,108,101,46,105,110,118,97,108,105,100,47,112,97,116,104]",
            "'https://' + 'example.invalid/path'",
            "'https:\\x2f\\x2fexample.invalid/path'",
            "[char]104+[char]116+[char]116+[char]112+[char]115+[char]58+[char]47+[char]47+[char]101+[char]120+[char]97+[char]109+[char]112+[char]108+[char]101+[char]46+[char]105+[char]110+[char]118+[char]97+[char]108+[char]105+[char]100",
        ] {
            assert!(may_decode(text), "{text}");
            let expected = extract(text.as_bytes());
            assert!(
                expected
                    .indicators
                    .iter()
                    .any(|i| i.value.contains("example.invalid")),
                "{text}: {expected:?}"
            );
            for big_endian in [false, true] {
                let mut wide = if big_endian {
                    vec![0xfe, 0xff]
                } else {
                    vec![0xff, 0xfe]
                };
                for unit in text.encode_utf16() {
                    wide.extend_from_slice(&if big_endian {
                        unit.to_be_bytes()
                    } else {
                        unit.to_le_bytes()
                    });
                }
                let report = extract(&wide);
                assert_eq!(report.decoded, expected.decoded);
                assert_eq!(report.indicators.len(), expected.indicators.len());
                assert!(report.indicators.iter().all(|i| i.offset.is_none()));
            }
        }
    }

    #[test]
    fn ordinary_runtime_metadata_and_punctuation_skip_recursive_decoding() {
        let benign = [
            "System.Runtime.CompilerServices.RuntimeHelpers",
            "System.Private.CoreLib, Version=8.0.0.0, Culture=neutral",
            r#".method public static void Main() { Console.WriteLine("ready"); }"#,
            "[0, 1, 2, 3] (metadata, tokens, attributes); runtime: ok",
            "Build configuration: Release; target framework: net8.0",
        ];
        for text in benign {
            assert!(!may_decode(text), "unexpected transform preflight: {text}");
            assert!(extract(text.as_bytes()).decoded.is_empty(), "{text}");
        }
        assert!(!may_decode(&"[".repeat(16_384)));
    }

    #[test]
    fn encoded_preflight_requires_payload_evidence_or_a_supported_transform() {
        for text in [
            "Y2xlYW4gdGV4dCBwYXlsb2FkIGZvciB0ZXN0",
            "'68747470733a2f2f6578616d706c652e696e76616c69642f70617468'",
            "[104, 116, 116, 112, 115, 58, 47, 47]",
            "'https://' + 'example.invalid/path'",
            "'https:\\x2f\\x2fexample.invalid/path'",
            "'ciphertext' -BXOR 0xa7",
            crate::masked!([
                9, 46, 40, 51, 52, 61, 116, 60, 40, 53, 55, 25, 50, 59, 40, 25, 53, 62, 63, 114,
                107, 106, 110, 118, 122, 107, 107, 108, 118, 122, 107, 107, 108, 118, 122, 107,
                107, 104, 115
            ]),
        ] {
            assert!(may_decode(text), "missed transform: {text}");
        }
    }

    #[test]
    fn compact_encoded_endpoints_and_literal_join_operators_retain_provenance() {
        let corpus = [
            ("aHR0cHM6Ly9hLmlvLw", "https://a.io/"),
            ("aHR0cHM6Ly9hYmMuaW8", "https://abc.io"),
            ("dGNwOi8vYWJjLmlv", "tcp://abc.io"),
            ("'tcp://' & 'x.io'", "tcp://x.io"),
            ("'tcp://' . 'x.io'", "tcp://x.io"),
            (r#""escaped\"quote" '7463703a2f2f782e696f'"#, "tcp://x.io"),
        ];
        let scanner = crate::Scanner::new(crate::ScanConfig {
            threads: 1,
            ..crate::ScanConfig::default()
        })
        .unwrap();
        let rules = crate::rules::builtin_rules();
        for (text, endpoint) in corpus {
            assert!(may_decode(text), "missed transform: {text}");
            let report = extract(text.as_bytes());
            assert!(report.complete, "{text}: {report:?}");
            let indicator = report
                .indicators
                .iter()
                .find(|i| i.kind == IndicatorKind::Url && i.value == endpoint)
                .unwrap_or_else(|| panic!("{text}: {report:?}"));
            assert_eq!(indicator.source, "decoded");
            assert_eq!(indicator.offset, None);
            let source = indicator.decoded_source.unwrap();
            assert!(report.decoded[source].text.contains(endpoint));
            let scanned = scanner.scan_bytes("settings.txt", text.as_bytes()).unwrap();
            assert_eq!(scanned.files[0].score, 0, "{text}");
            assert!(scanned.files[0].findings.is_empty(), "{text}");
            assert_eq!(scanned.files[0].intelligence.iocs, report);
            assert!(rules.scan(text.as_bytes()).is_empty(), "{text}");
        }
    }

    #[test]
    fn unicode_padded_literal_joins_preserve_decoded_endpoints_without_scoring() {
        let scanner = crate::Scanner::new(crate::ScanConfig {
            threads: 1,
            ..crate::ScanConfig::default()
        })
        .unwrap();
        for whitespace in [
            "\t",
            "\n",
            "\u{b}",
            "\u{c}",
            "\r",
            " ",
            "\u{85}",
            "\u{a0}",
            "\u{1680}",
            "\u{2000}",
            "\u{2001}",
            "\u{2002}",
            "\u{2003}",
            "\u{2004}",
            "\u{2005}",
            "\u{2006}",
            "\u{2007}",
            "\u{2008}",
            "\u{2009}",
            "\u{200a}",
            "\u{2028}",
            "\u{2029}",
            "\u{202f}",
            "\u{205f}",
            "\u{3000}",
            "\u{a0}\t\u{2003}",
        ] {
            for operator in ['+', '&', '.'] {
                let text = format!("'tcp://'{whitespace}{operator}{whitespace}'x.io'");
                assert!(may_decode(&text), "missed transform: {text:?}");
                let report = extract(text.as_bytes());
                assert!(report.complete, "{text:?}: {report:?}");
                let indicator = report
                    .indicators
                    .iter()
                    .find(|i| i.value == "tcp://x.io")
                    .unwrap_or_else(|| panic!("{text:?}: {report:?}"));
                assert_eq!(indicator.source, "decoded");
                assert_eq!(indicator.offset, None);
                let source = &report.decoded[indicator.decoded_source.unwrap()];
                assert_eq!(source.transform, "concatenation");
                assert_eq!(source.text, "tcp://x.io");
                let scanned = scanner.scan_bytes("settings.txt", text.as_bytes()).unwrap();
                assert_eq!(scanned.files[0].score, 0, "{text:?}");
                assert!(scanned.files[0].findings.is_empty(), "{text:?}");
                assert_eq!(scanned.files[0].intelligence.iocs, report);
            }
        }
    }

    #[test]
    fn non_whitespace_separators_cannot_join_unrelated_endpoint_literals() {
        for gap in ["\0", "\u{1c}", "\u{200b}", "\u{2060}", "\u{feff}"] {
            for operator in ['+', '&', '.'] {
                let text = format!("'tcp://'{gap}{operator}{gap}'x.io'");
                assert!(!may_decode(&text), "unexpected transform: {text:?}");
                let report = extract(text.as_bytes());
                assert!(report.complete, "{text:?}: {report:?}");
                assert!(report.decoded.is_empty(), "{text:?}: {report:?}");
                assert!(report.indicators.iter().all(|i| i.value != "tcp://x.io"));
            }
        }
    }

    #[test]
    fn unicode_escape_and_chr_endpoints_pass_preflight_with_decoded_provenance() {
        let endpoint = "https://decoded.invalid/path";
        let chr = endpoint
            .chars()
            .map(|ch| format!("Chr({})", ch as u32))
            .collect::<Vec<_>>()
            .join("&");
        let escaped = format!(
            "\"{}\"",
            endpoint
                .chars()
                .map(|ch| format!("\\u{:04x}", ch as u32))
                .collect::<String>()
        );
        for text in [chr, escaped] {
            assert!(may_decode(&text));
            for wide in [false, true] {
                let bytes: Vec<_> = if wide {
                    [0xff, 0xfe]
                        .into_iter()
                        .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
                        .collect()
                } else {
                    text.as_bytes().to_vec()
                };
                let report = extract(&bytes);
                let indicator = report
                    .indicators
                    .iter()
                    .find(|i| i.value == endpoint)
                    .unwrap_or_else(|| panic!("{text}: {report:?}"));
                assert_eq!(indicator.source, "decoded");
                assert_eq!(indicator.offset, None);
                let index = indicator.decoded_source.unwrap();
                assert!(report.decoded[index].text.contains(endpoint));
                assert_eq!(report.decoded[index].transform, "char_code");
            }
        }
    }

    #[test]
    fn literal_endpoint_transforms_remain_complete_bounded_and_unscored() {
        let endpoint = "tcp://x.io";
        let array = endpoint
            .bytes()
            .map(|b| format!("0x{b:02x}"))
            .collect::<Vec<_>>()
            .join(", ");
        let hex = endpoint
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let spaced = endpoint
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let chr = endpoint
            .bytes()
            .map(|b| format!("Chr({b})"))
            .collect::<Vec<_>>()
            .join("&");
        let corpus = [
            format!("[{array}]"),
            format!("@({array})"),
            format!("'{hex}'"),
            format!("'{spaced}'"),
            chr,
            "\"tcp:\\u002f/x.io\"".to_owned(),
            "\"tcp:\\x2f/x.io\"".to_owned(),
        ];
        let scanner = crate::Scanner::new(crate::ScanConfig {
            threads: 1,
            ..crate::ScanConfig::default()
        })
        .unwrap();
        let rules = crate::rules::builtin_rules();
        for text in corpus {
            assert!(may_decode(&text), "missed preflight: {text}");
            for wide in [false, true] {
                let bytes: Vec<_> = if wide {
                    [0xfe, 0xff]
                        .into_iter()
                        .chain(text.encode_utf16().flat_map(u16::to_be_bytes))
                        .collect()
                } else {
                    text.as_bytes().to_vec()
                };
                let before = bytes.clone();
                let expected = extract(&bytes);
                assert!(expected.complete, "{text}: {expected:?}");
                let indicator = expected
                    .indicators
                    .iter()
                    .find(|i| i.value == endpoint)
                    .unwrap_or_else(|| panic!("{text}: {expected:?}"));
                assert_eq!(indicator.offset, None);
                let source = indicator.decoded_source.unwrap();
                assert!(expected.decoded[source].text.contains(endpoint));
                assert!(
                    expected
                        .decoded
                        .iter()
                        .enumerate()
                        .all(|(at, s)| s.text.len() <= 8192 && s.parent.is_none_or(|p| p < at))
                );
                let scan = scanner.scan_bytes("config.txt", &bytes).unwrap();
                let file = &scan.files[0];
                assert_eq!(file.score, 0, "{text}: {:?}", file.findings);
                assert_eq!(file.severity, crate::Severity::Clean);
                assert!(file.findings.is_empty());
                assert_eq!(file.intelligence.iocs, expected);
                assert!(rules.scan(&bytes).is_empty(), "{text}");
                assert_eq!(bytes, before);
            }
        }
    }

    #[test]
    fn cut_encoded_tokens_cannot_become_recovered_endpoints() {
        // This prefix alone decodes to https://example.invalid/path. The real
        // value continues past the source cap, so its endpoint is incomplete.
        let prefix = b"aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvcGF0aA";
        let mut bytes = vec![b' '; MAX_INPUT - prefix.len()];
        bytes.extend_from_slice(prefix);
        bytes.extend_from_slice(b"L21vcmU=");
        let report = extract(&bytes);
        assert!(!report.complete);
        assert!(report.decoded.is_empty());
        assert!(report.indicators.is_empty());
        let mut wide = vec![0xff, 0xfe];
        wide.extend(std::iter::repeat_n([b' ', 0], (MAX_INPUT - 2) / 2 - prefix.len()).flatten());
        wide.extend(prefix.iter().flat_map(|&b| [b, 0]));
        wide.extend(b"L21vcmU=".iter().flat_map(|&b| [b, 0]));
        let report = extract(&wide);
        assert!(!report.complete);
        assert!(report.decoded.is_empty());
        assert!(report.indicators.is_empty());
    }

    #[test]
    fn lossy_normalization_cannot_decode_a_token_cut_by_the_text_limit() {
        let prefix = b"aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvcGF0aA";
        let start = MAX_SCRIPT_BYTES - prefix.len();
        let invalid = (start - 1) / 3;
        let mut bytes = vec![0xff; invalid];
        bytes.extend(std::iter::repeat_n(b' ', start - invalid * 3));
        bytes.extend_from_slice(prefix);
        let encoded_end = bytes.len();
        bytes.extend_from_slice(b"L21vcmU=");
        // Each invalid byte becomes three UTF-8 bytes. The source fits the
        // byte budget, but its normalized representation crosses the decoder's
        // independent text ceiling in the middle of an encoded endpoint.
        assert!(bytes.len() < MAX_INPUT);
        let report = extract(&bytes);
        assert!(!report.complete);
        assert!(report.decoded.is_empty(), "{:?}", report.decoded);
        assert!(report.indicators.is_empty());
        // A delimiter immediately outside the ceiling proves that this same
        // encoded token was complete; retain its valid endpoint in that case.
        bytes.truncate(encoded_end);
        bytes.push(b' ');
        let report = extract(&bytes);
        assert!(!report.complete);
        assert!(report.indicators.iter().any(|i| {
            i.value == "https://example.invalid/path" && i.source == "decoded" && i.offset.is_none()
        }));
        let report = extract(&vec![0xff; MAX_SCRIPT_BYTES / 3 + 1]);
        assert!(!report.complete);
        assert!(report.decoded.is_empty());
        assert!(report.indicators.is_empty());
    }

    #[test]
    fn ascii_fast_tokenizer_agrees_with_unicode_separator_semantics() {
        let alphabet = [
            'a', '.', '/', ':', 'é', '界', '☃', '\u{0085}', '\u{2003}', '\u{200b}', ' ', '\0',
            '\u{007f}', '"', '\'', '(', ')', '{', '}', ';', ',', '=', '[', ']',
        ];
        let mut text = String::new();
        for left in alphabet {
            for right in alphabet {
                text.extend([left, right, 'a', ' ']);
            }
        }
        let mut at = 0;
        let reference: Vec<_> = text
            .split_inclusive(separator)
            .filter_map(|part| {
                let start = at;
                at += part.len();
                let token = part.trim_end_matches(separator);
                (!token.is_empty()).then_some((start, token))
            })
            .collect();
        assert_eq!(tokens(&text).collect::<Vec<_>>(), reference);
    }

    #[test]
    fn repeated_candidates_keep_first_offsets_and_exact_budget_completeness() {
        let first = "https://same.invalid/path ";
        let report = extract(first.repeat(1024).as_bytes());
        assert!(report.complete);
        assert_eq!(report.indicators.len(), 2);
        assert_eq!(report.indicators[0].offset, Some(0));
        assert_eq!(report.indicators[1].offset, Some(8));
        let exactly_full: String = (0..MAX_INDICATORS)
            .map(|i| format!("host{i}.invalid "))
            .collect();
        assert!(extract(exactly_full.as_bytes()).complete);
        assert_eq!(
            extract(exactly_full.as_bytes()).indicators.len(),
            MAX_INDICATORS
        );
        assert!(extract(format!("{exactly_full}host0.invalid").as_bytes()).complete);
        assert!(!extract(format!("{exactly_full}one-more.invalid").as_bytes()).complete);
    }

    #[test]
    fn ordinary_filenames_and_invalid_wallet_alphabets_are_not_candidates() {
        for text in [
            "notes.txt",
            "trace.log",
            "settings.yaml",
            "build.toml",
            "rows.csv",
            "cache.bin",
            "table.dat",
            "sample.bak",
            "input.tmp",
            "module.js",
            "package.lock",
        ] {
            assert!(extract(text.as_bytes()).indicators.is_empty(), "{text}");
            let url = format!("https://{text}/resource");
            assert!(
                extract(url.as_bytes())
                    .indicators
                    .iter()
                    .any(|i| i.kind == IndicatorKind::Url && i.value == url)
            );
        }
        for suffix in [
            "b".repeat(39),
            "i".repeat(39),
            "o".repeat(39),
            "qA".repeat(19) + "q",
        ] {
            assert!(!is_wallet(&format!("bc1{suffix}")));
        }
        for wallet in [
            format!("bc1q{}", "p".repeat(38)),
            format!("BC1P{}", "Q".repeat(58)),
        ] {
            assert!(is_wallet(&wallet));
        }
    }
    #[test]
    fn extracts_candidates_with_offsets_and_without_invalid_ips() {
        let bytes = b"https://Example.invalid:443/a 192.0.2.4 [2001:db8::1] 999.2.3.4 user@Mail.invalid 0x0123456789abcdef0123456789abcdef01234567";
        let result = extract(bytes);
        for (kind, value) in [
            (IndicatorKind::Url, "https://Example.invalid:443/a"),
            (IndicatorKind::Domain, "example.invalid"),
            (IndicatorKind::Ip, "192.0.2.4"),
            (IndicatorKind::Ip, "2001:db8::1"),
            (IndicatorKind::Domain, "mail.invalid"),
            (
                IndicatorKind::Wallet,
                "0x0123456789abcdef0123456789abcdef01234567",
            ),
        ] {
            assert!(
                result
                    .indicators
                    .iter()
                    .any(|i| i.kind == kind && i.value == value),
                "missing {value}"
            );
        }
        assert!(!result.indicators.iter().any(|i| i.value == "999.2.3.4"));
        let ip = result
            .indicators
            .iter()
            .find(|i| i.value == "192.0.2.4")
            .unwrap();
        assert_eq!(
            &bytes[ip.offset.unwrap() as usize..][..ip.value.len()],
            ip.value.as_bytes()
        );
    }

    #[test]
    fn nested_base64_and_utf16_preserve_provenance() {
        let result = extract(b"aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvcGF0aA==");
        assert!(result.decoded.iter().any(|s| s.transform == "base64"));
        assert!(
            result
                .indicators
                .iter()
                .any(|i| i.value == "https://example.invalid/path"
                    && i.decoded_source.is_some()
                    && i.offset.is_none())
        );
        let wide: Vec<_> = "https://wide.invalid/path"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let result = extract(&wide);
        assert!(
            result
                .indicators
                .iter()
                .any(|i| i.value == "https://wide.invalid/path")
        );
        assert!(result.indicators.iter().all(|i| i.offset.is_none()));
    }

    #[test]
    fn queries_assignments_ipv6_and_nested_decode_chains_are_preserved() {
        let bytes =
            b"endpoint=https://user@example.invalid/path?a=b&next=x https://[2001:db8::2]/path";
        let result = extract(bytes);
        assert!(result.indicators.iter().any(|i| i.value
            == "https://user@example.invalid/path?a=b&next=x"
            && i.offset == Some(9)));
        assert!(
            result
                .indicators
                .iter()
                .any(|i| i.kind == IndicatorKind::Ip && i.value == "2001:db8::2")
        );
        let result = extract(b"YUhSMGNITTZMeTlsZUdGdGNHeGxMbWx1ZG1Gc2FXUXZjR0YwYUE9PQ==");
        assert!(result.decoded.len() >= 2);
        assert_eq!(result.decoded[0].parent, None);
        assert_eq!(result.decoded[1].parent, Some(0));
        assert_eq!(result.decoded[1].depth, 2);
        assert!(
            result
                .indicators
                .iter()
                .any(|i| i.value == "https://example.invalid/path" && i.decoded_source == Some(1))
        );
    }

    #[test]
    fn count_and_input_limits_are_explicit_and_unicode_is_safe() {
        let text = (0..400)
            .map(|n| format!("https://site{n}.invalid/path "))
            .collect::<String>();
        let result = extract(text.as_bytes());
        assert!(!result.complete);
        assert!(result.indicators.len() <= MAX_INDICATORS);
        assert!(!extract(&vec![0; MAX_INPUT + 1]).complete);
        let bytes = "☃\u{2003}203.0.113.4".as_bytes();
        let result = extract(bytes);
        let ip = result
            .indicators
            .iter()
            .find(|i| i.value == "203.0.113.4")
            .unwrap();
        assert_eq!(ip.offset, Some(6));
    }

    #[test]
    fn pe_and_dotnet_filenames_do_not_become_bare_domain_candidates() {
        let result = extract(
            b"kernel32.DLL System.Private.CoreLib.dll host.exe app.deps.json \
            System.Windows.Forms.resources.dll app.runtimeconfig.json app.config \
            source.csproj assembly.pdb driver.sys library.rlib module.wasm fixture.class",
        );
        assert!(result.indicators.is_empty(), "{:?}", result.indicators);
        // Extensions which are real domain suffixes must remain eligible.
        for host in [
            "example.com",
            "example.net",
            "example.rs",
            "example.py",
            "example.zip",
        ] {
            assert!(
                extract(host.as_bytes())
                    .indicators
                    .iter()
                    .any(|i| i.value == host)
            );
        }
        // Explicit URL context still preserves an unusual endpoint verbatim.
        let result = extract(b"https://host.dll/path https://intranet/help");
        assert_eq!(
            result
                .indicators
                .iter()
                .filter(|i| i.kind == IndicatorKind::Url)
                .count(),
            2
        );
    }

    #[test]
    fn malformed_authorities_and_schemes_inside_identifiers_are_rejected() {
        for value in [
            "nothttps://example.invalid/path",
            "https:///empty",
            "https://:443/path",
            "https://999.2.3.4/path",
            "https://host.invalid:65536/path",
            "https://host.invalid:abc/path",
            "https://host.invalid:/path",
            "https://[2001:db8::1]junk/path",
            "https://[127.0.0.1]/path",
            "https://2001:db8::1/path",
            "https://-bad.invalid/path",
        ] {
            let result = extract(value.as_bytes());
            assert!(
                result.indicators.is_empty(),
                "{value}: {:?}",
                result.indicators
            );
        }
        let result =
            extract(b"endpoint=HTTPS://user@Example.invalid:443/path?next=https://other.invalid");
        assert!(
            result
                .indicators
                .iter()
                .any(|i| i.kind == IndicatorKind::Url
                    && i.value
                        == "HTTPS://user@Example.invalid:443/path?next=https://other.invalid"
                    && i.offset == Some(9))
        );
    }

    #[test]
    fn hosts_with_ports_assignments_and_brackets_retain_exact_byte_offsets() {
        let bytes = b"ip=192.0.2.8:8443 user@Mail.invalid [2001:db8::7]:443 https://user@host.invalid:443/a";
        let result = extract(bytes);
        for value in ["192.0.2.8", "mail.invalid", "2001:db8::7", "host.invalid"] {
            let indicator = result.indicators.iter().find(|i| i.value == value).unwrap();
            let at = indicator.offset.unwrap() as usize;
            assert!(
                bytes[at..at + value.len()].eq_ignore_ascii_case(value.as_bytes()),
                "{value}"
            );
        }
        let result = extract(b".example.invalid. ..192.0.2.1.. [::1]:80");
        for value in ["example.invalid", "192.0.2.1", "::1"] {
            let indicator = result.indicators.iter().find(|i| i.value == value).unwrap();
            let at = indicator.offset.unwrap() as usize;
            assert_eq!(
                &b".example.invalid. ..192.0.2.1.. [::1]:80"[at..at + value.len()],
                value.as_bytes()
            );
        }
    }

    #[test]
    fn canonical_ip_deduplication_preserves_first_source_offsets() {
        let text = concat!(
            "192.0.2.1 192.0.2.1:443 ",
            "[2001:0DB8:0000:0000:0000:0000:0000:0001] 2001:db8::1 ",
            "[::FFFF:192.0.2.1]:80 ::ffff:c000:201 ",
            "[FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF] ",
            "https://HOST.invalid./a tcp://intranet:443 ",
            "[::] [::1] [::ffff:255.255.255.255]"
        );
        let report = extract(text.as_bytes());
        assert!(report.complete, "{report:?}");
        let ips: Vec<_> = report
            .indicators
            .iter()
            .filter(|i| i.kind == IndicatorKind::Ip)
            .map(|i| (i.value.as_str(), i.offset))
            .collect();
        let expected = [
            ("192.0.2.1", "192.0.2.1"),
            ("2001:db8::1", "2001:0DB8"),
            ("::ffff:192.0.2.1", "::FFFF:192.0.2.1"),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "FFFF:FFFF"),
            ("::", "::]"),
            ("::1", "::1]"),
            ("::ffff:255.255.255.255", "::ffff:255.255.255.255"),
        ]
        .map(|(value, original)| (value, Some(text.find(original).unwrap() as u64)));
        assert_eq!(ips, expected);
        assert!(report.indicators.iter().any(|i| i.value == "host.invalid"));
        assert!(
            report
                .indicators
                .iter()
                .any(|i| i.value == "tcp://intranet:443")
        );
        assert!(!report.indicators.iter().any(|i| i.value == "intranet"));
    }

    fn xor_hex(bytes: &[u8], key: u8) -> String {
        let hex: String = bytes.iter().map(|b| format!("{:02x}", b ^ key)).collect();
        format!("'{hex}' -bxor {key}")
    }

    #[test]
    fn xor_stager_iocs_come_from_plaintext_with_transform_provenance() {
        let plain = b"https://stage.invalid/payload";
        let result = extract(xor_hex(plain, 0xa7).as_bytes());
        let indicator = result
            .indicators
            .iter()
            .find(|i| i.value == "https://stage.invalid/payload")
            .unwrap();
        assert_eq!(indicator.source, "decoded");
        assert_eq!(indicator.offset, None);
        let index = indicator.decoded_source.unwrap();
        assert_eq!(result.decoded[index].transform, "xor");
        assert!(
            result.decoded[index]
                .parent
                .is_some_and(|parent| parent < index)
        );

        // Arrange ciphertext to resemble a URL. It is a transform input, not
        // the recovered endpoint; the complete chain remains inspectable.
        let ciphertext = b"https://decoy.invalid/path";
        let plaintext: Vec<_> = ciphertext.iter().map(|b| b ^ 1).collect();
        let result = extract(xor_hex(&plaintext, 1).as_bytes());
        assert!(
            result
                .decoded
                .iter()
                .any(|s| s.text == "https://decoy.invalid/path")
        );
        assert!(
            !result
                .indicators
                .iter()
                .any(|i| i.value.contains("decoy.invalid"))
        );
    }

    #[test]
    fn pe_explicit_xor_and_literal_transforms_precede_speculative_metadata_decodes() {
        for lane in [None, Some(0), Some(1)] {
            let mut bytes = pe_prefix();
            let append = |bytes: &mut Vec<u8>, text: &str| {
                if let Some(lane) = lane {
                    for byte in text.bytes().chain([0]) {
                        bytes.extend(if lane == 0 { [byte, 0] } else { [0, byte] });
                    }
                } else {
                    bytes.extend_from_slice(text.as_bytes());
                    bytes.push(0);
                }
            };
            // Earlier symbols can all pass base64 preflight. They must not
            // exhaust the shared work budget before explicitly encoded data.
            for index in 0..64 {
                append(&mut bytes, &format!("RuntimeComponentMetadata{index:04}"));
            }
            let endpoint = "https://later.invalid/config";
            append(&mut bytes, &xor_hex(endpoint.as_bytes(), 0xa7));
            append(&mut bytes, "'https://' + 'joined.invalid/config'");
            let before = bytes.clone();
            let result = extract(&bytes);
            assert!(
                !result.complete,
                "bounded guesses must report incomplete coverage"
            );
            for (url, transform) in [
                (endpoint, "xor"),
                ("https://joined.invalid/config", "concatenation"),
            ] {
                let indicator = result.indicators.iter().find(|i| i.value == url).unwrap();
                assert_eq!(indicator.source, "decoded");
                assert_eq!(indicator.offset, None);
                let index = indicator.decoded_source.unwrap();
                assert_eq!(result.decoded[index].transform, transform);
                if transform == "xor" {
                    assert!(
                        result.decoded[index]
                            .parent
                            .is_some_and(|parent| parent < index)
                    );
                }
            }
            assert!(result.decoded.len() <= MAX_DECODE_SOURCES);
            assert!(result.decoded.iter().map(|s| s.text.len()).sum::<usize>() <= MAX_DECODE_TEXT);
            assert_eq!(before, bytes);
        }
    }

    #[test]
    fn deferred_pe_candidates_keep_wide_alignment_cut_tokens_and_local_parents() {
        let mut bytes = pe_prefix();
        for (index, text) in [
            "aHR0cHM6Ly9maXJzdC5pbnZhbGlkL2NvbmZpZw==",
            "aHR0cHM6Ly9zZWNvbmQuaW52YWxpZC9jb25maWc=",
            "aHR0cHM6Ly90aGlyZC5pbnZhbGlkL2NvbmZpZw==",
        ]
        .into_iter()
        .enumerate()
        {
            if index == 0 {
                bytes.extend_from_slice(format!("{text}\0").as_bytes());
            } else {
                // Odd offsets and both byte orders share the same borrowed
                // descriptor path. A preceding token is trimmed independently.
                bytes.extend([0x81, 0, 0x81, 0]);
                let text = format!("discard {text}\0");
                for unit in text.encode_utf16() {
                    bytes.extend(if index == 1 {
                        unit.to_le_bytes()
                    } else {
                        unit.to_be_bytes()
                    });
                }
            }
        }
        let result = extract(&bytes);
        for host in ["first", "second", "third"] {
            let url = format!("https://{host}.invalid/config");
            let indicator = result.indicators.iter().find(|i| i.value == url).unwrap();
            assert_eq!(indicator.source, "decoded");
            assert_eq!(indicator.offset, None);
        }
        assert!(
            result
                .decoded
                .iter()
                .enumerate()
                .all(|(index, s)| s.parent.is_none_or(|parent| parent < index))
        );
        assert!(result.indicators.iter().all(|i| {
            i.decoded_source
                .is_none_or(|index| index < result.decoded.len())
        }));
    }

    #[test]
    fn assembly_manifest_versions_are_not_ips_but_explicit_addresses_still_are() {
        for quote in ['\'', '"'] {
            let version = "5.1.0.0";
            let manifest = format!(
                "<assemblyIdentity name={quote}component{quote}\n version = {quote}{version}{quote} />"
            );
            for wide in [false, true] {
                let mut bytes = pe_prefix();
                if wide {
                    bytes.extend(
                        manifest
                            .encode_utf16()
                            .chain([0])
                            .flat_map(u16::to_le_bytes),
                    );
                } else {
                    bytes.extend_from_slice(manifest.as_bytes());
                    bytes.push(0);
                }
                let report = extract(&bytes);
                assert!(
                    !report
                        .indicators
                        .iter()
                        .any(|i| i.kind == IndicatorKind::Ip),
                    "{report:?}"
                );
                bytes.extend_from_slice(format!("{version}\0").as_bytes());
                let report = extract(&bytes);
                let address = report
                    .indicators
                    .iter()
                    .find(|i| i.value == version)
                    .unwrap();
                assert_eq!(address.kind, IndicatorKind::Ip);
                assert_eq!(
                    address.offset,
                    Some((bytes.len() - version.len() - 1) as u64)
                );
            }
            // General text remains context-free. Only PE manifest context
            // explains assembly versions; no global IP or publisher allowlist.
            assert!(
                extract(manifest.as_bytes())
                    .indicators
                    .iter()
                    .any(|i| i.value == version)
            );
        }
        let mut bytes = pe_prefix();
        bytes.extend_from_slice(b"<assemblyIdentity ");
        bytes.extend(std::iter::repeat_n(b' ', 4096));
        bytes.extend_from_slice(b"version='5.1.0.0' />\0");
        assert!(
            extract(&bytes)
                .indicators
                .iter()
                .any(|i| i.value == "5.1.0.0")
        );
        for text in [
            "<assemblyIdentity version='http://5.1.0.0/config' />",
            "<assemblyIdentity endpoint='5.1.0.0' />",
            "<assemblyIdentity customversion='5.1.0.0' />",
            "<assemblyIdentity other:version='5.1.0.0' />",
            "<assemblyIdentityEvil version='5.1.0.0' />",
            "<other version='5.1.0.0' />",
            "<assemblyIdentity></assemblyIdentity>version='5.1.0.0'",
            "<other>assemblyIdentity version='5.1.0.0'",
            "<assemblyIdentity version='5.1.0.0' /> 5.1.0.0",
            "5.1.0.0 <assemblyIdentity version='5.1.0.0' />",
        ] {
            let mut bytes = pe_prefix();
            bytes.extend_from_slice(text.as_bytes());
            bytes.push(0);
            assert!(
                extract(&bytes)
                    .indicators
                    .iter()
                    .any(|i| i.value == "5.1.0.0"),
                "{text}"
            );
        }
    }

    #[test]
    fn oversized_urls_and_unicode_tokens_remain_bounded() {
        let value = format!("https://example.invalid/{}", "a".repeat(MAX_VALUE));
        let result = extract(value.as_bytes());
        assert!(!result.complete);
        assert!(result.indicators.is_empty());
        for value in [
            "☃",
            "éhttps://example.invalid/path",
            "https://☃.invalid/path",
            "[é]:443",
        ] {
            let result = extract(value.as_bytes());
            assert!(
                result.indicators.is_empty(),
                "{value}: {:?}",
                result.indicators
            );
        }
    }

    #[test]
    fn decoded_iocs_remain_within_the_retained_preview_and_keep_valid_parents() {
        let plain = format!("{}https://late.invalid/path", "safe ".repeat(2000));
        let hex: String = plain.bytes().map(|b| format!("{b:02x}")).collect();
        let result = extract(format!("'{hex}'").as_bytes());
        assert!(!result.complete);
        assert!(
            !result
                .indicators
                .iter()
                .any(|i| i.value.contains("late.invalid"))
        );
        assert!(
            result
                .decoded
                .iter()
                .any(|source| source.text.len() == 8192)
        );
        for (index, source) in result.decoded.iter().enumerate() {
            assert!(source.parent.is_none_or(|parent| parent < index));
            assert!(source.text.len() <= 8192);
        }
    }

    #[test]
    fn decoded_preview_limits_do_not_invent_partial_urls_or_hosts() {
        let retained = "https://retained.invalid/ok ";
        let url = "https://boundary.invalid/payload";
        for prefix in ["https://boundary.inv", "https://boundary.invalid/pay", url] {
            let plain = format!(
                "{retained}{}{url} tail",
                " ".repeat(8192 - retained.len() - prefix.len())
            );
            let hex: String = plain.bytes().map(|byte| format!("{byte:02x}")).collect();
            let result = extract(format!("'{hex}'").as_bytes());
            assert!(!result.complete);
            assert!(result.indicators.iter().any(|i| i.value == retained.trim()));
            let boundary: Vec<_> = result
                .indicators
                .iter()
                .filter(|i| i.value.contains("boundary"))
                .collect();
            if prefix == url {
                assert_eq!(boundary.len(), 2, "{:?}", result.indicators);
                assert!(boundary.iter().any(|i| i.value == url));
            } else {
                assert!(boundary.is_empty(), "{prefix}: {boundary:?}");
            }
            assert!(
                result
                    .decoded
                    .iter()
                    .all(|source| source.text.len() <= 8192)
            );
        }
    }

    #[test]
    fn original_input_limits_do_not_turn_a_cut_host_into_an_indicator() {
        let mut bytes = b"https://retained.invalid/ok ".to_vec();
        bytes.resize(MAX_INPUT - b"https://boundary.inv".len(), b' ');
        bytes.extend_from_slice(b"https://boundary.invalid/payload");
        let result = extract(&bytes);
        assert!(!result.complete);
        assert!(
            result
                .indicators
                .iter()
                .any(|i| i.value == "https://retained.invalid/ok")
        );
        assert!(
            result
                .indicators
                .iter()
                .all(|i| !i.value.contains("boundary")),
            "{:?}",
            result.indicators
        );
    }

    #[test]
    fn decoded_limits_inside_utf8_hosts_preserve_valid_preview_boundaries() {
        let url = "https://граница.рф/path";
        let prefix_length = "https://граница.".len() + 1;
        let plain = format!("{}{url}", " ".repeat(8192 - prefix_length));
        let hex: String = plain.bytes().map(|byte| format!("{byte:02x}")).collect();
        let result = extract(format!("'{hex}'").as_bytes());
        assert!(!result.complete);
        assert!(result.indicators.is_empty(), "{:?}", result.indicators);
        assert!(
            result
                .decoded
                .iter()
                .any(|source| source.text.len() == 8191)
        );
        assert!(
            result
                .decoded
                .iter()
                .all(|source| source.text.len() <= 8192)
        );
    }
}
