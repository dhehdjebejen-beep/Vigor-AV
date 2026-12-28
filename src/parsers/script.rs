//! Read-only analysis for common script and document formats.
//!
//! The analyzer deliberately works on text and bounded, in-memory decoded
//! representations.  It never evaluates a script, invokes a shell, or writes
//! decoded content to disk.  Base64 and character-code transforms are useful
//! signals, but their output is treated as untrusted text and is only scanned
//! recursively for additional indicators.

use std::{collections::HashSet, path::Path};

mod bytes;
mod commands;
mod decode;
mod gzip;
mod iocs;
use commands::analyze_commands;
use decode::{base64_candidates, concatenated_strings, decode_base64, decode_char_codes};
use iocs::extract_iocs;

use crate::{
    engine::{Finding, Severity},
    heuristics::entropy::shannon_entropy,
};

const MAX_DECODE_DEPTH: usize = 6;
const MAX_DECODED_BYTES: usize = 1024 * 1024;
const MAX_FINDINGS: usize = 256;
const MAX_IOCS: usize = 256;
pub(crate) const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRANSFORMS: usize = 128;

#[derive(Default)]
struct DecodeState {
    seen: HashSet<(Vec<u8>, Option<u8>)>,
    bytes: usize,
    attempts: usize,
    parent: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScriptLanguage {
    PowerShell,
    Batch,
    VbScript,
    JavaScript,
    Python,
    Hta,
    Html,
    #[default]
    Unknown,
}

impl ScriptLanguage {
    /// Infer a language from a path or extension.  The comparison is
    /// case-insensitive and accepts either `script.ps1` or `ps1`.
    pub fn from_path(path: impl AsRef<Path>) -> Option<Self> {
        let path = path.as_ref();
        let extension = path
            .extension()
            .or_else(|| path.file_name())?
            .to_string_lossy();
        let language = Self::from_extension(&extension);
        (language != Self::Unknown).then_some(language)
    }

    pub fn from_extension(extension: &str) -> Self {
        let extension = extension
            .rsplit(['.', '/', '\\'])
            .next()
            .unwrap_or(extension)
            .trim()
            .to_ascii_lowercase();
        match extension.as_str() {
            "ps1" | "psm1" | "psd1" => Self::PowerShell,
            "bat" | "cmd" => Self::Batch,
            "vbs" | "vbe" => Self::VbScript,
            "js" | "jse" | "mjs" => Self::JavaScript,
            "py" | "pyw" => Self::Python,
            "hta" => Self::Hta,
            "html" | "htm" | "svg" | "wsf" | "wsh" | "wsc" => Self::Html,
            _ => Self::Unknown,
        }
    }
}

impl From<&str> for ScriptLanguage {
    fn from(value: &str) -> Self {
        let normalized = value.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "powershell" | "power_shell" | "pwsh" | "ps" => Self::PowerShell,
            "batch" | "cmd" | "bat" => Self::Batch,
            "vb" | "vbs" | "vbscript" | "visualbasic" => Self::VbScript,
            "javascript" | "js" | "ecmascript" => Self::JavaScript,
            "python" | "py" => Self::Python,
            "hta" | "html_application" => Self::Hta,
            _ => Self::from_extension(&normalized),
        }
    }
}

impl From<String> for ScriptLanguage {
    fn from(value: String) -> Self {
        Self::from(value.as_str())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IocKind {
    Url,
    Email,
    Domain,
    Ipv4,
    Ipv6,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScriptIoc {
    pub kind: IocKind,
    pub value: String,
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScriptAnalysis {
    pub language: ScriptLanguage,
    /// False when an input, decoding, or finding budget prevented full inspection.
    pub complete: bool,
    pub score: u8,
    pub findings: Vec<Finding>,
    pub iocs: Vec<ScriptIoc>,
    /// Convenience views for callers that only need one IOC family.
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    /// Number of recursive decoding passes that produced useful text.
    pub decoded_layers: usize,
    /// Bounded, display-safe decoded text.  This is never executed or written.
    pub decoded_sources: Vec<String>,
    /// Transform provenance; parents index earlier entries in this vector.
    pub decoded_chain: Vec<DecodedSource>,
    pub source_entropy: f64,
    pub string_entropies: Vec<f64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedSource {
    pub transform: String,
    pub depth: usize,
    pub parent: Option<usize>,
    pub text: String,
}

impl ScriptAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

pub struct ScriptAnalyzer;

impl ScriptAnalyzer {
    /// Analyze source using an explicit language or a language name/extension.
    /// `ScriptAnalyzer::analyze(bytes, "ps1")` and
    /// `ScriptAnalyzer::analyze(bytes, ScriptLanguage::PowerShell)` are both
    /// supported.
    pub fn analyze<L: Into<ScriptLanguage>>(bytes: &[u8], language: L) -> ScriptAnalysis {
        let language = language.into();
        let text = decode_text(&bytes[..bytes.len().min(MAX_SCRIPT_BYTES)]);
        let mut result = ScriptAnalysis {
            language,
            complete: true,
            score: 0,
            findings: Vec::new(),
            iocs: Vec::new(),
            urls: Vec::new(),
            ips: Vec::new(),
            decoded_layers: 0,
            decoded_sources: Vec::new(),
            decoded_chain: Vec::new(),
            source_entropy: shannon_entropy(bytes),
            string_entropies: Vec::new(),
        };
        analyze_layer(&mut result, &text, 0, &mut DecodeState::default());
        // UTF-16/lossy text and transformed layers have no direct byte mapping.
        if text.as_bytes() != bytes {
            for finding in &mut result.findings {
                finding.offset = None;
            }
            for ioc in &mut result.iocs {
                ioc.offset = None;
            }
        }
        if bytes.len() > MAX_SCRIPT_BYTES {
            mark_limit(&mut result, "source exceeds 4 MiB");
        }
        result
    }

    pub fn analyze_path(bytes: &[u8], path: impl AsRef<Path>) -> Option<ScriptAnalysis> {
        Self::from_path(path).map(|language| Self::analyze(bytes, language))
    }

    pub fn from_path(path: impl AsRef<Path>) -> Option<ScriptLanguage> {
        ScriptLanguage::from_path(path)
    }
}

pub fn analyze_script<L: Into<ScriptLanguage>>(bytes: &[u8], language: L) -> ScriptAnalysis {
    ScriptAnalyzer::analyze(bytes, language)
}

pub(crate) fn decode_text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        for pair in bytes[2..].chunks_exact(2) {
            units.push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        for pair in bytes[2..].chunks_exact(2) {
            units.push(u16::from_be_bytes([pair[0], pair[1]]));
        }
        return String::from_utf16_lossy(&units);
    }
    // PowerShell frequently stores UTF-16 without a BOM.  Require a strong
    // zero-byte pattern before treating it as wide text to avoid mangling
    // arbitrary binary data.
    if bytes.len() >= 8 && bytes.chunks_exact(2).take(4).filter(|p| p[1] == 0).count() >= 3 {
        let mut units = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks_exact(2) {
            units.push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn analyze_layer(result: &mut ScriptAnalysis, text: &str, depth: usize, state: &mut DecodeState) {
    if matches!(result.language, ScriptLanguage::Html | ScriptLanguage::Hta) {
        let status = super::markup::html(text, |target, _| {
            if let Some(url) = target.filter(|url| super::network::is_web_destination(url)) {
                let before = result.iocs.len();
                extract_iocs(result, url, 0);
                for ioc in &mut result.iocs[before..] {
                    ioc.offset = None;
                }
            }
        });
        let Ok(evidence) = status else {
            mark_limit(result, "HTML input, event, attribute or nesting budget");
            return;
        };
        for (id, score, reason) in evidence.signals() {
            push_finding(result, id, score, None, reason.into());
        }
    }
    let source = mask_comments(text, result.language);
    let text = source.as_str();
    if matches!(
        result.language,
        ScriptLanguage::Html
            | ScriptLanguage::Hta
            | ScriptLanguage::VbScript
            | ScriptLanguage::JavaScript
    ) {
        let lower = text.to_ascii_lowercase();
        let shell = lower.contains(crate::masked!([
            45, 41, 57, 40, 51, 42, 46, 116, 41, 50, 63, 54, 54
        ])) || lower.contains(crate::masked!([
            41, 50, 63, 54, 54, 116, 59, 42, 42, 54, 51, 57, 59, 46, 51, 53, 52
        ]));
        let launch = [
            crate::masked!([116, 40, 47, 52, 114]),
            crate::masked!([116, 63, 34, 63, 57, 114]),
            crate::masked!([116, 41, 50, 63, 54, 54, 63, 34, 63, 57, 47, 46, 63, 114]),
            crate::masked!([
                45, 51, 52, 62, 53, 45, 116, 63, 34, 63, 57, 41, 57, 40, 51, 42, 46, 114
            ]),
        ]
        .iter()
        .any(|s| lower.contains(s));
        if shell
            && launch
            && (depth > 0
                || lower.contains(crate::masked!([59, 46, 53, 56, 114]))
                || lower.contains("base64"))
        {
            push_finding(
                result,
                "script.staged_shell",
                35,
                None,
                "Encoded script layer contains shell automation and a launch method".into(),
            );
        }
    }
    analyze_commands(result, text, 0);
    analyze_unicode_control_flow(result, text);
    analyze_string_entropy(result, text, 0);
    extract_iocs(result, text, 0);
    for decoded in decode_char_codes(text) {
        inspect_decoded(result, decoded, "script.char_code", depth, state);
    }
    for decoded in concatenated_strings(text) {
        inspect_decoded(result, decoded, "script.concatenation", depth, state);
        if !result.complete {
            break;
        }
    }
    for (candidate, _) in base64_candidates(text) {
        if state.attempts >= MAX_TRANSFORMS {
            mark_limit(result, "decoding candidate count");
            break;
        }
        state.attempts += 1;
        if candidate.trim_end_matches('=').len() * 6 / 8
            > MAX_DECODED_BYTES.saturating_sub(state.bytes)
        {
            mark_limit(result, "shared decoded-byte budget");
            break;
        }
        let Some(decoded) = decode_base64(candidate) else {
            continue;
        };
        inspect_bytes(result, decoded, "script.base64", depth, state, None);
    }
    for candidate in bytes::candidates(text) {
        if state.attempts >= MAX_TRANSFORMS {
            mark_limit(result, "decoding candidate count");
            break;
        }
        state.attempts += 1;
        if candidate.decoded_size() > MAX_DECODED_BYTES.saturating_sub(state.bytes) {
            mark_limit(result, "shared decoded-byte budget");
            break;
        }
        if let Some(decoded) = candidate.decode() {
            let rule = if candidate.array {
                "script.byte_array"
            } else {
                "script.hex"
            };
            inspect_bytes(result, decoded, rule, depth, state, candidate.xor);
        }
    }
}

fn mark_limit(result: &mut ScriptAnalysis, reason: &str) {
    result.complete = false;
    if result
        .findings
        .iter()
        .any(|f| f.rule_id == "script.analysis.limit")
    {
        return;
    }
    if result.findings.len() >= MAX_FINDINGS {
        result.findings.pop();
    }
    result.findings.push(Finding {
        engine: "script".into(),
        rule_id: "script.analysis.limit".into(),
        offset: None,
        explanation: format!("Script analysis incomplete: {reason}"),
    });
}

fn inspect_decoded(
    result: &mut ScriptAnalysis,
    decoded: String,
    rule: &str,
    depth: usize,
    state: &mut DecodeState,
) {
    inspect_bytes(result, decoded.into_bytes(), rule, depth, state, None);
}

fn inspect_bytes(
    result: &mut ScriptAnalysis,
    decoded: Vec<u8>,
    rule: &str,
    depth: usize,
    state: &mut DecodeState,
    xor: Option<u8>,
) {
    let key = (decoded, xor);
    if state.seen.contains(&key) {
        return;
    }
    if depth >= MAX_DECODE_DEPTH
        || key.0.len() > MAX_DECODED_BYTES.saturating_sub(state.bytes)
        || state.seen.len() >= MAX_TRANSFORMS
    {
        mark_limit(result, "shared decoding depth/count/byte budget");
        return;
    }
    let decoded = key.0.clone();
    state.bytes += decoded.len();
    state.seen.insert(key);
    result.decoded_layers = result.decoded_layers.max(depth + 1);
    let first_finding = result.findings.len();
    let first_ioc = result.iocs.len();
    let text = decode_text(&decoded);
    let previous_parent = state.parent;
    state.parent = Some(result.decoded_chain.len());
    result.decoded_chain.push(DecodedSource {
        transform: rule.trim_start_matches("script.").to_owned(),
        depth: depth + 1,
        parent: previous_parent,
        text: text.clone(),
    });
    if let Some(key) = xor {
        let plain = decoded.iter().map(|b| b ^ key).collect();
        inspect_bytes(result, plain, "script.xor", depth + 1, state, None);
    } else if decoded.starts_with(&[0x1f, 0x8b]) {
        let remaining = MAX_DECODED_BYTES.saturating_sub(state.bytes);
        match gzip::decode(&decoded, remaining) {
            Ok(plain) => inspect_bytes(result, plain, "script.gzip", depth + 1, state, None),
            Err(error) => {
                // Failed inflation can still consume work and output. Reserve
                // its full allowance so sibling streams cannot restart it.
                state.bytes = MAX_DECODED_BYTES;
                if error.kind == crate::parsers::AnalysisErrorKind::LimitExceeded {
                    mark_limit(result, &error.message);
                } else {
                    result.complete = false;
                    push_finding(
                        result,
                        "script.decode.malformed",
                        0,
                        None,
                        format!("Static gzip decoding incomplete: {}", error.message),
                    );
                }
            }
        }
    } else if useful_decoded_text(&decoded, &text)
        || matches!(rule, "script.char_code" | "script.concatenation")
    {
        result.decoded_sources.push(text.clone());
        analyze_layer(result, &text, depth + 1, state);
    }
    state.parent = previous_parent;
    for finding in &mut result.findings[first_finding..] {
        finding.offset = None;
    }
    for ioc in &mut result.iocs[first_ioc..] {
        ioc.offset = None;
    }
    let lower = text.to_ascii_lowercase();
    let execution = [
        crate::masked!([
            51, 52, 44, 53, 49, 63, 119, 63, 34, 42, 40, 63, 41, 41, 51, 53, 52
        ]),
        crate::masked!([51, 63, 34]),
        crate::masked!([63, 44, 59, 54, 114]),
        crate::masked!([63, 34, 63, 57, 114]),
        "new function(",
    ]
    .iter()
    .any(|pattern| token_offset(&lower, pattern).is_some())
        && xor.is_none();
    if execution
        || result.findings[first_finding..].iter().any(|f| {
            !matches!(
                f.rule_id.as_str(),
                "script.analysis.limit" | "script.decode.malformed"
            )
        })
    {
        push_finding(
            result,
            rule,
            8,
            None,
            format!(
                "Static deobfuscation at layer {} recovered suspicious content ({} bytes): {:?}",
                depth + 1,
                decoded.len(),
                text.chars().take(96).collect::<String>()
            ),
        );
    }
}

/// Remove comments without changing byte positions or quoted payload text.
pub(super) fn mask_comments(text: &str, language: ScriptLanguage) -> String {
    let bytes = text.as_bytes();
    let mut masked = bytes.to_vec();
    let mut quote = None;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(q) = quote {
            if matches!(bytes[i], b'\\' | b'`') {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        let rest = &bytes[i..];
        let block_end = if language == ScriptLanguage::PowerShell && rest.starts_with(b"<#") {
            Some(b"#>".as_slice())
        } else if matches!(
            language,
            ScriptLanguage::JavaScript | ScriptLanguage::Html | ScriptLanguage::Hta
        ) && rest.starts_with(b"/*")
        {
            Some(b"*/".as_slice())
        } else {
            None
        };
        let line = (matches!(
            language,
            ScriptLanguage::PowerShell | ScriptLanguage::Python
        ) && bytes[i] == b'#')
            || (matches!(
                language,
                ScriptLanguage::JavaScript | ScriptLanguage::Html | ScriptLanguage::Hta
            ) && rest.starts_with(b"//"))
            || (language == ScriptLanguage::VbScript && bytes[i] == b'\'');
        if let Some(end) = block_end {
            let count = rest[2..]
                .windows(2)
                .position(|w| w == end)
                .map_or(rest.len(), |n| n + 4);
            for b in &mut masked[i..i + count] {
                if !matches!(*b, b'\n' | b'\r') {
                    *b = b' ';
                }
            }
            i += count;
            continue;
        }
        if line {
            let end = bytes[i..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(bytes.len(), |n| i + n);
            masked[i..end].fill(b' ');
            i = end;
            continue;
        }
        if matches!(bytes[i], b'\'' | b'"') {
            quote = Some(bytes[i]);
        }
        i += 1;
    }
    // Every removed UTF-8 sequence was replaced in full with ASCII spaces.
    String::from_utf8(masked).unwrap_or_default()
}

fn token_offset(text: &str, pattern: &str) -> Option<usize> {
    text.match_indices(pattern).find_map(|(at, _)| {
        let identifier = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
        let left = at == 0 || !identifier(text.as_bytes()[at - 1]);
        let end = at + pattern.len();
        let right = !pattern.as_bytes().last().is_some_and(|b| identifier(*b))
            || end == text.len()
            || !identifier(text.as_bytes()[end]);
        (left && right).then_some(at)
    })
}

fn analyze_unicode_control_flow(result: &mut ScriptAnalysis, text: &str) {
    let has_direction_control = text
        .chars()
        .any(|ch| matches!(ch as u32, 0x202a..=0x202e | 0x2066..=0x2069));
    if !has_direction_control {
        return;
    }
    let lower = text.to_ascii_lowercase();
    let execution = [
        crate::masked!([
            51, 52, 44, 53, 49, 63, 119, 63, 34, 42, 40, 63, 41, 41, 51, 53, 52
        ]),
        crate::masked!([51, 63, 34]),
        crate::masked!([63, 44, 59, 54, 114]),
        crate::masked!([63, 34, 63, 57, 114]),
        crate::masked!([41, 46, 59, 40, 46, 119, 42, 40, 53, 57, 63, 41, 41]),
        "createobject(",
        "shell(",
    ]
    .iter()
    .any(|pattern| token_offset(&lower, pattern).is_some());
    if execution {
        push_finding(
            result,
            "script.unicode_control_execution",
            30,
            None,
            "Bidirectional Unicode controls occur in source containing a command-execution primitive; visual order can differ from source order".into(),
        );
    }
}

fn analyze_string_entropy(result: &mut ScriptAnalysis, text: &str, offset_base: usize) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\'' && bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let quote = bytes[i];
        let start = i + 1;
        i += 1;
        while i < bytes.len() && bytes[i] != quote {
            if bytes[i] == b'\\' {
                i = i.saturating_add(2);
            } else {
                i += 1;
            }
        }
        if i <= bytes.len() {
            let end = i.min(bytes.len());
            let value = &bytes[start..end];
            if value.len() >= 24 {
                let entropy = shannon_entropy(value);
                if result.string_entropies.len() < MAX_FINDINGS {
                    result.string_entropies.push(entropy);
                }
                if entropy >= 4.5 && result.score > 0 {
                    push_finding(
                        result,
                        "script.string_entropy",
                        5,
                        Some(offset_base.saturating_add(start - 1) as u64),
                        format!(
                            "Long string has {:.3} bits/byte entropy; encoded content is possible",
                            entropy
                        ),
                    );
                }
            }
        }
        i = i.saturating_add(1);
    }
}

fn useful_decoded_text(bytes: &[u8], text: &str) -> bool {
    if text.trim().len() < 4 {
        return false;
    }
    if text.contains('\u{fffd}') {
        return false;
    }
    let printable = text
        .chars()
        .filter(|c| c.is_ascii_graphic() || matches!(c, ' ' | '\n' | '\r' | '\t'))
        .count();
    let ratio = printable as f64 / text.chars().count().max(1) as f64;
    let has_word = text.chars().any(|c| c.is_ascii_alphabetic());
    ratio >= 0.75 && has_word && bytes.len() <= MAX_DECODED_BYTES
}

fn push_finding(
    result: &mut ScriptAnalysis,
    rule_id: &str,
    score: u8,
    offset: Option<u64>,
    explanation: String,
) {
    if result.findings.len() >= MAX_FINDINGS - 1 {
        mark_limit(result, "finding count");
        return;
    }
    if result.findings.iter().any(|f| f.rule_id == rule_id) {
        return;
    }
    result.score = result.score.saturating_add(score).min(100);
    result.findings.push(Finding {
        engine: "script".into(),
        rule_id: rule_id.into(),
        offset,
        explanation,
    });
}

#[cfg(test)]
mod intelligence_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod iteration52_tests;
