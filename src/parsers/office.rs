//! Bounded static analysis for Office containers, Windows shortcuts and mail.
//!
//! The parser treats every byte as data. OOXML and APK members are inspected in
//! memory and are never extracted or executed. The checks intentionally focus on
//! high signal structure and delivery indicators rather than rendering files.

use std::{
    collections::BTreeSet,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use crate::engine::{Finding, Severity};

use super::{AnalysisError, AnalysisErrorKind, deflate, markup};

mod intelligence;
mod ole;
mod ovba;

#[cfg(test)]
mod iteration57_tests;

const MAX_INPUT: usize = 32 * 1024 * 1024;
const MAX_MEMBER: usize = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 2048;
const MAX_FINDINGS: usize = 256;
const MAX_XML_NESTING: usize = 64;
const MAX_EMAIL_ANALYSIS_BYTES: usize = 2 * 1024 * 1024;
const MAX_EMAIL_FIELDS: usize = 8192;
const MAX_EMAIL_FIELD_BYTES: usize = 1024 * 1024;
const MAX_EMAIL_FIELD_LINE_BYTES: usize = 16 * 1024;
const MAX_EMAIL_HTML_LINKS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfficeFormat {
    Ooxml,
    Ole2,
    Lnk,
    Eml,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfficeAttachment {
    pub filename: String,
    pub content_type: Option<String>,
    pub offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfficeAnalysis {
    pub format: OfficeFormat,
    pub complete: bool,
    pub score: u8,
    pub findings: Vec<Finding>,
    pub has_vba: bool,
    pub has_external_template: bool,
    pub has_dde: bool,
    pub has_formula_execution: bool,
    pub urls: Vec<String>,
    pub attachments: Vec<OfficeAttachment>,
    pub command_line: Option<String>,
}

impl OfficeAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

pub struct OfficeAnalyzer;

impl OfficeAnalyzer {
    pub fn analyze(bytes: &[u8]) -> Result<OfficeAnalysis, AnalysisError> {
        Self::analyze_path(bytes, Path::new(""))
    }

    pub fn analyze_path(
        bytes: &[u8],
        path: impl AsRef<Path>,
    ) -> Result<OfficeAnalysis, AnalysisError> {
        Self::analyze_path_with(bytes, path, &|| false)
    }

    fn analyze_path_with(
        bytes: &[u8],
        path: impl AsRef<Path>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<OfficeAnalysis, AnalysisError> {
        check_cancelled(cancelled)?;
        if bytes.len() > MAX_INPUT {
            return Err(AnalysisError::limit(
                0,
                "Office input exceeds 32 MiB analysis limit",
            ));
        }
        if is_lnk(bytes) {
            return Ok(analyze_lnk(bytes));
        }
        if is_ole2(bytes) {
            return ole::analyze(bytes, cancelled);
        }
        if is_zip(bytes) {
            // Ordinary ZIPs belong to the archive inspector. OOXML package
            // names are present in local records before any decompression.
            if !looks_like_ooxml(bytes) {
                return Err(not_office());
            }
            return analyze_ooxml(bytes, cancelled);
        }
        let extension = path
            .as_ref()
            .extension()
            .and_then(|x| x.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if extension == "eml" || looks_like_eml(bytes) {
            return Ok(analyze_eml(bytes));
        }
        Err(not_office())
    }

    pub fn analyze_reader(
        reader: &mut (impl Read + Seek),
        length: u64,
    ) -> Result<OfficeAnalysis, AnalysisError> {
        Self::analyze_reader_path(reader, length, Path::new(""))
    }

    pub fn analyze_reader_path(
        reader: &mut (impl Read + Seek),
        length: u64,
        path: impl AsRef<Path>,
    ) -> Result<OfficeAnalysis, AnalysisError> {
        Self::analyze_reader_with(reader, length, path, &|| false)
    }

    pub(crate) fn analyze_reader_with(
        reader: &mut (impl Read + Seek),
        length: u64,
        path: impl AsRef<Path>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<OfficeAnalysis, AnalysisError> {
        check_cancelled(cancelled)?;
        if length > MAX_INPUT as u64 {
            return Err(AnalysisError::limit(
                0,
                "Office input exceeds 32 MiB analysis limit",
            ));
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| AnalysisError::new(0, AnalysisErrorKind::Io(e.kind()), e.to_string()))?;
        let mut bytes = Vec::with_capacity(length as usize);
        let mut buffer = [0u8; 16 * 1024];
        while bytes.len() < length as usize {
            if cancelled() {
                return Err(AnalysisError::new(
                    0,
                    AnalysisErrorKind::Cancelled,
                    "Office analysis cancelled",
                ));
            }
            let want = (length as usize - bytes.len()).min(buffer.len());
            match reader.read(&mut buffer[..want]) {
                Ok(0) => {
                    return Err(AnalysisError::new(
                        bytes.len() as u64,
                        AnalysisErrorKind::Io(std::io::ErrorKind::UnexpectedEof),
                        "short Office input",
                    ));
                }
                Ok(n) => bytes.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(AnalysisError::new(
                        bytes.len() as u64,
                        AnalysisErrorKind::Io(e.kind()),
                        e.to_string(),
                    ));
                }
            }
        }
        let result = Self::analyze_path_with(&bytes, path, cancelled)?;
        check_cancelled(cancelled)?;
        Ok(result)
    }
}

fn check_cancelled(cancelled: &dyn Fn() -> bool) -> Result<(), AnalysisError> {
    if cancelled() {
        Err(AnalysisError::new(
            0,
            AnalysisErrorKind::Cancelled,
            "Office analysis cancelled",
        ))
    } else {
        Ok(())
    }
}

fn not_office() -> AnalysisError {
    AnalysisError::new(
        0,
        AnalysisErrorKind::NotFormat,
        "not Office, shortcut or email",
    )
}

fn looks_like_eml(bytes: &[u8]) -> bool {
    let prefix = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).to_ascii_lowercase();
    [
        "from:",
        "received:",
        "mime-version:",
        "content-type:",
        "subject:",
    ]
    .iter()
    .any(|header| {
        prefix
            .lines()
            .any(|line| line.trim_start().starts_with(header))
    })
}

fn empty(format: OfficeFormat) -> OfficeAnalysis {
    OfficeAnalysis {
        format,
        complete: true,
        score: 0,
        findings: Vec::new(),
        has_vba: false,
        has_external_template: false,
        has_dde: false,
        has_formula_execution: false,
        urls: Vec::new(),
        attachments: Vec::new(),
        command_line: None,
    }
}

fn finding(
    result: &mut OfficeAnalysis,
    rule: &str,
    score: u8,
    offset: Option<u64>,
    explanation: impl Into<String>,
) {
    if result.findings.iter().any(|f| f.rule_id == rule) || result.findings.len() >= MAX_FINDINGS {
        return;
    }
    result.score = result.score.saturating_add(score).min(100);
    result.findings.push(Finding {
        engine: "office".into(),
        rule_id: rule.into(),
        offset,
        explanation: explanation.into(),
    });
}

fn is_lnk(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == [0x4c, 0, 0, 0]
}

fn is_ole2(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[..8] == [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]
}

fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x01\x02")
}

fn looks_like_ooxml(bytes: &[u8]) -> bool {
    bytes
        .windows(19)
        .any(|w| w.eq_ignore_ascii_case(b"[content_types].xml"))
        || bytes.windows(5).any(|w| w.eq_ignore_ascii_case(b"word/"))
        || bytes.windows(3).any(|w| w.eq_ignore_ascii_case(b"xl/"))
        || bytes.windows(5).any(|w| w.eq_ignore_ascii_case(b"ppt/"))
        || bytes
            .windows(10)
            .any(|w| w.eq_ignore_ascii_case(b"vbaproject"))
}

fn inspect_ole_text(text: &str, result: &mut OfficeAnalysis) {
    let lower = text.to_ascii_lowercase();
    // A `dir` token is common in ordinary OLE stream contents and is not a
    // VBA project marker by itself. Require an explicit VBA-related token.
    let has_vba_marker = lower.contains("_vba_project")
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|token| token == "vba" || token == "vba_project");
    if has_vba_marker {
        result.has_vba = true;
        finding(
            result,
            "office.vba_macro",
            35,
            None,
            "OLE2 streams indicate an embedded VBA project",
        );
    }
    if contains_any(
        &lower,
        &[
            crate::masked!([59, 47, 46, 53, 53, 42, 63, 52]),
            crate::masked!([62, 53, 57, 47, 55, 63, 52, 46, 5, 53, 42, 63, 52]),
            crate::masked!([45, 53, 40, 49, 56, 53, 53, 49, 5, 53, 42, 63, 52]),
            "auto_close",
            "autoclose",
        ],
    ) {
        finding(
            result,
            "office.vba_autoexec",
            25,
            None,
            "VBA auto execution entry point is present",
        );
    }
    if contains_any(
        &lower,
        &[
            crate::masked!([62, 62, 63, 59, 47, 46, 53]),
            "dd eauto",
            "dynamic data exchange",
        ],
    ) {
        result.has_dde = true;
        finding(
            result,
            "office.dde",
            30,
            None,
            "OLE content contains a DDE execution indicator",
        );
    }
    if contains_any(&lower, &["http://", "https://", "\\\\", "file://"]) {
        result.has_external_template = true;
        finding(
            result,
            "office.external_link",
            15,
            None,
            "OLE content contains an external link or template reference",
        );
    }
}

fn analyze_ooxml(
    bytes: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<OfficeAnalysis, AnalysisError> {
    let mut entries = zip_entries(bytes, cancelled)?;
    let is_document = entries.iter().any(|(name, _)| {
        let n = name.to_ascii_lowercase();
        n == "[content_types].xml"
            || n.starts_with("word/")
            || n.starts_with("xl/")
            || n.starts_with("ppt/")
            || n.contains("vbaproject")
    });
    if !is_document {
        return Err(not_office());
    }
    let mut result = empty(OfficeFormat::Ooxml);
    let mut vba_budget = ovba::MAX_OUTPUT;
    let mut projects = 0;
    for (name, data) in &mut entries {
        check_cancelled(cancelled)?;
        let lower_name = name.to_ascii_lowercase();
        if lower_name.ends_with("vbaproject.bin") {
            if is_ole2(data) {
                projects += 1;
                if projects <= 8 {
                    // A URL inside macro source is an IOC, not an OOXML
                    // template relationship. Keep the two evidence types separate.
                    let external_template = result.has_external_template;
                    ole::inspect_into(data, &mut result, &mut vba_budget, cancelled)?;
                    result.has_external_template = external_template;
                } else {
                    result.complete = false;
                }
            }
            result.has_vba = true;
            finding(
                &mut result,
                "office.vba_macro",
                35,
                None,
                "OOXML package contains an embedded VBA project",
            );
        }
        if is_xml_name(name) {
            let xml = String::from_utf8_lossy(data);
            if let Err(stop) = markup::validate_xml(&xml, MAX_XML_NESTING) {
                let (rule, reason) = match stop {
                    markup::Stop::Depth => (
                        "office.xml_nesting_limit",
                        "OOXML XML nesting limit reached",
                    ),
                    markup::Stop::Budget => (
                        "office.xml_limit",
                        "OOXML XML byte, token or attribute limit reached",
                    ),
                    markup::Stop::Malformed => {
                        // A complete simple Word field is local evidence even
                        // when later markup breaks. Never correlate this part.
                        if lower_name.starts_with("word/") {
                            intelligence::inspect_simple_fields(name, &xml, &mut result);
                        }
                        ("office.xml_malformed", "Malformed OOXML markup")
                    }
                    markup::Stop::Entity => {
                        intelligence::inspect_declarations(name, &xml, &mut result);
                        (
                            "office.xml_entity",
                            "Unsupported XML entity reference, no expansion performed",
                        )
                    }
                };
                result.complete = false;
                finding(&mut result, rule, 0, None, reason);
                // Later cross-part checks must honor this same limit. Retain
                // the name so duplicate parts remain ambiguous, but discard
                // content that was explicitly excluded from analysis.
                data.clear();
                continue;
            }
            intelligence::inspect_xml(name, &xml, &mut result);
        }
    }
    inspect_automatic_ole_links(&entries, &mut result);
    inspect_hidden_macro_autorun(&entries, &mut result);
    inspect_active_altchunks(&entries, &mut result);
    check_cancelled(cancelled)?;
    if result.has_vba && result.has_external_template {
        finding(
            &mut result,
            "office.remote_macro_template",
            35,
            None,
            "OOXML combines a VBA project with a remotely linked template, creating a staged document-delivery capability",
        );
    }
    Ok(result)
}

/// Correlate a hidden sheet, its exact workbook relationship, an automatic
/// entry cell and an execution formula in that cell. Documentation and unused
/// macro sheets cannot supply missing roles across package parts.
fn inspect_hidden_macro_autorun(entries: &[(String, Vec<u8>)], result: &mut OfficeAnalysis) {
    let mut parts = std::collections::BTreeMap::new();
    for (name, data) in entries {
        parts
            .entry(name.as_str())
            .and_modify(|part| *part = None)
            .or_insert(Some(data.as_slice()));
    }
    let (Some(Some(workbook)), Some(Some(relationships))) = (
        parts.get("xl/workbook.xml"),
        parts.get("xl/_rels/workbook.xml.rels"),
    ) else {
        return;
    };
    let workbook = String::from_utf8_lossy(workbook);
    let mut sheets = std::collections::BTreeMap::new();
    let mut starts = Vec::new();
    let mut path = Vec::new();
    let mut root_seen = false;
    for tag in markup::events(&workbook) {
        if tag.closing {
            if path.pop() != Some(tag.name) {
                return;
            }
            continue;
        }
        if path.is_empty() {
            if root_seen || tag.name != "workbook" {
                return;
            }
            root_seen = true;
        }
        if path.len() >= 64 || sheets.len() >= 4096 || starts.len() >= 256 {
            result.complete = false;
            finding(
                result,
                "office.macro_sheet_limit",
                0,
                None,
                "Excel automatic macro-sheet analysis limit reached",
            );
            return;
        }
        if path.as_slice() == ["workbook", "sheets"]
            && tag.name == "sheet"
            && let (Some(name), Some(id)) = (tag.attributes.get("name"), tag.attributes.get("r:id"))
        {
            let hidden = tag
                .attributes
                .get("state")
                .is_some_and(|s| matches!(s.as_str(), "hidden" | "veryHidden"));
            sheets
                .entry(name.to_ascii_lowercase())
                .and_modify(|sheet| *sheet = None)
                .or_insert(Some((id.clone(), hidden)));
        }
        if path.as_slice() == ["workbook", "definedNames"]
            && tag.name == "definedName"
            && tag.attributes.get("name").is_some_and(|name| {
                name.eq_ignore_ascii_case(crate::masked!([
                    5, 34, 54, 52, 55, 116, 27, 47, 46, 53, 5, 21, 42, 63, 52
                ])) || name
                    .eq_ignore_ascii_case(crate::masked!([27, 47, 46, 53, 5, 21, 42, 63, 52]))
            })
            && tag.content.len() <= 1024
        {
            starts.push(markup::unescape(tag.content));
        }
        if !tag.empty {
            path.push(tag.name);
        }
    }
    if !path.is_empty() || !root_seen {
        return;
    }
    let mut targets = std::collections::BTreeMap::new();
    let relationships = String::from_utf8_lossy(relationships);
    let mut root_seen = false;
    for tag in markup::events(&relationships) {
        if tag.closing {
            if path.pop() != Some(tag.name) {
                return;
            }
            continue;
        }
        if path.is_empty() {
            if root_seen || tag.name != "Relationships" {
                return;
            }
            root_seen = true;
        }
        let relationship = path.as_slice() == ["Relationships"] && tag.name == "Relationship";
        if path.len() == 64 {
            return;
        }
        if !tag.empty {
            path.push(tag.name);
        }
        if !relationship {
            continue;
        }
        let Some(id) = tag.attributes.get("id") else {
            continue;
        };
        if targets.len() >= 4096 {
            result.complete = false;
            finding(
                result,
                "office.macro_sheet_limit",
                0,
                None,
                "Excel automatic macro-sheet relationship limit reached",
            );
            return;
        }
        let kind = tag
            .attributes
            .get("type")
            .and_then(|kind| kind.rsplit('/').next());
        let target = tag
            .attributes
            .get("target")
            .filter(|_| {
                matches!(kind, Some("xlMacrosheet" | "xlIntlMacrosheet"))
                    && tag
                        .attributes
                        .get("targetmode")
                        .is_none_or(|mode| mode == "Internal")
            })
            .and_then(|target| macro_sheet_path(target));
        targets
            .entry(id.clone())
            .and_modify(|target| *target = None)
            .or_insert(target);
    }
    if !path.is_empty() || !root_seen {
        return;
    }
    let mut inspected_bytes = 0usize;
    for start in starts {
        let Some((sheet, cell)) = macro_entry_cell(&start) else {
            continue;
        };
        let Some(Some((id, true))) = sheets.get(&sheet.to_ascii_lowercase()) else {
            continue;
        };
        let Some(Some(target)) = targets.get(id) else {
            continue;
        };
        let Some(Some(xml)) = parts.get(target.as_str()) else {
            continue;
        };
        if xml.len() > (32 * 1024 * 1024usize).saturating_sub(inspected_bytes) {
            result.complete = false;
            finding(
                result,
                "office.macro_sheet_limit",
                0,
                None,
                "Excel automatic macro-sheet inspection byte budget reached",
            );
            return;
        }
        inspected_bytes += xml.len();
        let Some(executes) = macro_cell_executes(&String::from_utf8_lossy(xml), &cell) else {
            result.complete = false;
            finding(
                result,
                "office.macro_sheet_limit",
                0,
                None,
                "Excel macro-sheet XML nesting limit reached",
            );
            return;
        };
        if executes {
            result.has_formula_execution = true;
            finding(
                result,
                "office.hidden_macro_autorun",
                40,
                None,
                format!(
                    "Workbook automatic entry targets execution formula cell {cell} on hidden macro sheet {sheet} ({target}); this is a static automatic-execution capability"
                ),
            );
            break;
        }
    }
}

fn macro_sheet_path(target: &str) -> Option<String> {
    let target = target
        .strip_prefix('/')
        .map(str::to_owned)
        .unwrap_or_else(|| format!("xl/{target}"));
    (target.starts_with("xl/macrosheets/")
        && target.ends_with(".xml")
        && target
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && !target.contains(['\\', ':', '?', '#', '%']))
    .then_some(target)
}

fn macro_entry_cell(value: &str) -> Option<(String, String)> {
    let value = value.trim().trim_start_matches('=').trim();
    let (sheet, cell) = value.rsplit_once('!')?;
    let sheet = if let Some(quoted) = sheet.strip_prefix('\'') {
        quoted.strip_suffix('\'')?.replace("''", "'")
    } else {
        if sheet.contains(['\'', ' ', '\t', '\n']) {
            return None;
        }
        sheet.to_owned()
    };
    let cell = cell.strip_prefix('$').unwrap_or(cell);
    let digits = cell.find(|c: char| !c.is_ascii_alphabetic())?;
    let column = cell[..digits].to_ascii_uppercase();
    let row = cell[digits..].strip_prefix('$').unwrap_or(&cell[digits..]);
    let column_number = column.bytes().fold(0u32, |value, byte| {
        value
            .saturating_mul(26)
            .saturating_add(u32::from(byte - b'A' + 1))
    });
    if sheet.is_empty()
        || sheet.contains(['[', ']'])
        || digits == 0
        || digits > 3
        || column_number > 16_384
        || !row.bytes().all(|b| b.is_ascii_digit())
        || row.starts_with('0')
        || row
            .parse::<u32>()
            .ok()
            .is_none_or(|row| row == 0 || row > 1_048_576)
    {
        return None;
    }
    Some((sheet, format!("{column}{row}")))
}

fn macro_cell_executes(text: &str, entry: &str) -> Option<bool> {
    let mut path = Vec::new();
    let mut cell = false;
    let mut seen = false;
    let mut executes = false;
    let mut root_seen = false;
    for tag in markup::events(text) {
        if tag.closing {
            if path.pop() != Some(tag.name) {
                return Some(false);
            }
            if tag.name == "c" {
                cell = false;
            }
            continue;
        }
        if path.len() >= 64 {
            return None;
        }
        if path.is_empty() {
            if root_seen || !matches!(tag.name, "macrosheet" | "worksheet") {
                return Some(false);
            }
            root_seen = true;
        }
        if matches!(
            path.as_slice(),
            ["macrosheet" | "worksheet", "sheetData", "row"]
        ) && tag.name == "c"
        {
            cell = tag
                .attributes
                .get("r")
                .is_some_and(|r| r.eq_ignore_ascii_case(entry));
            if cell && std::mem::replace(&mut seen, true) {
                return Some(false);
            }
        }
        if cell
            && matches!(
                path.as_slice(),
                ["macrosheet" | "worksheet", "sheetData", "row", "c"]
            )
            && tag.name == "f"
        {
            let formula = markup::unescape(tag.content)
                .trim()
                .trim_start_matches('=')
                .trim_start()
                .to_ascii_uppercase();
            executes |= [
                crate::masked!([31, 2, 31, 25]),
                crate::masked!([25, 27, 22, 22]),
                crate::masked!([8, 15, 20]),
            ]
            .iter()
            .any(|function| {
                formula
                    .strip_prefix(function)
                    .is_some_and(|rest| rest.trim_start().starts_with('('))
            });
        }
        if !tag.empty {
            path.push(tag.name);
        }
    }
    Some(path.is_empty() && root_seen && executes)
}

/// Resolve a link only through the relationship part owned by this XML part.
/// Identical relationship IDs in another document cannot supply missing roles.
fn inspect_automatic_ole_links(entries: &[(String, Vec<u8>)], result: &mut OfficeAnalysis) {
    let mut parts = std::collections::BTreeMap::new();
    for (name, data) in entries {
        parts
            .entry(name.as_str())
            .and_modify(|part| *part = None)
            .or_insert(Some(data.as_slice()));
    }
    for (name, data) in entries {
        if !name.starts_with("word/")
            || !name.ends_with(".xml")
            || name.contains("/_rels/")
            || !data.windows(9).any(|bytes| bytes == b"OLEObject")
        {
            continue;
        }
        let Some((directory, filename)) = name.rsplit_once('/') else {
            continue;
        };
        let relationship_name = format!("{directory}/_rels/{filename}.rels");
        let Some(Some(relationships)) = parts.get(relationship_name.as_str()) else {
            continue;
        };
        let mut targets = std::collections::BTreeMap::new();
        for tag in markup::tags(&String::from_utf8_lossy(relationships)) {
            if tag.name != "Relationship" {
                continue;
            }
            let attrs = &tag.attributes;
            let Some(id) = attrs.get("id") else { continue };
            let eligible = attrs
                .get("targetmode")
                .is_some_and(|v| v.eq_ignore_ascii_case("External"))
                && attrs
                    .get("type")
                    .is_some_and(|v| v.rsplit('/').next() == Some("oleObject"));
            let target = attrs.get("target").filter(|target| {
                eligible
                    && (crate::parsers::network::is_web_destination(target.trim())
                        || crate::parsers::network::is_network_path(target))
            });
            if targets.len() == 4096 {
                result.complete = false;
                finding(
                    result,
                    "office.relationship_limit",
                    0,
                    None,
                    "OOXML automatic-link relationship limit reached",
                );
                break;
            }
            // Ambiguous duplicate IDs cannot establish an exact relationship.
            targets
                .entry(id.clone())
                .and_modify(|value| *value = None)
                .or_insert_with(|| target.cloned());
        }
        if targets.values().all(Option::is_none) {
            continue;
        }
        for tag in markup::tags(&String::from_utf8_lossy(data)) {
            if tag.name != "OLEObject"
                || !tag
                    .attributes
                    .get("type")
                    .is_some_and(|v| v.eq_ignore_ascii_case("Link"))
                || !tag
                    .attributes
                    .get("updatemode")
                    .is_some_and(|v| v.eq_ignore_ascii_case("Always"))
            {
                continue;
            }
            if let Some(Some(target)) = tag.attributes.get("r:id").and_then(|id| targets.get(id)) {
                finding(
                    result,
                    "office.automatic_ole_link",
                    35,
                    None,
                    format!(
                        "OOXML part {name} requests automatic updating of an external linked OLE object from {target}; this is a static remote-content capability"
                    ),
                );
            }
        }
    }
}

/// Internal alternate-format content is active only when the document actually
/// imports that exact part. Unused HTML, hyperlinks and ordinary web objects do
/// not establish a remote scriptlet activation capability.
fn inspect_active_altchunks(entries: &[(String, Vec<u8>)], result: &mut OfficeAnalysis) {
    let mut parts = std::collections::BTreeMap::new();
    for (name, data) in entries {
        parts
            .entry(name.as_str())
            .and_modify(|part| *part = None)
            .or_insert(Some(data.as_slice()));
    }
    let (Some(Some(document)), Some(Some(relationships))) = (
        parts.get("word/document.xml"),
        parts.get("word/_rels/document.xml.rels"),
    ) else {
        return;
    };
    let mut remaining = MAX_INPUT;
    let inspect = (|| -> Result<(), ()> {
        let document = std::str::from_utf8(document).ok();
        let relationships = std::str::from_utf8(relationships).ok();
        let (Some(document), Some(relationships)) = (document, relationships) else {
            return Ok(());
        };
        let Some(imports) = scoped_chunk_tags(
            document,
            &["document", "body"],
            &["altChunk"],
            &mut remaining,
        )?
        else {
            return Ok(());
        };
        if imports.is_empty() {
            return Ok(());
        }
        let Some(relations) = scoped_chunk_tags(
            relationships,
            &["Relationships"],
            &["Relationship"],
            &mut remaining,
        )?
        else {
            return Ok(());
        };
        let mut targets = std::collections::BTreeMap::new();
        for tag in relations {
            let Some(id) = tag.attributes.get("id") else {
                continue;
            };
            let target = tag
                .attributes
                .get("target")
                .filter(|_| {
                    tag.attributes
                        .get("type")
                        .is_some_and(|kind| kind.rsplit('/').next() == Some("aFChunk"))
                        && tag
                            .attributes
                            .get("targetmode")
                            .is_none_or(|mode| mode == "Internal")
                })
                .and_then(|target| internal_chunk_path(target));
            targets
                .entry(id.clone())
                .and_modify(|value| *value = None)
                .or_insert(target);
        }
        let mut seen = BTreeSet::new();
        for tag in imports {
            let Some(Some(target)) = tag.attributes.get("r:id").and_then(|id| targets.get(id))
            else {
                continue;
            };
            if !seen.insert(target) {
                continue;
            }
            let Some(Some(data)) = parts.get(target.as_str()) else {
                continue;
            };
            let Ok(html) = std::str::from_utf8(data) else {
                continue;
            };
            if let Ok(evidence) = markup::html(html, |_, _| {}) {
                for (id, score, reason) in evidence.signals() {
                    finding(result, id, score, None, reason);
                }
            } else {
                result.complete = false;
            }
            let Some(objects) = scoped_chunk_tags(
                html,
                &["html", "body"],
                &["object", "iframe"],
                &mut remaining,
            )?
            else {
                continue;
            };
            for object in objects {
                inspect_imported_protocol(&object, target, result);
                if object.name != "object"
                    || !object.attributes.get("type").is_some_and(|value| {
                        value.eq_ignore_ascii_case(crate::masked!([
                            46, 63, 34, 46, 117, 34, 119, 41, 57, 40, 51, 42, 46, 54, 63, 46
                        ]))
                    })
                {
                    continue;
                }
                let Some(url) = object.attributes.get("data").filter(|url| {
                    let lower = url.trim().to_ascii_lowercase();
                    (lower.starts_with("https://") || lower.starts_with("http://"))
                        && host_of_url(&lower).is_some_and(|host| {
                            !host.is_empty() && !host.chars().any(char::is_whitespace)
                        })
                }) else {
                    continue;
                };
                if result.urls.len() < 128 && !result.urls.contains(url) {
                    result.urls.push(url.clone());
                }
                finding(
                    result,
                    "office.imported_scriptlet",
                    40,
                    None,
                    format!(
                        "Word document imports internal HTML part {target} containing a remote scriptlet object at member XML byte {}; this is a static active-content capability",
                        object.offset
                    ),
                );
            }
        }
        Ok(())
    })();
    if inspect.is_err() {
        result.complete = false;
        finding(
            result,
            "office.altchunk_limit",
            0,
            None,
            "OOXML imported-content byte, element or nesting limit reached",
        );
    }
}

/// The caller validates the entire imported HTML part before passing these
/// automatic elements. Hyperlinks and unused package parts cannot supply roles.
fn inspect_imported_protocol(element: &markup::Tag<'_>, part: &str, result: &mut OfficeAnalysis) {
    // HTML's inline document takes precedence over the fallback frame URL.
    if element.name == "iframe" && element.attributes.contains_key("srcdoc") {
        return;
    }
    let attribute = if element.name == "iframe" {
        "src"
    } else {
        "data"
    };
    let Some(url) = element.attributes.get(attribute) else {
        return;
    };
    let Some((scheme, destination)) = url.trim().split_once(':') else {
        return;
    };
    if destination.is_empty()
        || ![
            crate::masked!([55, 50, 46, 55, 54]),
            crate::masked!([55, 41, 119, 55, 41, 62, 46]),
            crate::masked!([41, 63, 59, 40, 57, 50, 119, 55, 41]),
        ]
        .iter()
        .any(|handler| scheme.eq_ignore_ascii_case(handler))
    {
        return;
    }
    if result.urls.len() < 128 && !result.urls.contains(url) {
        result.urls.push(url.clone());
    }
    finding(
        result,
        "office.imported_protocol_handler",
        40,
        None,
        format!(
            "Word document imports internal HTML part {part} containing an automatic external protocol element at member XML byte {}; this is a static handler-activation capability",
            element.offset
        ),
    );
}

fn internal_chunk_path(target: &str) -> Option<String> {
    if target.starts_with("//") || target.contains(['\\', ':', '?', '#', '%', '\0']) {
        return None;
    }
    let mut parts = if target.starts_with('/') {
        Vec::new()
    } else {
        vec!["word"]
    };
    for part in target.trim_start_matches('/').split('/') {
        match part {
            "" => return None,
            "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    let path = parts.join("/");
    let extension = path.rsplit('.').next()?;
    matches!(extension, "html" | "htm" | "xhtml").then_some(path)
}

/// A bounded XML-shaped subset suffices for this high-signal check. Validate
/// the whole part before returning evidence so malformed or multiple roots,
/// quoted examples, duplicate attributes and nested metadata cannot join roles.
fn scoped_chunk_tags<'a>(
    text: &'a str,
    parent: &[&str],
    names: &[&str],
    remaining: &mut usize,
) -> Result<Option<Vec<markup::Tag<'a>>>, ()> {
    *remaining = remaining.checked_sub(text.len()).ok_or(())?;
    let mut path = Vec::new();
    let mut root_seen = false;
    let mut selected = Vec::new();
    let mut elements = 0;
    let mut last_end = 0;
    for event in markup::checked_events(text, MAX_XML_NESTING) {
        let tag = match event {
            Ok(tag) => tag,
            Err(markup::Stop::Budget | markup::Stop::Depth) => return Err(()),
            Err(_) => return Ok(None),
        };
        elements += 1;
        if elements > 16_384 || path.len() >= 64 {
            return Err(());
        }
        last_end = tag.end;
        if tag.closing {
            if !tag.attributes.is_empty() || path.pop() != Some(tag.name) {
                return Ok(None);
            }
            continue;
        }
        if path.is_empty() {
            if root_seen || Some(&tag.name) != parent.first() {
                return Ok(None);
            }
            root_seen = true;
        }
        let eligible = path == parent && names.contains(&tag.name);
        if !tag.empty {
            path.push(tag.name)
        }
        if eligible {
            if selected.len() == 4096 {
                return Err(());
            }
            selected.push(tag);
        }
    }
    let mut tail = text[last_end..].trim();
    while let Some(comment) = tail.strip_prefix("<!--") {
        let Some(end) = comment.find("-->") else {
            return Ok(None);
        };
        tail = comment[end + 3..].trim();
    }
    Ok((root_seen && path.is_empty() && tail.is_empty()).then_some(selected))
}

fn analyze_lnk(bytes: &[u8]) -> OfficeAnalysis {
    let mut result = empty(OfficeFormat::Lnk);
    if bytes.len() < 0x4c {
        result.complete = false;
        finding(
            &mut result,
            "office.lnk.malformed",
            0,
            Some(bytes.len() as u64),
            "Shell link header is truncated",
        );
        return result;
    }
    let text = searchable_text(bytes);
    let lower = text.to_ascii_lowercase();
    result.command_line = longest_command_like(&text);
    if contains_any(&lower, &["powershell", "pwsh"]) {
        finding(
            &mut result,
            "office.lnk.powershell",
            45,
            None,
            "Shortcut target or arguments invoke PowerShell",
        );
    }
    if contains_any(
        &lower,
        &[
            crate::masked!([57, 55, 62, 116, 63, 34, 63]),
            "cmd /",
            "command.com",
        ],
    ) {
        finding(
            &mut result,
            "office.lnk.cmd",
            35,
            None,
            "Shortcut target or arguments invoke a command shell",
        );
    }
    if contains_any(
        &lower,
        &[
            crate::masked!([55, 41, 50, 46, 59]),
            crate::masked!([45, 41, 57, 40, 51, 42, 46]),
            "cscript",
            crate::masked!([40, 47, 52, 62, 54, 54, 105, 104]),
            crate::masked!([40, 63, 61, 41, 44, 40, 105, 104]),
            "msiexec",
        ],
    ) {
        finding(
            &mut result,
            "office.lnk.script_host",
            35,
            None,
            "Shortcut invokes a script or signed binary proxy",
        );
    }
    if contains_any(
        &lower,
        &[
            "-enc",
            "-e ",
            crate::masked!([
                60, 40, 53, 55, 56, 59, 41, 63, 108, 110, 41, 46, 40, 51, 52, 61
            ]),
            crate::masked!([51, 63, 34]),
            crate::masked!([62, 53, 45, 52, 54, 53, 59, 62, 41, 46, 40, 51, 52, 61]),
        ],
    ) {
        finding(
            &mut result,
            "office.lnk.obfuscated",
            25,
            None,
            "Shortcut arguments contain encoded or in-memory execution options",
        );
    }
    for url in extract_urls(&text) {
        if result.urls.len() < 128 {
            result.urls.push(url.clone());
        }
        finding(
            &mut result,
            "office.lnk.url",
            15,
            None,
            format!("Shortcut contains an external URL: {url}"),
        );
    }
    if has_rlo(&text) || double_extension(&text) {
        finding(
            &mut result,
            "office.lnk.spoofed_name",
            20,
            None,
            "Shortcut metadata uses an extension spoofing pattern",
        );
    }
    result
}

fn analyze_eml(bytes: &[u8]) -> OfficeAnalysis {
    let mut result = empty(OfficeFormat::Eml);
    // Message bodies commonly contain long base64 attachments and untrusted
    // numbers of short lines. Bound text copies and collection sizes up front.
    if bytes.len() > MAX_EMAIL_ANALYSIS_BYTES {
        mark_email_incomplete(&mut result);
    }
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_EMAIL_ANALYSIS_BYTES)]);
    let headers_end = text
        .find("\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| text.find("\n\n").map(|p| (p, 2)))
        .unwrap_or((text.len(), 0));
    let (headers, headers_complete) = unfold_fields(&text[..headers_end.0]);
    if !headers_complete {
        mark_email_incomplete(&mut result);
    }
    let header = |name: &str| {
        headers.iter().find_map(|(_, line)| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then_some(value.trim())
        })
    };
    let body = &text[headers_end.0 + headers_end.1..];
    let from = header("from").and_then(domain_of);
    let reply = header("reply-to").and_then(domain_of);
    let mismatch = from.is_some() && reply.is_some() && from != reply;
    let lower = format!("{} {}", header("subject").unwrap_or_default(), body).to_ascii_lowercase();
    let lure = contains_any(
        &lower,
        &[
            "urgent",
            crate::masked!([
                44, 63, 40, 51, 60, 35, 122, 35, 53, 47, 40, 122, 59, 57, 57, 53, 47, 52, 46
            ]),
            "password",
            "suspended",
            "payment required",
        ],
    );
    let mut risky_url = false;
    let extracted = super::network::extract_urls_with_status(body, MAX_EMAIL_HTML_LINKS);
    if !extracted.complete {
        mark_email_incomplete(&mut result);
    }
    for url in extracted.urls {
        risky_url |= suspicious_url(&url.value);
        if result.urls.len() < 128 {
            result.urls.push(url.value);
        }
    }
    let mut link_mismatch = false;
    let mut links = 0;
    let status = markup::html(body, |target, display| {
        links += 1;
        if links > MAX_EMAIL_HTML_LINKS {
            return;
        }
        if let Some(target) = target {
            if result.urls.len() < 128 && !result.urls.iter().any(|url| url == target) {
                result.urls.push(target.to_owned());
            }
            if display.trim().starts_with("https://") || display.trim().starts_with("http://") {
                link_mismatch |= domain_of(display.trim()).is_some()
                    && domain_of(display.trim()) != domain_of(target);
            }
            risky_url |= suspicious_url(target);
        }
    });
    if let Ok(evidence) = &status {
        for (id, score, reason) in evidence.signals() {
            finding(&mut result, id, score, None, reason);
        }
    }
    if status.is_err() || links > MAX_EMAIL_HTML_LINKS {
        mark_email_incomplete(&mut result);
    }
    let mut current_type = None;
    let (message_fields, fields_complete) = unfold_fields(&text);
    if !fields_complete {
        mark_email_incomplete(&mut result);
    }
    for (offset, line) in message_fields {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.eq_ignore_ascii_case("content-type") {
            current_type = Some(value.trim().to_owned());
        }
        if key.eq_ignore_ascii_case("content-disposition")
            && let Some(name) = quoted_parameter(value, "filename")
        {
            if result.attachments.len() < 128 {
                result.attachments.push(OfficeAttachment {
                    filename: name.clone(),
                    content_type: current_type.clone(),
                    offset: offset as u64,
                });
            }
            if suspicious_attachment(&name) {
                finding(
                    &mut result,
                    "office.eml.suspicious_attachment",
                    30,
                    Some(offset as u64),
                    format!("Message attachment has an executable or script extension: {name}"),
                );
            }
        }
    }
    if lure && mismatch {
        finding(
            &mut result,
            "office.eml.reply_to_mismatch",
            30,
            None,
            "Credential or payment language accompanies a different Reply-To domain",
        );
    }
    if link_mismatch {
        finding(
            &mut result,
            "office.eml.display_uri_mismatch",
            30,
            None,
            "An HTML link displays a web destination different from its target",
        );
    }
    if lure && risky_url {
        finding(
            &mut result,
            "office.eml.suspicious_url",
            20,
            None,
            "Credential or payment language accompanies an obscured or numeric web destination",
        );
    }
    if lure && (mismatch || risky_url || link_mismatch || !result.findings.is_empty()) {
        finding(
            &mut result,
            "office.eml.phishing_lure",
            20,
            None,
            "Message combines credential or payment language with a delivery or identity anomaly",
        );
    }
    if lure
        && !result.urls.is_empty()
        && header("authentication-results")
            .is_some_and(|h| h.to_ascii_lowercase().contains("dmarc=fail"))
    {
        finding(
            &mut result,
            "office.eml.authentication_failure",
            20,
            None,
            "A credential-themed message with a web link reports failed sender-domain authentication",
        );
    }
    result
}

fn mark_email_incomplete(result: &mut OfficeAnalysis) {
    result.complete = false;
    finding(
        result,
        "office.eml.analysis_limit",
        0,
        None,
        "Email inspection reached its bounded input, field, or link limit; remaining data was left uninspected",
    );
}

fn unfold_fields(text: &str) -> (Vec<(usize, String)>, bool) {
    let mut fields: Vec<(usize, String)> = Vec::new();
    let mut field_bytes = 0usize;
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        if line.starts_with([' ', '\t']) {
            if let Some((_, previous)) = fields.last_mut() {
                let value = line.trim();
                let additional = value.len().saturating_add(1);
                if value.len() > MAX_EMAIL_FIELD_LINE_BYTES
                    || field_bytes
                        .checked_add(additional)
                        .is_none_or(|total| total > MAX_EMAIL_FIELD_BYTES)
                {
                    return (fields, false);
                }
                field_bytes += additional;
                previous.push(' ');
                previous.push_str(value);
            }
        } else {
            if fields.len() >= MAX_EMAIL_FIELDS
                || line.len() > MAX_EMAIL_FIELD_LINE_BYTES
                || field_bytes
                    .checked_add(line.len())
                    .is_none_or(|total| total > MAX_EMAIL_FIELD_BYTES)
            {
                return (fields, false);
            }
            field_bytes += line.len();
            fields.push((offset, line.trim_end().to_owned()));
        }
        offset += line.len();
    }
    (fields, true)
}

fn zip_entries(
    bytes: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<(String, Vec<u8>)>, AnalysisError> {
    let mut entries = Vec::new();
    let mut expanded_total = 0usize;
    let mut p = 0usize;
    check_cancelled(cancelled)?;
    while p + 4 <= bytes.len() && &bytes[p..p + 4] == b"PK\x03\x04" {
        check_cancelled(cancelled)?;
        if entries.len() >= MAX_MEMBERS {
            return Err(AnalysisError::limit(p as u64, "Office ZIP member limit"));
        }
        if p + 30 > bytes.len() {
            return Err(AnalysisError::malformed(
                p as u64,
                "truncated Office ZIP header",
            ));
        }
        let flags = u16::from_le_bytes([bytes[p + 6], bytes[p + 7]]);
        let method = u16::from_le_bytes([bytes[p + 8], bytes[p + 9]]);
        let expected_crc = u32::from_le_bytes(bytes[p + 14..p + 18].try_into().unwrap());
        let compressed = u32::from_le_bytes(bytes[p + 18..p + 22].try_into().unwrap()) as usize;
        let expanded = u32::from_le_bytes(bytes[p + 22..p + 26].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([bytes[p + 26], bytes[p + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[p + 28], bytes[p + 29]]) as usize;
        // Only UTF-8 names and the two DEFLATE tuning bits are supported here.
        // Encryption, descriptors and reserved flags cannot be treated as plain XML.
        if flags & !0x0806 != 0 {
            return Err(AnalysisError::unsupported(
                p as u64,
                "encrypted or descriptor-mode Office ZIP member",
            ));
        }
        if expanded > MAX_MEMBER || compressed > MAX_MEMBER {
            return Err(AnalysisError::limit(
                p as u64,
                "Office ZIP member size limit",
            ));
        }
        let data = p
            .checked_add(30 + name_len + extra_len)
            .ok_or_else(|| AnalysisError::malformed(p as u64, "Office ZIP offset overflow"))?;
        let end = data
            .checked_add(compressed)
            .ok_or_else(|| AnalysisError::malformed(data as u64, "Office ZIP member overflow"))?;
        if end > bytes.len() || p + 30 + name_len + extra_len > bytes.len() {
            return Err(AnalysisError::malformed(
                p as u64,
                "truncated Office ZIP member",
            ));
        }
        let name = String::from_utf8_lossy(&bytes[p + 30..p + 30 + name_len]).into_owned();
        if expanded > compressed.saturating_mul(100)
            || expanded > (32 * 1024 * 1024usize).saturating_sub(expanded_total)
        {
            return Err(AnalysisError::limit(
                p as u64,
                "package expansion ratio or aggregate output limit",
            ));
        }
        expanded_total += expanded;
        if method == 0 && compressed != expanded {
            return Err(AnalysisError::malformed(
                p as u64,
                "stored package member sizes disagree",
            ));
        }
        let content = match method {
            0 => bytes[data..end].to_vec(),
            8 => deflate::inflate(&bytes[data..end], expanded, cancelled)?,
            _ => {
                return Err(AnalysisError::unsupported(
                    p as u64,
                    "unsupported Office ZIP compression",
                ));
            }
        };
        if content.len() != expanded || deflate::crc32_with(&content, cancelled)? != expected_crc {
            return Err(AnalysisError::malformed(
                p as u64 + 14,
                "Office ZIP member size or CRC mismatch",
            ));
        }
        entries.push((name, content));
        p = end;
    }
    let tail = &bytes[p..];
    if !tail.is_empty() && tail.len() < 4 && b"PK\x03\x04".starts_with(tail) {
        return Err(AnalysisError::malformed(
            p as u64,
            "truncated Office ZIP header",
        ));
    }
    if entries.is_empty() {
        return Err(not_office());
    }
    Ok(entries)
}

fn is_xml_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".xml") || lower.ends_with(".rels") || lower == "[content_types].xml"
}

fn searchable_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().min(2 * 1024 * 1024));
    let mut ascii = Vec::new();
    let flush = |out: &mut String, ascii: &mut Vec<u8>| {
        if ascii.len() >= 3 {
            out.push_str(&String::from_utf8_lossy(ascii));
            out.push(' ');
        }
        ascii.clear();
    };
    for &byte in bytes.iter().take(2 * 1024 * 1024) {
        if byte.is_ascii_graphic() || byte == b' ' || byte == b'\t' {
            ascii.push(byte);
        } else {
            flush(&mut out, &mut ascii);
        }
    }
    flush(&mut out, &mut ascii);
    for chunk in bytes[..bytes.len().min(2 * 1024 * 1024)].chunks_exact(2) {
        if chunk[1] == 0 && (chunk[0].is_ascii_graphic() || chunk[0] == b' ') {
            out.push(chunk[0] as char);
        }
    }
    out
}

fn contains_any(text: &str, values: &[&str]) -> bool {
    values.iter().any(|value| text.contains(value))
}

fn extract_urls(text: &str) -> Vec<String> {
    let urls: BTreeSet<_> = super::network::extract_urls(text, 128)
        .into_iter()
        .map(|candidate| candidate.value)
        .collect();
    urls.into_iter().take(128).collect()
}

fn suspicious_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("bit.ly/") || lower.contains("tinyurl.com/") || lower.contains("t.co/") || {
        host_of_url(url).is_some_and(is_ip_literal)
    }
}

fn host_of_url(value: &str) -> Option<&str> {
    let authority = value
        .split_once("://")?
        .1
        .split(['/', '?', '#'])
        .next()?
        .rsplit('@')
        .next()?;
    if let Some(literal) = authority.strip_prefix('[') {
        return literal.split_once(']').map(|(host, _)| host);
    }
    authority.split(':').next()
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>().is_ok()
        || host.parse::<std::net::Ipv6Addr>().is_ok()
        || is_legacy_numeric_ipv4(host)
}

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

fn domain_of(value: &str) -> Option<String> {
    let value = value.trim().trim_matches('<').trim_matches('>');
    let after = value.split_once("@").map(|(_, x)| x).unwrap_or(value);
    let host = after
        .split_once("://")
        .map(|(_, x)| x)
        .unwrap_or(after)
        .split(['/', '>', ' ', ';'])
        .next()
        .unwrap_or_default()
        .trim_matches(|c: char| c == '[' || c == ']')
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    (!host.is_empty() && host.contains('.')).then_some(host)
}

fn quoted_parameter(line: &str, name: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let start = lower.find(&format!("{name}="))? + name.len() + 1;
    let value = line[start..].trim().trim_matches(';').trim();
    if let Some(value) = value.strip_prefix('"') {
        Some(value.split('"').next().unwrap_or_default().to_owned())
    } else {
        Some(
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned(),
        )
    }
}

fn suspicious_attachment(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".ps1", ".lnk", ".hta",
        ".dll",
    ]
    .iter()
    .any(|x| lower.ends_with(x))
        || double_extension(name)
}

fn double_extension(value: &str) -> bool {
    let name = value.rsplit(['/', '\\']).next().unwrap_or(value);
    let parts: Vec<_> = name.split('.').collect();
    parts.len() >= 3
        && ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"]
            .iter()
            .any(|x| parts[parts.len() - 2].eq_ignore_ascii_case(x))
}

fn has_rlo(value: &str) -> bool {
    value
        .chars()
        .any(|c| c == '\u{202e}' || c == '\u{202d}' || c == '\u{202c}')
}

fn longest_command_like(value: &str) -> Option<String> {
    value
        .lines()
        .filter(|line| {
            contains_any(
                &line.to_ascii_lowercase(),
                &[
                    "powershell",
                    crate::masked!([57, 55, 62, 116, 63, 34, 63]),
                    crate::masked!([55, 41, 50, 46, 59]),
                    crate::masked!([45, 41, 57, 40, 51, 42, 46]),
                    crate::masked!([40, 47, 52, 62, 54, 54, 105, 104]),
                ],
            )
        })
        .max_by_key(|line| line.len())
        .map(|line| line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut header = [0u8; 30];
            header[..4].copy_from_slice(b"PK\x03\x04");
            header[4..6].copy_from_slice(&20u16.to_le_bytes());
            header[6..8].copy_from_slice(&0x800u16.to_le_bytes());
            header[14..18].copy_from_slice(&deflate::crc32(data).to_le_bytes());
            header[18..22].copy_from_slice(&(data.len() as u32).to_le_bytes());
            header[22..26].copy_from_slice(&(data.len() as u32).to_le_bytes());
            header[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&header);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn detects_lnk_command_markers_without_execution() {
        let mut bytes = vec![0; 0x4c];
        bytes[..4].copy_from_slice(&[0x4c, 0, 0, 0]);
        bytes.extend_from_slice(crate::masked_bytes!([
            42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 122, 119, 63, 52, 57, 122, 27, 27, 27, 27
        ]));
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.format, OfficeFormat::Lnk);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "office.lnk.powershell")
        );
    }

    #[test]
    fn detects_eml_sender_mismatch_and_attachment() {
        let data = b"From: Billing <billing@example.test>\nReply-To: help@other.test\nSubject: urgent invoice\nContent-Disposition: attachment; filename=invoice.pdf.exe\n\nhttps://bit.ly/example";
        let result = OfficeAnalyzer::analyze_path(data, Path::new("mail.eml")).unwrap();
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "office.eml.reply_to_mismatch")
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "office.eml.suspicious_attachment")
        );
    }

    #[test]
    fn detects_ooxml_macro_template_dde_and_formula_indicators() {
        let body = crate::parsers::test_support::deep::xor(&[
            102, 45, 96, 51, 52, 41, 46, 40, 14, 63, 34, 46, 100, 30, 30, 31, 27, 15, 14, 21, 122,
            60, 51, 63, 54, 62, 102, 117, 45, 96, 51, 52, 41, 46, 40, 14, 63, 34, 46, 100, 102, 60,
            100, 31, 2, 31, 25, 114, 107, 115, 102, 117, 60, 100,
        ]);
        let package = local_zip(&[
            ("[Content_Types].xml", b"types"),
            ("word/vbaProject.bin", b"VBA"),
            (
                "word/_rels/settings.xml.rels",
                crate::masked_bytes!([
                    102, 8, 63, 54, 59, 46, 51, 53, 52, 41, 50, 51, 42, 122, 14, 35, 42, 63, 103,
                    125, 47, 40, 52, 96, 46, 63, 41, 46, 117, 59, 46, 46, 59, 57, 50, 63, 62, 14,
                    63, 55, 42, 54, 59, 46, 63, 125, 122, 14, 59, 40, 61, 63, 46, 23, 53, 62, 63,
                    103, 125, 31, 34, 46, 63, 40, 52, 59, 54, 125, 122, 14, 59, 40, 61, 63, 46,
                    103, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116,
                    46, 63, 41, 46, 117, 46, 63, 55, 42, 54, 59, 46, 63, 125, 117, 100
                ]),
            ),
            ("word/document.xml", body.as_bytes()),
        ]);
        let result = OfficeAnalyzer::analyze(&package).unwrap();
        assert!(result.has_vba);
        assert!(result.has_external_template);
        assert!(result.has_dde);
        assert!(result.has_formula_execution);
        assert!(result.score > 0);
    }

    #[test]
    fn truncated_ole_is_explicit_but_still_inspects_visible_stream_names() {
        let mut bytes = vec![0u8; 32];
        bytes[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
        bytes.extend_from_slice(crate::masked_bytes!([
            12, 24, 27, 122, 27, 47, 46, 53, 21, 42, 63, 52
        ]));
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(!result.complete);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "office.vba_macro")
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "office.vba_autoexec")
        );
    }

    #[test]
    fn ordinary_ole_directory_metadata_is_not_misclassified_as_a_vba_project() {
        let bytes = ole::fixture(cfb::Version::V3, "Metadata", b"directory dir information");
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        assert_eq!(result.score, 0);
        assert!(!result.has_vba);
        assert!(result.findings.is_empty());
    }

    #[test]
    fn ordinary_mail_stays_clean() {
        let result = OfficeAnalyzer::analyze_path(
            b"From: team@example.test\nSubject: project update\n\nThe report is ready.",
            Path::new("update.eml"),
        )
        .unwrap();
        assert_eq!(result.score, 0);
        assert!(result.findings.is_empty());
    }

    #[test]
    fn oversized_email_is_capped_and_reports_its_incomplete_analysis() {
        let mut bytes = b"From: team@example.test\nSubject: project update\n\nhttps://guide.invalid/reference\n"
            .to_vec();
        bytes.resize(MAX_EMAIL_ANALYSIS_BYTES + 1, b'x');

        let result = OfficeAnalyzer::analyze_path(&bytes, "update.eml").unwrap();

        assert!(!result.complete);
        assert_eq!(result.score, 0);
        assert!(result.findings.iter().any(|finding| {
            finding.rule_id == "office.eml.analysis_limit" && finding.offset.is_none()
        }));
        assert!(
            result
                .urls
                .iter()
                .any(|url| url == "https://guide.invalid/reference")
        );
        assert!(result.attachments.len() <= 128);
    }

    #[test]
    fn excessive_email_lines_and_unfolded_headers_stop_at_the_field_budget() {
        let body = "\n".repeat(MAX_EMAIL_FIELDS + 64);
        let (fields, complete) = unfold_fields(&body);
        assert!(!complete);
        assert_eq!(fields.len(), MAX_EMAIL_FIELDS);

        let header = format!("{}\n", "x".repeat(MAX_EMAIL_FIELD_LINE_BYTES + 1));
        let (fields, complete) = unfold_fields(&header);
        assert!(!complete);
        assert!(fields.is_empty());

        let mut bytes = b"From: team@example.test\nSubject: project update\n\n".to_vec();
        bytes.extend_from_slice(body.as_bytes());
        let result = OfficeAnalyzer::analyze_path(&bytes, "update.eml").unwrap();
        assert!(!result.complete);
        assert_eq!(result.score, 0);
        assert!(result.findings.iter().any(|finding| {
            finding.rule_id == "office.eml.analysis_limit" && finding.offset.is_none()
        }));
    }

    #[test]
    fn email_iocs_normalize_defanged_urls_without_changing_the_report_scope() {
        let result = OfficeAnalyzer::analyze_path(
            b"From: team@example.test\nSubject: project update\n\nSee HXXPS[://]bank[.]invalid/login and https[:]//203.0.113.6/a.",
            Path::new("update.eml"),
        )
        .unwrap();
        assert!(
            result
                .urls
                .contains(&"https://bank.invalid/login".to_owned())
        );
        assert!(result.urls.contains(&"https://203.0.113.6/a".to_owned()));
    }
}

#[cfg(test)]
mod intelligence_tests;
