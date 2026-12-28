//! Read reachable CFB streams only. No extraction or file-system paths.
use super::{
    AnalysisError, AnalysisErrorKind, MAX_INPUT, MAX_MEMBER, OfficeAnalysis, OfficeFormat,
    check_cancelled, empty, finding, inspect_ole_text, ovba, searchable_text,
};
use std::{
    cell::Cell,
    io::{self, Cursor, Read, Seek, SeekFrom},
};

const MAX_METADATA: usize = 2 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_STREAMS: usize = 1024;
const TEXT_WINDOW: usize = 2 * 1024 * 1024;

// open_strict reads the directory before walk() can enforce its own limit.
// Bound cumulative reads, including repeated reads after seeks, during open.
struct Source<'a> {
    cursor: Cursor<&'a [u8]>,
    remaining: &'a Cell<Option<usize>>,
}
impl Seek for Source<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.cursor.seek(pos)
    }
}
impl Read for Source<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.remaining.get() {
            let next = left.checked_sub(buf.len()).ok_or_else(|| {
                self.remaining.set(Some(0));
                io::Error::other("CFB metadata limit")
            })?;
            self.remaining.set(Some(next));
        }
        self.cursor.read(buf)
    }
}

pub(super) fn analyze(
    bytes: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<OfficeAnalysis, AnalysisError> {
    let mut result = empty(OfficeFormat::Ole2);
    let mut budget = ovba::MAX_OUTPUT;
    inspect_into(bytes, &mut result, &mut budget, cancelled)?;
    Ok(result)
}

pub(super) fn inspect_into(
    bytes: &[u8],
    result: &mut OfficeAnalysis,
    budget: &mut usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), AnalysisError> {
    if let Err(error) = inspect(bytes, result, budget, cancelled) {
        if error.kind == AnalysisErrorKind::Cancelled {
            return Err(error);
        }
        result.complete = false;
        let rule = if error.kind == AnalysisErrorKind::LimitExceeded {
            "office.ole.limit"
        } else {
            "office.ole.malformed"
        };
        finding(result, rule, 0, None, error.message);
        // Retain the previous recovery behavior only for truncated headers.
        if bytes.len() < 512 {
            inspect_ole_text(&searchable_text(bytes), result);
        }
    }
    Ok(())
}

// MSI encodes pairs of digits/letters as one UTF-16 code unit. Table streams
// carry a distinct leading marker. Ordinary CFB names pass through unchanged.
fn stream_name(name: &str) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let mut decoded = String::new();
    for c in name.trim_start_matches('\u{4840}').chars() {
        let n = c as usize;
        match n {
            0x3800..=0x47ff => {
                decoded.push(ALPHABET[n & 63] as char);
                decoded.push(ALPHABET[(n - 0x3800) >> 6] as char);
            }
            0x4800..=0x483f => decoded.push(ALPHABET[n & 63] as char),
            _ => decoded.push(c),
        }
    }
    decoded.to_ascii_lowercase()
}

fn describe(name: &str, result: &mut OfficeAnalysis) {
    let (id, reason) = match name {
        "project" => ("office.vba_project", "VBA project metadata stream"),
        "equation native" => ("office.equation_native", "Embedded equation data"),
        "\u{1}ole10native" => ("office.ole_native", "Embedded native OLE data"),
        "customaction" => ("office.msi_custom_action", "Installer custom action table"),
        s if s == "binary" || s.starts_with("binary.") => {
            ("office.msi_binary", "Installer binary data stream")
        }
        _ => return,
    };
    finding(result, id, 0, None, reason);
}

fn inspect_source(source: &[u8], result: &mut OfficeAnalysis) {
    let text = String::from_utf8_lossy(source);
    inspect_ole_text(&text, result);
    let urls = crate::parsers::network::extract_urls_with_status(
        &text,
        128usize.saturating_sub(result.urls.len()),
    );
    result.complete &= urls.complete;
    for url in urls.urls {
        if !result.urls.contains(&url.value) {
            result.urls.push(url.value);
        }
    }
    let lower = text.to_ascii_lowercase();
    if [
        crate::masked!([45, 41, 57, 40, 51, 42, 46, 116, 41, 50, 63, 54, 54]),
        crate::masked!([
            41, 50, 63, 54, 54, 116, 59, 42, 42, 54, 51, 57, 59, 46, 51, 53, 52
        ]),
        crate::masked!([41, 50, 63, 54, 54, 114]),
        crate::masked!([41, 50, 63, 54, 54, 122]),
    ]
    .iter()
    .any(|token| lower.contains(token))
    {
        finding(
            result,
            "office.vba_shell",
            20,
            None,
            "Decoded macro source references shell execution",
        );
    }
}

fn inspect(
    bytes: &[u8],
    result: &mut OfficeAnalysis,
    budget: &mut usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), AnalysisError> {
    let limit = || AnalysisError::limit(0, "CFB sector, directory or stream budget exceeded");
    let malformed = || {
        AnalysisError::malformed(
            0,
            "Invalid or truncated CFB header, directory or sector chain",
        )
    };
    if bytes.len() < 512 {
        return Err(malformed());
    }
    let sector = match u16::from_le_bytes([bytes[30], bytes[31]]) {
        9 => 512,
        12 => 4096,
        _ => return Err(malformed()),
    };
    if !bytes.len().is_multiple_of(sector) {
        return Err(malformed());
    }
    let count = |at: usize| {
        u32::from_le_bytes(bytes[at..at + 4].try_into().expect("checked header")) as usize
    };
    // Bound counts before any allocation, especially the MiniFAT buffer.
    if bytes.len() / sector > 65_536
        || count(40) > MAX_ENTRIES * 128 / sector
        || count(44) > 256 * 1024 / sector
        || count(64) > 1024 * 1024 / sector
        || count(72) > 8
    {
        return Err(limit());
    }
    let remaining = Cell::new(Some(MAX_METADATA));
    let source = Source {
        cursor: Cursor::new(bytes),
        remaining: &remaining,
    };
    let mut file = cfb::CompoundFile::open_strict(source).map_err(|_| {
        if remaining.get() == Some(0) {
            limit()
        } else {
            malformed()
        }
    })?;
    remaining.set(None);
    let mut streams = Vec::new();
    let mut left = MAX_INPUT;
    for (index, entry) in file.walk().enumerate() {
        check_cancelled(cancelled)?;
        if index >= MAX_ENTRIES || entry.path().components().count() > 65 {
            return Err(limit());
        }
        if entry.is_root() && entry.len() > bytes.len() as u64 {
            return Err(malformed());
        }
        if !entry.is_root() {
            if matches!(entry.name(), "" | "." | "..") {
                return Err(malformed());
            }
            inspect_ole_text(entry.name(), result);
        }
        if entry.is_stream() {
            if streams.len() >= MAX_STREAMS || entry.len() > MAX_MEMBER as u64 {
                return Err(limit());
            }
            let size = entry.len() as usize;
            left = left.checked_sub(size).ok_or_else(limit)?;
            streams.push((entry.path().to_owned(), size));
        }
    }
    // Read project directories before module streams even if the physical
    // directory is sorted differently. Scope offsets to the enclosing storage.
    streams.sort_by_key(|(path, _)| {
        !path
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("dir"))
    });
    let mut offsets = std::collections::BTreeMap::new();
    for (path, size) in streams {
        check_cancelled(cancelled)?;
        let parent = path.parent().ok_or_else(malformed)?;
        let vba = parent
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("vba"));
        let name = stream_name(
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(malformed)?,
        );
        describe(&name, result);
        let mut stream = file.open_stream(&path).map_err(|_| malformed())?;
        if stream.len() != size as u64 {
            return Err(malformed());
        }
        if vba && name != "_vba_project" && !name.starts_with("__srp_") {
            let mut bytes = vec![0; size];
            for chunk in bytes.chunks_mut(64 * 1024) {
                check_cancelled(cancelled)?;
                stream.read_exact(chunk).map_err(|_| malformed())?;
            }
            let directory = name == "dir";
            let offset = if directory {
                Some(0)
            } else {
                offsets
                    .get(parent)
                    .and_then(|map: &std::collections::BTreeMap<String, usize>| {
                        map.get(&name).copied()
                    })
                    .or_else(|| {
                        // Standalone / recovered modules can lack a project directory.
                        bytes
                            .windows(3)
                            .position(|h| h[0] == 1 && h[2] & 0x70 == 0x30)
                    })
            };
            if let Some(offset) = offset {
                match ovba::decode(bytes.get(offset..).unwrap_or_default(), budget, cancelled) {
                    Ok(decoded) if directory => {
                        finding(
                            result,
                            "office.vba_directory",
                            0,
                            None,
                            "Decoded VBA project directory",
                        );
                        offsets.insert(parent.to_owned(), ovba::offsets(&decoded));
                    }
                    Ok(decoded) => inspect_source(&decoded, result),
                    Err(error) if error.kind == AnalysisErrorKind::Malformed => {
                        result.complete = false;
                        finding(result, "office.vba_malformed", 0, None, error.message);
                    }
                    Err(error) => return Err(error),
                }
            } else {
                result.complete = false;
            }
            inspect_ole_text(&searchable_text(&bytes), result);
            continue;
        }
        // Keep a small overlap so markers split across windows remain visible.
        let mut buffer = vec![0; size.min(TEXT_WINDOW)];
        let mut remaining = size;
        let mut overlap = 0;
        while remaining > 0 {
            check_cancelled(cancelled)?;
            let n = remaining.min(buffer.len() - overlap);
            stream
                .read_exact(&mut buffer[overlap..overlap + n])
                .map_err(|_| malformed())?;
            let end = overlap + n;
            inspect_ole_text(&searchable_text(&buffer[..end]), result);
            remaining -= n;
            overlap = end.min(128);
            buffer.copy_within(end - overlap..end, 0);
        }
    }
    check_cancelled(cancelled)
}

#[cfg(test)]
pub(super) fn fixture(version: cfb::Version, name: &str, data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut file =
        cfb::CompoundFile::create_with_version(version, Cursor::new(Vec::new())).unwrap();
    file.create_stream(name).unwrap().write_all(data).unwrap();
    file.into_inner().into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::office::OfficeAnalyzer;
    use cfb::Version;

    #[test]
    fn reads_v3_v4_mini_and_regular_streams_and_ignores_slack() {
        for version in [Version::V3, Version::V4] {
            for size in [64, 8192] {
                let mut body = vec![0; size];
                body[size - 3..].copy_from_slice(b"VBA");
                let bytes = fixture(version, "Document", &body);
                let result = OfficeAnalyzer::analyze(&bytes).unwrap();
                assert!(result.complete && result.has_vba, "{result:?}");
            }
        }
        let mut bytes = fixture(Version::V3, "Workbook", b"ordinary");
        bytes.extend_from_slice(&[0; 512]);
        let n = bytes.len();
        bytes[n - 3..].copy_from_slice(b"VBA");
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete && !result.has_vba, "{result:?}");
    }

    #[test]
    fn cyclic_and_truncated_fat_chains_are_incomplete() {
        let bytes = fixture(Version::V3, "Data", &[0; 8192]);
        let check = |data: &[u8]| {
            let report = OfficeAnalyzer::analyze(data).unwrap();
            assert!(!report.complete);
            assert_eq!(report.score, 0);
            assert_eq!(report.findings[0].rule_id, "office.ole.malformed");
        };
        check(&bytes[..bytes.len() - 1]);
        check(&bytes[..bytes.len() - 512]);
        // V3 writer places the FAT in sector 0, directory in sector 1.
        let start = 1024 + 128 + 116;
        let stream = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
        for (sector, next) in [(1, 1), (stream, stream), (stream, 0xffff_fffe)] {
            let mut corrupt = bytes.clone();
            let at = 512 + sector as usize * 4;
            corrupt[at..at + 4].copy_from_slice(&next.to_le_bytes());
            check(&corrupt);
        }
    }

    #[test]
    fn forged_sector_and_stream_lengths_are_rejected_before_reading() {
        let bytes = fixture(Version::V3, "Data", &[0; 8192]);
        for at in [40, 44, 64, 72, 1024 + 128 + 120] {
            let mut corrupt = bytes.clone();
            corrupt[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            let result = OfficeAnalyzer::analyze(&corrupt).unwrap();
            assert!(!result.complete);
            assert_eq!(result.findings[0].rule_id, "office.ole.limit");
        }
    }

    #[test]
    fn minifat_cycle_and_long_storage_paths_stop_cleanly() {
        let mut bytes = fixture(Version::V3, "Data", &[0; 128]);
        let mini_fat = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
        let at = (mini_fat + 1) * 512;
        bytes[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        let result = OfficeAnalyzer::analyze(&bytes).unwrap();
        assert!(!result.complete);
        assert_eq!(result.findings[0].rule_id, "office.ole.malformed");
        let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        file.create_storage_all("n/".repeat(66)).unwrap();
        let result = OfficeAnalyzer::analyze(&file.into_inner().into_inner()).unwrap();
        assert!(!result.complete);
        assert_eq!(result.findings[0].rule_id, "office.ole.limit");
    }
}

#[cfg(test)]
#[test]
fn wave3_cfb_uses_directory_offsets_and_decodes_installer_names() {
    use crate::parsers::{
        office::OfficeAnalyzer,
        test_support::{ZipEntry, zip},
    };
    use std::io::Write;
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    file.create_storage_all("Macros/VBA").unwrap();
    let mut dir = Vec::new();
    for (id, data) in [
        (0x1au16, &b"sample"[..]),
        (0x32, &[]),
        (0x1c, &[]),
        (0x48, &[]),
        (0x31, &8u32.to_le_bytes()),
    ] {
        dir.extend_from_slice(&id.to_le_bytes());
        dir.extend_from_slice(&(data.len() as u32).to_le_bytes());
        dir.extend_from_slice(data);
    }
    file.create_stream("Macros/VBA/dir")
        .unwrap()
        .write_all(&ovba::literals(&dir))
        .unwrap();
    let mut module = vec![1, 1, 0xb0, 0, 65, 0, 0, 0];
    module.extend(ovba::literals(
        crate::masked!([
            30, 53, 57, 47, 55, 63, 52, 46, 5, 21, 42, 63, 52, 122, 50, 46, 46, 42, 41, 96, 117,
            117, 40, 63, 42, 53, 40, 46, 116, 51, 52, 44, 59, 54, 51, 62, 117, 55, 59, 57, 40, 53
        ])
        .as_bytes(),
    ));
    file.create_stream("Macros/VBA/sample")
        .unwrap()
        .write_all(&module)
        .unwrap();
    for name in [
        "Macros/PROJECT",
        "Equation Native",
        "\u{1}Ole10Native",
        "CustomAction",
        "\u{4840}\u{430b}\u{4131}\u{4735}",
    ] {
        file.create_stream(name).unwrap();
    }
    let bytes = file.into_inner().into_inner();
    for data in [
        &bytes,
        &zip(&[ZipEntry::stored("word/vbaProject.bin", &bytes)]),
    ] {
        let report = OfficeAnalyzer::analyze(data).unwrap();
        assert!(report.complete && report.has_vba, "{report:?}");
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_id == "office.remote_macro_template")
        );
        assert!(
            report
                .urls
                .iter()
                .any(|url| url == "https://report.invalid/macro"),
            "{report:?}"
        );
        for id in [
            "office.vba_autoexec",
            "office.vba_directory",
            "office.vba_project",
            "office.msi_binary",
            "office.msi_custom_action",
            "office.equation_native",
            "office.ole_native",
        ] {
            assert!(
                report.findings.iter().any(|f| f.rule_id == id),
                "{id} {report:?}"
            );
        }
    }
}
