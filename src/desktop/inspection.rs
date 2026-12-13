//! Memory-only analysis of verified vault payloads. No extraction path exists.
use super::json;
use crate::AppError;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};
use vigor_scanner::{
    ScanConfig,
    hardening::{self, QuarantineEntry},
    report,
    web::Dashboard,
};

pub(super) fn entry_json(name: &str, entry: &QuarantineEntry) -> String {
    format!(
        "{{\"file\":{},\"original_path\":{},\"size\":{},\"sha256\":{},\"quarantined_at_unix_ms\":{},\"reviewed_score\":{},\"error\":null}}",
        json(name),
        json(&entry.original_path.to_string_lossy()),
        entry.size,
        json(&entry.sha256),
        entry
            .quarantined_at_unix_ms
            .map_or_else(|| "null".into(), |v| v.to_string()),
        entry
            .reviewed_score
            .map_or_else(|| "null".into(), |v| v.to_string())
    )
}

pub(super) fn run(
    directory: &Path,
    mut values: BTreeMap<String, OsString>,
    output: &mut impl Write,
) -> Result<ExitCode, AppError> {
    let file = PathBuf::from(
        values
            .remove("--file")
            .ok_or_else(|| AppError::Usage("--file is required".into()))?,
    );
    if file.components().count() != 1
        || file.file_name().is_none()
        || !file
            .extension()
            .is_some_and(|v| v.eq_ignore_ascii_case("vq"))
    {
        return Err(AppError::Usage(
            "inspect requires a .vq filename inside the vault".into(),
        ));
    }
    let digest = values
        .remove("--sha256")
        .and_then(|v| v.into_string().ok())
        .ok_or_else(|| AppError::Usage("--sha256 of the reviewed item is required".into()))?;
    let external = values.remove("--external-rules").map(PathBuf::from);
    let ai = values.remove("--ai-rules").map(PathBuf::from);
    let database = values.remove("--db").map(PathBuf::from);
    if !values.is_empty() {
        return Err(AppError::Usage("Invalid inspection options".into()));
    }
    let payload = hardening::read_quarantine_for_inspection(&directory.join(&file), &digest)?;
    let report = if let Some(bytes) = &payload.bytes {
        let scanner = crate::configured_scanner(
            ScanConfig {
                threads: 1,
                max_file_size: hardening::MAX_VAULT_ANALYSIS_BYTES as u64,
                ..Default::default()
            },
            database.as_deref(),
        )?;
        let mut analyzer = Dashboard::new(scanner);
        if let Some(rules) = crate::load_scan_rules(ai.as_deref(), external.as_deref())? {
            analyzer = analyzer.with_external_rules(rules);
        }
        // Only the original basename is passed as an inert format hint. No
        // lookup, restore, shell launch or write of the original path occurs.
        let name = payload
            .entry
            .original_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        Some(analyzer.analyze(&name, bytes)?)
    } else {
        None
    };
    writeln!(
        output,
        "{{\"entry\":{},\"payload_verified\":true,\"analysis_limit_bytes\":{},\"preview_bytes\":{},\"preview_truncated\":{},\"hex_ascii\":{},\"report\":{}}}",
        entry_json(&file.to_string_lossy(), &payload.entry),
        hardening::MAX_VAULT_ANALYSIS_BYTES,
        payload.preview.len(),
        payload.preview.len() as u64 != payload.entry.size,
        json(&hex_ascii(&payload.preview)),
        report
            .as_ref()
            .map_or_else(|| "null".into(), report::render_json)
    )?;
    Ok(ExitCode::SUCCESS)
}

fn hex_ascii(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (line, chunk) in bytes.chunks(16).enumerate() {
        let _ = write!(out, "{:08x}  ", line * 16);
        for index in 0..16 {
            if let Some(byte) = chunk.get(index) {
                let _ = write!(out, "{byte:02x} ");
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" | ");
        for &byte in chunk {
            out.push(if (0x20..=0x7e).contains(&byte) {
                char::from(byte)
            } else {
                '.'
            });
        }
        out.push('\n');
    }
    out
}
