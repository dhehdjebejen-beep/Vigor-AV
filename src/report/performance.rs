//! Bounded per-format throughput summaries for the self-contained report.
use std::{collections::BTreeMap, time::Duration};

use crate::engine::{FileStatus, ScanReport};

use super::HtmlOutput;

const MAX_FORMATS: usize = 64;

#[derive(Default)]
struct Totals {
    files: usize,
    bytes: u64,
    elapsed: Duration,
}

pub(super) fn format_profile<O: HtmlOutput + ?Sized>(out: &mut O, report: &ScanReport) {
    let mut formats = BTreeMap::<&str, Totals>::new();
    let mut omitted = 0usize;
    for file in &report.files {
        if !matches!(file.status, FileStatus::Scanned) {
            continue;
        }
        let Some((_, format)) = file
            .intelligence
            .format_summary
            .iter()
            .find(|(name, value)| name == "format" && !value.is_empty())
        else {
            continue;
        };
        let key = format.as_str();
        if !formats.contains_key(key) {
            if formats.len() == MAX_FORMATS {
                omitted = omitted.saturating_add(1);
                continue;
            }
            formats.insert(key, Totals::default());
        }
        let totals = formats.get_mut(key).expect("format group was inserted");
        totals.files = totals.files.saturating_add(1);
        totals.bytes = totals.bytes.saturating_add(file.bytes_scanned);
        totals.elapsed = totals.elapsed.saturating_add(file.elapsed);
    }

    out.push_str("<section class=\"panel\" id=\"format-profile\"><div class=\"section-head\"><div><p class=\"eyebrow\">PERFORMANCE PROFILE</p><h2>Per-format scan profile</h2></div></div><p class=\"muted\">Input MiB/s is bytes hashed divided by summed per-file elapsed time; each elapsed value includes parser work. Parallel overlap is excluded, so this compares formats rather than total scan throughput.</p>");
    if formats.is_empty() {
        out.push_str("<p class=\"empty\">No scanned files had a detected format.</p></section>");
        return;
    }
    out.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Format</th><th>Files</th><th>Hashed input</th><th>Summed file time</th><th>Input rate</th></tr></thead><tbody>");
    for (format, totals) in formats {
        out.push_str("<tr><td>");
        super::html_text(out, format);
        out.push_str("</td><td>");
        super::html_text(out, &totals.files.to_string());
        out.push_str("</td><td>");
        super::html_text(out, &format_bytes(totals.bytes));
        out.push_str("</td><td>");
        super::html_text(
            out,
            &format!("{:.2} ms", totals.elapsed.as_secs_f64() * 1000.0),
        );
        out.push_str("</td><td>");
        if totals.elapsed.is_zero() {
            out.push('—');
        } else {
            let mib_per_second =
                totals.bytes as f64 / totals.elapsed.as_secs_f64() / (1024.0 * 1024.0);
            super::html_text(out, &format!("{mib_per_second:.2} MiB/s"));
        }
        out.push_str("</td></tr>");
    }
    out.push_str("</tbody></table></div>");
    if omitted != 0 {
        out.push_str("<p class=\"muted\">Additional detected format groups were omitted to keep this profile bounded.</p>");
    }
    out.push_str("</section>");
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{FileIntelligence, FileVerdict, Severity};
    use std::{path::PathBuf, time::Duration};

    fn scanned(path: &str, format: &str, bytes: u64, elapsed_ms: u64) -> FileVerdict {
        let mut file = FileVerdict::new(PathBuf::from(path), bytes, FileStatus::Scanned);
        file.bytes_scanned = bytes;
        file.elapsed = Duration::from_millis(elapsed_ms);
        file.severity = Severity::Clean;
        file.intelligence = FileIntelligence {
            format_summary: vec![("format".into(), format.into())],
            ..FileIntelligence::default()
        };
        file
    }

    #[test]
    fn profile_groups_only_scanned_formats_and_uses_summed_file_time() {
        let report = ScanReport::assemble(
            PathBuf::from("root"),
            vec![
                scanned("a", "<PE>", 1024 * 1024, 500),
                scanned("b", "<PE>", 1024 * 1024, 500),
                FileVerdict::new(
                    PathBuf::from("c"),
                    0,
                    FileStatus::Skipped(crate::engine::SkipReason::TooLarge),
                ),
            ],
            Vec::new(),
            Duration::ZERO,
            false,
        );
        let mut html = String::new();
        format_profile(&mut html, &report);

        assert!(html.contains("id=\"format-profile\""));
        assert!(html.contains("&lt;PE&gt;"));
        assert!(html.contains("2.0 MiB"));
        assert!(html.contains("1000.00 ms"));
        assert!(html.contains("2.00 MiB/s"));
        assert!(!html.contains("TooLarge"));
    }
}
