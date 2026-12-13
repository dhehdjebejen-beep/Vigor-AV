//! Escaped, bounded entry-point listings inside the matching code-region row.
use super::{HtmlOutput, html_text, html_text_limited};
use crate::engine::{DisassemblySummary, FileIntelligence};

pub(super) const MAX_ROWS: usize = 2048;

pub(super) fn listing<O: HtmlOutput + ?Sized>(
    out: &mut O,
    intel: &FileIntelligence,
    region: &DisassemblySummary,
    remaining: &mut usize,
) {
    let Some(first) = intel.entry_instructions.first() else {
        return;
    };
    if first.offset < region.file_offset
        || first.offset - region.file_offset >= region.analyzed_bytes as u64
        || *remaining == 0
    {
        return;
    }
    out.push_str("<details class=\"entry-listing\"><summary>Entry-point instructions</summary><p class=\"muted\">Static instruction subset; bytes are never executed. Addresses are hexadecimal.</p><table><thead><tr><th>File offset</th><th>Virtual address</th><th>Bytes</th><th>Instruction kind</th><th>Direct target</th></tr></thead><tbody>");
    let count = intel.entry_instructions.len().min(*remaining).min(64);
    for instruction in intel.entry_instructions.iter().take(count) {
        out.push_str(&format!(
            "<tr><td>0x{:x}</td><td>0x{:x}</td><td>",
            instruction.offset, instruction.address
        ));
        html_text_limited(out, &instruction.bytes, 64);
        out.push_str("</td><td>");
        html_text_limited(out, &instruction.kind, 128);
        out.push_str("</td><td>");
        html_text(
            out,
            &instruction
                .target
                .map_or_else(|| "—".into(), |target| format!("0x{target:x}")),
        );
        out.push_str("</td></tr>");
    }
    *remaining -= count;
    out.push_str("</tbody></table>");
    if intel.entry_instructions_truncated || count < intel.entry_instructions.len() {
        out.push_str("<p class=\"amber\">Entry listing truncated by the instruction or HTML display limit.</p>");
    }
    out.push_str("</details>");
}
