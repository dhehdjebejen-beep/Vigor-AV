use crate::{engine::Finding, heuristics::imports::analyze_imports};

use super::*;

pub(super) fn analyze(pe: &mut PeAnalysis, now: u64) {
    let mut score = 0u8;
    let mut findings = Vec::new();
    let mut add = |id: &str, weight: u8, offset: u64, explanation: String| {
        score = score.saturating_add(weight).min(100);
        findings.push(Finding {
            engine: "pe".to_owned(),
            rule_id: id.to_owned(),
            offset: Some(offset),
            explanation,
        });
    };
    let optional_offset = u64::from(pe.dos.pe_offset) + 24;
    if let Some(rich) = &pe.rich_header {
        if !rich.valid_structure {
            add("pe.rich_header.malformed", 5, rich.range.offset,
                "Rich marker has no well-formed encoded DanS header; custom stubs can also contain these bytes".into());
        } else if !rich.checksum_valid {
            add("pe.rich_header.checksum", 5, rich.range.offset,
                "Rich checksum disagrees with DOS stub/linker records; post-link editing can also cause this anomaly".into());
        }
    }
    // Zero/FFFFFFFF are conventional absent/reproducible-build markers, not
    // evidence of a threat. REPRO debug entries also repurpose the timestamp.
    if pe.coff.timestamp != 0
        && pe.coff.timestamp != u32::MAX
        && !pe.reproducible_build
        && u64::from(pe.coff.timestamp) > now.saturating_add(86_400)
    {
        add("pe.timestamp.future", 5, u64::from(pe.dos.pe_offset) + 8, "COFF timestamp is more than one day in the future; reproducible-build hashes can also occupy this field".to_owned());
    }
    let file_alignment = pe.optional.file_alignment;
    let section_alignment = pe.optional.section_alignment;
    if !file_alignment.is_power_of_two()
        || !section_alignment.is_power_of_two()
        || section_alignment < file_alignment
        || (section_alignment < 4096 && section_alignment != file_alignment)
        || (section_alignment >= 4096 && !(512..=65_536).contains(&file_alignment))
    {
        add(
            "pe.headers.alignment",
            10,
            optional_offset + 32,
            "Inconsistent section/file alignment".to_owned(),
        );
    }
    for section in &pe.sections {
        // Writable/executable data is dangerous even when MEM_READ is omitted.
        if section.writable() && section.executable() {
            add(
                "pe.section.rwx",
                25,
                section.table_offset + 36,
                format!("Section {:?} is writable and executable", section.name),
            );
        }
        if (file_alignment != 0
            && section.raw_size != 0
            && !section.raw_offset.is_multiple_of(file_alignment))
            || (section_alignment != 0
                && !section.virtual_address.is_multiple_of(section_alignment))
        {
            add(
                "pe.section.misaligned",
                10,
                section.table_offset + 12,
                format!(
                    "Section {:?} violates the declared file/section alignment",
                    section.name
                ),
            );
        }
        let name = section.name.to_ascii_lowercase();
        let packer = match name.as_str() {
            value
                if [
                    crate::masked!([47, 42, 34, 106]),
                    crate::masked!([47, 42, 34, 107]),
                    crate::masked!([47, 42, 34, 104]),
                ]
                .contains(&value) =>
            {
                Some("UPX")
            }
            value if [crate::masked!([116, 59, 41, 42, 59, 57, 49]), ".adata"].contains(&value) => {
                Some(crate::masked!([27, 9, 10, 59, 57, 49]))
            }
            value
                if [
                    crate::masked!([116, 44, 55, 42, 106]),
                    crate::masked!([116, 44, 55, 42, 107]),
                    crate::masked!([116, 44, 55, 42, 104]),
                ]
                .contains(&value) =>
            {
                Some("VMProtect")
            }
            value
                if [
                    crate::masked!([116, 46, 50, 63, 55, 51, 62, 59]),
                    ".winlice",
                ]
                .contains(&value) =>
            {
                Some(crate::masked!([
                    14, 50, 63, 55, 51, 62, 59, 117, 13, 51, 52, 22, 51, 57, 63, 52, 41, 63
                ]))
            }
            _ => None,
        };
        let packed_layout = section.executable()
            && ((section.raw_size >= 512 && section.entropy >= 7.2)
                || (u64::from(section.virtual_size) > u64::from(section.raw_size) * 8
                    && section.virtual_size > 4096));
        if let Some(packer) = packer.filter(|_| packed_layout) {
            add(
                "pe.packer.section_layout",
                15,
                section.table_offset,
                format!(
                    "{packer}-like section {:?} also has executable entropy/expansion evidence; a packer alone does not establish malware",
                    section.name
                ),
            );
        }
        if section.executable() && section.raw_size >= 512 && section.entropy >= 7.2 {
            add(
                "pe.section.high_entropy",
                15,
                u64::from(section.raw_offset),
                format!(
                    "Executable section {:?} has {:.3} bits/byte entropy; packing/encryption is possible",
                    section.name, section.entropy
                ),
            );
        }
        if section.executable()
            && u64::from(section.virtual_size)
                > u64::from(section.raw_size).saturating_mul(8).max(4096)
        {
            add(
                "pe.section.virtual_expansion",
                15,
                section.table_offset + 8,
                format!(
                    "Executable section {:?} expands from {} raw to {} virtual bytes",
                    section.name, section.raw_size, section.virtual_size
                ),
            );
        }
        // Moderate expansion needs entropy corroboration; extreme expansion is
        // already covered above. Never score ordinary BSS or alignment padding.
        if section.executable()
            && section.raw_size >= 512
            && section.entropy >= 7.2
            && section.virtual_size >= 8192
            && section
                .virtual_to_raw_ratio()
                .is_some_and(|ratio| ratio > 4.0 && ratio <= 8.0)
        {
            add(
                "pe.section.size_ratio",
                10,
                section.table_offset + 8,
                format!(
                    "Executable section {:?} has a {:.2}:1 virtual/raw ratio ({} / {} bytes) with {:.3} bits/byte entropy",
                    section.name,
                    section.virtual_to_raw_ratio().unwrap_or(0.0),
                    section.virtual_size,
                    section.raw_size,
                    section.entropy
                ),
            );
        }
        if section.virtual_size != 0
            && u64::from(section.raw_size)
                > u64::from(section.virtual_size) + u64::from(file_alignment.max(1))
        {
            add(
                "pe.section.raw_excess",
                10,
                section.table_offset + 16,
                format!(
                    "Section {:?} has raw data beyond virtual size and alignment padding",
                    section.name
                ),
            );
        }
        if section.virtual_address < pe.optional.headers_size
            || u64::from(section.virtual_address)
                + u64::from(section.virtual_size.max(section.raw_size))
                > u64::from(pe.optional.image_size)
        {
            add(
                "pe.section.image_bounds",
                15,
                section.table_offset + 12,
                format!(
                    "Section {:?} lies outside declared image bounds or overlaps headers",
                    section.name
                ),
            );
        }
    }
    // One finding per overlap type keeps adversarial section tables compact.
    for (id, raw) in [
        ("pe.section.raw_overlap", true),
        ("pe.section.virtual_overlap", false),
    ] {
        let overlap = pe.sections.iter().enumerate().find_map(|(index, left)| {
            pe.sections[index + 1..].iter().find_map(|right| {
                let (a, len_a, b, len_b) = if raw {
                    (
                        left.raw_offset,
                        left.raw_size,
                        right.raw_offset,
                        right.raw_size,
                    )
                } else {
                    (
                        left.virtual_address,
                        left.virtual_size.max(left.raw_size),
                        right.virtual_address,
                        right.virtual_size.max(right.raw_size),
                    )
                };
                (len_a != 0
                    && len_b != 0
                    && u64::from(a) < u64::from(b) + u64::from(len_b)
                    && u64::from(b) < u64::from(a) + u64::from(len_a))
                .then_some((left, right))
            })
        });
        if let Some((left, right)) = overlap {
            add(
                id,
                20,
                right.table_offset,
                format!(
                    "Sections {:?} and {:?} overlap in {} space",
                    left.name,
                    right.name,
                    if raw { "file" } else { "virtual" }
                ),
            );
        }
    }
    let entry = pe.optional.entry_point;
    if entry != 0 {
        let section = pe
            .sections
            .iter()
            .find(|section| section.contains_rva(entry));
        match section {
            None => add(
                "pe.entry.unmapped",
                25,
                optional_offset + 16,
                format!("Entry point RVA 0x{entry:x} is not in a section"),
            ),
            Some(section) => {
                if !section.executable() {
                    add(
                        "pe.entry.not_executable",
                        20,
                        optional_offset + 16,
                        format!(
                            "Entry point is in non-executable section {:?}",
                            section.name
                        ),
                    );
                }
                if section.name != ".text"
                    && pe.sections.iter().any(|section| section.name == ".text")
                {
                    add(
                        "pe.entry.outside_text",
                        5,
                        optional_offset + 16,
                        format!(
                            "Entry point is in {:?} rather than .text; custom linkers can also produce this layout",
                            section.name
                        ),
                    );
                }
                if entry - section.virtual_address >= section.raw_size {
                    add(
                        "pe.entry.zero_fill",
                        25,
                        optional_offset + 16,
                        "Entry point lies in virtual zero-fill with no on-disk instructions"
                            .to_owned(),
                    );
                }
            }
        }
    } else if pe.coff.characteristics & 0x2000 == 0 {
        add(
            "pe.entry.missing",
            5,
            optional_offset + 16,
            "Executable has no entry point (valid for some resource-only images)".to_owned(),
        );
    }
    if let Some(overlay) = pe.overlay {
        let certificate_size = pe.certificate.map_or(0, |range| range.size);
        let extra = overlay.size.saturating_sub(certificate_size);
        let alignment_only = pe.certificate.is_some_and(|range| {
            range.offset >= overlay.offset
                && range.offset - overlay.offset < 8
                && range.offset + range.size == overlay.offset + overlay.size
        });
        if extra != 0 && !alignment_only {
            add(
                "pe.overlay.present",
                0,
                overlay.offset,
                format!(
                    "{extra} overlay bytes outside certificate data; installers and debug data may legitimately use overlays"
                ),
            );
        }
    }
    let imports = analyze_imports(&pe.imports);
    pe.score = score.saturating_add(imports.score).min(100);
    findings.extend(imports.findings);
    pe.findings = findings;
}
