//! Filename-only indicators, applied equally to filesystem and archive names.
use crate::engine::Finding;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FilenameAnalysis {
    pub score: u8,
    pub findings: Vec<Finding>,
}

pub fn analyze_filename(path: &str) -> FilenameAnalysis {
    let mut result = FilenameAnalysis::default();
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let mut add = |id: &str, score: u8, explanation: String| {
        result.score = result.score.saturating_add(score).min(100);
        result.findings.push(Finding {
            engine: "filename".into(),
            rule_id: id.into(),
            offset: None,
            explanation,
        });
    };
    if name.contains('\u{202e}') {
        add(
            "filename.unicode_rlo",
            25,
            format!(
                "Filename {name:?} contains a Unicode right-to-left override that can disguise its extension"
            ),
        );
    }
    // Windows discards trailing spaces/dots when resolving common filenames.
    let normalized = name.trim_end_matches([' ', '.']).to_ascii_lowercase();
    let device_name = path.split(['/', '\\']).any(is_windows_device_component);
    if device_name {
        add(
            "filename.windows_device_name",
            15,
            format!(
                "Filename {name:?} uses a reserved Windows device name that can be handled inconsistently by archive extractors"
            ),
        );
    }
    let executable = [
        "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh",
        "hta", "lnk", "cpl", "msi", "jar",
    ];
    let disguise = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png",
        "gif", "bmp", "mp3", "mp4", "zip",
    ];
    if normalized
        .rsplit_once('.')
        .is_some_and(|(stem, extension)| {
            executable.contains(&extension)
                && stem.split('.').skip(1).any(|part| disguise.contains(&part))
        })
    {
        add(
            "filename.double_extension",
            20,
            format!(
                "Filename {name:?} hides an executable/script extension behind a document or media extension"
            ),
        );
    }
    result
}

fn is_windows_device_component(component: &str) -> bool {
    let normalized = component.trim_end_matches([' ', '.']).to_ascii_lowercase();
    let stem = normalized
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '.']);
    matches!(stem, "con" | "prn" | "aux" | "nul" | "conin$" | "conout$")
        || ["com", "lpt"].iter().any(|prefix| {
            stem.strip_prefix(prefix).is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_spoofing_with_platform_independent_basename_handling() {
        for name in [
            "report.pdf.exe",
            "folder/report.DOCX.SCR",
            "c:\\x\\photo.jpg.backup.Js",
            "invoice.pdf.exe. ",
        ] {
            assert!(
                analyze_filename(name)
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "filename.double_extension"),
                "{name}"
            );
        }
        assert_eq!(analyze_filename("invoice\u{202e}fdp.exe").score, 25);
        assert_eq!(analyze_filename("invoice\u{202e}.pdf.exe").score, 45);
    }
    #[test]
    fn benign_compound_names_and_parent_paths_do_not_trigger() {
        for name in [
            "",
            "report.pdf",
            "bundle.min.js",
            "archive.tar.gz",
            "foo.exe.txt",
            "pdf.exe",
            "some.pdf/normal.exe",
            "x\u{202e}\\normal.exe",
            "résumé.pdf",
        ] {
            assert_eq!(analyze_filename(name).score, 0, "{name}");
        }
    }

    #[test]
    fn flags_reserved_windows_device_names_with_extensions_and_superscript_digits() {
        for name in [
            "NUL.txt",
            "folder/CON .log",
            "COM1.bin",
            "lpt³.dat",
            "CON/payload.txt",
        ] {
            assert!(
                analyze_filename(name)
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == "filename.windows_device_name"),
                "{name}"
            );
        }
        for name in ["console.txt", "com0.bin", "lpt10.log", "normal.txt"] {
            assert!(
                !analyze_filename(name)
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == "filename.windows_device_name"),
                "{name}"
            );
        }
    }
}
