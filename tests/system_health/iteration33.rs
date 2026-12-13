//! In-memory invocation and classification regressions; no commands are run.
use std::path::Path;
use vigor_scanner::system_health::processes::inspect;
use vigor_scanner::{RuleSet, ScanConfig, ScanProfile, Scanner, ThreatFamily};

fn shell() -> &'static str {
    vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63])
}

fn encoded() -> &'static str {
    vigor_scanner::masked!([119, 63, 52, 57])
}

#[test]
fn abbreviated_host_switches_are_reviewed_only_in_invocation_position() {
    let image = Path::new(shell());
    for switch in [
        vigor_scanner::masked!([119, 63]),
        vigor_scanner::masked!([119, 63, 57]),
        vigor_scanner::masked!([119, 63, 52, 57, 53]),
        vigor_scanner::masked!([119, 63, 52, 57, 53, 62, 63, 62, 57]),
    ] {
        let args = vec![switch.to_uppercase(), "aW5lcnQ=".into()];
        let found = inspect(33, image, &args);
        assert_eq!(found.len(), 1, "{switch}");
        assert_eq!(found[0].rule_id, "process.script_command");
        assert!(!found[0].explanation.contains("aW5lcnQ="));
        for prefix in [
            "-File",
            "-fi",
            "-fil",
            "-WorkingDirectory",
            "-ConfigurationName",
        ] {
            let mut scoped = vec![prefix.into(), "ordinary.ps1".into()];
            scoped.extend(args.clone());
            assert!(inspect(33, image, &scoped[..2]).is_empty());
            if prefix.starts_with("-f") || prefix == "-File" {
                assert!(inspect(33, image, &scoped).is_empty());
            }
        }
    }
    let dynamic = vigor_scanner::masked!([51, 63, 34, 122, 114, 125, 51, 52, 63, 40, 46, 125, 115]);
    assert_eq!(inspect(33, image, &["-co".into(), dynamic.into()]).len(), 1);
    for switch in [
        vigor_scanner::masked!([119, 63, 52, 57, 53, 62, 51, 52, 61]),
        vigor_scanner::masked!([
            119, 63, 52, 57, 53, 62, 63, 62, 59, 40, 61, 47, 55, 63, 52, 46, 41
        ]),
    ] {
        assert!(inspect(33, image, &[switch.into(), "UTF8".into()]).is_empty());
    }
}

#[test]
fn cmd_quoted_program_paths_preserve_interpreter_argument_scope() {
    let cmd = vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]);
    let image = Path::new(cmd);
    let path = format!("C:\\Program Files\\Shell\\{}", shell());
    for code in [
        vec!["/c".into(), format!("\"{path}\" {} aW5lcnQ=", encoded())],
        vec![
            "/k".into(),
            path.clone(),
            encoded().into(),
            "aW5lcnQ=".into(),
        ],
    ] {
        let found = inspect(34, image, &code);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "process.shell_command");
        assert!(!found[0].explanation.contains("aW5lcnQ="));
    }
    for code in [
        format!("\"{path}\" -File ordinary.ps1 {} aW5lcnQ=", encoded()),
        format!("\"{path}\" -WorkingDirectory {} -NoProfile", encoded()),
        format!("echo \"{path}\" {} aW5lcnQ=", encoded()),
        format!("echo C:/Shell/{} {} aW5lcnQ=", shell(), encoded()),
        format!("ordinary.exe & echo \"{path}\" {} aW5lcnQ=", encoded()),
        format!("\"C:\\folder {}\\ordinary.exe\" aW5lcnQ=", shell()),
    ] {
        assert!(inspect(34, image, &["/c".into(), code]).is_empty());
    }
}

#[test]
fn abbreviated_host_options_keep_their_values_out_of_command_evidence() {
    let image = Path::new(shell());
    let cmd = vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]);
    let dynamic = vigor_scanner::masked!([51, 63, 34, 122, 114, 125, 51, 52, 63, 40, 46, 125, 115]);
    for option in [
        "-wo",
        "-work",
        "-config",
        "-configur",
        "-configurationn",
        "-exe",
        "-in",
        "-out",
        "-set",
        "-ve",
    ] {
        for value in [encoded(), dynamic] {
            let args = vec![option.to_uppercase(), value.into(), "-NoProfile".into()];
            assert!(inspect(35, image, &args).is_empty(), "{option}");
            let nested = vec![
                "/c".into(),
                format!("{} {} \"{}\" -NoProfile", shell(), option, value),
            ];
            assert!(inspect(35, Path::new(cmd), &nested).is_empty(), "{option}");
        }
        // A consumed option value must not suppress a subsequent real switch.
        let args = vec![
            option.into(),
            "ordinary".into(),
            encoded().into(),
            "aW5lcnQ=".into(),
        ];
        assert_eq!(inspect(35, image, &args).len(), 1, "{option}");
    }
}

#[test]
fn encoded_argument_data_is_not_inline_code_or_an_encoded_command() {
    let image = Path::new(shell());
    let cmd = vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]);
    let dynamic = vigor_scanner::masked!([51, 63, 34, 122, 114, 125, 51, 52, 63, 40, 46, 125, 115]);
    for option in [
        vigor_scanner::masked!([119, 63, 59]),
        vigor_scanner::masked!([119, 63, 52, 57, 53, 62, 63, 62, 59]),
        vigor_scanner::masked!([
            119, 63, 52, 57, 53, 62, 63, 62, 59, 40, 61, 47, 55, 63, 52, 46, 41
        ]),
    ] {
        for value in [encoded(), dynamic, "aW5lcnQ="] {
            let args = vec![option.to_uppercase(), value.into(), "-NoProfile".into()];
            assert!(inspect(36, image, &args).is_empty(), "{option}");
            let nested = vec![
                "/c".into(),
                format!("{} {} \"{}\" -NoProfile", shell(), option, value),
            ];
            assert!(inspect(36, Path::new(cmd), &nested).is_empty(), "{option}");
        }
        let args = vec![
            option.into(),
            "aW5lcnQ=".into(),
            encoded().into(),
            "aW5lcnQ=".into(),
        ];
        assert_eq!(inspect(36, image, &args).len(), 1, "{option}");
    }
}

#[test]
fn rule_category_lists_use_complete_labels_and_preserve_score_and_russian_summary() {
    let source = vigor_scanner::masked!([
        40, 47, 54, 63, 122, 60, 59, 55, 51, 54, 35, 5, 40, 63, 44, 51, 63, 45, 122, 33, 122, 55,
        63, 46, 59, 96, 122, 41, 63, 44, 63, 40, 51, 46, 35, 122, 103, 122, 120, 50, 51, 61, 50,
        120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 46, 40, 47, 63, 122, 39
    ]);
    for (labels, expected) in [
        ("windows,Downloader;Dropper|Trojan", ThreatFamily::Trojan),
        (" Heuristic;PUP, HackTool ", ThreatFamily::HackTool),
        ("Credentials", ThreatFamily::Trojan),
        (
            "not_ransomware,mytrojan,downloaderish",
            ThreatFamily::Heuristic,
        ),
    ] {
        let mut rules = RuleSet::compile(source).unwrap();
        rules.rules[0].meta.insert("tags".into(), labels.into());
        let report = Scanner::new(ScanConfig {
            threads: 1,
            profile: ScanProfile::QuickTriage,
            ..Default::default()
        })
        .unwrap()
        .with_rules(rules)
        .scan_bytes("ordinary.bin", b"ordinary")
        .unwrap();
        let file = &report.files[0];
        assert_eq!(file.score, 60);
        assert_eq!(file.classification(), Some(expected));
        assert!(file.summary_ru().contains(expected.as_str()));
        assert!(file.summary_ru().contains("Оценка: 60/100"));
        assert!(vigor_scanner::report::render_json(&report).contains(expected.as_str()));
    }
}
