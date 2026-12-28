mod support;

use std::{
    ffi::OsStr,
    fs,
    process::{Command, Output},
};

use support::TestDir;

fn cli(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .args(args)
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn report_outputs_never_truncate_preexisting_files_or_input_hardlinks() {
    let dir = TestDir::new("cli-report-hardlinks");
    let original = b"synthetic input must remain unchanged";
    let input = dir.write("input.txt", original);
    let alias = dir.path().join("alias.json");
    fs::hard_link(&input, &alias).unwrap();
    let output = cli(&[
        "scan".as_ref(),
        input.as_os_str(),
        "--json".as_ref(),
        alias.as_os_str(),
    ]);
    assert!(!output.status.success());
    assert_eq!(fs::read(&input).unwrap(), original);
    assert_eq!(fs::read(&alias).unwrap(), original);

    let existing = dir.write("previous.html", b"previous report");
    let new_json = dir.path().join("new.json");
    let output = cli(&[
        "scan".as_ref(),
        input.as_os_str(),
        "--json".as_ref(),
        new_json.as_os_str(),
        "--html".as_ref(),
        existing.as_os_str(),
    ]);
    assert!(!output.status.success());
    assert!(
        !new_json.exists(),
        "preflight must check both outputs before writing"
    );
    assert_eq!(fs::read(existing).unwrap(), b"previous report");
}

#[test]
fn partial_reports_cannot_create_a_missing_scan_input() {
    let dir = TestDir::new("cli-missing-report");
    let missing = dir.path().join("отчёт.html");
    let readable = dir.write("ordinary.txt", b"ordinary text");
    let csv = dir.path().join("separate.csv");
    for extra in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"));
        command.current_dir(dir.path()).args([
            "scan",
            "--no-forge",
            "--threads",
            "1",
            "--json",
            "-",
            "--csv",
            "separate.csv",
        ]);
        if extra {
            command.arg("--target").arg(&readable);
        }
        let output = command
            .args(["--html", "./отчёт.html", "--"])
            .arg(&missing)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(!missing.exists());
        assert!(!csv.exists());
    }
    let output = cli(&[
        "scan".as_ref(),
        missing.as_os_str(),
        "--json".as_ref(),
        "-".as_ref(),
        "--csv".as_ref(),
        csv.as_os_str(),
        "--no-forge".as_ref(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output).contains("NotFound"));
    assert!(csv.is_file());
    assert!(!missing.exists());
}

#[test]
fn rules_check_rejects_oversized_sources_and_duplicate_names_across_files() {
    let dir = TestDir::new("cli-rule-bounds");
    let oversized = dir.write("oversized.yar", &vec![b' '; 1024 * 1024 + 1]);
    assert_eq!(
        cli(&["rules-check".as_ref(), oversized.as_os_str()])
            .status
            .code(),
        Some(2)
    );
    fs::remove_file(oversized).unwrap();
    for name in ["first.yar", "second.yar"] {
        dir.write(
            name,
            vigor_scanner::masked_bytes!([
                40, 47, 54, 63, 122, 62, 47, 42, 54, 51, 57, 59, 46, 63, 122, 33, 122, 57, 53, 52,
                62, 51, 46, 51, 53, 52, 96, 122, 46, 40, 47, 63, 122, 39
            ]),
        );
    }
    let output = cli(&["rules-check".as_ref(), dir.path().as_os_str()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Duplicate rule name"));
}

#[test]
fn help_lists_all_commands_and_report_options() {
    let output = cli(&["--help".as_ref()]);
    assert!(output.status.success());
    let help = text(&output);
    for expected in [
        "scan <path>",
        "bench <path>",
        "rules-check",
        "explain <file>",
        "--json FILE",
        "--html FILE",
        "--rules DIR",
    ] {
        assert!(help.contains(expected), "help did not contain {expected:?}");
    }
}

#[test]
fn scan_writes_json_and_self_contained_html_reports() {
    let dir = TestDir::new("cli-reports");
    let input = dir.write("hello world.txt", b"hello");
    let json = dir.path().join("report.json");
    let html = dir.path().join("report.html");
    let csv = dir.path().join("report.csv");
    let output = cli(&[
        "scan".as_ref(),
        input.as_os_str(),
        "--threads".as_ref(),
        "2".as_ref(),
        "--json".as_ref(),
        json.as_os_str(),
        "--html".as_ref(),
        html.as_os_str(),
        "--csv".as_ref(),
        csv.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = text(&output);
    assert!(stdout.contains("Signature rules: disabled"));
    assert!(stdout.contains("Scanned: 1 | Skipped: 0 | Errors: 0 | Bytes read: 5"));
    let json = fs::read_to_string(json).unwrap();
    assert!(json.starts_with("{\n  \"schema_version\": 1"));
    assert!(json.contains("\"severity\": \"Clean\""));
    assert!(json.contains("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"));
    let html = fs::read_to_string(html).unwrap();
    assert!(html.contains("<!doctype html>"));
    assert!(html.contains("color-scheme:dark"));
    assert!(html.contains("File verdicts"));
    assert_eq!(html.matches("<script>").count(), 1);
    assert!(html.contains("id=\"filters\""));
    assert!(html.contains("id=\"verdicts\""));
    assert!(!html.contains("<script src="));
    let csv = fs::read_to_string(csv).unwrap();
    assert!(csv.starts_with(vigor_scanner::report::CSV_COLUMNS));
    assert!(csv.contains("hello world.txt") && csv.contains(",\"scanned\","));
}

#[test]
fn custom_rules_are_checked_and_used_in_scan_and_explain() {
    let dir = TestDir::new("cli-rules");
    let input = dir.write(
        "indicator.txt",
        vigor_scanner::masked_bytes!([
            42, 40, 63, 60, 51, 34, 122, 42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 122, 119, 31, 52,
            57, 53, 62, 63, 62, 25, 53, 55, 55, 59, 52, 62, 122, 27, 24, 25
        ]),
    );
    let rules_path = dir.write(
        "rules/indicator.yar",
        vigor_scanner::masked_bytes!([
            40, 47, 54, 63, 122, 46, 63, 41, 46, 5, 63, 52, 57, 53, 62, 63, 62, 122, 33, 80, 122,
            122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 55, 63, 46, 59, 96, 122, 57, 59,
            46, 63, 61, 53, 40, 35, 122, 103, 122, 120, 14, 63, 41, 46, 120, 122, 41, 63, 44, 63,
            40, 51, 46, 35, 122, 103, 122, 120, 57, 40, 51, 46, 51, 57, 59, 54, 120, 80, 122, 122,
            122, 122, 122, 122, 122, 122, 122, 122, 122, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122,
            126, 63, 52, 57, 53, 62, 63, 62, 122, 103, 122, 120, 31, 52, 57, 53, 62, 63, 62, 25,
            53, 55, 55, 59, 52, 62, 120, 122, 52, 53, 57, 59, 41, 63, 80, 122, 122, 122, 122, 122,
            122, 122, 122, 122, 122, 122, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126,
            63, 52, 57, 53, 62, 63, 62, 80, 122, 122, 122, 122, 122, 122, 122, 122, 39
        ]),
    );
    let rules_dir = rules_path.parent().unwrap();

    let checked = cli(&["rules-check".as_ref(), rules_dir.as_os_str()]);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert!(text(&checked).contains("test_encoded | Test | 1 pattern(s)"));

    let scanned = cli(&[
        "scan".as_ref(),
        input.as_os_str(),
        "--rules".as_ref(),
        rules_dir.as_os_str(),
    ]);
    assert!(
        scanned.status.success(),
        "{}",
        String::from_utf8_lossy(&scanned.stderr)
    );
    assert!(text(&scanned).contains("[signature-rules:yara.test_encoded] @ 0x13"));
    assert!(text(&scanned).contains("Score: 85/100 | Severity: Critical"));

    let explained = cli(&[
        "explain".as_ref(),
        input.as_os_str(),
        "--rules".as_ref(),
        rules_dir.as_os_str(),
    ]);
    assert!(
        explained.status.success(),
        "{}",
        String::from_utf8_lossy(&explained.stderr)
    );
    assert!(text(&explained).contains("Findings:"));
    assert!(text(&explained).contains("yara.test_encoded"));
}

#[test]
fn shipped_rule_directory_detects_a_synthetic_dropper_indicator() {
    let dir = TestDir::new("cli-builtin-rules");
    let input = dir.write(
        "synthetic-indicator.txt",
        vigor_scanner::masked_bytes!([
            30, 53, 45, 52, 54, 53, 59, 62, 9, 46, 40, 51, 52, 61, 122, 19, 52, 44, 53, 49, 63,
            119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52
        ]),
    );
    let rules = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
    let output = cli(&[
        "scan".as_ref(),
        input.as_os_str(),
        "--rules".as_ref(),
        rules.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text(&output).contains("yara.dropper_powershell_download_execute"));
    assert!(text(&output).contains("Score: 60/100 | Severity: Malicious"));
}

#[test]
fn rules_check_without_path_compiles_builtins_and_rejects_bad_rules() {
    let checked = cli(&["rules-check".as_ref()]);
    assert!(checked.status.success());
    let builtin = text(&checked);
    assert_eq!(builtin.lines().next(), Some("Rules compiled: 1243"));

    let shipped = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
    let checked = cli(&["rules-check".as_ref(), shipped.as_os_str()]);
    assert!(checked.status.success());
    assert_eq!(text(&checked), builtin);
    assert!(builtin.contains("vigor_android_dex_base64_loader"));

    let dir = TestDir::new("cli-invalid-rules");
    let rules = dir.write(
        "broken.yar",
        vigor_scanner::masked_bytes!([
            40, 47, 54, 63, 122, 56, 40, 53, 49, 63, 52, 122, 33, 122, 57, 53, 52, 62, 51, 46, 51,
            53, 52, 96, 122, 59, 52, 62, 122, 39
        ]),
    );
    let output = cli(&["rules-check".as_ref(), rules.as_os_str()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("rule syntax"));
}

#[test]
fn benchmark_reports_runs_and_throughput() {
    let dir = TestDir::new("cli-bench");
    let input = dir.write("sample.bin", b"synthetic benign bytes");
    let output = cli(&[
        "bench".as_ref(),
        input.as_os_str(),
        "--iterations".as_ref(),
        "2".as_ref(),
        "--threads".as_ref(),
        "1".as_ref(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = text(&output);
    assert!(stdout.contains("Run 1/2:"));
    assert!(stdout.contains("Run 2/2:"));
    assert!(stdout.contains("MiB/s"));
}

#[test]
fn min_score_filters_scanned_detail_but_keeps_full_totals_and_skips() {
    let dir = TestDir::new("cli-filter");
    let path = dir.write("hello.txt", b"hello");
    let output = cli(&[
        "scan".as_ref(),
        path.as_os_str(),
        "--min-score".as_ref(),
        "1".as_ref(),
        "--max-file-size".as_ref(),
        "4".as_ref(),
    ]);
    assert!(output.status.success());
    let stdout = text(&output);
    assert!(stdout.contains("SKIPPED (TooLarge)"));
    assert!(stdout.contains("Scanned: 0 | Skipped: 1 | Errors: 0 | Bytes read: 0"));
}

#[test]
fn malformed_arguments_and_nonexistent_paths_have_expected_exit_codes() {
    for args in [
        vec!["unknown"],
        vec!["scan"],
        vec!["scan", ".", "--threads", "0"],
        vec!["scan", ".", "--max-file-size", "no"],
        vec!["bench", ".", "--iterations", "101"],
        vec!["explain", "."],
    ] {
        let args: Vec<_> = args.iter().map(OsStr::new).collect();
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2), "arguments: {args:?}");
        assert!(!output.stderr.is_empty());
    }
    let dir = TestDir::new("cli-missing");
    let missing = dir.path().join("missing");
    let output = cli(&["scan".as_ref(), missing.as_os_str()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Command failed:"));
}

#[test]
fn report_target_cannot_replace_a_scanned_input() {
    let dir = TestDir::new("cli-safe-output");
    let input = dir.write("preserve.txt", b"leave me intact");
    for format in ["--json", "--html", "--csv"] {
        let output = cli(&[
            "scan".as_ref(),
            input.as_os_str(),
            format.as_ref(),
            input.as_os_str(),
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(fs::read(&input).unwrap(), b"leave me intact");
    }
}

#[test]
fn csv_output_rejects_collisions_and_existing_files_without_overwriting() {
    let dir = TestDir::new("cli-csv-safe-output");
    let input = dir.write("input.txt", b"ordinary synthetic text");
    let target = dir.path().join("report.csv");
    for other in ["--json", "--html"] {
        let output = cli(&[
            "scan".as_ref(),
            input.as_os_str(),
            "--csv".as_ref(),
            target.as_os_str(),
            other.as_ref(),
            dir.path().join(".").join("report.csv").as_os_str(),
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert!(!target.exists());
    }
    fs::write(&target, b"preserve existing report").unwrap();
    let output = cli(&[
        "scan".as_ref(),
        input.as_os_str(),
        "--csv".as_ref(),
        target.as_os_str(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read(target).unwrap(), b"preserve existing report");
}
