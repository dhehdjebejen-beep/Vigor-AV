#[path = "../src/parsers/test_support/deep.rs"]
mod deep;
#[allow(dead_code)]
#[path = "support/pe.rs"]
mod pe;
mod support;

use std::{
    ffi::OsStr,
    fs,
    path::Path,
    process::{Command, Output},
};
use support::TestDir;
use vigor_scanner::{FileStatus, ScanConfig, Scanner, SkipReason, hardening};

fn cli(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn vault_inspector_preserves_evidence_without_any_extraction_or_mutation() {
    let dir = TestDir::new("vault-inspection");
    let rules = dir.write(
        "reviewed.yar",
        vigor_scanner::masked_bytes!([
            40, 47, 54, 63, 122, 51, 52, 63, 40, 46, 5, 40, 63, 44, 51, 63, 45, 5, 55, 59, 40, 49,
            63, 40, 122, 33, 122, 55, 63, 46, 59, 96, 122, 41, 63, 44, 63, 40, 51, 46, 35, 122,
            103, 122, 120, 50, 51, 61, 50, 120, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59,
            122, 103, 122, 120, 12, 19, 29, 21, 8, 5, 8, 31, 12, 19, 31, 13, 5, 23, 27, 8, 17, 31,
            8, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39
        ]),
    );
    let pdf = deep::pdf(&[vigor_scanner::masked_bytes!([
        102, 102, 122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 117, 12, 51,
        61, 53, 40, 122, 114, 12, 19, 29, 21, 8, 5, 8, 31, 12, 19, 31, 13, 5, 23, 27, 8, 17, 31, 8,
        115, 122, 117, 15, 8, 19, 122, 114, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42,
        54, 63, 116, 46, 63, 41, 46, 117, 40, 63, 44, 51, 63, 45, 115, 122, 100, 100
    ])]);
    let java = deep::java(&[], &["VIGOR_REVIEW_MARKER"]);
    for (name, bytes) in [
        ("review.pdf", pdf),
        ("review.class", java),
        ("review.exe", pe::minimal(true)),
    ] {
        let source = dir.write(name, &bytes);
        let digest = hardening::sha256_file(&source).unwrap();
        let vault = dir.path().join("vault");
        let path = hardening::quarantine_file_reviewed(&source, &vault, &digest, 37).unwrap();
        let encoded = fs::read(&path).unwrap();
        let output = cli(&[
            "vault".as_ref(),
            "inspect".as_ref(),
            "--directory".as_ref(),
            vault.as_os_str(),
            "--file".as_ref(),
            path.file_name().unwrap(),
            "--sha256".as_ref(),
            digest.as_ref(),
            "--ai-rules".as_ref(),
            rules.as_os_str(),
        ]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json = String::from_utf8(output.stdout).unwrap();
        assert!(json.contains("\"payload_verified\":true"));
        assert!(json.contains("\"reviewed_score\":37"));
        assert!(json.contains(&digest));
        assert!(json.contains("\"hex_ascii\":"));
        if name != "review.exe" {
            assert!(json.contains("yara.inert_review_marker"));
        }
        if name == "review.pdf" {
            assert!(json.contains("https://example.test/review"));
            assert!(json.contains("pdf.objects"));
        }
        if name == "review.class" {
            assert!(json.contains("java.class"));
            assert!(json.contains("fixture/DeepProbe"));
        }
        if name == "review.exe" {
            assert!(json.contains("\"format\": \"PE\""));
            assert!(json.contains("\"sections\": [{"));
            assert!(json.contains("pe.entry_rva"));
        }
        assert_eq!(fs::read(&path).unwrap(), encoded);
        assert!(!source.exists());
    }
}

#[test]
fn vault_inspection_rejects_mutation_flags_stale_hashes_and_traversal() {
    let dir = TestDir::new("vault-inspect-invalid");
    let source = dir.write("source", b"inert content");
    let vault = dir.path().join("vault");
    let item = hardening::quarantine_file(&source, &vault).unwrap();
    let digest = hardening::inspect_quarantine(&item).unwrap().sha256;
    for suffix in [
        vec!["--confirm"],
        vec!["--destination", "elsewhere"],
        vec!["--score", "50"],
    ] {
        let mut args: Vec<&OsStr> = vec![
            "vault".as_ref(),
            "inspect".as_ref(),
            "--directory".as_ref(),
            vault.as_os_str(),
            "--file".as_ref(),
            item.file_name().unwrap(),
            "--sha256".as_ref(),
            digest.as_ref(),
        ];
        args.extend(suffix.iter().map(OsStr::new));
        assert!(!cli(&args).status.success());
    }
    for (filename, hash) in [
        ("../escape.vq", digest.as_str()),
        (item.file_name().unwrap().to_str().unwrap(), "invalid"),
    ] {
        assert!(
            !cli(&[
                "vault".as_ref(),
                "inspect".as_ref(),
                "--directory".as_ref(),
                vault.as_os_str(),
                "--file".as_ref(),
                filename.as_ref(),
                "--sha256".as_ref(),
                hash.as_ref()
            ])
            .status
            .success()
        );
    }
    assert!(!source.exists());
    assert!(item.exists());
}

#[test]
fn json_stdout_is_clean_and_progress_finishes_with_measured_totals() {
    let dir = TestDir::new("desktop-json");
    dir.write("one.txt", b"ordinary synthetic text");
    dir.write("two.txt", b"hello");
    let output = cli(&[
        "scan".as_ref(),
        dir.path().as_os_str(),
        "--profile".as_ref(),
        "smart".as_ref(),
        "--json".as_ref(),
        "-".as_ref(),
        "--progress-json".as_ref(),
        "--threads".as_ref(),
        "2".as_ref(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.starts_with("{\n"));
    assert!(json.trim_end().ends_with('}'));
    assert!(json.contains("\"scanned\": 2"));
    assert!(!json.contains("Read-only static scan"));
    let errors = String::from_utf8(output.stderr).unwrap();
    let progress: Vec<_> = errors
        .lines()
        .filter(|line| line.starts_with("{\"type\":\"progress\""))
        .collect();
    assert!(progress.len() >= 2);
    let last = progress.last().unwrap();
    assert!(last.contains("\"scanned\":2"), "{last}");
    assert!(last.contains("\"bytes_scanned\":28"), "{last}");
    assert!(last.contains("\"files_per_second\":"));
    assert!(last.contains("\"mib_per_second\":"));
}

#[test]
fn exclusions_skip_entire_subtrees_and_preserve_component_boundaries() {
    let dir = TestDir::new("desktop-exclusions");
    dir.write("skip/secret.txt", b"not read");
    dir.write("skip-other/ordinary.txt", b"hello");
    let scanner = Scanner::new(ScanConfig::default())
        .unwrap()
        .with_exclusions(vec![dir.path().join("skip")])
        .unwrap();
    let progress = scanner.progress();
    let report = scanner.scan(dir.path()).unwrap();
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.skipped, 1);
    assert!(report.files.iter().any(|file| file.path.ends_with("skip")
        && file.status == FileStatus::Skipped(SkipReason::Excluded)));
    assert!(
        !report
            .files
            .iter()
            .any(|file| file.path.ends_with("secret.txt"))
    );
    let snapshot = progress.snapshot();
    assert_eq!(snapshot.scanned, 1);
    assert_eq!(snapshot.skipped, 1);
    assert_eq!(snapshot.bytes, 5);
}

#[test]
fn deep_profile_works_without_optional_external_rule_directories() {
    let dir = TestDir::new("desktop-deep");
    let input = dir.write("ordinary.txt", b"ordinary synthetic text");
    let output = cli(&[
        "scan".as_ref(),
        input.as_os_str(),
        "--profile".as_ref(),
        "deep".as_ref(),
        "--no-forge".as_ref(),
        "--json".as_ref(),
        "-".as_ref(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("\"scanned\": 1"));
}

#[test]
fn quick_cli_scans_only_selected_targets_and_keeps_parallel_rules_and_telemetry() {
    let dir = TestDir::new("quick-explicit");
    let first = dir.write("first/ordinary.txt", b"ordinary synthetic text");
    let second = dir.write("second/marker.txt", b"INERT_SPRINT_MARKER");
    dir.write("first/Code Cache/ignored.txt", b"not read");
    dir.write("profile/Downloads/other.exe", b"not selected");
    let rules = dir.write(
        "reviewed.yar",
        vigor_scanner::masked_bytes!([
            40, 47, 54, 63, 122, 51, 52, 63, 40, 46, 5, 41, 42, 40, 51, 52, 46, 5, 55, 59, 40, 49,
            63, 40, 122, 33, 122, 55, 63, 46, 59, 96, 122, 41, 63, 44, 63, 40, 51, 46, 35, 122,
            103, 122, 120, 50, 51, 61, 50, 120, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59,
            122, 103, 122, 120, 19, 20, 31, 8, 14, 5, 9, 10, 8, 19, 20, 14, 5, 23, 27, 8, 17, 31,
            8, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 39
        ]),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .env("USERPROFILE", dir.path().join("profile"))
        .args([
            "scan".as_ref(),
            first.parent().unwrap().as_os_str(),
            "--profile".as_ref(),
            "quick".as_ref(),
            "--target".as_ref(),
            second.as_os_str(),
            "--target".as_ref(),
            first.as_os_str(),
            "--rules".as_ref(),
            rules.as_os_str(),
            "--json".as_ref(),
            "-".as_ref(),
            "--progress-json".as_ref(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains("\"scanned\": 2"), "{json}");
    assert!(json.contains("\"skipped\": 1"));
    assert!(json.contains("yara.inert_sprint_marker"));
    assert!(!json.contains("other.exe") && !json.contains("ignored.txt"));
    let stderr = String::from_utf8(output.stderr).unwrap();
    let final_progress = stderr
        .lines()
        .rfind(|line| line.starts_with("{\"type\":\"progress\""))
        .unwrap();
    assert!(final_progress.contains("\"scanned\":2") && final_progress.contains("\"skipped\":1"));
}

#[test]
fn fast_profiles_ignore_installed_forge_but_explicit_rules_and_deep_still_validate_it() {
    let dir = TestDir::new("fast-profile-forge");
    let installed = dir.path().join("application");
    let forge = installed.join("rules/yara_forge");
    fs::create_dir_all(&forge).unwrap();
    // A malformed installed pack makes accidental startup compilation visible
    // without timing assertions or a large memory-intensive regex fixture.
    fs::write(forge.join("incomplete.yar"), b"rule incomplete {").unwrap();
    let executable = installed.join(if cfg!(windows) {
        "scanner.exe"
    } else {
        "scanner"
    });
    fs::copy(env!("CARGO_BIN_EXE_vigor_scanner"), &executable).unwrap();
    let input = dir.write("ordinary.txt", b"ordinary synthetic text");
    for profile in ["quick", "smart", "deep"] {
        let output = Command::new(&executable)
            .current_dir(dir.path())
            .args([
                "scan".as_ref(),
                input.as_os_str(),
                "--profile".as_ref(),
                profile.as_ref(),
                "--json".as_ref(),
                "-".as_ref(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            profile != "deep",
            "{profile}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if profile != "deep" {
            assert!(String::from_utf8_lossy(&output.stdout).contains("\"scanned\": 1"));
        }
    }
    let explicit = Command::new(&executable)
        .current_dir(dir.path())
        .args([
            "scan".as_ref(),
            input.as_os_str(),
            "--profile".as_ref(),
            "quick".as_ref(),
            "--external-rules".as_ref(),
            forge.as_os_str(),
        ])
        .output()
        .unwrap();
    assert!(
        !explicit.status.success(),
        "Explicit rules must still be validated"
    );
    assert_eq!(fs::read(input).unwrap(), b"ordinary synthetic text");
}

#[test]
fn vault_mutations_require_confirmation_and_the_reviewed_digest() {
    let dir = TestDir::new("desktop-vault-confirmation");
    let source = dir.write("source.bin", b"inert synthetic content");
    let vault = dir.path().join("vault");
    let digest = hardening::sha256_file(&source).unwrap();
    let output = cli(&[
        "vault".as_ref(),
        "quarantine".as_ref(),
        "--directory".as_ref(),
        vault.as_os_str(),
        "--file".as_ref(),
        source.as_os_str(),
        "--sha256".as_ref(),
        digest.as_ref(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(source.exists());
    assert!(!vault.exists());
    fs::write(&source, b"changed since the reviewed scan").unwrap();
    let output = cli(&[
        "vault".as_ref(),
        "quarantine".as_ref(),
        "--directory".as_ref(),
        vault.as_os_str(),
        "--file".as_ref(),
        source.as_os_str(),
        "--sha256".as_ref(),
        digest.as_ref(),
        "--confirm".as_ref(),
    ]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(&source).unwrap(),
        b"changed since the reviewed scan"
    );
    assert_eq!(fs::read_dir(vault).unwrap().count(), 0);
}

#[test]
fn vault_cli_round_trip_keeps_recovery_copy_and_never_overwrites() {
    let dir = TestDir::new("desktop-vault-roundtrip");
    let source = dir.write("original Гј space.bin", b"inert synthetic content");
    let vault = dir.path().join("vault");
    let digest = hardening::sha256_file(&source).unwrap();
    let output = cli(&[
        "vault".as_ref(),
        "quarantine".as_ref(),
        "--directory".as_ref(),
        vault.as_os_str(),
        "--file".as_ref(),
        source.as_os_str(),
        "--sha256".as_ref(),
        digest.as_ref(),
        "--confirm".as_ref(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!source.exists());
    let item = fs::read_dir(&vault)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(fs::read(&item).unwrap().starts_with(b"VIGQ1"));
    let listing = cli(&[
        "vault".as_ref(),
        "list".as_ref(),
        "--directory".as_ref(),
        vault.as_os_str(),
    ]);
    assert!(listing.status.success());
    let json = String::from_utf8(listing.stdout).unwrap();
    assert!(json.contains(&digest));
    assert!(json.contains("original Гј space.bin"));
    for attempt in 0..2 {
        let output = cli(&[
            "vault".as_ref(),
            "restore".as_ref(),
            "--directory".as_ref(),
            vault.as_os_str(),
            "--file".as_ref(),
            item.file_name().unwrap(),
            "--sha256".as_ref(),
            digest.as_ref(),
            "--confirm".as_ref(),
        ]);
        assert_eq!(output.status.success(), attempt == 0);
        assert_eq!(fs::read(&source).unwrap(), b"inert synthetic content");
        assert!(item.exists());
    }
    let output = cli(&[
        "vault".as_ref(),
        "delete".as_ref(),
        "--directory".as_ref(),
        vault.as_os_str(),
        "--file".as_ref(),
        item.file_name().unwrap(),
        "--sha256".as_ref(),
        digest.as_ref(),
        "--confirm".as_ref(),
    ]);
    assert!(output.status.success());
    assert!(!item.exists());
    assert!(source.exists());
}

#[test]
fn vault_rejects_traversal_bad_headers_and_unrelated_files() {
    let dir = TestDir::new("desktop-vault-invalid");
    let unrelated = dir.write("ordinary.vq", b"ordinary synthetic text");
    assert!(hardening::delete_quarantine(&unrelated).is_err());
    assert!(unrelated.exists());
    let output = cli(&[
        "vault".as_ref(),
        "delete".as_ref(),
        "--directory".as_ref(),
        dir.path().as_os_str(),
        "--file".as_ref(),
        "../ordinary.vq".as_ref(),
        "--sha256".as_ref(),
        "0000000000000000000000000000000000000000000000000000000000000000".as_ref(),
        "--confirm".as_ref(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    let listing = cli(&[
        "vault".as_ref(),
        "list".as_ref(),
        "--directory".as_ref(),
        dir.path().as_os_str(),
    ]);
    assert!(listing.status.success());
    assert!(String::from_utf8_lossy(&listing.stdout).contains("\"error\":\""));
    assert!(unrelated.exists());
}

#[test]
fn desktop_flags_reject_invalid_or_duplicate_arguments() {
    for args in [
        vec!["scan", ".", "--progress-json", "--progress-json"],
        vec!["scan", ".", "--system-triage"],
        vec!["scan", ".", "--ai-rules"],
        vec!["vault", "list", "--directory", ".", "--confirm"],
        vec!["gui", "unexpected"],
    ] {
        assert_eq!(
            cli(&args.iter().map(OsStr::new).collect::<Vec<_>>())
                .status
                .code(),
            Some(2),
            "{args:?}"
        );
    }
}

#[test]
fn quarantine_metadata_is_bounded_and_payload_corruption_cannot_restore() {
    let dir = TestDir::new("desktop-vault-corruption");
    let source = dir.write("source", b"synthetic content");
    let item = hardening::quarantine_file(&source, dir.path().join("vault")).unwrap();
    let entry = hardening::inspect_quarantine(&item).unwrap();
    assert_eq!(entry.size, 17);
    assert!(entry.original_path.is_absolute());
    let mut bytes = fs::read(&item).unwrap();
    *bytes.last_mut().unwrap() ^= 0x10;
    fs::write(&item, &bytes).unwrap();
    assert!(hardening::restore_quarantine(&item, None).is_err());
    assert!(!source.exists());
    assert!(item.exists());
    for length in [0, 1, 5, 32, 64] {
        let truncated = dir.write(format!("truncated-{length}.vq"), &bytes[..length]);
        assert!(hardening::inspect_quarantine(&truncated).is_err());
    }
    assert!(hardening::restore_quarantine(&item, Some(Path::new("relative-restore"))).is_err());
}
