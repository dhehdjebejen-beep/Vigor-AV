use crate::support::TestDir;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use vigor_scanner::{
    hardening,
    system_health::{
        self as health, hosts, processes,
        registry::{self, Entry},
    },
};

fn sha(path: &Path) -> String {
    hardening::sha256_file(path).unwrap()
}

#[test]
fn hosts_checks_exact_domain_boundaries_ipv6_comments_and_preserves_unrelated_aliases() {
    let text = vigor_scanner::masked!([
        121, 122, 55, 59, 52, 59, 61, 63, 62, 122, 54, 53, 57, 59, 54, 122, 63, 52, 46, 40, 51, 63,
        41, 87, 80, 107, 104, 109, 116, 106, 116, 106, 116, 107, 122, 54, 53, 57, 59, 54, 50, 53,
        41, 46, 87, 80, 96, 96, 107, 122, 15, 10, 30, 27, 14, 31, 116, 23, 19, 25, 8, 21, 9, 21,
        28, 14, 116, 25, 21, 23, 116, 122, 51, 52, 46, 40, 59, 52, 63, 46, 122, 121, 122, 40, 63,
        44, 51, 63, 45, 87, 80, 106, 116, 106, 116, 106, 116, 106, 122, 63, 34, 59, 55, 42, 54, 63,
        116, 46, 63, 41, 46, 122, 45, 51, 52, 62, 53, 45, 41, 47, 42, 62, 59, 46, 63, 116, 57, 53,
        55, 116, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 87, 80, 107, 99, 104, 116, 106,
        116, 104, 116, 109, 122, 54, 53, 61, 51, 52, 116, 57, 50, 59, 41, 63, 116, 57, 53, 55, 87,
        80
    ]);
    let items = hosts::inspect(text).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].location, "hosts:3");
    let repaired = hosts::repair(text).unwrap();
    assert!(hosts::inspect(&repaired).unwrap().is_empty());
    assert!(repaired.contains("::1\tintranet # review\r\n"));
    assert!(repaired.contains(vigor_scanner::masked!([
        106, 116, 106, 116, 106, 116, 106, 122, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46,
        122, 45, 51, 52, 62, 53, 45, 41, 47, 42, 62, 59, 46, 63, 116, 57, 53, 55, 116, 63, 34, 59,
        55, 42, 54, 63, 116, 46, 63, 41, 46, 87, 80
    ])));
    assert!(repaired.starts_with("# managed local entries\r\n127.0.0.1 localhost\r\n"));
    for invalid in [
        vigor_scanner::masked!([
            51, 52, 44, 59, 54, 51, 62, 122, 45, 51, 52, 62, 53, 45, 41, 47, 42, 62, 59, 46, 63,
            116, 57, 53, 55
        ]),
        "127.0.0.1",
        "\0",
        vigor_scanner::masked!([
            96, 96, 34, 35, 32, 122, 45, 51, 52, 62, 53, 45, 41, 47, 42, 62, 59, 46, 63, 116, 57,
            53, 55
        ]),
    ] {
        assert!(hosts::inspect(invalid).is_err());
        assert!(hosts::repair(invalid).is_err());
    }
    assert!(hosts::inspect(&"x".repeat(1024 * 1024 + 1)).is_err());
}

fn policy(name: &str, value: &str) -> Entry {
    Entry {
        hive: "HKCU".into(),
        key: vigor_scanner::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52,
            62, 53, 45, 41, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 10, 53,
            54, 51, 57, 51, 63, 41, 6, 9, 35, 41, 46, 63, 55
        ])
        .into(),
        name: name.into(),
        value: value.into(),
    }
}

#[test]
fn every_blocked_tool_uac_and_debugger_policy_has_independent_review_and_scoped_repair() {
    let mut entries = vec![
        policy(
            vigor_scanner::masked!([30, 51, 41, 59, 56, 54, 63, 14, 59, 41, 49, 23, 61, 40]),
            "dword:1",
        ),
        policy(
            vigor_scanner::masked!([
                30, 51, 41, 59, 56, 54, 63, 8, 63, 61, 51, 41, 46, 40, 35, 14, 53, 53, 54, 41
            ]),
            "dword:1",
        ),
    ];
    entries.push(Entry {
        key: vigor_scanner::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 10, 53, 54, 51, 57, 51, 63, 41, 6, 23, 51, 57, 40,
            53, 41, 53, 60, 46, 6, 13, 51, 52, 62, 53, 45, 41, 6, 9, 35, 41, 46, 63, 55
        ])
        .into(),
        ..policy(
            vigor_scanner::masked!([30, 51, 41, 59, 56, 54, 63, 25, 23, 30]),
            "dword:2",
        )
    });
    entries.push(Entry {
        hive: "HKLM".into(),
        ..policy(
            vigor_scanner::masked!([31, 52, 59, 56, 54, 63, 22, 15, 27]),
            "dword:0",
        )
    });
    entries.push(Entry {
        hive: "HKLM".into(),
        key: vigor_scanner::masked!([
            9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52, 62,
            53, 45, 41, 122, 20, 14, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6,
            19, 55, 59, 61, 63, 122, 28, 51, 54, 63, 122, 31, 34, 63, 57, 47, 46, 51, 53, 52, 122,
            21, 42, 46, 51, 53, 52, 41, 6, 51, 52, 63, 40, 46, 116, 63, 34, 63
        ])
        .into(),
        name: vigor_scanner::masked!([30, 63, 56, 47, 61, 61, 63, 40]).into(),
        value: "text:inert review setting".into(),
    });
    let unrelated = Entry {
        name: "InertSetting".into(),
        ..policy("", "text:keep this")
    };
    entries.push(unrelated.clone());
    assert_eq!(registry::inspect(&entries).len(), 5);
    for entry in &entries[..5] {
        assert_eq!(registry::inspect(std::slice::from_ref(entry)).len(), 1);
    }
    let repaired = registry::repair(&entries);
    assert!(registry::inspect(&repaired).is_empty());
    assert_eq!(repaired.last(), Some(&unrelated));
    assert_eq!(
        registry::decode(&registry::encode(&entries)).unwrap(),
        entries
    );
    let mut lookalike = entries[4].clone();
    lookalike.key = lookalike.key.replace(
        vigor_scanner::masked!([21, 42, 46, 51, 53, 52, 41, 6]),
        vigor_scanner::masked!([21, 42, 46, 51, 53, 52, 41, 119, 53, 46, 50, 63, 40, 6]),
    );
    assert!(registry::inspect(&[lookalike]).is_empty());
    for text in [
        "HKCU\tkey",
        "OTHER\tkey\tname\tvalue",
        "HKCU\tkey\tname\tbad\\x",
        "HKCU\tkey\tname\tvalue\nHKCU\tKEY\tNAME\tvalue",
    ] {
        assert!(registry::decode(text).is_err());
    }
}

#[test]
fn process_patterns_are_invocation_scoped_and_do_not_turn_interpreter_images_into_threats() {
    let switch =
        vigor_scanner::masked!([119, 63, 52, 57, 53, 62, 63, 62, 57, 53, 55, 55, 59, 52, 62]);
    let dynamic = vigor_scanner::masked!([51, 63, 34, 122, 114, 125, 51, 52, 63, 40, 46, 125, 115]);
    let remote = vigor_scanner::masked!([
        62, 53, 45, 52, 54, 53, 59, 62, 41, 46, 40, 51, 52, 61, 114, 125, 50, 46, 46, 42, 41, 96,
        117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 125, 115
    ]);
    for args in [
        vec![switch.into(), "aW5lcnQ=".into()],
        vec![dynamic.into()],
        vec![remote.into()],
        vec![
            vigor_scanner::masked!([119, 45]).into(),
            vigor_scanner::masked!([50, 51, 62, 62, 63, 52]).into(),
        ],
    ] {
        let observations = processes::inspect(42, Path::new("C:/Windows/powershell.exe"), &args);
        assert_eq!(observations.len(), 1);
        assert!(observations[0].location.contains("42"));
        assert!(!observations[0].explanation.contains("aW5lcnQ="));
        assert!(
            processes::inspect(43, Path::new("C:/Program Files/Browser/browser.exe"), &args)
                .is_empty()
        );
    }
    for args in [
        vec!["-File".into(), "ordinary.ps1".into()],
        vec!["-encoding".into(), "UTF8".into()],
        vec!["prefixiexsuffix".into()],
    ] {
        assert!(
            processes::inspect(
                42,
                Path::new(vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63])),
                &args
            )
            .is_empty()
        );
    }
    for (image, args) in [
        (
            vigor_scanner::masked!([55, 41, 50, 46, 59, 116, 63, 34, 63]),
            vec!["https://example.test/inert".into()],
        ),
        (
            vigor_scanner::masked!([57, 63, 40, 46, 47, 46, 51, 54, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([119, 62, 63, 57, 53, 62, 63]).into(),
                "inert.txt".into(),
            ],
        ),
        (
            vigor_scanner::masked!([45, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63]),
            vec!["C:\\Temp\\inert.vbs".into()],
        ),
    ] {
        assert_eq!(processes::inspect(1, Path::new(image), &args).len(), 1);
        assert!(
            processes::inspect(1, Path::new(image), &["ordinary-local-file".into()]).is_empty()
        );
    }
}

#[test]
fn process_inspection_separates_image_paths_file_arguments_and_inline_commands() {
    let interpreter = vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63]);
    let token = vigor_scanner::masked!([51, 63, 34]);
    let image = PathBuf::from(format!("C:/tools/{token}/{interpreter}"));
    let encoded = vigor_scanner::masked!([119, 63, 52, 57]);
    let arguments = vec![image.to_string_lossy().into_owned(), "-NoProfile".into()];
    assert!(processes::inspect(42, &image, &arguments).is_empty());
    let file_arguments = vec![
        "-File".into(),
        format!("C:/tools/{token}/ordinary.ps1"),
        encoded.into(),
        token.into(),
    ];
    assert!(processes::inspect(42, &image, &file_arguments).is_empty());
    let inline = vec![
        "-Command".into(),
        format!("{token} ('inert')"),
        "-File".into(),
    ];
    assert_eq!(processes::inspect(42, &image, &inline).len(), 1);
    assert!(processes::inspect(42, &image, &["x".repeat(32769)]).is_empty());
    assert!(processes::inspect(42, &image, &vec!["x".into(); 1025]).is_empty());
}

#[test]
fn process_host_option_values_are_never_reinterpreted_as_switches_or_inline_code() {
    let interpreter = vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63]);
    let dynamic = vigor_scanner::masked!([51, 63, 34, 122, 114, 125, 51, 52, 63, 40, 46, 125, 115]);
    let encoded = vigor_scanner::masked!([119, 63, 52, 57]);
    let image = PathBuf::from(format!("C:/tools/{interpreter}"));
    for option in [
        "-WorkingDirectory",
        "-ConfigurationName",
        "-ConfigurationFile",
    ] {
        for value in [encoded, dynamic] {
            let args = vec![option.into(), value.into()];
            assert!(processes::inspect(42, &image, &args).is_empty(), "{option}");
        }
        let args = vec![
            option.into(),
            vigor_scanner::masked!([119, 45]).into(),
            vigor_scanner::masked!([50, 51, 62, 62, 63, 52]).into(),
        ];
        assert!(processes::inspect(42, &image, &args).is_empty(), "{option}");
        // A value that resembles an invocation switch cannot hide the real
        // command following it. Nothing in this test is executed or persisted.
        let args = vec![
            option.into(),
            "-File".into(),
            "-Command".into(),
            dynamic.into(),
        ];
        assert_eq!(processes::inspect(42, &image, &args).len(), 1, "{option}");
    }
}

#[test]
fn process_invocation_boundaries_preserve_host_flags_and_ignore_switches_inside_code() {
    let dynamic = vigor_scanner::masked!([51, 63, 34, 122, 114, 125, 51, 52, 63, 40, 46, 125, 115]);
    let encoded = vigor_scanner::masked!([119, 63, 52, 57]);
    let window = vigor_scanner::masked!([119, 45]);
    let hidden = vigor_scanner::masked!([50, 51, 62, 62, 63, 52]);
    for interpreter in [
        vigor_scanner::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63]),
        vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63]),
    ] {
        let image = PathBuf::from(format!("C:/Program Files/tools/{interpreter}"));
        for mode in ["-Command", "-c", "-CommandWithArgs", "-cwa"] {
            let mut args = vec![
                image.display().to_string(),
                "-NoProfile".into(),
                "-InputFormat".into(),
                "Text".into(),
                mode.into(),
                encoded.into(),
                window.into(),
                hidden.into(),
            ];
            // These tokens are code arguments, never host options.
            assert!(processes::inspect(42, &image, &args).is_empty(), "{mode}");
            args.push(dynamic.into());
            args.push("-File".into());
            assert_eq!(processes::inspect(42, &image, &args).len(), 1, "{mode}");
        }
        for args in [
            vec![
                window.into(),
                hidden.into(),
                "-File".into(),
                "ordinary.ps1".into(),
            ],
            vec![encoded.into(), "aW5lcnQ=".into(), "-File".into()],
        ] {
            assert_eq!(processes::inspect(42, &image, &args).len(), 1);
        }
        for option in [
            "-WorkingDirectory",
            "-ConfigurationName",
            "-WindowStyle",
            "-InputFormat",
        ] {
            assert!(processes::inspect(42, &image, &[option.into()]).is_empty());
        }
    }
}

#[test]
fn masked_hosts_and_policies_cli_repair_restore_and_review_hashes_are_transactional() {
    for (target, text) in [
        (
            "hosts",
            vigor_scanner::masked!([
                107, 104, 109, 116, 106, 116, 106, 116, 107, 122, 54, 53, 57, 59, 54, 50, 53, 41,
                46, 80, 106, 116, 106, 116, 106, 116, 106, 122, 47, 42, 62, 59, 46, 63, 116, 55,
                51, 57, 40, 53, 41, 53, 60, 46, 116, 57, 53, 55, 80
            ])
            .to_string(),
        ),
        (
            "policies",
            registry::encode(&[policy(
                vigor_scanner::masked!([30, 51, 41, 59, 56, 54, 63, 14, 59, 41, 49, 23, 61, 40]),
                "dword:1",
            )]),
        ),
    ] {
        let fixture = TestDir::new("health-23");
        let original = health::write_masked(&text).unwrap();
        let path = fixture.write(format!("{target}.vsh"), &original);
        let pin = sha(&path);
        let audit = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .args(["--system-audit", "--fixture"])
            .arg(fixture.path())
            .output()
            .unwrap();
        assert!(
            audit.status.success(),
            "{}",
            String::from_utf8_lossy(&audit.stderr)
        );
        let report = String::from_utf8(audit.stdout).unwrap();
        assert!(report.contains("review_required"));
        assert!(report.contains(&pin));
        assert!(
            health::repair_target(
                target,
                fixture.path(),
                Path::new(env!("CARGO_MANIFEST_DIR")),
                &pin,
                false
            )
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), original);
        let repair = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .args(["--system-repair", target, "--fixture"])
            .arg(fixture.path())
            .args(["--expected-sha256", &pin, "--confirm"])
            .output()
            .unwrap();
        assert!(
            repair.status.success(),
            "{}",
            String::from_utf8_lossy(&repair.stderr)
        );
        assert!(
            String::from_utf8(repair.stdout)
                .unwrap()
                .contains("healthy")
        );
        let repaired_pin = sha(&path);
        assert_ne!(pin, repaired_pin);
        let backup = fixture.path().join(format!("{target}.vsh-{pin}.bak"));
        assert_eq!(fs::read(&backup).unwrap(), original);
        let restore = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .args(["--system-repair", target, "--fixture"])
            .arg(fixture.path())
            .args([
                "--expected-sha256",
                &repaired_pin,
                "--restore-backup",
                &pin,
                "--confirm",
            ])
            .output()
            .unwrap();
        assert!(
            restore.status.success(),
            "{}",
            String::from_utf8_lossy(&restore.stderr)
        );
        assert_eq!(fs::read(path).unwrap(), original);
        assert!(
            String::from_utf8(restore.stdout)
                .unwrap()
                .contains("review_required")
        );
    }
}

#[test]
fn recovery_checks_never_mutate_primary_backup_or_manifest_and_never_trust_backup_pins() {
    let fixture = TestDir::new("db-recovery-23");
    let primary = fixture.write("feeds.vdb", b"ordinary synthetic database");
    let backup = fixture.write("recovery.vdb", b"ordinary synthetic database");
    let manifest = fixture.path().join("feeds.vdb.manifest");
    hardening::write_database_manifest(&primary, &manifest).unwrap();
    let check = hardening::check_recovery_copy(&primary, &backup, &manifest).unwrap();
    assert!(check.primary_verified && check.backup_verified);
    assert!(!check.recovery_available);
    fs::write(&primary, b"inert tampering").unwrap();
    let check = hardening::check_recovery_copy(&primary, &backup, &manifest).unwrap();
    assert!(!check.primary_verified && check.recovery_available);
    assert_eq!(fs::read(&primary).unwrap(), b"inert tampering");
    fs::remove_file(&primary).unwrap();
    assert!(
        hardening::check_recovery_copy(&primary, &backup, &manifest)
            .unwrap()
            .recovery_available
    );
    fs::write(&backup, b"different backup").unwrap();
    let check = hardening::check_recovery_copy(&primary, &backup, &manifest).unwrap();
    assert!(!check.backup_verified && !check.recovery_available);
    assert!(!primary.exists());
    fs::write(&manifest, b"malformed manifest").unwrap();
    assert!(hardening::check_recovery_copy(&primary, &backup, &manifest).is_err());
}

#[test]
fn malformed_or_changed_fixtures_and_backup_collisions_never_publish_repairs() {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for text in [
        "invalid hosts",
        vigor_scanner::masked!([
            106, 116, 106, 116, 106, 116, 106, 122, 45, 51, 52, 62, 53, 45, 41, 47, 42, 62, 59, 46,
            63, 116, 57, 53, 55, 80
        ]),
    ] {
        let fixture = TestDir::new("health-refusal-23");
        let bytes = health::write_masked(text).unwrap();
        let path = fixture.write("hosts.vsh", &bytes);
        let pin = sha(&path);
        assert!(
            health::repair_target("hosts", fixture.path(), &workspace, &"0".repeat(64), true)
                .is_err()
        );
        let backup = fixture.write(
            format!("hosts.vsh-{pin}.bak"),
            b"keep existing operator backup",
        );
        assert!(health::repair_target("hosts", fixture.path(), &workspace, &pin, true).is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert_eq!(fs::read(backup).unwrap(), b"keep existing operator backup");
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
    }
}

#[test]
fn every_recovery_target_checks_confirmation_before_reading_fixture_or_backup() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture = TestDir::new("health-authorization-23");
    let pin = "0".repeat(64);
    for target in ["registry", "hosts", "policies"] {
        for result in [
            health::repair_target(target, fixture.path(), workspace, &pin, false),
            health::restore_target(target, fixture.path(), workspace, &pin, &pin, false),
        ] {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("--confirm"));
        }
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 0);
    }
}

#[test]
fn legacy_registry_uses_shared_recovery_and_never_restores_a_changed_backup() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture = TestDir::new("health-registry-restore-23");
    let mut snapshot = health::Snapshot::defaults();
    snapshot.0[0] = "inert-review-shell.exe".into();
    let original = snapshot.encode().unwrap();
    let path = fixture.write("registry.vsh", &original);
    let original_pin = sha(&path);
    let backup = health::repair_fixture(fixture.path(), workspace, &original_pin, true).unwrap();
    assert_eq!(fs::read(&backup).unwrap(), original);
    let repaired = fs::read(&path).unwrap();
    assert_eq!(repaired, health::Snapshot::defaults().encode().unwrap());
    let repaired_pin = sha(&path);
    fs::write(&backup, b"inert corrupted backup").unwrap();
    assert!(
        health::restore_target(
            "registry",
            fixture.path(),
            workspace,
            &repaired_pin,
            &original_pin,
            true,
        )
        .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), repaired);
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
    fs::write(&backup, &original).unwrap();
    let restored_backup = health::restore_target(
        "registry",
        fixture.path(),
        workspace,
        &repaired_pin,
        &original_pin,
        true,
    )
    .unwrap();
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read(restored_backup).unwrap(), repaired);
    assert_eq!(health::read_fixture(fixture.path()).unwrap().0, snapshot);
}
