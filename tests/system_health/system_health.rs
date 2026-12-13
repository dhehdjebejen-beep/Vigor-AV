use crate::support::TestDir;
use std::{fs, process::Command};
use vigor_scanner::{
    hashes::Sha256,
    system_health::{self, Snapshot},
};

#[test]
fn ordinary_timing_imports_retain_evidence_without_an_evasion_verdict() {
    let bytes = vigor_scanner::masked_bytes!([
        11, 47, 63, 40, 35, 10, 63, 40, 60, 53, 40, 55, 59, 52, 57, 63, 25, 53, 47, 52, 46, 63, 40,
        122, 9, 54, 63, 63, 42, 122, 29, 63, 46, 14, 51, 57, 49, 25, 53, 47, 52, 46
    ]);
    let scanner = vigor_scanner::Scanner::new(vigor_scanner::ScanConfig::default())
        .unwrap()
        .with_rules(vigor_scanner::builtin_rules());
    let report = scanner.scan_bytes("timing-inventory.txt", bytes).unwrap();
    let file = &report.files[0];
    assert_eq!(file.score, 0, "{:?}", file.findings);
    for name in [
        "yara.vigor_timing_sleep_measurement",
        "yara.vigor_tickcount_sleep_evasion",
    ] {
        assert!(file.findings.iter().any(|f| f.rule_id == name));
    }
}

fn digest(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn isolated_audit_repair_requires_review_hash_confirmation_and_preserves_masked_backup() {
    let fixture = TestDir::new("system-health");
    let mut snapshot = Snapshot::defaults();
    snapshot.0[0] =
        vigor_scanner::masked!([51, 52, 63, 40, 46, 119, 40, 63, 44, 51, 63, 45]).into();
    let bytes = snapshot.encode().unwrap();
    assert!(
        !bytes
            .windows(snapshot.0[0].len())
            .any(|b| b == snapshot.0[0].as_bytes())
    );
    let path = fixture.write("registry.vsh", &bytes);
    let executable = env!("CARGO_BIN_EXE_vigor_scanner");
    let audit = Command::new(executable)
        .arg("--system-audit")
        .arg("--fixture")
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
    assert!(report.contains("winlogon.shell"));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let pin = digest(&bytes);
    for args in [
        vec![],
        vec!["--confirm"],
        vec!["--expected-sha256", pin.as_str()],
        vec!["--confirm", "--expected-sha256", &"0".repeat(64)],
    ] {
        let failed = Command::new(executable)
            .arg("--system-repair")
            .arg("--fixture")
            .arg(fixture.path())
            .args(args)
            .output()
            .unwrap();
        assert!(!failed.status.success());
        assert!(failed.stdout.is_empty());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    let repaired = Command::new(executable)
        .arg("--system-repair")
        .arg("--fixture")
        .arg(fixture.path())
        .args(["--expected-sha256", &pin, "--confirm"])
        .output()
        .unwrap();
    assert!(
        repaired.status.success(),
        "{}",
        String::from_utf8_lossy(&repaired.stderr)
    );
    assert!(
        String::from_utf8(repaired.stdout)
            .unwrap()
            .contains("healthy")
    );
    assert_eq!(
        system_health::read_fixture(fixture.path()).unwrap().0,
        Snapshot::defaults()
    );
    assert_eq!(
        fs::read(fixture.path().join(format!("registry-{pin}.vsh.bak"))).unwrap(),
        bytes
    );
    assert!(
        system_health::repair_fixture(
            fixture.path(),
            &std::env::current_dir().unwrap(),
            &pin,
            true
        )
        .is_err()
    );
}

#[test]
fn malformed_snapshots_and_non_workspace_repairs_fail_without_mutation() {
    let fixture = TestDir::new("system-health-invalid");
    let good = Snapshot::defaults().encode().unwrap();
    for bytes in [
        vec![],
        good[..good.len() - 1].to_vec(),
        [good.clone(), vec![0]].concat(),
        vec![0; 32769],
    ] {
        let path = fixture.write("registry.vsh", &bytes);
        assert!(system_health::read_fixture(fixture.path()).is_err());
        // Even with the exact reviewed digest and confirmation, malformed
        // snapshots cannot reach the backup/publication part of repair.
        assert!(
            system_health::repair_fixture(
                fixture.path(),
                &std::env::current_dir().unwrap(),
                &digest(&bytes),
                true
            )
            .is_err()
        );
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 1);
    }
    let mut invalid = good.clone();
    invalid[6..10].fill(0xa5);
    fixture.write("registry.vsh", &invalid);
    assert!(system_health::read_fixture(fixture.path()).is_err());
    let path = fixture.write("registry.vsh", &good);
    assert!(
        system_health::repair_fixture(fixture.path(), fixture.path(), &digest(&good), true)
            .is_err()
    );
    assert_eq!(fs::read(path).unwrap(), good);
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 1);
    let command = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .args([
            "--system-repair",
            "--confirm",
            "--expected-sha256",
            &digest(&good),
        ])
        .output()
        .unwrap();
    assert_eq!(command.status.code(), Some(2));
}

#[test]
fn canonical_windows_startup_values_are_healthy_and_custom_values_require_review() {
    let mut snapshot = Snapshot::defaults();
    assert!(snapshot.deviations("D:\\Windows").is_empty());
    snapshot.0[0] = vigor_scanner::masked!([
        120, 30, 96, 6, 13, 51, 52, 62, 53, 45, 41, 6, 63, 34, 42, 54, 53, 40, 63, 40, 116, 63, 34,
        63, 120
    ])
    .into();
    snapshot.0[1] = vigor_scanner::masked!([
        30, 96, 6, 13, 19, 20, 30, 21, 13, 9, 6, 41, 35, 41, 46, 63, 55, 105, 104, 6, 47, 41, 63,
        40, 51, 52, 51, 46, 116, 63, 34, 63, 118
    ])
    .into();
    assert!(snapshot.deviations("D:\\Windows").is_empty());
    snapshot.0[2].push('!');
    assert_eq!(snapshot.deviations("D:\\Windows"), vec!["exefile.open"]);
}

#[test]
fn existing_backup_or_stage_never_overwrites_operator_data() {
    let bytes = Snapshot::defaults().encode().unwrap();
    let mut unrelated = Snapshot::defaults();
    unrelated.0[0] = "preserve unrelated operator data".into();
    let unrelated = unrelated.encode().unwrap();
    let pin = digest(&bytes);
    for suffix in ["bak", "stage"] {
        let fixture = TestDir::new("system-health-collision");
        let path = fixture.write("registry.vsh", &bytes);
        let existing = fixture.write(format!("registry-{pin}.vsh.{suffix}"), &unrelated);
        let error = system_health::repair_fixture(
            fixture.path(),
            &std::env::current_dir().unwrap(),
            &pin,
            true,
        )
        .unwrap_err();
        assert_eq!(
            error.kind(),
            if suffix == "stage" {
                std::io::ErrorKind::AlreadyExists
            } else {
                std::io::ErrorKind::InvalidInput
            }
        );
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert_eq!(fs::read(existing).unwrap(), unrelated);
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
    }
}

#[test]
fn snapshot_values_are_bounded_and_every_health_field_requires_review_independently() {
    let defaults = Snapshot::defaults();
    for (index, name) in system_health::NAMES.iter().enumerate() {
        let mut snapshot = defaults.clone();
        snapshot.0[index] = "inert custom setting".into();
        assert_eq!(snapshot.deviations("C:\\Windows"), [*name]);
        let fixture = TestDir::new("system-health-fields");
        let encoded = snapshot.encode().unwrap();
        fixture.write("registry.vsh", &encoded);
        assert_eq!(
            system_health::read_fixture(fixture.path()).unwrap().0,
            snapshot
        );
        snapshot.0[index] = "x".repeat(8192);
        assert!(snapshot.encode().is_ok());
        snapshot.0[index].push('x');
        assert!(snapshot.encode().is_err());
        snapshot.0[index] = "inert\0setting".into();
        assert!(snapshot.encode().is_err());
        // Invalid UTF-8/NUL remains invalid even in an otherwise valid record.
        for invalid_byte in [0xff, 0] {
            let mut bytes = encoded.clone();
            bytes[10] = invalid_byte ^ 0x5a;
            fixture.write("registry.vsh", &bytes);
            assert!(system_health::read_fixture(fixture.path()).is_err());
        }
    }
}

#[test]
fn diagnostic_option_errors_never_write_a_report_or_mutate_the_fixture() {
    let fixture = TestDir::new("system-health-options");
    let bytes = Snapshot::defaults().encode().unwrap();
    let path = fixture.write("registry.vsh", &bytes);
    for args in [
        vec!["--system-audit", "--confirm"],
        vec!["--system-audit", "--fixture"],
        vec!["--system-audit", "--unknown"],
        vec!["--system-repair", "--confirm", "--confirm"],
        vec!["--verify-authenticode"],
        vec!["--verify-authenticode", "a", "b"],
        vec!["--network-connections", "unexpected"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 1);
    }
}

#[cfg(windows)]
#[test]
fn audit_and_confirmed_repair_reject_junction_fixtures_without_touching_the_target() {
    let fixture = TestDir::new("system-health-junction");
    let real = fixture.path().join("real");
    fs::create_dir(&real).unwrap();
    let bytes = Snapshot::defaults().encode().unwrap();
    let source = real.join("registry.vsh");
    fs::write(&source, &bytes).unwrap();
    let link = fixture.path().join("linked");
    let created = Command::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]))
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let pin = digest(&bytes);
    for (command, options) in [
        ("--system-audit", vec![]),
        (
            "--system-repair",
            vec!["--confirm", "--expected-sha256", &pin],
        ),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .arg(command)
            .arg("--fixture")
            .arg(&link)
            .args(options)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("link or junction"));
    }
    fs::remove_dir(link).unwrap();
    assert_eq!(fs::read(source).unwrap(), bytes);
    assert_eq!(fs::read_dir(real).unwrap().count(), 1);
}
