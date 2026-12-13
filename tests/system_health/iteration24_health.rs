use crate::support::TestDir;
use std::{fs, process::Command};
use vigor_scanner::{hardening::sha256_file, system_health as health};

#[test]
fn repair_preflights_every_sibling_before_publishing_or_creating_backups() {
    for target in ["registry", "hosts", "policies"] {
        let fixture = TestDir::new("health-preflight-24");
        let original = match target {
            "registry" => {
                let mut snapshot = health::Snapshot::defaults();
                snapshot.0[0] = "inert-review-shell.exe".into();
                snapshot.encode().unwrap()
            }
            "hosts" => health::write_masked("127.0.0.1 localhost\n").unwrap(),
            _ => health::write_masked("").unwrap(),
        };
        let path = fixture.write(format!("{target}.vsh"), &original);
        let sibling = if target == "policies" {
            "hosts"
        } else {
            "policies"
        };
        let invalid = health::write_masked("invalid offline snapshot").unwrap();
        fixture.write(format!("{sibling}.vsh"), &invalid);
        let pin = sha256_file(&path).unwrap();
        for operation in ["--system-audit", "--system-repair"] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"));
            command.arg(operation);
            if operation == "--system-repair" {
                command
                    .arg(target)
                    .args(["--expected-sha256", &pin, "--confirm"]);
            }
            let result = command
                .arg("--fixture")
                .arg(fixture.path())
                .output()
                .unwrap();
            assert!(!result.status.success());
            assert!(result.stdout.is_empty());
            assert_eq!(fs::read(&path).unwrap(), original);
            assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
        }
    }
}

#[test]
fn multi_target_audit_and_repair_preserve_unrelated_masked_snapshots() {
    let fixture = TestDir::new("health-multi-24");
    let mut snapshot = health::Snapshot::defaults();
    snapshot.0[0] = "inert-review-shell.exe".into();
    let original = snapshot.encode().unwrap();
    let path = fixture.write("registry.vsh", &original);
    let hosts =
        health::write_masked("# ordinary local configuration\n127.0.0.1 localhost\n").unwrap();
    fixture.write("hosts.vsh", &hosts);
    let policies = health::write_masked("").unwrap();
    fixture.write("policies.vsh", &policies);
    let pin = sha256_file(&path).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .args(["--system-repair", "registry", "--fixture"])
        .arg(fixture.path())
        .args(["--expected-sha256", &pin, "--confirm"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let json = String::from_utf8(result.stdout).unwrap();
    assert!(json.contains("\"status\":\"healthy\""));
    for target in ["registry", "hosts", "policies"] {
        assert!(json.contains(&format!("\"target\":\"{target}\"")));
    }
    assert_eq!(
        health::read_fixture(fixture.path()).unwrap().0,
        health::Snapshot::defaults()
    );
    assert_eq!(
        fs::read(fixture.path().join(format!("registry-{pin}.vsh.bak"))).unwrap(),
        original
    );
    assert_eq!(fs::read(fixture.path().join("hosts.vsh")).unwrap(), hosts);
    assert_eq!(
        fs::read(fixture.path().join("policies.vsh")).unwrap(),
        policies
    );
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 4);
}

#[test]
fn reviewed_restore_can_recover_a_damaged_target_without_decoding_its_current_bytes() {
    for target in ["registry", "hosts", "policies"] {
        restore_damaged_target(target);
    }
}

fn restore_damaged_target(target: &str) {
    let fixture = TestDir::new("health-damaged-restore-24");
    let original = if target == "registry" {
        let mut snapshot = health::Snapshot::defaults();
        snapshot.0[0] = "inert-review-shell.exe".into();
        snapshot.encode().unwrap()
    } else {
        health::write_masked(if target == "hosts" {
            "# retain this comment\n127.0.0.1 localhost\n"
        } else {
            ""
        })
        .unwrap()
    };
    let path = fixture.write(format!("{target}.vsh"), &original);
    let original_pin = sha256_file(&path).unwrap();
    let backup = health::repair_target(
        target,
        fixture.path(),
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        &original_pin,
        true,
    )
    .unwrap();
    // Truncated masked data is deliberately not a decodable mock hive.
    let damaged = b"VIGSH1\x10";
    fs::write(&path, damaged).unwrap();
    let damaged_pin = sha256_file(&path).unwrap();
    let restore = |current_pin: &str, backup_pin: &str| {
        Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .args(["--system-repair", target, "--fixture"])
            .arg(fixture.path())
            .args([
                "--expected-sha256",
                current_pin,
                "--restore-backup",
                backup_pin,
                "--confirm",
            ])
            .output()
            .unwrap()
    };
    // A valid replacement never waives either reviewed identity, nor the
    // preflight for another snapshot supplied in the same fixture directory.
    let wrong_pin = "00".repeat(32);
    for (current_pin, backup_pin) in [
        (wrong_pin.as_str(), original_pin.as_str()),
        (damaged_pin.as_str(), wrong_pin.as_str()),
    ] {
        let result = restore(current_pin, backup_pin);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(fs::read(&path).unwrap(), damaged);
        assert_eq!(fs::read(&backup).unwrap(), original);
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
    }
    let sibling = fixture.write(
        if target == "registry" {
            "policies.vsh"
        } else {
            "registry.vsh"
        },
        b"VIGSH1\x10",
    );
    let result = restore(&damaged_pin, &original_pin);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(&path).unwrap(), damaged);
    assert_eq!(fs::read(&backup).unwrap(), original);
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 3);
    fs::remove_file(sibling).unwrap();
    let result = restore(&damaged_pin, &original_pin);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read(backup).unwrap(), original);
    let damaged_backup = if target == "registry" {
        format!("registry-{damaged_pin}.vsh.bak")
    } else {
        format!("{target}.vsh-{damaged_pin}.bak")
    };
    assert_eq!(
        fs::read(fixture.path().join(damaged_backup)).unwrap(),
        damaged
    );
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 3);
}
