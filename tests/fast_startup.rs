mod support;

use std::{
    ffi::OsStr,
    fs,
    process::{Command, Output},
};
use support::TestDir;
use vigor_scanner::{db::FeedDatabase, hardening::write_database_manifest, hashes::Sha256};

fn digest(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn fast_profiles_authenticate_loaded_feeds_and_never_bypass_a_bad_sidecar() {
    let fixture = TestDir::new("verified-fast-startup");
    let bytes = b"ordinary synthetic feed marker";
    let source = fixture.write("ordinary.txt", bytes);
    let expected = digest(bytes);
    let database = FeedDatabase::from_text(expected.as_bytes(), &b""[..]).unwrap();
    let path = fixture.path().join("feeds.vdb");
    database.write_to(fs::File::create(&path).unwrap()).unwrap();
    let pin = digest(&fs::read(&path).unwrap());
    let sidecar = fixture.path().join("feeds.vdb.manifest");
    let run = |profile: &str, pin: Option<&str>| -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"));
        command.env_remove("VIGOR_EXPECTED_DB_SHA256");
        if let Some(pin) = pin {
            command.env("VIGOR_EXPECTED_DB_SHA256", pin);
        }
        command
            .args([
                OsStr::new("scan"),
                source.as_os_str(),
                OsStr::new("--profile"),
                OsStr::new(profile),
                OsStr::new("--db"),
                path.as_os_str(),
                OsStr::new("--json"),
                OsStr::new("-"),
                OsStr::new("--progress-json"),
                OsStr::new("--no-forge"),
            ])
            .output()
            .unwrap()
    };
    for profile in ["quick", "smart", "deep"] {
        for pin in [None, Some(pin.as_str())] {
            let output = run(profile, pin);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let report = String::from_utf8(output.stdout).unwrap();
            assert!(report.contains("db.sha256"));
            assert!(report.contains(&expected));
            let diagnostics = String::from_utf8(output.stderr).unwrap();
            assert_eq!(
                diagnostics.contains("Database integrity is unanchored"),
                pin.is_none()
            );
            assert!(
                diagnostics
                    .lines()
                    .any(|line| line.starts_with("{\"type\":\"progress\""))
            );
        }
    }
    let wrong = "0".repeat(64);
    let rejected = run("quick", Some(&wrong));
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("database integrity check failed"));

    write_database_manifest(&path, &sidecar).unwrap();
    // A valid sidecar is the existing authority even when an environment pin
    // disagrees. An invalid sidecar must fail rather than fall back to it.
    assert!(run("quick", Some(&wrong)).status.success());
    fs::write(&sidecar, format!("VIGORM1\n{wrong}\n")).unwrap();
    assert!(!run("quick", Some(&pin)).status.success());
    fs::write(&sidecar, format!("VIGORM1\n{pin}\ntrailing\n")).unwrap();
    assert!(!run("smart", Some(&pin)).status.success());
    // A validly encoded replacement database must not reach scan workers with
    // the original pin. This distinguishes integrity rejection from parsing.
    fs::write(&sidecar, format!("VIGORM1\n{pin}\n")).unwrap();
    FeedDatabase::from_text("ab".repeat(32).as_bytes(), &b""[..])
        .unwrap()
        .write_to(fs::File::create(&path).unwrap())
        .unwrap();
    for profile in ["quick", "smart", "deep"] {
        let rejected = run(profile, Some(&pin));
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("database integrity check failed")
        );
    }
    assert_eq!(fs::read(source).unwrap(), bytes);
}

#[cfg(windows)]
#[test]
fn database_guard_rejects_junction_ancestors_before_loading() {
    let fixture = TestDir::new("feed-junction");
    let real = fixture.path().join("real");
    fs::create_dir(&real).unwrap();
    let source = fixture.write("ordinary.txt", b"ordinary synthetic text");
    let path = real.join("feeds.vdb");
    FeedDatabase::from_text(&b""[..], &b""[..])
        .unwrap()
        .write_to(fs::File::create(&path).unwrap())
        .unwrap();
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
    let result = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .arg("scan")
        .arg(source)
        .arg("--db")
        .arg(link.join("feeds.vdb"))
        .args(["--json", "-"])
        .output()
        .unwrap();
    fs::remove_dir(link).unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("link or junction"));
    assert!(path.is_file());
}

#[cfg(windows)]
#[test]
fn locked_or_non_file_manifest_fails_closed_in_every_profile_without_changing_feeds() {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    let fixture = TestDir::new("feed-locked-manifest-24");
    let source = fixture.write("ordinary.txt", b"ordinary synthetic text");
    let database = fixture.path().join("feeds.vdb");
    FeedDatabase::from_text(&b""[..], &b""[..])
        .unwrap()
        .write_to(fs::File::create(&database).unwrap())
        .unwrap();
    let manifest = fixture.path().join("feeds.vdb.manifest");
    write_database_manifest(&database, &manifest).unwrap();
    let original = fs::read(&database).unwrap();
    let manifest_bytes = fs::read(&manifest).unwrap();
    let run = || {
        for profile in ["quick", "smart", "deep"] {
            let output = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
                .arg("scan")
                .arg(&source)
                .args(["--profile", profile, "--no-forge", "--db"])
                .arg(&database)
                .args(["--json", "-"])
                .env("VIGOR_EXPECTED_DB_SHA256", digest(&original))
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert_eq!(fs::read(&database).unwrap(), original);
        }
    };
    let held = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&manifest)
        .unwrap();
    run();
    drop(held);
    assert_eq!(fs::read(&manifest).unwrap(), manifest_bytes);
    fs::remove_file(&manifest).unwrap();
    fs::create_dir(&manifest).unwrap();
    run();
    assert!(manifest.is_dir());
}
