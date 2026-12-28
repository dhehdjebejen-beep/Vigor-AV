//! Deterministic adversarial inputs; every fixture and destination stays local.
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use vigor_scanner::hardening::{
    IntegrityState, delete_quarantine, inspect_quarantine, quarantine_file_checked,
    quarantine_file_reviewed, read_quarantine_for_inspection, restore_quarantine, sha256_file,
    verify_database_manifest, verify_file, write_database_manifest,
};

const FIXED: usize = 65;
const METADATA: usize = 13;
const HEADER_AUTH: usize = 32;
const EXTENDED: u32 = 1 << 31;
const CONTENT: &[u8] = b"ordinary synthetic quarantine audit content";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// CWD is process-global. Exercise its races only in a disposable child test
/// process so the rest of the harness never observes a changed working folder.
fn isolated_working_directory_race(name: &str, audit: impl FnOnce(&[PathBuf; 2])) {
    const CHILD: &str = "VIGOR_QA_CWD_CHILD";
    if std::env::var(CHILD).as_deref() != Ok(name) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1", "--nocapture"])
            .env(CHILD, name)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    use std::sync::{Arc, atomic::AtomicBool};
    struct Race {
        stop: Arc<AtomicBool>,
        worker: Option<std::thread::JoinHandle<()>>,
        original: PathBuf,
    }
    impl Drop for Race {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            self.worker.take().unwrap().join().unwrap();
            std::env::set_current_dir(&self.original).unwrap();
        }
    }

    let fixture = Fixture::new();
    let roots = [fixture.join("first"), fixture.join("second")];
    for root in &roots {
        fs::create_dir(root).unwrap();
    }
    let original = std::env::current_dir().unwrap();
    std::env::set_current_dir(&roots[0]).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    let folders = roots.clone();
    let worker = std::thread::spawn(move || {
        while !signal.load(Ordering::Relaxed) {
            for folder in &folders {
                std::env::set_current_dir(folder).unwrap();
                std::thread::sleep(std::time::Duration::from_micros(100));
            }
        }
    });
    let _race = Race {
        stop,
        worker: Some(worker),
        original,
    };
    audit(&roots);
    // Drop restores CWD before the fixture attempts directory cleanup, also
    // when an assertion unwinds. The child never changes directories outside
    // this workspace.
}

#[test]
fn relative_quarantine_paths_stay_in_one_directory_during_working_directory_changes() {
    isolated_working_directory_race(
        "relative_quarantine_paths_stay_in_one_directory_during_working_directory_changes",
        |roots| {
            for iteration in 0..32 {
                let name = format!("source-{iteration}.bin");
                for (index, root) in roots.iter().enumerate() {
                    fs::write(root.join(&name), vec![index as u8; 4096]).unwrap();
                }
                let vault = vigor_scanner::hardening::quarantine_file(&name, "vault").unwrap();
                assert!(vault.is_absolute());
                let root = roots
                    .iter()
                    .find(|root| vault.starts_with(root.join("vault")))
                    .expect("vault escaped both captured working folders");
                let original = root.join(&name);
                let entry = inspect_quarantine(&vault).unwrap();
                assert_eq!(
                    entry.original_path,
                    fs::canonicalize(root).unwrap().join(&name)
                );
                assert!(!original.exists());
                let other = roots.iter().find(|other| *other != root).unwrap();
                assert!(other.join(&name).is_file());
                restore_quarantine(&vault, None).unwrap();
                assert_eq!(sha256_file(&original).unwrap(), entry.sha256);
                delete_quarantine(&vault).unwrap();
                assert!(!vault.exists());
            }
        },
    );
}

#[test]
fn relative_integrity_reports_keep_the_identity_of_the_file_actually_hashed() {
    isolated_working_directory_race(
        "relative_integrity_reports_keep_the_identity_of_the_file_actually_hashed",
        |roots| {
            for (index, root) in roots.iter().enumerate() {
                fs::write(root.join("reviewed.bin"), vec![index as u8; 4096]).unwrap();
            }
            for _ in 0..64 {
                let report = verify_file("reviewed.bin", None).unwrap();
                assert!(
                    report.path.is_absolute(),
                    "integrity identity depends on CWD"
                );
                assert!(
                    roots
                        .iter()
                        .any(|root| report.path == root.join("reviewed.bin"))
                );
                assert_eq!(report.actual_sha256, sha256_file(&report.path).unwrap());
                assert_eq!(report.state, IntegrityState::Unanchored);
                let pinned = verify_file(&report.path, Some(&report.actual_sha256)).unwrap();
                assert_eq!(pinned.path, report.path);
                assert_eq!(pinned.state, IntegrityState::Verified);
            }
        },
    );
}

#[test]
fn relative_read_only_opens_keep_a_stable_handle_during_working_directory_changes() {
    use std::io::Read;
    use vigor_scanner::hardening::open_read_only_regular;

    isolated_working_directory_race(
        "relative_read_only_opens_keep_a_stable_handle_during_working_directory_changes",
        |roots| {
            for (index, root) in roots.iter().enumerate() {
                fs::write(root.join("source.bin"), vec![index as u8; 128 * 1024]).unwrap();
            }
            for _ in 0..128 {
                let mut input = open_read_only_regular("source.bin").unwrap();
                let mut bytes = Vec::new();
                input.read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes.len(), 128 * 1024);
                assert!(bytes[0] <= 1);
                assert!(bytes.iter().all(|byte| *byte == bytes[0]));
            }
        },
    );
}

#[test]
fn relative_manifest_pairs_cannot_mix_working_directories_to_spoof_verification() {
    isolated_working_directory_race(
        "relative_manifest_pairs_cannot_mix_working_directories_to_spoof_verification",
        |roots| {
            let digests: [_; 2] = std::array::from_fn(|index| {
                let database = roots[index].join("database.vdb");
                fs::write(&database, vec![index as u8; 4096 + index]).unwrap();
                sha256_file(database).unwrap()
            });
            for (index, root) in roots.iter().enumerate() {
                // Each folder has a deliberately incorrect pin, but resolving
                // the database and manifest in *different* folders would turn
                // it into a false Verified result.
                fs::write(
                    root.join("database.manifest"),
                    format!("VIGORM1\n{}\n", digests[1 - index]),
                )
                .unwrap();
            }
            for iteration in 0..64 {
                let report = verify_database_manifest("database.vdb", "database.manifest").unwrap();
                assert_eq!(report.state, IntegrityState::Mismatch);
                assert!(digests.contains(&sha256_file("database.vdb").unwrap()));
                let manifest = format!("created-{iteration}.manifest");
                let report = write_database_manifest("database.vdb", &manifest).unwrap();
                let root = report.path.parent().unwrap();
                assert!(roots.iter().any(|candidate| candidate == root));
                assert_eq!(
                    verify_database_manifest(root.join("database.vdb"), root.join(manifest))
                        .unwrap()
                        .state,
                    IntegrityState::Verified
                );
            }
        },
    );
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-fixtures");
        fs::create_dir_all(&parent).unwrap();
        loop {
            let path = parent.join(format!(
                "security-qa-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("fixture creation failed: {error}"),
            }
        }
    }
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn sparse_file(&self, name: &str, size: u64) -> PathBuf {
        let path = self.join(name);
        drop(File::create(&path).unwrap());
        // Unix extends files with holes by default. Windows needs the sparse
        // flag first; otherwise a metadata-only size-limit test allocates over
        // 512 MiB and can exhaust a small verification host's disk.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let utility =
                PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/fsutil.exe");
            let output = std::process::Command::new(utility)
                .args(["sparse", "setflag"])
                .arg(&path)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "cannot mark workspace fixture sparse: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(size)
            .unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), size);
        path
    }
    fn vault(&self, name: &str) -> (PathBuf, String, Vec<u8>) {
        let source = self.join(name);
        fs::write(&source, CONTENT).unwrap();
        let digest = sha256_file(&source).unwrap();
        let vault = quarantine_file_reviewed(&source, &self.join("vault"), &digest, 73).unwrap();
        let bytes = fs::read(&vault).unwrap();
        (vault, digest, bytes)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && !std::thread::panicking()
        {
            panic!("fixture cleanup failed: {error}");
        }
    }
}

fn path_length(bytes: &[u8]) -> usize {
    (u32::from_le_bytes(bytes[45..49].try_into().unwrap()) & !EXTENDED) as usize
}

fn assert_final_counts(json: &str, log: &str, scanned: u64, skipped: u64, errors: u64, bytes: u64) {
    let progress = log
        .lines()
        .rfind(|line| line.starts_with(r#"{"type":"progress""#))
        .expect("final progress record");
    let summary = json
        .split_once("\"summary\": {")
        .unwrap()
        .1
        .split_once('}')
        .unwrap()
        .0;
    for (key, count) in [
        ("scanned", scanned),
        ("skipped", skipped),
        ("errors", errors),
        ("bytes_scanned", bytes),
    ] {
        assert!(
            summary.contains(&format!("\"{key}\": {count},")),
            "{summary}"
        );
        assert!(
            progress.contains(&format!("\"{key}\":{count},")),
            "{progress}"
        );
    }
}

#[test]
fn desktop_json_preserves_a_single_missing_root_as_a_discovery_error() {
    let fixture = Fixture::new();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .current_dir(&fixture.0)
        .args(["scan", "--profile", "smart", "--threads", "1", "--no-forge"])
        .args(["--progress-json", "--json", "-", "--", "missing.txt"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let json = String::from_utf8(output.stdout).unwrap();
    assert_final_counts(&json, &String::from_utf8_lossy(&output.stderr), 0, 0, 1, 0);
    assert!(json.contains(r#""root": "missing.txt""#));
    assert!(json.contains(r#""files": []"#));
    assert!(json.contains(r#""path": "missing.txt""#));
    assert_eq!(json.matches(r#""kind": "NotFound""#).count(), 1);
    assert!(!fixture.join("missing.txt").exists());
}

#[test]
fn cli_keeps_missing_roots_out_of_verdicts_and_recovers_on_retry() {
    use std::process::Command;

    let fixture = Fixture::new();
    let first = "first/отчёт & notes.txt";
    let second = "second/отчёт & notes.txt";
    fs::create_dir(fixture.join("first")).unwrap();
    fs::create_dir(fixture.join("second")).unwrap();
    fs::write(fixture.join(first), b"first").unwrap();
    let first_digest = sha256_file(fixture.join(first)).unwrap();

    for (name, primary, extra, retry) in [
        ("missing-last", first, second, false),
        ("missing-first", second, first, false),
        ("retry", first, second, true),
    ] {
        if retry {
            fs::write(fixture.join(second), b"second").unwrap();
        }
        let html_path = fixture.join(&format!("{name}.html"));
        let csv_path = fixture.join(&format!("{name}.csv"));
        let output = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .current_dir(&fixture.0)
            .args(["scan", "--profile", "smart", "--threads", "1", "--no-forge"])
            .args(["--progress-json", "--json", "-", "--html"])
            .arg(&html_path)
            .arg("--csv")
            .arg(&csv_path)
            .args(["--target", extra, "--", primary])
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(if retry { 0 } else { 1 }),
            "{name}: {log}"
        );
        let json = String::from_utf8(output.stdout).unwrap();
        let html = fs::read_to_string(html_path).unwrap();
        let csv = fs::read_to_string(csv_path).unwrap();
        let (files, issues) = json.split_once("\"issues\": [").unwrap();
        let (inventory, traversal) = html.split_once("</table>").unwrap();
        let count = if retry { 2 } else { 1 };
        assert_eq!(inventory.matches("data-status=\"scanned\"").count(), count);
        assert_eq!(csv.matches("1,file,").count(), count);
        assert_eq!(files.matches("\"kind\": \"scanned\"").count(), count);
        for evidence in [files, inventory, &csv] {
            assert_eq!(evidence.matches(&first_digest).count(), 1, "{name}");
        }
        if retry {
            assert_final_counts(&json, &log, 2, 0, 0, 11);
            let second_digest = sha256_file(fixture.join(second)).unwrap();
            for evidence in [files, inventory, &csv] {
                assert_eq!(evidence.matches(&second_digest).count(), 1);
            }
            assert!(!issues.contains("NotFound") && !csv.contains("1,issue,"));
            assert!(!traversal.contains("read root metadata"));
        } else {
            assert_final_counts(&json, &log, 1, 0, 1, 5);
            assert!(!fixture.join(second).exists());
            assert!(!files.contains("second/") && !inventory.contains("second/"));
            assert!(issues.contains(r#""path": "second/отчёт \u0026 notes.txt""#));
            assert_eq!(issues.matches("\"kind\": \"NotFound\"").count(), 1);
            assert!(
                traversal.contains("second/отчёт &amp; notes.txt</strong> · read root metadata")
            );
            assert!(csv.contains(&format!(
                r#"1,issue,"{second}","error","","","","","read root metadata""#
            )));
        }
    }
    assert_eq!(fs::read(fixture.join(first)).unwrap(), b"first");
    assert_eq!(fs::read(fixture.join(second)).unwrap(), b"second");
}

#[test]
fn cli_profiles_keep_skips_distinct_from_scanned_files_in_progress_json_and_html() {
    use std::process::Command;

    let fixture = Fixture::new();
    let root = fixture.join("документы");
    let excluded = root.join("private");
    let sibling = root.join("private-copy");
    fs::create_dir_all(&excluded).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    let hidden = excluded.join("omitted-child.txt");
    let included = sibling.join("notes & résumé-\u{202e}fdp.exe");
    let empty = sibling.join("空.txt");
    let large = root.join("over-limit.txt");
    fs::write(&hidden, b"excluded document").unwrap();
    fs::write(&included, b"read").unwrap();
    fs::write(&empty, b"").unwrap();
    fs::write(&large, b"large").unwrap();
    let digest = sha256_file(&included).unwrap();
    let empty_digest = sha256_file(&empty).unwrap();

    for profile in ["quick", "smart", "deep"] {
        let report = fixture.join(&format!("{profile}.html"));
        let output = Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
            .current_dir(&fixture.0)
            .args(["scan", "--profile", profile, "--threads", "2", "--no-forge"])
            .args(["--max-file-size", "4", "--progress-json", "--json", "-"])
            .arg("--html")
            .arg(&report)
            .arg("--exclude")
            .arg(&excluded)
            .arg("--")
            .arg(&root)
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{profile}: {log}");
        let json = String::from_utf8(output.stdout).unwrap();
        assert_final_counts(&json, &log, 2, 2, 0, 4);
        assert_eq!(json.matches("\"hashes\": null").count(), 2);
        assert_eq!(json.matches(&digest).count(), 1);
        assert_eq!(json.matches(&empty_digest).count(), 1);
        assert!(json.contains(r"notes \u0026 résumé-\u202efdp.exe"));
        assert!(json.contains("filename.unicode_rlo"));
        let html = fs::read_to_string(report).unwrap();
        assert!(!json.contains('\u{202e}') && !html.contains('\u{202e}'));
        assert!(!json.contains("omitted-child.txt") && !html.contains("omitted-child.txt"));
        let rows: Vec<_> = html
            .split("<tbody class=\"file-entry\"")
            .skip(1)
            .map(|row| row.split_once("</tbody>").unwrap().0)
            .collect();
        assert_eq!(rows.len(), 4, "{profile}");
        let scanned = rows
            .iter()
            .find(|row| row.contains("notes &amp; résumé-⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧fdp.exe"))
            .unwrap();
        assert!(scanned.contains("data-status=\"scanned\"") && scanned.contains(&digest));
        assert!(scanned.contains("filename.unicode_rlo"));
        let zero = rows
            .iter()
            .find(|row| row.contains("空.txt</strong>"))
            .unwrap();
        assert!(zero.contains("data-status=\"scanned\"") && zero.contains("data-size=\"0\""));
        assert!(zero.contains(&empty_digest) && !zero.contains("filename.unicode_rlo"));
        for (name, reason) in [("private", "Excluded"), ("over-limit.txt", "TooLarge")] {
            assert!(json.contains(&format!(r#""kind": "skipped", "reason": "{reason}""#)));
            let row = rows
                .iter()
                .find(|row| row.contains(&format!("{name}</strong>")))
                .unwrap();
            assert!(row.contains("data-status=\"skipped\"") && row.contains(reason));
            assert!(!row.contains("SHA-256"));
        }
    }
    assert_eq!(fs::read(included).unwrap(), b"read");
    assert!(fs::read(empty).unwrap().is_empty());
    assert_eq!(fs::read(large).unwrap(), b"large");
    assert_eq!(fs::read(hidden).unwrap(), b"excluded document");
}

#[test]
fn large_scan_preserves_unicode_identities_and_accounts_for_each_byte_once() {
    use std::collections::BTreeMap;
    use vigor_scanner::hashes::StreamingHasher;
    use vigor_scanner::{FileStatus, ScanConfig, ScanProfile, Scanner, SkipReason};

    const LIMIT: u64 = 4 * 1024 * 1024;
    let fixture = Fixture::new();
    let root = fixture.join("資料-отчёты");
    fs::create_dir(&root).unwrap();
    let mut expected = BTreeMap::new();
    for group in 0..16 {
        let directory = root.join(format!("batch-{group:02}"));
        fs::create_dir(&directory).unwrap();
        for index in 0..64 {
            let path = directory.join(format!("résumé-📄-{index:02}.txt"));
            let content = format!("ordinary document {group:02}/{index:02}");
            let mut hasher = StreamingHasher::new();
            hasher.update(content.as_bytes());
            fs::write(&path, &content).unwrap();
            expected.insert(path, (content.len() as u64, hasher.finalize().sha256));
        }
    }
    let rlo = root.join("счёт-\u{202e}fdp.exe");
    let excluded = root.join("batch-07/privé");
    fs::create_dir(&excluded).unwrap();
    let hidden = excluded.join("hidden-\u{202e}fdp.exe");
    fs::write(&hidden, CONTENT).unwrap();
    let sibling = root.join("batch-07/prive\u{301}");
    fs::create_dir(&sibling).unwrap();
    let empty = sibling.join("空.txt");
    fs::write(&empty, b"").unwrap();
    expected.insert(empty.clone(), (0, sha256_file(&empty).unwrap()));
    let boundary = root.join("exact-limit.bin");
    let oversized = root.join("one-over.bin");
    fs::write(&rlo, CONTENT).unwrap();
    expected.insert(
        rlo.clone(),
        (CONTENT.len() as u64, sha256_file(&rlo).unwrap()),
    );
    File::create(&boundary).unwrap().set_len(LIMIT).unwrap();
    File::create(&oversized)
        .unwrap()
        .set_len(LIMIT + 1)
        .unwrap();
    expected.insert(boundary.clone(), (LIMIT, sha256_file(&boundary).unwrap()));

    let check_scan = |threads, locked: &[&Path]| {
        let mut remaining = expected.clone();
        let mut skips = BTreeMap::from([
            (oversized.clone(), SkipReason::TooLarge),
            (excluded.clone(), SkipReason::Excluded),
        ]);
        let total = expected
            .iter()
            .filter(|(path, _)| !locked.contains(&path.as_path()))
            .map(|(_, (size, _))| size)
            .sum::<u64>();
        let errors = locked.len();
        let scanner = Scanner::new(ScanConfig {
            profile: ScanProfile::SmartScan,
            threads,
            max_file_size: LIMIT,
            read_buffer_size: 65535,
            ..ScanConfig::default()
        })
        .unwrap()
        .with_exclusions(vec![excluded.clone()])
        .unwrap();
        let report = scanner.scan(&root).unwrap();
        assert!(!report.cancelled);
        assert!(report.issues.is_empty());
        assert_eq!(report.summary.scanned, expected.len() - errors);
        assert_eq!(report.summary.skipped, skips.len());
        assert_eq!(report.summary.errors, errors);
        assert_eq!(report.summary.bytes_scanned, total);
        let progress = scanner.progress().snapshot();
        assert_eq!(progress.scanned, report.summary.scanned as u64);
        assert_eq!(
            (progress.skipped, progress.errors, progress.bytes),
            (skips.len() as u64, errors as u64, total)
        );
        assert_eq!(report.files.len(), expected.len() + skips.len());
        for file in report.files {
            if let Some(reason) = skips.remove(&file.path) {
                assert_eq!(file.status, FileStatus::Skipped(reason));
                assert_eq!(file.bytes_scanned, 0);
                assert!(file.hashes.is_none());
                assert!(file.findings.is_empty());
                continue;
            }
            let (size, digest) = remaining.remove(&file.path).unwrap();
            if locked.contains(&file.path.as_path()) {
                let FileStatus::Error(issue) = file.status else {
                    panic!("locked file must have an error verdict");
                };
                assert_eq!(issue.path, file.path);
                assert_eq!(file.bytes_scanned, 0);
                assert!(file.hashes.is_none());
                assert!(file.findings.is_empty());
                continue;
            }
            assert_eq!(file.status, FileStatus::Scanned);
            assert_eq!((file.size, file.bytes_scanned), (size, size));
            assert_eq!(file.hashes.unwrap().sha256, digest);
            assert_eq!(
                file.findings
                    .iter()
                    .any(|finding| finding.rule_id == "filename.unicode_rlo"),
                file.path == rlo
            );
        }
        assert!(remaining.is_empty());
        assert!(skips.is_empty());
    };
    check_scan(1, &[]);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let path = root.join("batch-07/résumé-📄-31.txt");
        let lock = |path: &Path| File::options().read(true).share_mode(0).open(path).unwrap();
        let _ordinary_lock = lock(&path);
        let _rlo_lock = lock(&rlo);
        check_scan(2, &[&path, &rlo]);
    }
    check_scan(2, &[]);
    assert_eq!(fs::read(hidden).unwrap(), CONTENT);
    assert_eq!(fs::read(&rlo).unwrap(), CONTENT);
    assert_eq!(fs::metadata(&oversized).unwrap().len(), LIMIT + 1);
    fs::rename(root, fixture.join("released")).unwrap();
}

#[cfg(windows)]
#[test]
fn locked_installation_key_blocks_all_reviewed_actions_and_allows_retry() {
    use std::os::windows::fs::OpenOptionsExt;
    use vigor_scanner::hardening::{delete_quarantine_checked, restore_quarantine_checked};

    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("資料-\u{202e}fdp.txt");
    let metadata = FIXED + path_length(&original);
    assert_eq!(&original[metadata..metadata + 4], b"VQM3");
    let key = fixture.join(".vigor/quarantine.key");
    let key_digest = sha256_file(&key).unwrap();
    let pending = fixture.join("pending.txt");
    fs::write(&pending, CONTENT).unwrap();
    let destination = fixture.join("restored.txt");
    let directory = vault.parent().unwrap();
    {
        let _lock = File::options().read(true).share_mode(0).open(&key).unwrap();
        assert!(inspect_quarantine(&vault).is_err());
        assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
        assert!(restore_quarantine_checked(&vault, Some(&destination), &digest).is_err());
        assert!(delete_quarantine_checked(&vault, &digest).is_err());
        assert!(quarantine_file_checked(&pending, directory, &digest).is_err());
        assert!(!destination.exists());
        assert_eq!(fs::read(&pending).unwrap(), CONTENT);
        assert_eq!(fs::read(&vault).unwrap(), original);
        assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
    }
    assert_eq!(sha256_file(&key).unwrap(), key_digest);
    restore_quarantine_checked(&vault, Some(&destination), &digest).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), CONTENT);
    delete_quarantine_checked(&vault, &digest).unwrap();
    let retry = quarantine_file_checked(&pending, directory, &digest).unwrap();
    assert_eq!(inspect_quarantine(&retry).unwrap().sha256, digest);
    assert_eq!(sha256_file(&key).unwrap(), key_digest);
}

fn with_path(original: &[u8], path: &[u8]) -> Vec<u8> {
    let mut bytes = original.to_vec();
    bytes.splice(FIXED..FIXED + path_length(original), path.iter().copied());
    bytes[45..49].copy_from_slice(&(EXTENDED | path.len() as u32).to_le_bytes());
    bytes
}

fn legacy_versioned(original: &[u8]) -> Vec<u8> {
    // Historical XOR ciphertext for CONTENT under an all-zero nonce. This is
    // independent of the new writer: dropping VQM3 metadata cannot convert its
    // ChaCha20 payload into a valid legacy fixture.
    const CIPHERTEXT: &[u8] = &[
        50, 141, 118, 165, 81, 64, 83, 7, 61, 231, 45, 61, 118, 248, 177, 179, 236, 175, 4, 213,
        213, 243, 146, 191, 154, 254, 147, 63, 172, 91, 18, 151, 254, 140, 57, 253, 28, 94, 245,
        235, 93, 61, 223,
    ];
    let metadata = FIXED + path_length(original);
    let mut bytes = original[..metadata + METADATA + HEADER_AUTH].to_vec();
    bytes[49..65].fill(0);
    bytes.extend_from_slice(CIPHERTEXT);
    bytes[metadata..metadata + 4].copy_from_slice(b"VQM1");
    bytes.drain(metadata + METADATA..metadata + METADATA + HEADER_AUTH);
    bytes
}

fn assert_rejected(fixture: &Fixture, vault: &Path, digest: &str, bytes: &[u8]) {
    fs::write(vault, bytes).unwrap();
    assert!(
        inspect_quarantine(vault).is_err(),
        "accepted malformed header: {bytes:?}"
    );
    assert!(read_quarantine_for_inspection(vault, digest).is_err());
    let destination = fixture.join("must-not-be-published.bin");
    assert!(restore_quarantine(vault, Some(&destination)).is_err());
    assert!(delete_quarantine(vault).is_err());
    assert!(!destination.exists());
    assert_eq!(fs::read(vault).unwrap(), bytes);
}

#[test]
fn vault_header_truncations_and_boundary_fields_fail_without_output_or_mutation() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("header-source.bin");
    for length in 0..original.len() {
        assert_rejected(&fixture, &vault, &digest, &original[..length]);
    }
    for size in [
        0,
        CONTENT.len() as u64 - 1,
        CONTENT.len() as u64 + 1,
        512 * 1024 * 1024 + 1,
        u64::MAX,
    ] {
        let mut bytes = original.clone();
        bytes[5..13].copy_from_slice(&size.to_le_bytes());
        assert_rejected(&fixture, &vault, &digest, &bytes);
    }
    for length in [0, 1, 32 * 1024 + 1, 0x7fff_ffff, u32::MAX] {
        let mut bytes = original.clone();
        bytes[45..49].copy_from_slice(&(length | EXTENDED).to_le_bytes());
        assert_rejected(&fixture, &vault, &digest, &bytes);
    }
    let metadata = FIXED + path_length(&original);
    for offset in [0, 4, metadata, metadata + 3, metadata + 11, metadata + 12] {
        let mut bytes = original.clone();
        bytes[offset] ^= 0x80;
        assert_rejected(&fixture, &vault, &digest, &bytes);
    }
    for extra in [vec![0], vec![0xff; 4096]] {
        let mut bytes = original.clone();
        bytes.extend(extra);
        assert_rejected(&fixture, &vault, &digest, &bytes);
    }
    assert!(!fixture.join("header-source.bin").exists());
}

#[test]
fn oversized_container_lengths_fail_before_any_vault_action_or_output_creation() {
    let fixture = Fixture::new();
    let destination = fixture.join("oversized-restore.bin");
    let maximum = 512 * 1024 * 1024 + 32 * 1024 + FIXED + METADATA + HEADER_AUTH;
    let vault = fixture.sparse_file("oversized-container.vq", maximum as u64 + 1);

    for result in [
        inspect_quarantine(&vault).map(|_| ()),
        read_quarantine_for_inspection(&vault, &"0".repeat(64)).map(|_| ()),
        restore_quarantine(&vault, Some(&destination)).map(|_| ()),
        delete_quarantine(&vault),
    ] {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::metadata(&vault).unwrap().len(), maximum as u64 + 1);
        assert!(!destination.exists());
    }
}

#[test]
fn impossible_header_lengths_fail_before_reading_variable_fields() {
    let fixture = Fixture::new();
    let vault = fixture.join("impossible-length.vq");
    for extended in [0, EXTENDED] {
        for size in [0u64, 1, 512 * 1024 * 1024] {
            for path_size in [1u32, 32 * 1024] {
                let mut bytes = vec![0; FIXED];
                bytes[..5].copy_from_slice(b"VIGQ1");
                bytes[5..13].copy_from_slice(&size.to_le_bytes());
                bytes[45..49].copy_from_slice(&(extended | path_size).to_le_bytes());
                fs::write(&vault, &bytes).unwrap();
                // An impossible total length is already known from the fixed
                // header. Do not allocate/read the claimed path before rejecting.
                assert_eq!(
                    inspect_quarantine(&vault).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_rejected(&fixture, &vault, &"0".repeat(64), &bytes);
            }
        }
    }
}

#[test]
fn unicode_header_splices_and_read_only_collisions_preserve_each_reviewed_item() {
    let fixture = Fixture::new();
    let mut items = Vec::new();
    for (index, name) in [
        "caf\u{e9}-\u{202e}txt.bin",
        "cafe\u{301}-\u{202e}txt.bin",
        "\u{2066}файл-🛡\u{2069}.bin",
    ]
    .iter()
    .enumerate()
    {
        let source = fixture.join(name);
        let content = format!("ordinary distinct Unicode fixture {index}").into_bytes();
        fs::write(&source, &content).unwrap();
        let original_path = fs::canonicalize(&source).unwrap();
        let digest = sha256_file(&source).unwrap();
        let vault = quarantine_file_reviewed(&source, &fixture.join("vault"), &digest, 41).unwrap();
        let bytes = fs::read(&vault).unwrap();
        items.push((source, original_path, content, digest, vault, bytes));
    }
    for (source, original_path, content, digest, vault, original) in &items {
        for (_, other_path, _, _, _, _) in &items {
            if original_path == other_path {
                continue;
            }
            let forged = with_path(original, other_path.to_str().unwrap().as_bytes());
            assert_rejected(&fixture, vault, digest, &forged);
            assert!(items.iter().all(|(source, ..)| !source.exists()));
        }
        fs::write(vault, original).unwrap();
        {
            let _read_only = ReadOnlyFile::new(vault);
            let inspection = read_quarantine_for_inspection(vault, digest).unwrap();
            assert_eq!(&inspection.entry.original_path, original_path);
            assert_eq!(inspection.bytes.as_ref().unwrap(), content);
            assert_eq!(inspection.entry.reviewed_score, Some(41));
            // A failed restore must preserve an existing read-only destination
            // and the only recoverable container, including its attributes.
            let collision = fixture.join("read-only-restore.bin");
            fs::write(&collision, CONTENT).unwrap();
            {
                let _collision_read_only = ReadOnlyFile::new(&collision);
                assert!(restore_quarantine(vault, Some(&collision)).is_err());
                assert_eq!(fs::read(&collision).unwrap(), CONTENT);
                assert!(fs::metadata(&collision).unwrap().permissions().readonly());
            }
            fs::remove_file(&collision).unwrap();
            assert!(delete_quarantine(vault).is_err());
            assert_eq!(fs::read(vault).unwrap(), *original);
            assert!(!source.exists());
        }
    }
    for (source, _, content, digest, vault, _) in items {
        restore_quarantine(&vault, None).unwrap();
        assert_eq!(fs::read(&source).unwrap(), content);
        assert_eq!(sha256_file(&source).unwrap(), digest);
        delete_quarantine(&vault).unwrap();
    }
    assert_eq!(fs::read_dir(fixture.join("vault")).unwrap().count(), 0);
}

#[test]
fn read_only_integrity_pins_detect_tampering_at_every_streaming_boundary() {
    let fixture = Fixture::new();
    let database = fixture.join("данные-\u{202e}feeds.vdb");
    let manifest = fixture.join("данные.manifest");
    const CHUNK: usize = 64 * 1024;
    let original: Vec<_> = (0..2 * CHUNK + 1)
        .map(|index| (index.wrapping_mul(37) % 251) as u8)
        .collect();
    fs::write(&database, &original).unwrap();
    let report = write_database_manifest(&database, &manifest).unwrap();
    let pin_bytes = fs::read(&manifest).unwrap();
    let _read_only = ReadOnlyFile::new(&manifest);
    let modified = fs::metadata(&database).unwrap().modified().unwrap();
    for offset in [0, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK - 1, 2 * CHUNK] {
        let mut bytes = original.clone();
        bytes[offset] ^= 1;
        fs::write(&database, &bytes).unwrap();
        File::options()
            .write(true)
            .open(&database)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        assert_eq!(
            verify_file(&database, Some(&report.actual_sha256))
                .unwrap()
                .state,
            IntegrityState::Mismatch
        );
        assert_eq!(
            verify_database_manifest(&database, &manifest)
                .unwrap()
                .state,
            IntegrityState::Mismatch
        );
        assert_eq!(fs::read(&manifest).unwrap(), pin_bytes);
        assert_eq!(fs::read(&database).unwrap(), bytes);
    }
    fs::write(&database, original).unwrap();
    assert_eq!(
        verify_database_manifest(&database, &manifest)
            .unwrap()
            .state,
        IntegrityState::Verified
    );
    assert_eq!(fs::read(&manifest).unwrap(), pin_bytes);
}

#[test]
fn seeded_header_fuzz_and_every_payload_bit_flip_never_release_unverified_bytes() {
    let fixture = Fixture::new();
    let source_name = "fuzz-source-\u{202e}ж–‡д»¶.bin";
    let (vault, digest, original) = fixture.vault(source_name);
    let payload_start = FIXED + path_length(&original) + METADATA + HEADER_AUTH;
    let mut random = 0x39a7_14e2_5bc1_086du64;
    for iteration in 0..512 {
        let mut bytes = original.clone();
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        let offset = random as usize % payload_start;
        bytes[offset] ^= 1 << (iteration % 8);
        // Every header field is authenticated. Exercise listing, inspection,
        // restore and deletion for each deterministic mutation and verify that
        // all failures preserve the only recoverable container.
        assert_rejected(&fixture, &vault, &digest, &bytes);
    }
    // Cover every bit of the digest, stream nonce and ciphertext, including
    // mutations that leave all structural header checks satisfied.
    for offset in (13..45).chain(49..65).chain(payload_start..original.len()) {
        for bit in 0..8 {
            let mut bytes = original.clone();
            bytes[offset] ^= 1 << bit;
            fs::write(&vault, &bytes).unwrap();
            assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
            let destination = fixture.join("corrupt-restore.bin");
            assert!(restore_quarantine(&vault, Some(&destination)).is_err());
            assert!(!destination.exists());
        }
    }
    assert!(!fixture.join(source_name).exists());
}

#[test]
fn malformed_original_paths_are_rejected_before_listing_inspection_or_restore() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("path-source.bin");
    let root = fs::canonicalize(&fixture.0).unwrap();
    let absolute = root.to_str().unwrap();
    let mut paths = vec![
        Vec::new(),
        b"relative.bin".to_vec(),
        vec![0xff; 16],
        format!("{absolute}/nul\0name.bin").into_bytes(),
        format!("{absolute}/child/../escape.bin").into_bytes(),
        root.ancestors()
            .last()
            .unwrap()
            .to_str()
            .unwrap()
            .as_bytes()
            .to_vec(),
        vec![b'a'; 32 * 1024 + 1],
    ];
    #[cfg(windows)]
    {
        for name in [
            "stream.txt:payload",
            "NUL.txt",
            "con",
            "COM1.bin",
            "lpt².txt",
            "CONIN$",
            "tail.",
            "tail ",
            "wild?.bin",
            "line\nname",
        ] {
            paths.push(format!("{absolute}\\{name}").into_bytes());
        }
        paths.push(br"\\.\C:\device.bin".to_vec());
        paths.push(br"\\?\GLOBALROOT\Device\audit.bin".to_vec());
        paths.push(br"C:relative.bin".to_vec());
        paths.push(br"\root-relative.bin".to_vec());
    }
    for path in paths.drain(..) {
        assert_rejected(&fixture, &vault, &digest, &with_path(&original, &path));
    }
}

#[test]
fn unicode_and_rlo_names_round_trip_losslessly_in_legacy_and_extended_vaults() {
    let fixture = Fixture::new();
    for (index, name) in [
        "отчёт-文件-🛡.txt",
        "invoice\u{202e}txt.exe",
        "cafe\u{301}.txt",
        "caf\u{e9}.txt",
        "\u{2066}отчёт\u{2069}-文件.txt",
        "a & ' quoted.txt",
    ]
    .iter()
    .enumerate()
    {
        let source = fixture.join(name);
        fs::write(&source, CONTENT).unwrap();
        let expected_path = fs::canonicalize(&source).unwrap();
        let digest = sha256_file(&source).unwrap();
        let vault = quarantine_file_reviewed(&source, &fixture.join("vault"), &digest, 0).unwrap();
        if index % 2 == 0 {
            let mut bytes = legacy_versioned(&fs::read(&vault).unwrap());
            let length = path_length(&bytes);
            bytes[45..49].copy_from_slice(&(length as u32).to_le_bytes());
            bytes.drain(FIXED + length..FIXED + length + METADATA);
            fs::write(&vault, bytes).unwrap();
        }
        let entry = inspect_quarantine(&vault).unwrap();
        assert_eq!(entry.original_path, expected_path);
        assert_eq!(entry.reviewed_score, (index % 2 != 0).then_some(0));
        assert_eq!(
            read_quarantine_for_inspection(&vault, &digest)
                .unwrap()
                .preview,
            CONTENT
        );
        assert!(!source.exists());
        assert_eq!(restore_quarantine(&vault, None).unwrap(), expected_path);
        assert_eq!(fs::read(&source).unwrap(), CONTENT);
        delete_quarantine(&vault).unwrap();
    }
}

#[test]
fn normalized_dot_segments_and_trailing_separators_are_not_valid_vault_file_paths() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("lexical-path.txt");
    let root = fs::canonicalize(&fixture.0).unwrap();
    let mut roots = vec![root.to_str().unwrap().to_owned()];
    #[cfg(windows)]
    roots.push(roots[0].strip_prefix(r"\\?\").unwrap().to_owned());
    let suffixes: &[&str] = if cfg!(windows) {
        &[
            "/./victim.bin",
            "/victim.bin/",
            "/victim.bin/.",
            r"\.\victim.bin",
            "\\victim.bin\\",
            r"\victim.bin\.",
        ]
    } else {
        &["/./victim.bin", "/victim.bin/", "/victim.bin/."]
    };
    for root in roots.drain(..) {
        for suffix in suffixes {
            let path = format!("{root}{suffix}");
            assert_rejected(
                &fixture,
                &vault,
                &digest,
                &with_path(&original, path.as_bytes()),
            );
            fs::write(&vault, &original).unwrap();
            assert_eq!(
                restore_quarantine(&vault, Some(Path::new(&path)))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(fs::read(&vault).unwrap(), original);
        }
    }
    assert!(!fixture.join("victim.bin").exists());
    assert!(!fixture.join("lexical-path.txt").exists());
}

#[test]
fn legacy_headers_reject_every_truncation_and_payload_tampering_including_deletion() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("legacy-fuzz.txt");
    let mut legacy = legacy_versioned(&original);
    let length = path_length(&legacy);
    legacy[45..49].copy_from_slice(&(length as u32).to_le_bytes());
    legacy.drain(FIXED + length..FIXED + length + METADATA);
    for length in 0..legacy.len() {
        assert_rejected(&fixture, &vault, &digest, &legacy[..length]);
    }
    for offset in (13..45).chain(49..65).chain(FIXED + length..legacy.len()) {
        let mut bytes = legacy.clone();
        bytes[offset] ^= 0x80;
        fs::write(&vault, &bytes).unwrap();
        assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
        assert!(restore_quarantine(&vault, Some(&fixture.join("legacy-output.bin"))).is_err());
        assert!(delete_quarantine(&vault).is_err());
        assert_eq!(fs::read(&vault).unwrap(), bytes);
    }
    fs::write(&vault, &legacy).unwrap();
    assert_eq!(
        read_quarantine_for_inspection(&vault, &digest)
            .unwrap()
            .preview,
        CONTENT
    );
    restore_quarantine(&vault, None).unwrap();
    assert_eq!(fs::read(fixture.join("legacy-fuzz.txt")).unwrap(), CONTENT);
    delete_quarantine(&vault).unwrap();
    assert!(!fixture.join("legacy-output.bin").exists());
}

#[test]
fn reviewed_scores_are_bounded_and_new_header_metadata_cannot_be_forged() {
    let fixture = Fixture::new();
    for score in 0..=100 {
        let source = fixture.0.join(format!("score-{score}.txt"));
        fs::write(&source, CONTENT).unwrap();
        let digest = sha256_file(&source).unwrap();
        let vault =
            quarantine_file_reviewed(&source, &fixture.join("vault"), &digest, score).unwrap();
        let result = read_quarantine_for_inspection(&vault, &digest).unwrap();
        assert_eq!(result.entry.reviewed_score, Some(score));
        assert_eq!(result.preview, CONTENT);
        delete_quarantine(&vault).unwrap();
    }
    for score in [101, 128, 254, 255] {
        let source = fixture.0.join(format!("invalid-score-{score}.txt"));
        fs::write(&source, CONTENT).unwrap();
        let digest = sha256_file(&source).unwrap();
        assert_eq!(
            quarantine_file_reviewed(&source, &fixture.join("vault"), &digest, score)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(fs::read(&source).unwrap(), CONTENT);
    }

    let (vault, digest, original) = fixture.vault("metadata-boundaries.txt");
    let metadata = FIXED + path_length(&original);
    for timestamp in [0u64, 1, 253_402_300_799_999, 253_402_300_800_000, u64::MAX] {
        let mut bytes = original.clone();
        bytes[metadata + 4..metadata + 12].copy_from_slice(&timestamp.to_le_bytes());
        assert_rejected(&fixture, &vault, &digest, &bytes);
    }
    assert!(!fixture.join("metadata-boundaries.txt").exists());
}

#[test]
fn integrity_pins_detect_tampering_even_when_length_and_modification_time_are_preserved() {
    let fixture = Fixture::new();
    for name in ["engine.exe", "rules-\u{202e}文件.xor", "feeds.vdb"] {
        let path = fixture.join(name);
        fs::write(&path, CONTENT).unwrap();
        let original_time = fs::metadata(&path).unwrap().modified().unwrap();
        let digest = sha256_file(&path).unwrap();
        for offset in [0, CONTENT.len() / 2, CONTENT.len() - 1] {
            let mut bytes = CONTENT.to_vec();
            bytes[offset] ^= 1;
            fs::write(&path, &bytes).unwrap();
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(original_time)
                .unwrap();
            let metadata = fs::metadata(&path).unwrap();
            assert_eq!(metadata.len(), CONTENT.len() as u64);
            assert_eq!(metadata.modified().unwrap(), original_time);
            assert_eq!(
                verify_file(&path, Some(&digest)).unwrap().state,
                IntegrityState::Mismatch
            );
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::write(&path, CONTENT).unwrap();
        let _protection = ReadOnlyFile::new(&path);
        assert_eq!(
            verify_file(&path, Some(&digest)).unwrap().state,
            IntegrityState::Verified
        );
    }
}

#[test]
fn corruption_is_checked_before_even_trying_to_create_a_restore_destination() {
    let fixture = Fixture::new();
    let (vault, _, mut bytes) = fixture.vault("corrupt-source.bin");
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&vault, &bytes).unwrap();
    // A missing destination parent would yield NotFound if creation came first.
    let destination = fixture.join("absent-parent/plaintext.exe");
    assert_eq!(
        restore_quarantine(&vault, Some(&destination))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(!destination.exists());
    assert_eq!(fs::read(&vault).unwrap(), bytes);
}

struct ReadOnlyFile(PathBuf, fs::Permissions);
impl ReadOnlyFile {
    fn new(path: &Path) -> Self {
        let original = fs::metadata(path).unwrap().permissions();
        let mut readonly = original.clone();
        readonly.set_readonly(true);
        fs::set_permissions(path, readonly).unwrap();
        Self(path.to_owned(), original)
    }
}
impl Drop for ReadOnlyFile {
    fn drop(&mut self) {
        if let Err(error) = fs::set_permissions(&self.0, self.1.clone())
            && !std::thread::panicking()
        {
            panic!("permission cleanup failed: {error}");
        }
    }
}

#[cfg(windows)]
#[test]
fn reviewed_windows_sources_keep_attributes_on_failure_and_quarantine_on_retry() {
    use std::io::Write;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    let fixture = Fixture::new();
    let directory = fixture.join("vault");
    // All combinations of read-only, hidden and system.
    for attributes in 1..=7 {
        let source = fixture.join(&format!("attributes-{attributes}.txt"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .attributes(attributes)
            .open(&source)
            .unwrap();
        file.write_all(CONTENT).unwrap();
        drop(file);
        let digest = sha256_file(&source).unwrap();
        let before = fs::metadata(&source).unwrap().file_attributes();
        assert_eq!(before & 7, attributes);
        assert!(quarantine_file_checked(&source, &directory, &"0".repeat(64)).is_err());
        assert_eq!(fs::metadata(&source).unwrap().file_attributes(), before);
        assert_eq!(fs::read(&source).unwrap(), CONTENT);
        let vault = quarantine_file_checked(&source, &directory, &digest).unwrap();
        assert!(!source.exists());
        restore_quarantine(&vault, None).unwrap();
        assert_eq!(fs::read(&source).unwrap(), CONTENT);
        delete_quarantine(&vault).unwrap();
    }
}

#[test]
fn read_only_vaults_remain_inspectable_and_restore_never_overwrites() {
    let fixture = Fixture::new();
    let source = fixture.join("readonly.txt");
    fs::write(&source, CONTENT).unwrap();
    let digest = sha256_file(&source).unwrap();
    let vault = quarantine_file_checked(&source, &fixture.join("vault"), &digest).unwrap();
    let vault_protection = ReadOnlyFile::new(&vault);
    assert_eq!(
        read_quarantine_for_inspection(&vault, &digest)
            .unwrap()
            .preview,
        CONTENT
    );
    let existing = fixture.join("existing.txt");
    fs::write(&existing, b"preserve existing destination").unwrap();
    let existing_protection = ReadOnlyFile::new(&existing);
    assert!(restore_quarantine(&vault, Some(&existing)).is_err());
    assert_eq!(
        fs::read(&existing).unwrap(),
        b"preserve existing destination"
    );
    #[cfg(windows)]
    assert!(delete_quarantine(&vault).is_err());
    drop(existing_protection);
    restore_quarantine(&vault, None).unwrap();
    assert_eq!(fs::read(&source).unwrap(), CONTENT);
    drop(vault_protection);
    delete_quarantine(&vault).unwrap();
}

#[test]
fn integrity_detects_same_size_tampering_and_never_reanchors_existing_manifests() {
    let fixture = Fixture::new();
    let database = fixture.join("feeds.vdb");
    let manifest = fixture.join("feeds.manifest");
    fs::write(&database, CONTENT).unwrap();
    let pin = sha256_file(&database).unwrap();
    write_database_manifest(&database, &manifest).unwrap();
    let original = fs::read(&manifest).unwrap();
    let protection = ReadOnlyFile::new(&manifest);
    assert_eq!(
        verify_database_manifest(&database, &manifest)
            .unwrap()
            .state,
        IntegrityState::Verified
    );
    assert!(write_database_manifest(&database, &manifest).is_err());
    assert_eq!(fs::read(&manifest).unwrap(), original);
    let mut changed = CONTENT.to_vec();
    changed[0] ^= 1;
    fs::write(&database, changed).unwrap();
    assert_eq!(
        verify_file(&database, Some(&pin.to_uppercase()))
            .unwrap()
            .state,
        IntegrityState::Mismatch
    );
    assert_eq!(
        verify_database_manifest(&database, &manifest)
            .unwrap()
            .state,
        IntegrityState::Mismatch
    );
    drop(protection);
    for bytes in [
        vec![b'x'; 129],
        vec![0xff; 128],
        format!("VIGORM1\n{pin}\nextra").into_bytes(),
        format!("VIGORM1\n{pin}\n\n").into_bytes(),
    ] {
        fs::write(&manifest, &bytes).unwrap();
        assert!(verify_database_manifest(&database, &manifest).is_err());
        assert_eq!(fs::read(&manifest).unwrap(), bytes);
    }
}

#[test]
fn invalid_pins_fail_before_file_access_and_oversized_sources_are_never_removed() {
    let fixture = Fixture::new();
    for pin in [
        String::new(),
        "0".repeat(63),
        "g".repeat(64),
        "a".repeat(65),
        "é".repeat(32),
        format!("{}\n", "a".repeat(63)),
    ] {
        assert_eq!(
            verify_file(fixture.join("absent"), Some(&pin))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(read_quarantine_for_inspection(&fixture.join("absent.vq"), &pin).is_err());
    }
    let source = fixture.sparse_file("oversized.bin", 512 * 1024 * 1024 + 1);
    assert_eq!(
        quarantine_file_checked(&source, &fixture.join("unused"), &"0".repeat(64))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(fs::metadata(&source).unwrap().len(), 512 * 1024 * 1024 + 1);
    assert!(!fixture.join("unused").exists());
}

#[test]
fn invalid_restore_destinations_preserve_verified_container_and_existing_files() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("destination-source.bin");
    let root = fs::canonicalize(&fixture.0).unwrap();
    let separator = std::path::MAIN_SEPARATOR;
    let mut destinations = vec![
        PathBuf::from("relative.bin"),
        root.ancestors().last().unwrap().to_path_buf(),
        // Joining a verbatim Windows path normalizes traversal before the API
        // sees it. Construct the untrusted path without PathBuf::push/join.
        PathBuf::from(format!(
            "{}{separator}missing{separator}..{separator}escape.bin",
            root.display()
        )),
        root.join("nul\0name.bin"),
    ];
    #[cfg(windows)]
    for name in ["report.txt:stream", "NUL.txt", "COM1", "tail.", "tail "] {
        destinations.push(root.join(name));
    }
    for destination in destinations.drain(..) {
        assert!(
            restore_quarantine(&vault, Some(&destination)).is_err(),
            "accepted invalid destination {destination:?}"
        );
        assert_eq!(fs::read(&vault).unwrap(), original);
    }
    assert!(!fixture.join("destination-source.bin").exists());
    assert!(!fixture.join("escape.bin").exists());
    assert_eq!(
        read_quarantine_for_inspection(&vault, &digest)
            .unwrap()
            .preview,
        CONTENT
    );
    let destination = fixture.join("valid-restored.bin");
    restore_quarantine(&vault, Some(&destination)).unwrap();
    assert_eq!(fs::read(destination).unwrap(), CONTENT);
}

#[cfg(windows)]
#[test]
fn exclusively_locked_vault_operations_fail_without_creating_or_deleting_files() {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};

    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("locked-source.bin");
    let destination = fixture.join("locked-restored.bin");
    let lock = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&vault)
        .unwrap();
    assert!(inspect_quarantine(&vault).is_err());
    assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
    assert!(restore_quarantine(&vault, Some(&destination)).is_err());
    assert!(delete_quarantine(&vault).is_err());
    assert!(!destination.exists());
    assert!(!fixture.join("locked-source.bin").exists());
    drop(lock);
    assert_eq!(fs::read(&vault).unwrap(), original);
    restore_quarantine(&vault, Some(&destination)).unwrap();
    assert_eq!(fs::read(destination).unwrap(), CONTENT);
    delete_quarantine(&vault).unwrap();
}

#[cfg(any(windows, unix))]
#[test]
fn database_manifest_creation_rejects_link_ancestors_on_both_input_and_output() {
    let fixture = Fixture::new();
    let real = fixture.join("real");
    fs::create_dir(&real).unwrap();
    let database = real.join("feeds.vdb");
    let manifest = real.join("feeds.manifest");
    fs::write(&database, CONTENT).unwrap();
    write_database_manifest(&database, &manifest).unwrap();
    let original = fs::read(&manifest).unwrap();
    let alias = fixture.join("alias");
    #[cfg(windows)]
    {
        let result =
            std::process::Command::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]))
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&alias)
                .arg(&real)
                .output()
                .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let output_alias = alias.join("new.manifest");
    let input_alias = alias.join("feeds.vdb");
    let direct_output = fixture.join("new.manifest");
    let output_result = write_database_manifest(&database, &output_alias);
    let input_result = write_database_manifest(&input_alias, &direct_output);
    assert!(verify_database_manifest(&input_alias, &manifest).is_err());
    assert!(verify_database_manifest(&database, alias.join("feeds.manifest")).is_err());
    // Remove only the alias itself, before checking results or fixture cleanup.
    #[cfg(windows)]
    fs::remove_dir(&alias).unwrap();
    #[cfg(unix)]
    fs::remove_file(&alias).unwrap();
    assert!(
        output_result.is_err(),
        "manifest was written through a link"
    );
    assert!(
        input_result.is_err(),
        "linked database was used to create a pin"
    );
    assert!(!real.join("new.manifest").exists());
    assert!(!direct_output.exists());
    assert_eq!(fs::read(database).unwrap(), CONTENT);
    assert_eq!(fs::read(manifest).unwrap(), original);
}

#[test]
fn forged_structurally_valid_containers_cannot_authorize_permanent_deletion() {
    let fixture = Fixture::new();
    let (vault, _, original) = fixture.vault("delete-source.txt");
    for offset in [13, 44, 49, 64] {
        let mut forged = original.clone();
        forged[offset] ^= 1;
        fs::write(&vault, &forged).unwrap();
        assert!(inspect_quarantine(&vault).is_err());
        assert_eq!(
            delete_quarantine(&vault).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read(&vault).unwrap(), forged);
    }
    let mut payload_forgery = original.clone();
    *payload_forgery.last_mut().unwrap() ^= 1;
    fs::write(&vault, &payload_forgery).unwrap();
    // Listing must verify payload integrity even when the header is valid.
    assert!(inspect_quarantine(&vault).is_err());
    assert!(delete_quarantine(&vault).is_err());
    assert_eq!(fs::read(&vault).unwrap(), payload_forgery);
    fs::write(&vault, &original).unwrap();
    delete_quarantine(&vault).unwrap();
    assert!(!vault.exists());
}

#[test]
fn repeated_success_and_failure_paths_release_all_vault_and_directory_handles() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("release-source.txt");
    let destination = fixture.join("restored.txt");
    let mut corrupt = original.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    for _ in 0..64 {
        fs::write(&vault, &original).unwrap();
        assert_eq!(
            read_quarantine_for_inspection(&vault, &digest)
                .unwrap()
                .preview,
            CONTENT
        );
        restore_quarantine(&vault, Some(&destination)).unwrap();
        fs::remove_file(&destination).unwrap();
        fs::write(&vault, &corrupt).unwrap();
        assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
        assert!(restore_quarantine(&vault, Some(&destination)).is_err());
        assert!(delete_quarantine(&vault).is_err());
        assert!(!destination.exists());
    }
    let moved = fixture.join("moved-vault");
    fs::rename(fixture.join("vault"), &moved).unwrap();
    fs::remove_file(moved.join(vault.file_name().unwrap())).unwrap();
    fs::remove_dir(moved).unwrap();
}

#[test]
fn long_unicode_paths_round_trip_without_truncation_or_partial_files() {
    let fixture = Fixture::new();
    let mut parent = fs::canonicalize(&fixture.0).unwrap();
    for _ in 0..8 {
        parent.push("длинный-путь-ordinary-0123456789");
    }
    fs::create_dir_all(&parent).unwrap();
    let source = parent.join("文件-отчёт.txt");
    fs::write(&source, CONTENT).unwrap();
    let digest = sha256_file(&source).unwrap();
    let vault = quarantine_file_checked(&source, &parent.join("vault"), &digest).unwrap();
    assert_eq!(inspect_quarantine(&vault).unwrap().original_path, source);
    assert_eq!(
        read_quarantine_for_inspection(&vault, &digest)
            .unwrap()
            .preview,
        CONTENT
    );
    restore_quarantine(&vault, None).unwrap();
    assert_eq!(fs::read(&source).unwrap(), CONTENT);
    delete_quarantine(&vault).unwrap();
}

#[cfg(windows)]
#[test]
fn read_only_handles_deny_in_place_tampering_and_leaf_replacement_until_released() {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    use vigor_scanner::hardening::open_read_only_regular;

    let fixture = Fixture::new();
    let source = fixture.join("immutable.txt");
    let replacement = fixture.join("replacement.txt");
    fs::write(&source, CONTENT).unwrap();
    fs::write(&replacement, b"ordinary replacement").unwrap();
    let handle = open_read_only_regular(&source).unwrap();
    assert!(
        OpenOptions::new()
            .write(true)
            .share_mode(7)
            .open(&source)
            .is_err()
    );
    assert!(fs::rename(&source, fixture.join("moved.txt")).is_err());
    assert!(fs::remove_file(&source).is_err());
    assert!(fs::rename(&replacement, &source).is_err());
    assert_eq!(fs::read(&source).unwrap(), CONTENT);
    drop(handle);
    fs::remove_file(&source).unwrap();
    fs::rename(&replacement, &source).unwrap();
    assert_eq!(fs::read(&source).unwrap(), b"ordinary replacement");
}

#[cfg(windows)]
#[test]
fn administrative_share_aliases_preserve_protection_without_resolving_network_paths() {
    use vigor_scanner::hardening::is_protected_system_path_under;

    let local_root = Path::new(r"C:\VigorSyntheticWindows");
    let roots = [
        local_root,
        Path::new(r"\\localhost\C$\VigorSyntheticWindows"),
        Path::new(r"\\?\UNC\localhost\c$\VigorSyntheticWindows"),
    ];
    for root in roots {
        for alias in [
            r"C:\VigorSyntheticWindows",
            r"\\localhost\C$\VigorSyntheticWindows",
            r"\\127.0.0.1\c$\VigorSyntheticWindows",
            r"\\?\UNC\localhost\C$\VigorSyntheticWindows",
            r"\\localhost\ADMIN$",
            r"\\?\UNC\localhost\admin$",
        ] {
            for protected in [
                "System32",
                "SysWOW64",
                "Sysnative",
                "WinSxS",
                "Boot",
                "Drivers",
            ] {
                let path = Path::new(alias).join(protected).join("absent.bin");
                // Every case must return from its lexical protection check.
                // Never connect to a share, create a file or mutate Windows.
                assert!(
                    is_protected_system_path_under(&path, root),
                    "{path:?}, {root:?}"
                );
            }
        }
    }
}

#[cfg(windows)]
#[test]
fn protected_windows_aliases_include_sysnative_and_both_unc_prefix_spellings() {
    use vigor_scanner::hardening::is_protected_system_path_under;

    for (root, path) in [
        (
            r"C:\VigorSyntheticWindows",
            r"C:\VigorSyntheticWindows\Sysnative\absent.bin",
        ),
        (
            r"\\localhost\VigorAudit\Windows",
            r"\\?\UNC\localhost\VigorAudit\Windows\WinSxS\absent.bin",
        ),
        (
            r"\\?\UNC\localhost\VigorAudit\Windows",
            r"\\localhost\VigorAudit\Windows\SYSTEM32\absent.bin",
        ),
    ] {
        assert!(
            is_protected_system_path_under(Path::new(path), Path::new(root)),
            "{path}"
        );
    }
}

#[cfg(any(windows, unix))]
#[test]
fn missing_restore_leaves_cannot_bypass_a_resolved_protected_root_alias() {
    use vigor_scanner::hardening::is_protected_system_path_under;

    let fixture = Fixture::new();
    let real = fixture.join("SyntheticWindows");
    fs::create_dir_all(real.join("System32")).unwrap();
    let alias = fixture.join("WindowsAlias");
    #[cfg(windows)]
    {
        let result =
            std::process::Command::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]))
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&alias)
                .arg(&real)
                .output()
                .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let alias_root = is_protected_system_path_under(&real.join("System32/absent.bin"), &alias);
    let alias_target = is_protected_system_path_under(&alias.join("System32/absent.bin"), &real);
    #[cfg(windows)]
    fs::remove_dir(&alias).unwrap();
    #[cfg(unix)]
    fs::remove_file(&alias).unwrap();
    assert!(
        alias_root,
        "missing leaf discarded the resolved Windows root"
    );
    assert!(
        alias_target,
        "missing leaf discarded the resolved destination parent"
    );
    assert!(!real.join("System32/absent.bin").exists());
}

#[cfg(windows)]
#[test]
fn alternate_streams_cannot_impersonate_vault_files_or_database_manifests() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("stream-source.txt");
    let carrier = fixture.join("carrier.vq");
    fs::write(&carrier, CONTENT).unwrap();
    let stream = PathBuf::from(format!("{}:hidden.vq", carrier.display()));
    fs::write(&stream, &original).unwrap();
    let destination = fixture.join("stream-restored.txt");
    assert!(inspect_quarantine(&stream).is_err());
    assert!(read_quarantine_for_inspection(&stream, &digest).is_err());
    assert!(restore_quarantine(&stream, Some(&destination)).is_err());
    assert!(delete_quarantine(&stream).is_err());
    assert!(!destination.exists());
    assert_eq!(fs::read(&carrier).unwrap(), CONTENT);
    assert_eq!(fs::read(&stream).unwrap(), original);

    let database = fixture.join("feeds.vdb");
    let manifest = fixture.join("feeds.manifest");
    fs::write(&database, CONTENT).unwrap();
    write_database_manifest(&database, &manifest).unwrap();
    let manifest_bytes = fs::read(&manifest).unwrap();
    let manifest_stream = PathBuf::from(format!("{}:pin", manifest.display()));
    fs::write(&manifest_stream, &manifest_bytes).unwrap();
    assert!(verify_database_manifest(&database, &manifest_stream).is_err());
    assert!(write_database_manifest(&database, &manifest_stream).is_err());
    let new_stream = PathBuf::from(format!("{}:new-pin", manifest.display()));
    assert!(write_database_manifest(&database, &new_stream).is_err());
    assert!(!new_stream.exists());
    assert!(verify_file(&manifest_stream, None).is_err());
    assert_eq!(fs::read(&manifest_stream).unwrap(), manifest_bytes);
    assert_eq!(fs::read(&manifest).unwrap(), manifest_bytes);
    assert_eq!(fs::read(&vault).unwrap(), original);
}

#[cfg(windows)]
#[test]
fn ambiguous_windows_storage_paths_are_rejected_before_io_or_creation() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("alias-source.txt");
    for suffix in [".", " ", ". "] {
        let alias = PathBuf::from(format!("{}{suffix}", vault.display()));
        assert!(inspect_quarantine(&alias).is_err(), "accepted {alias:?}");
        assert!(read_quarantine_for_inspection(&alias, &digest).is_err());
        assert!(restore_quarantine(&alias, None).is_err());
        assert!(delete_quarantine(&alias).is_err());
        assert_eq!(fs::read(&vault).unwrap(), original);
    }
    let database = fixture.join("feeds.vdb");
    fs::write(&database, CONTENT).unwrap();
    for name in ["new.manifest.", "new.manifest ", "NUL", "COM1.txt"] {
        assert!(write_database_manifest(&database, fixture.join(name)).is_err());
    }
    assert!(!fixture.join("new.manifest").exists());
    assert!(!fixture.join("alias-source.txt").exists());
}

#[cfg(any(windows, unix))]
#[test]
fn direct_integrity_checks_reject_directory_aliases_and_release_ancestor_handles() {
    let fixture = Fixture::new();
    let real = fixture.join("real");
    fs::create_dir(&real).unwrap();
    let database = real.join("feeds.vdb");
    fs::write(&database, CONTENT).unwrap();
    let digest = sha256_file(&database).unwrap();
    let alias = fixture.join("alias");
    #[cfg(windows)]
    {
        let result =
            std::process::Command::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]))
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&alias)
                .arg(&real)
                .output()
                .unwrap();
        assert!(result.status.success());
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let aliased = alias.join("feeds.vdb");
    let hashed = sha256_file(&aliased);
    let verified = verify_file(&aliased, Some(&digest));
    #[cfg(windows)]
    fs::remove_dir(&alias).unwrap();
    #[cfg(unix)]
    fs::remove_file(&alias).unwrap();
    assert!(hashed.is_err(), "hashed through a directory link");
    assert!(verified.is_err(), "verified a pin through a directory link");
    assert_eq!(fs::read(&database).unwrap(), CONTENT);
    assert_eq!(
        verify_file(&database, Some(&digest)).unwrap().state,
        IntegrityState::Verified
    );
    let moved = fixture.join("moved");
    fs::rename(&real, &moved).unwrap();
    assert_eq!(fs::read(moved.join("feeds.vdb")).unwrap(), CONTENT);
}

#[cfg(windows)]
#[test]
fn quarantine_keeps_the_verified_container_exclusive_until_the_source_is_removed() {
    use std::{
        fs::OpenOptions,
        os::windows::fs::OpenOptionsExt,
        time::{Duration, Instant},
    };

    let fixture = Fixture::new();
    let source = fixture.join("streamed-source.bin");
    File::create(&source)
        .unwrap()
        .set_len(8 * 1024 * 1024)
        .unwrap();
    let digest = sha256_file(&source).unwrap();
    let directory = fixture.join("vault");
    fs::create_dir(&directory).unwrap();
    let source_path = source.clone();
    let vault_directory = directory.clone();
    let operation = std::thread::spawn(move || {
        quarantine_file_checked(&source_path, &vault_directory, &digest)
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut observed_exclusive = false;
    let mut opened_before_removal = false;
    while !operation.is_finished() && Instant::now() < deadline {
        for item in fs::read_dir(&directory).unwrap() {
            let path = item.unwrap().path();
            match OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(7)
                .open(path)
            {
                Ok(handle) => {
                    opened_before_removal |= source.exists();
                    drop(handle);
                }
                Err(_) => observed_exclusive = true,
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let vault = operation.join().unwrap().unwrap();
    assert!(
        observed_exclusive,
        "did not observe an active quarantine write"
    );
    assert!(
        !opened_before_removal,
        "container became writable while the source still existed"
    );
    assert!(!source.exists());
    let entry = inspect_quarantine(&vault).unwrap();
    assert_eq!(entry.size, 8 * 1024 * 1024);
    restore_quarantine(&vault, None).unwrap();
    assert_eq!(sha256_file(&source).unwrap(), entry.sha256);
    delete_quarantine(&vault).unwrap();
}

#[cfg(windows)]
#[test]
fn unc_header_prefixes_are_checked_without_treating_hosts_or_shares_as_dos_devices() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("unc-source.txt");
    for path in [
        r"\\server:stream\share\leaf.txt",
        r"\\server\share:stream\leaf.txt",
        r"\\?\UNC\server\share.\leaf.txt",
        r"\\?\UNC\server\share \leaf.txt",
        r"\\?\UNC\server\..\leaf.txt",
    ] {
        assert_rejected(
            &fixture,
            &vault,
            &digest,
            &with_path(&original, path.as_bytes()),
        );
    }
    // These are valid remote names, not local DOS device filenames. A forged
    // replacement path still fails header authentication before any I/O.
    for path in [r"\\aux\NUL\leaf.txt", r"\\?\UNC\con\COM1\leaf.txt"] {
        fs::write(&vault, with_path(&original, path.as_bytes())).unwrap();
        assert!(inspect_quarantine(&vault).is_err());
        assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
        assert_eq!(
            fs::read(&vault).unwrap(),
            with_path(&original, path.as_bytes())
        );
    }
    assert!(!fixture.join("unc-source.txt").exists());
}

#[cfg(windows)]
#[test]
fn locked_sources_fail_before_creating_vault_directories_and_can_be_retried() {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};

    let fixture = Fixture::new();
    let source = fixture.join("locked-отчёт\u{202e}.txt");
    fs::write(&source, CONTENT).unwrap();
    let digest = sha256_file(&source).unwrap();
    let directory = fixture.join("not-created/nested/vault");
    let lock = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&source)
        .unwrap();
    let result = quarantine_file_checked(&source, &directory, &digest);
    drop(lock);
    assert!(result.is_err());
    assert!(
        !fixture.join("not-created").exists(),
        "a rejected source open created vault directories"
    );
    assert_eq!(fs::read(&source).unwrap(), CONTENT);
    let vault = quarantine_file_checked(&source, &directory, &digest).unwrap();
    assert!(!source.exists());
    restore_quarantine(&vault, None).unwrap();
    assert_eq!(fs::read(&source).unwrap(), CONTENT);
    delete_quarantine(&vault).unwrap();
    fs::rename(directory, fixture.join("released-vault")).unwrap();
}

#[test]
fn legacy_path_validation_rejects_ambiguous_names_without_header_authentication() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("legacy-path-source.txt");
    let legacy = legacy_versioned(&original);
    let root = fs::canonicalize(&fixture.0).unwrap();
    let separator = std::path::MAIN_SEPARATOR;
    let mut paths = vec![
        Vec::new(),
        vec![0xff],
        b"relative.txt".to_vec(),
        format!("{}{separator}nul\0name.txt", root.display()).into_bytes(),
    ];
    for suffix in [
        format!("child{separator}..{separator}victim.txt"),
        format!(".{separator}victim.txt"),
        format!("victim.txt{separator}."),
        format!("victim.txt{separator}"),
    ] {
        paths.push(format!("{}{separator}{suffix}", root.display()).into_bytes());
    }
    #[cfg(windows)]
    for name in [
        "NUL.txt",
        "CON .txt",
        "COM¹.log",
        "lpt³.bin",
        "CONOUT$",
        "tail.",
        "tail ",
        "stream.txt:payload",
        "wild?.txt",
        "line\nname",
    ] {
        paths.push(format!("{}{separator}{name}", root.display()).into_bytes());
    }
    for path in paths {
        assert_rejected(&fixture, &vault, &digest, &with_path(&legacy, &path));
    }
    fs::write(&vault, &legacy).unwrap();
    assert_eq!(
        read_quarantine_for_inspection(&vault, &digest)
            .unwrap()
            .preview,
        CONTENT
    );
    restore_quarantine(&vault, None).unwrap();
    assert_eq!(
        fs::read(fixture.join("legacy-path-source.txt")).unwrap(),
        CONTENT
    );
}

#[test]
fn legacy_versioned_metadata_checks_bounds_and_preserves_read_only_unicode_evidence() {
    let fixture = Fixture::new();
    let name = "счёт-文件-\u{202e}.txt";
    let source_path = fs::canonicalize(&fixture.0).unwrap().join(name);
    let (vault, digest, original) = fixture.vault(name);
    let legacy = legacy_versioned(&original);
    let metadata = FIXED + path_length(&legacy);
    for timestamp in [0u64, 1, 253_402_300_799_999] {
        for score in [0, 100, 255] {
            let mut bytes = legacy.clone();
            bytes[metadata + 4..metadata + 12].copy_from_slice(&timestamp.to_le_bytes());
            bytes[metadata + 12] = score;
            fs::write(&vault, &bytes).unwrap();
            let protection = ReadOnlyFile::new(&vault);
            let entry = inspect_quarantine(&vault).unwrap();
            assert_eq!(entry.quarantined_at_unix_ms, Some(timestamp));
            assert_eq!(entry.reviewed_score, (score != 255).then_some(score));
            assert_eq!(entry.original_path, source_path);
            assert_eq!(
                read_quarantine_for_inspection(&vault, &digest)
                    .unwrap()
                    .preview,
                CONTENT
            );
            let destination = fixture.join(&format!("restored-{timestamp}-{score}.txt"));
            restore_quarantine(&vault, Some(&destination)).unwrap();
            assert_eq!(fs::read(destination).unwrap(), CONTENT);
            assert!(delete_quarantine(&vault).is_err());
            assert_eq!(fs::read(&vault).unwrap(), bytes);
            drop(protection);
        }
    }
    for score in 101..=254 {
        let mut bytes = legacy.clone();
        bytes[metadata + 12] = score;
        assert_rejected(&fixture, &vault, &digest, &bytes);
    }
    for timestamp in [253_402_300_800_000u64, u64::MAX] {
        let mut bytes = legacy.clone();
        bytes[metadata + 4..metadata + 12].copy_from_slice(&timestamp.to_le_bytes());
        assert_rejected(&fixture, &vault, &digest, &bytes);
    }
    assert!(!fixture.join(name).exists());
}

#[test]
fn spliced_valid_headers_and_ciphertexts_never_publish_or_delete_unverified_evidence() {
    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("spliced-first.txt");
    let (_, other_digest, donor) = fixture.vault("spliced-second-文件\u{202e}.txt");
    assert_eq!(digest, other_digest);
    let original_payload = FIXED + path_length(&original) + METADATA + HEADER_AUTH;
    let donor_payload = FIXED + path_length(&donor) + METADATA + HEADER_AUTH;
    for (header, ciphertext) in [
        (&original[..original_payload], &donor[donor_payload..]),
        (&donor[..donor_payload], &original[original_payload..]),
    ] {
        let bytes = [header, ciphertext].concat();
        fs::write(&vault, &bytes).unwrap();
        // Even a complete valid header cannot make transplanted ciphertext
        // healthy: listing now verifies the whole payload as well.
        assert!(inspect_quarantine(&vault).is_err());
        assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
        let destination = fixture.join("spliced-restore.txt");
        assert!(restore_quarantine(&vault, Some(&destination)).is_err());
        assert!(delete_quarantine(&vault).is_err());
        assert!(!destination.exists());
        assert_eq!(fs::read(&vault).unwrap(), bytes);
    }
    fs::write(&vault, &original).unwrap();
    restore_quarantine(&vault, None).unwrap();
    assert_eq!(
        fs::read(fixture.join("spliced-first.txt")).unwrap(),
        CONTENT
    );
}

#[test]
fn empty_and_chunk_boundary_payloads_round_trip_and_verify_beyond_the_preview() {
    let fixture = Fixture::new();
    for size in [0, 1, 4096, 4097, 65535, 65536, 65537, 131075] {
        let source = fixture.join(&format!("boundary-{size}-文件\u{202e}.bin"));
        let content = vec![0xa7; size];
        fs::write(&source, &content).unwrap();
        let digest = sha256_file(&source).unwrap();
        let vault = quarantine_file_checked(&source, &fixture.join("vault"), &digest).unwrap();
        let inspected = read_quarantine_for_inspection(&vault, &digest).unwrap();
        assert_eq!(inspected.entry.size, size as u64);
        assert_eq!(inspected.bytes.unwrap(), content);
        assert_eq!(inspected.preview, content[..size.min(4096)]);
        assert!(!source.exists());
        if size > 4096 {
            let original = fs::read(&vault).unwrap();
            let mut corrupt = original.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            fs::write(&vault, &corrupt).unwrap();
            assert!(inspect_quarantine(&vault).is_err());
            assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
            assert!(restore_quarantine(&vault, None).is_err());
            assert!(delete_quarantine(&vault).is_err());
            assert!(!source.exists());
            assert_eq!(fs::read(&vault).unwrap(), corrupt);
            fs::write(&vault, original).unwrap();
        }
        restore_quarantine(&vault, None).unwrap();
        assert_eq!(fs::read(&source).unwrap(), content);
        delete_quarantine(&vault).unwrap();
    }
}

#[test]
fn manifest_prefix_fuzz_and_each_digest_nibble_change_never_reanchor_the_database() {
    let fixture = Fixture::new();
    let database = fixture.join("feeds-文件\u{202e}.vdb");
    let manifest = fixture.join("feeds.manifest");
    fs::write(&database, CONTENT).unwrap();
    write_database_manifest(&database, &manifest).unwrap();
    let original = fs::read(&manifest).unwrap();
    // The final newline is optional; every shorter prefix loses digest bytes.
    for length in 0..original.len() - 1 {
        fs::write(&manifest, &original[..length]).unwrap();
        assert!(verify_database_manifest(&database, &manifest).is_err());
        assert_eq!(fs::read(&manifest).unwrap(), original[..length]);
    }
    for offset in 8..72 {
        let mut bytes = original.clone();
        bytes[offset] = if bytes[offset] == b'0' { b'1' } else { b'0' };
        fs::write(&manifest, &bytes).unwrap();
        assert_eq!(
            verify_database_manifest(&database, &manifest)
                .unwrap()
                .state,
            IntegrityState::Mismatch
        );
        assert!(write_database_manifest(&database, &manifest).is_err());
        assert_eq!(fs::read(&manifest).unwrap(), bytes);
        assert_eq!(fs::read(&database).unwrap(), CONTENT);
    }
    fs::write(&manifest, original).unwrap();
    assert_eq!(
        verify_database_manifest(&database, &manifest)
            .unwrap()
            .state,
        IntegrityState::Verified
    );
}

#[test]
fn scanner_artifacts_do_not_embed_vendor_indicator_plaintext() {
    let probe = vigor_scanner::masked_bytes!([49, 59, 41, 42, 63, 40, 41, 49, 35]);
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_vigor_scanner"));
    let mut artifacts = vec![binary.clone(), std::env::current_exe().unwrap()];
    let dependencies = binary.parent().unwrap().join("deps");
    for library in fs::read_dir(dependencies).unwrap() {
        let path = library.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy();
        if name.starts_with("libvigor_scanner-") && name.ends_with(".rlib") {
            artifacts.push(path);
        }
    }
    for artifact in artifacts {
        let bytes = fs::read(&artifact).unwrap();
        assert!(
            !bytes
                .windows(probe.len())
                .any(|window| window.eq_ignore_ascii_case(probe)),
            "indicator plaintext was found in {}",
            artifact.display()
        );
    }
}

#[cfg(windows)]
#[test]
fn drive_relative_storage_paths_are_rejected_before_accessing_any_file() {
    use vigor_scanner::hardening::reject_link_ancestors;

    let fixture = Fixture::new();
    let (vault, digest, original) = fixture.vault("drive-relative-source.txt");
    let absolute = fs::canonicalize(&vault).unwrap();
    let drive = match absolute.components().next().unwrap() {
        std::path::Component::Prefix(prefix) => match prefix.kind() {
            std::path::Prefix::VerbatimDisk(drive) | std::path::Prefix::Disk(drive) => {
                char::from(drive)
            }
            _ => panic!("the workspace must be on a local drive"),
        },
        _ => panic!("the workspace must be absolute"),
    };
    for path in [
        PathBuf::from(format!("{drive}:")),
        PathBuf::from(format!("{drive}:item.vq")),
        PathBuf::from(format!("{drive}:vault/item.vq")),
        // A rooted path without a volume is also relative to process state.
        PathBuf::from(r"\item.vq"),
        PathBuf::from("/vault/item.vq"),
    ] {
        assert!(reject_link_ancestors(&path).is_err(), "accepted {path:?}");
        assert!(sha256_file(&path).is_err());
        assert!(inspect_quarantine(&path).is_err());
        assert!(read_quarantine_for_inspection(&path, &digest).is_err());
        assert!(restore_quarantine(&path, None).is_err());
        assert!(delete_quarantine(&path).is_err());
        assert!(quarantine_file_checked(&vault, &path, &digest).is_err());
        assert!(write_database_manifest(&vault, &path).is_err());
    }
    assert_eq!(fs::read(&vault).unwrap(), original);
    assert_eq!(
        read_quarantine_for_inspection(&vault, &digest)
            .unwrap()
            .bytes
            .unwrap(),
        CONTENT
    );
}

#[cfg(windows)]
#[test]
fn direct_read_only_opens_reject_streams_and_ambiguous_windows_names() {
    use vigor_scanner::hardening::open_read_only_regular;

    let fixture = Fixture::new();
    let source = fixture.join("ordinary.txt");
    fs::write(&source, CONTENT).unwrap();
    let stream = PathBuf::from(format!("{}:hidden", source.display()));
    fs::write(&stream, b"ordinary alternate stream").unwrap();
    let aliases = [
        stream.clone(),
        PathBuf::from(format!("{}.", source.display())),
        PathBuf::from(format!("{} ", source.display())),
        PathBuf::from(r"C:ordinary.txt"),
        PathBuf::from(r"\ordinary.txt"),
        PathBuf::from(r"\\.\pipe\vigor-audit-must-not-open"),
        fixture.join("NUL.txt"),
        fixture.join("COM1.txt"),
    ];
    for alias in aliases {
        assert!(
            open_read_only_regular(&alias).is_err(),
            "read-only guard accepted a storage alias: {alias:?}"
        );
    }
    let mut input = open_read_only_regular(&source).unwrap();
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut input, &mut bytes).unwrap();
    assert_eq!(bytes, CONTENT);
    drop(input);
    assert_eq!(fs::read(&stream).unwrap(), b"ordinary alternate stream");
    fs::rename(&source, fixture.join("released.txt")).unwrap();
}

#[cfg(windows)]
#[test]
fn protected_paths_conservatively_cover_unicode_case_spellings_and_missing_leaves() {
    use vigor_scanner::hardening::is_protected_system_path_under;

    let fixture = Fixture::new();
    let root = fixture.join("SyntheticWindows");
    for relative in [
        "\u{17f}ystem32/absent.bin",
        "\u{17f}yswow64/absent.bin",
        "\u{17f}ysnative/absent.bin",
        "W\u{131}nSxS/absent.bin",
        "Dr\u{131}vers/absent.bin",
        "Temp/\u{17f}ervices.exe",
        "Temp/w\u{131}nlogon.exe",
    ] {
        let path = root.join(relative);
        assert!(
            is_protected_system_path_under(&path, &root),
            "unprotected Unicode case spelling: {path:?}"
        );
    }
    let unicode_root = fixture.join("W\u{131}ndow\u{17f}");
    assert!(is_protected_system_path_under(
        &fixture.join("WINDOWS/System32/absent.bin"),
        &unicode_root,
    ));
    for relative in ["System32-copy/ordinary.bin", "Temp/ordinary.txt"] {
        assert!(!is_protected_system_path_under(&root.join(relative), &root));
    }
    assert!(!root.exists());
    // Test a real non-ASCII root case alias with inert workspace files. The
    // conservative spellings above need not be aliases on every upcase table.
    let unicode_root = fixture.join("СистемаWindows");
    assert!(is_protected_system_path_under(
        &fixture.join("сИСТЕМАWINDOWS/System32/absent.bin"),
        &unicode_root,
    ));
    fs::create_dir_all(unicode_root.join("System32")).unwrap();
    fs::write(unicode_root.join("System32/ordinary.bin"), CONTENT).unwrap();
    let alias = fixture.join("сИСТЕМАWINDOWS/System32/ordinary.bin");
    assert_eq!(fs::read(&alias).unwrap(), CONTENT);
    assert!(is_protected_system_path_under(&alias, &unicode_root));
    for (windows, target) in [
        (
            r"\\сервер\Данные\Windows",
            r"\\СЕРВЕР\данные\Windows\System32\absent.bin",
        ),
        (
            r"\\wındows\audit\Windows",
            r"\\WINDOWS\audit\Windows\System32\absent.bin",
        ),
        (
            r"\\server\ſhare\Windows",
            r"\\?\UNC\server\SHARE\Windows\WinSxS\absent.bin",
        ),
    ] {
        assert!(is_protected_system_path_under(
            Path::new(target),
            Path::new(windows)
        ));
    }
}

#[cfg(windows)]
#[test]
fn manifest_pin_stays_immutable_until_database_verification_finishes() {
    use std::{
        fs::OpenOptions,
        os::windows::fs::OpenOptionsExt,
        time::{Duration, Instant},
    };

    let fixture = Fixture::new();
    let database = fixture.join("feeds.vdb");
    let manifest = fixture.join("feeds.manifest");
    File::create(&database)
        .unwrap()
        .set_len(8 * 1024 * 1024)
        .unwrap();
    write_database_manifest(&database, &manifest).unwrap();
    let original = fs::read(&manifest).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let writer = |path: &Path| OpenOptions::new().write(true).share_mode(7).open(path);
    let mut observed_verified_read = false;
    while Instant::now() < deadline && !observed_verified_read {
        let database_path = database.clone();
        let manifest_path = manifest.clone();
        let operation =
            std::thread::spawn(move || verify_database_manifest(database_path, manifest_path));
        let mut observed_database_read = false;
        let mut pin_was_mutable = false;
        let mut probe_error = None;
        while !operation.is_finished() && Instant::now() < deadline {
            match writer(&database) {
                Ok(probe) => drop(probe),
                Err(error) if error.raw_os_error() == Some(32) => {
                    match writer(&manifest) {
                        Err(error) if error.raw_os_error() == Some(32) => {
                            observed_database_read = true;
                        }
                        Ok(probe) => {
                            // Keep the writable pin open while checking that
                            // hashing still holds the database. Otherwise a
                            // completed verification could look like an early
                            // pin release between the two observations.
                            pin_was_mutable = match writer(&database) {
                                Err(error) if error.raw_os_error() == Some(32) => true,
                                Ok(probe) => {
                                    drop(probe);
                                    false
                                }
                                Err(error) => {
                                    probe_error = Some(error);
                                    false
                                }
                            };
                            drop(probe);
                        }
                        Err(error) => probe_error = Some(error),
                    }
                    break;
                }
                Err(error) => {
                    probe_error = Some(error);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // Join before asserting so no worker outlives its workspace fixture.
        let result = operation.join().unwrap();
        assert!(
            probe_error.is_none(),
            "writer probe failed: {probe_error:?}"
        );
        assert!(
            !pin_was_mutable,
            "manifest unlocked during database hashing"
        );
        match result {
            Ok(report) => {
                assert_eq!(report.state, IntegrityState::Verified);
                observed_verified_read = observed_database_read;
            }
            // A successful writer probe can briefly beat the verifier's
            // read-only open. Refusing that concurrent writer is correct;
            // retry only this collision, within the same bounded deadline.
            Err(error) if error.raw_os_error() == Some(32) && !observed_database_read => {}
            Err(error) => panic!("database verification failed: {error}"),
        }
    }
    assert!(
        observed_verified_read,
        "did not observe verified database hashing"
    );
    assert_eq!(fs::read(&manifest).unwrap(), original);
    fs::rename(&manifest, fixture.join("released.manifest")).unwrap();
    fs::rename(&database, fixture.join("released.vdb")).unwrap();
}

#[cfg(windows)]
#[test]
fn protected_installation_subtrees_cannot_become_the_configured_windows_root() {
    use vigor_scanner::hardening::is_protected_system_path_under;

    let windows = Path::new(r"C:\Windows");
    let cases = [
        (
            windows.join("System32"),
            windows.join(r"System32\unlisted-driver.dll"),
        ),
        (
            windows.join(r"System32\drivers"),
            windows.join(r"System32\drivers\etc\hosts"),
        ),
        (
            windows.join("SysWOW64"),
            windows.join(r"SysWOW64\ordinary.dll"),
        ),
        (
            windows.join("Sysnative"),
            windows.join(r"System32\ordinary.dll"),
        ),
        (
            windows.join("WinSxS"),
            windows.join(r"WinSxS\Manifests\ordinary.manifest"),
        ),
        (windows.join("Boot"), windows.join(r"Boot\ordinary.efi")),
    ];

    for (configured_root, protected_path) in cases {
        assert!(
            is_protected_system_path_under(&protected_path, &configured_root),
            "a protected path became writable when the configured root was {configured_root:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn protected_root_inference_covers_deep_aliases_without_blocking_ordinary_siblings() {
    use vigor_scanner::hardening::is_protected_system_path_under;

    let fixture = Fixture::new();
    let windows = fixture.join("SyntheticWindows");
    for subtree in [
        r"System32\drivers\etc",
        r"SysWOW64\configuration",
        r"Sysnative\drivers\etc",
        r"WinSxS\Manifests\nested",
        r"Boot\Resources\nested",
        r"Drivers\configuration",
        r"SYSTEM32. \drivers\etc",
        "\u{17f}ystem32\\drivers\\etc",
        "W\u{131}nSxS\\Manifests",
    ] {
        let configured_root = windows.join(subtree);
        for relative in [
            r"System32\unlisted.bin",
            r"SysWOW64\unlisted.bin",
            r"Sysnative\unlisted.bin",
            r"WinSxS\Manifests\unlisted.manifest",
            r"Boot\unlisted.efi",
            r"Drivers\unlisted.bin",
        ] {
            assert!(
                is_protected_system_path_under(&windows.join(relative), &configured_root),
                "{relative:?} escaped a deep configured root: {configured_root:?}"
            );
        }
        for relative in [r"Temp\ordinary.txt", r"System32-backup\ordinary.txt"] {
            assert!(
                !is_protected_system_path_under(&windows.join(relative), &configured_root),
                "ordinary sibling became protected: {relative:?}"
            );
        }
        assert!(!is_protected_system_path_under(
            &fixture.join(r"SyntheticWindows-copy\System32\ordinary.txt"),
            &configured_root,
        ));
    }
    assert!(!windows.exists());
}

#[cfg(windows)]
#[test]
fn protected_root_inference_follows_junctions_into_installation_subtrees() {
    use vigor_scanner::hardening::is_protected_system_path_under;

    let fixture = Fixture::new();
    let windows = fixture.join("SyntheticWindows");
    let subtree = windows.join(r"System32\drivers\etc");
    fs::create_dir_all(&subtree).unwrap();
    let alias = fixture.join("RootAlias");
    let relocated_alias = fixture.join(r"AliasParent\System32\RootAlias");
    fs::create_dir_all(relocated_alias.parent().unwrap()).unwrap();
    for (link, target) in [(&alias, &subtree), (&relocated_alias, &windows)] {
        let result =
            std::process::Command::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]))
                .args(["/d", "/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    // Missing leaves must preserve the installation boundary inferred from
    // the nearest existing parent, including a missing configured-root tail.
    let observations: Vec<_> = [
        alias.clone(),
        alias.join("missing-root"),
        relocated_alias.clone(),
    ]
    .iter()
    .map(|configured_root| {
        (
            is_protected_system_path_under(&windows.join(r"WinSxS\absent.bin"), configured_root),
            is_protected_system_path_under(&windows.join(r"System32\absent.bin"), configured_root),
            is_protected_system_path_under(&windows.join(r"Temp\ordinary.txt"), configured_root),
        )
    })
    .collect();
    fs::remove_dir(&alias).unwrap();
    fs::remove_dir(&relocated_alias).unwrap();
    assert_eq!(observations, vec![(true, true, false); 3]);
    assert!(!windows.join(r"WinSxS\absent.bin").exists());
    fs::rename(&windows, fixture.join("released-installation")).unwrap();
}

#[cfg(windows)]
#[test]
fn registered_windows_installation_stays_protected_with_spoofed_environment_roots() {
    use vigor_scanner::hardening::is_protected_system_path;
    use winreg::{
        RegKey,
        enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY},
    };

    const CHILD: &str = "VIGOR_QA_REGISTERED_ROOT_CHILD";
    if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new("1")) {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            )
            .unwrap();
        let windows = PathBuf::from(key.get_value::<String, _>("SystemRoot").unwrap());
        assert!(windows.is_absolute());
        // Only ask protection questions. Never create a file, restore a
        // payload or perform a destructive operation in the real installation.
        for relative in [
            r"System32\vigor-qa-absent.bin",
            r"SysWOW64\vigor-qa-absent.bin",
            r"Sysnative\vigor-qa-absent.bin",
            r"WinSxS\vigor-qa-absent.bin",
            r"Boot\vigor-qa-absent.bin",
            r"Drivers\vigor-qa-absent.bin",
        ] {
            assert!(
                is_protected_system_path(windows.join(relative)),
                "{relative}"
            );
        }
        assert!(!is_protected_system_path(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-fixtures/ordinary.bin")
        ));
        return;
    }

    let fixture = Fixture::new();
    let fake_root = fixture.join("PretendWindows");
    for root in [
        None,
        Some(Path::new("")),
        Some(Path::new("relative")),
        Some(fake_root.as_path()),
    ] {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            "registered_windows_installation_stays_protected_with_spoofed_environment_roots",
            "--test-threads=1",
            "--nocapture",
        ]);
        child.env(CHILD, "1");
        for variable in ["WINDIR", "SystemRoot"] {
            match root {
                Some(value) => child.env(variable, value),
                None => child.env_remove(variable),
            };
        }
        let output = child.output().unwrap();
        assert!(
            output.status.success(),
            "spoofed root {root:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    assert!(!fake_root.exists());
}
