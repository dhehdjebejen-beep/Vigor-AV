mod support;

use std::{fs, io, path::PathBuf};

use support::TestDir;
use vigor_scanner::{
    CancellationToken, FileStatus, ScanConfig, Scanner, Severity, SkipReason,
    hashes::StreamingHasher,
};

fn scanner(threads: usize) -> Scanner {
    Scanner::new(ScanConfig {
        threads,
        ..ScanConfig::default()
    })
    .unwrap()
}

#[test]
fn single_file_has_known_hashes_and_normalized_verdict() {
    let dir = TestDir::new("single");
    let path = dir.write("hello.txt", b"hello");
    let report = scanner(2).scan(&path).unwrap();
    assert_eq!(report.root, path);
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.bytes_scanned, 5);
    assert_eq!(report.summary.skipped, 0);
    assert_eq!(report.summary.errors, 0);
    assert!(!report.cancelled);
    let file = &report.files[0];
    assert_eq!(file.status, FileStatus::Scanned);
    assert_eq!(file.size, 5);
    assert_eq!(file.bytes_scanned, 5);
    assert_eq!(file.score, 0);
    assert_eq!(file.severity, Severity::Clean);
    assert!(file.findings.is_empty());
    let hashes = file.hashes.as_ref().unwrap();
    assert_eq!(
        hashes.sha256,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(hashes.fast_hash, "a430d84680aabd0b");
}

#[test]
fn parallel_nested_and_wide_walks_are_complete_sorted_and_reproducible() {
    let dir = TestDir::new("parallel");
    let mut expected = Vec::new();
    let data: Vec<u8> = (0..=255).cycle().take(3079).collect();
    let mut hash = StreamingHasher::new();
    hash.update(&data);
    let expected_hashes = hash.finalize();
    // More entries than the queue can hold, including both wide and deep branches.
    for index in 0..96 {
        expected.push(dir.write(
            format!("branch-{}/nested/file-{index}.bin", index % 12),
            &data,
        ));
        expected.push(dir.write(format!("root-{index}.txt"), &data));
    }
    expected.push(dir.write(".hidden", &data));
    expected.push(dir.write("данные/日本語.txt", &data));
    expected.sort();
    for threads in [1, 2] {
        let scanner = Scanner::new(ScanConfig {
            threads,
            read_buffer_size: 127,
            ..ScanConfig::default()
        })
        .unwrap();
        for _ in 0..2 {
            let report = scanner.scan(dir.path()).unwrap();
            let paths: Vec<_> = report.files.iter().map(|file| file.path.clone()).collect();
            assert_eq!(paths, expected, "worker count {threads}");
            assert_eq!(report.summary.scanned, expected.len());
            assert_eq!(report.summary.errors, 0);
            assert_eq!(report.summary.skipped, 0);
            assert_eq!(
                report.summary.bytes_scanned,
                (expected.len() * data.len()) as u64
            );
            assert!(report.issues.is_empty());
            for file in report.files {
                assert_eq!(file.status, FileStatus::Scanned);
                assert_eq!(file.hashes.as_ref(), Some(&expected_hashes));
                assert_eq!(file.score, 0);
                assert_eq!(file.severity, Severity::Clean);
            }
        }
    }
}

#[test]
fn empty_directory_finishes_without_work_or_errors() {
    let dir = TestDir::new("empty-directory");
    let report = scanner(2).scan(dir.path()).unwrap();
    assert!(report.files.is_empty());
    assert!(report.issues.is_empty());
    assert_eq!(report.summary.scanned, 0);
    assert_eq!(report.summary.errors, 0);
    assert_eq!(report.summary.skipped, 0);
    assert!(!report.cancelled);
}

#[test]
fn maximum_size_is_inclusive_and_oversized_files_are_not_read() {
    let dir = TestDir::new("limits");
    dir.write("empty", b"");
    dir.write("exact", b"abc");
    let oversized = dir.write("oversized", b"abcd");
    let scanner = Scanner::new(ScanConfig {
        max_file_size: 3,
        ..ScanConfig::default()
    })
    .unwrap();
    let report = scanner.scan(dir.path()).unwrap();
    assert_eq!(report.summary.scanned, 2);
    assert_eq!(report.summary.skipped, 1);
    assert_eq!(report.summary.bytes_scanned, 3);
    let file = report
        .files
        .iter()
        .find(|file| file.path == oversized)
        .unwrap();
    assert_eq!(file.status, FileStatus::Skipped(SkipReason::TooLarge));
    assert_eq!(file.bytes_scanned, 0);
    assert!(file.hashes.is_none());
}

#[test]
fn zero_limit_allows_only_empty_files() {
    let dir = TestDir::new("zero-limit");
    let empty = dir.write("empty", b"");
    dir.write("nonempty", b"x");
    let report = Scanner::new(ScanConfig {
        max_file_size: 0,
        ..ScanConfig::default()
    })
    .unwrap()
    .scan(dir.path())
    .unwrap();
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.skipped, 1);
    assert_eq!(report.summary.bytes_scanned, 0);
    let empty = report.files.iter().find(|file| file.path == empty).unwrap();
    assert_eq!(
        empty.hashes.as_ref().unwrap().sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn chunks_stream_large_files_without_changing_their_content() {
    let dir = TestDir::new("streaming");
    let data: Vec<u8> = (0..=255).cycle().take(1024 * 1024 + 17).collect();
    let path = dir.write("large.bin", &data);
    let before = fs::metadata(&path).unwrap();
    let original_permissions = before.permissions();
    let mut readonly = original_permissions.clone();
    readonly.set_readonly(true);
    fs::set_permissions(&path, readonly).unwrap();
    let result = Scanner::new(ScanConfig {
        read_buffer_size: 113,
        ..ScanConfig::default()
    })
    .unwrap()
    .scan(&path);
    fs::set_permissions(&path, original_permissions).unwrap();
    let report = result.unwrap();
    let mut expected = StreamingHasher::new();
    expected.update(&data);
    assert_eq!(report.files[0].hashes.as_ref(), Some(&expected.finalize()));
    assert_eq!(report.summary.bytes_scanned, data.len() as u64);
    assert_eq!(fs::read(&path).unwrap(), data);
    assert_eq!(
        fs::metadata(&path).unwrap().modified().unwrap(),
        before.modified().unwrap()
    );
}

#[test]
fn missing_root_returns_an_explicit_io_error() {
    let dir = TestDir::new("missing");
    assert_eq!(
        scanner(2)
            .scan(dir.path().join("absent"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
}

#[cfg(windows)]
#[test]
fn inaccessible_file_is_reported_without_aborting_healthy_files() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = TestDir::new("locked-file");
    let path = dir.write("locked", b"do not read");
    dir.write("healthy", b"abc");
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    let result = scanner(2).scan(dir.path());
    drop(lock);
    let report = result.unwrap();
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.errors, 1);
    assert_eq!(report.summary.skipped, 0);
    let file = report.files.iter().find(|file| file.path == path).unwrap();
    let FileStatus::Error(issue) = &file.status else {
        panic!("expected an access failure");
    };
    assert_eq!(issue.operation, "open file");
    assert_eq!(issue.path, path);
    assert!(file.hashes.is_none());
    assert_eq!(file.bytes_scanned, 0);
}

#[test]
fn depth_limit_prevents_descent_and_is_reported() {
    let dir = TestDir::new("depth");
    let shallow = dir.write("root.txt", b"abc");
    let directory = dir.path().join("nested/deeper");
    dir.write("nested/deeper/unvisited.txt", b"hidden");
    let report = Scanner::new(ScanConfig {
        max_depth: 1,
        ..ScanConfig::default()
    })
    .unwrap()
    .scan(dir.path())
    .unwrap();
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.skipped, 1);
    assert_eq!(
        report
            .files
            .iter()
            .find(|file| file.path == shallow)
            .unwrap()
            .status,
        FileStatus::Scanned
    );
    assert_eq!(
        report
            .files
            .iter()
            .find(|file| file.path == directory)
            .unwrap()
            .status,
        FileStatus::Skipped(SkipReason::DepthLimit)
    );
    assert_eq!(report.files.len(), 2);
}

#[test]
fn pre_cancelled_scan_returns_a_partial_report_without_accessing_the_root() {
    let dir = TestDir::new("pre-cancelled");
    let token = CancellationToken::new();
    let scanner = Scanner::with_cancellation_token(ScanConfig::default(), token.clone()).unwrap();
    token.cancel();
    let report = scanner.scan(dir.path().join("does-not-exist")).unwrap();
    assert!(report.cancelled);
    assert!(report.files.is_empty());
    assert_eq!(report.summary.bytes_scanned, 0);
    assert!(scanner.cancellation_token().is_cancelled());
}

#[test]
fn cancellation_from_another_thread_returns_without_completing_large_work() {
    let dir = TestDir::new("cancel-thread");
    let path = dir.write("slow-read.bin", &vec![0x5a; 1024 * 1024]);
    let scanner = Scanner::new(ScanConfig {
        threads: 2,
        read_buffer_size: 1,
        ..ScanConfig::default()
    })
    .unwrap();
    let cancellation = scanner.cancellation_token();
    let barrier = std::sync::Barrier::new(2);
    let report = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            barrier.wait();
            scanner.scan(&path).unwrap()
        });
        barrier.wait();
        cancellation.cancel();
        worker.join().unwrap()
    });
    assert!(report.cancelled);
    assert_eq!(report.summary.scanned, 0);
    assert!(report.files.iter().all(|file| file.hashes.is_none()));
}

#[test]
fn invalid_config_is_rejected_before_starting_any_workers() {
    assert!(
        Scanner::new(ScanConfig {
            threads: 0,
            ..ScanConfig::default()
        })
        .is_err()
    );
}

#[cfg(any(unix, windows))]
#[test]
fn directory_link_loops_are_skipped_and_never_revisited() {
    let dir = TestDir::new("link-loop");
    dir.write("safe.txt", b"abc");
    let link = dir.path().join("loop");
    create_directory_link(dir.path(), &link);
    let result = scanner(2).scan(dir.path());
    // Explicitly unlink the loop before recursive test-fixture cleanup.
    #[cfg(windows)]
    fs::remove_dir(&link).unwrap();
    #[cfg(unix)]
    fs::remove_file(&link).unwrap();
    let report = result.unwrap();
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.skipped, 1);
    assert_eq!(report.summary.errors, 0);
    assert_eq!(
        report
            .files
            .iter()
            .find(|file| file.path == link)
            .unwrap()
            .status,
        FileStatus::Skipped(SkipReason::Symlink)
    );
}

#[cfg(any(unix, windows))]
#[test]
fn directory_links_are_skipped_even_as_scan_roots() {
    let dir = TestDir::new("link-root");
    dir.write("safe.txt", b"abc");
    let link = dir.path().join("root-link");
    create_directory_link(dir.path(), &link);
    let result = scanner(2).scan(&link);
    #[cfg(windows)]
    fs::remove_dir(&link).unwrap();
    #[cfg(unix)]
    fs::remove_file(&link).unwrap();
    let report = result.unwrap();
    assert_eq!(report.summary.scanned, 0);
    assert_eq!(report.summary.skipped, 1);
    assert_eq!(report.files.len(), 1);
    assert_eq!(
        report.files[0].status,
        FileStatus::Skipped(SkipReason::Symlink)
    );
    assert!(report.files[0].hashes.is_none());
}

#[cfg(any(unix, windows))]
fn create_directory_link(target: &std::path::Path, link: &std::path::Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        // Junctions require no developer-mode/admin symlink privilege and exercise
        // the reparse-point protection used for Windows directory loops.
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "New-Item -ItemType Junction -Path $env:VIGOR_TEST_LINK -Target $env:VIGOR_TEST_TARGET -ErrorAction Stop | Out-Null"])
            .env("VIGOR_TEST_LINK", link).env("VIGOR_TEST_TARGET", target)
            .output().unwrap();
        assert!(
            output.status.success(),
            "junction creation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(unix)]
#[test]
fn file_and_broken_symlinks_are_skipped_even_as_scan_roots() {
    use std::os::unix::fs::symlink;
    let dir = TestDir::new("file-links");
    let target = dir.write("target", b"abc");
    for (name, target) in [
        ("file-link", target),
        ("broken-link", dir.path().join("absent")),
    ] {
        let link = dir.path().join(name);
        symlink(target, &link).unwrap();
        let report = scanner(1).scan(&link).unwrap();
        assert_eq!(report.summary.scanned, 0);
        assert_eq!(
            report.files[0].status,
            FileStatus::Skipped(SkipReason::Symlink)
        );
    }
}

#[cfg(unix)]
#[test]
fn special_files_are_skipped_without_opening_them() {
    let dir = TestDir::new("socket");
    let path = dir.path().join("socket");
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let report = scanner(1).scan(&path).unwrap();
    assert_eq!(
        report.files[0].status,
        FileStatus::Skipped(SkipReason::UnsupportedFileType)
    );
    assert_eq!(report.summary.bytes_scanned, 0);
}

#[test]
fn scanner_can_be_reused_without_leaking_results_between_runs() {
    let dir = TestDir::new("reuse");
    let first = dir.write("first", b"one");
    let second = dir.write("second", b"two");
    let scanner = scanner(2);
    for path in [&first, &second] {
        let report = scanner.scan(path).unwrap();
        assert_eq!(report.files.len(), 1);
        assert_eq!(&report.files[0].path, path);
    }
    assert_eq!(scanner.config().threads, 2);
}

#[test]
fn root_only_depth_setting_does_not_enter_child_directories() {
    let dir = TestDir::new("depth-zero");
    dir.write("nested/file", b"abc");
    let report = Scanner::new(ScanConfig {
        max_depth: 0,
        ..ScanConfig::default()
    })
    .unwrap()
    .scan(dir.path())
    .unwrap();
    assert_eq!(report.summary.scanned, 0);
    assert_eq!(report.summary.skipped, 1);
    assert_eq!(
        report.files[0].path,
        PathBuf::from(dir.path()).join("nested")
    );
}
