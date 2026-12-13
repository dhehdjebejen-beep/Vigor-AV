use super::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!(
                "traversal-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn batch_root_identity_reuses_the_canonical_path_used_for_exclusion_checks() {
    let fixture = Fixture::new();
    let physical = fixture.0.join("physical-root.txt");
    fs::write(&physical, b"ordinary fixture").unwrap();
    let expected = fs::canonicalize(&physical).unwrap();
    let job = Job {
        // A different lexical path represents a root that changed after its
        // metadata/exclusion preflight; do not resolve the same root twice.
        path: fixture.0.join("renamed-after-preflight.txt"),
        exclusion_path: Some(expected.clone()),
        depth: 0,
        metadata: Some(fs::metadata(&physical).unwrap()),
    };
    assert_eq!(root_identity(&job), expected);
}

#[test]
fn reused_primary_buffer_preserves_hashes_and_clears_previous_rule_evidence() {
    let fixture = Fixture::new();
    let source = format!(
        "rule {} {{ strings: $a = \"{}\" condition: $a }}",
        "inert_reused_prefix", "INERT_REUSED_PREFIX"
    );
    let rules = crate::RuleSet::compile(&source).unwrap();
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let config = ScanConfig {
            profile,
            threads: 1,
            ..Default::default()
        };
        let token = CancellationToken::new();
        let progress = ScanProgress::default();
        let context = super::walker::WorkerContext {
            config: &config,
            cancellation: &token,
            database: None,
            rules: Some(&rules),
            progress: &progress,
        };
        let mut read_buffer = [0; 7];
        let mut primary_input = Vec::new();
        let mut allocation = None;
        for (index, bytes) in [
            &b"# INERT_REUSED_PREFIX ordinary synthetic comment"[..],
            &b"# ordinary"[..],
            &b""[..],
        ]
        .into_iter()
        .enumerate()
        {
            let path = fixture.0.join(format!("{index}.ps1"));
            fs::write(&path, bytes).unwrap();
            let verdict = super::walker::scan_file(
                path,
                fs::metadata(fixture.0.join(format!("{index}.ps1"))).unwrap(),
                &context,
                &mut read_buffer,
                &mut primary_input,
            );
            assert_eq!(verdict.status, FileStatus::Scanned);
            assert_eq!(primary_input, bytes);
            let mut hasher = crate::hashes::StreamingHasher::new();
            hasher.update(bytes);
            assert_eq!(verdict.hashes, Some(hasher.finalize()));
            assert_eq!(verdict.bytes_scanned, bytes.len() as u64);
            assert_eq!(
                verdict
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == "yara.inert_reused_prefix"),
                index == 0
            );
            let current = (primary_input.as_ptr(), primary_input.capacity());
            assert_eq!(*allocation.get_or_insert(current), current);
        }
    }
}

#[test]
fn sprint_perf_wide_traversal_preserves_every_verdict() {
    let fixture = Fixture::new();
    for number in 0..512 {
        fs::write(
            fixture.0.join(format!("file-{number}.txt")),
            b"ordinary synthetic text",
        )
        .unwrap();
    }
    let excluded = fixture.0.join("quarantine");
    fs::create_dir(&excluded).unwrap();
    fs::write(excluded.join("payload.vq"), b"inert excluded fixture").unwrap();
    for threads in [1, 2] {
        let scanner = Scanner::new(ScanConfig {
            threads,
            profile: ScanProfile::QuickTriage,
            ..Default::default()
        })
        .unwrap()
        .with_exclusions(vec![excluded.clone()])
        .unwrap();
        let mut timings = Vec::new();
        for _ in 0..5 {
            let report = scanner.scan(&fixture.0).unwrap();
            assert_eq!(report.summary.scanned, 512);
            assert_eq!(report.summary.skipped, 1);
            assert_eq!(report.summary.errors, 0);
            assert_eq!(report.files.len(), 513);
            assert!(report.files.iter().any(|file| {
                file.path == excluded && file.status == FileStatus::Skipped(SkipReason::Excluded)
            }));
            assert!(
                report
                    .files
                    .iter()
                    .filter(|file| file.status == FileStatus::Scanned)
                    .all(|file| file.score == 0 && file.hashes.is_some())
            );
            timings.push(report.elapsed.as_secs_f64() * 1000.0);
        }
        timings.sort_by(f64::total_cmp);
        eprintln!(
            "wide traversal ({threads} workers, 512 files), median {:.3} ms",
            timings[2]
        );
    }
}

#[test]
fn saturated_parallel_traversal_visits_a_mixed_forest_exactly_once() {
    let fixture = Fixture::new();
    let mut expected = std::collections::BTreeMap::new();
    for directory in 0..48 {
        let path = fixture.0.join(format!("branch-{directory}/nested"));
        fs::create_dir_all(&path).unwrap();
        for file in 0..4 {
            let path = path.join(format!("ordinary-{file}.txt"));
            let bytes = format!("ordinary fixture {directory} {file}");
            fs::write(&path, bytes.as_bytes()).unwrap();
            expected.insert(path, bytes.len() as u64);
        }
    }
    for threads in [1, 2] {
        let scanner = Scanner::new(ScanConfig {
            threads,
            profile: ScanProfile::QuickTriage,
            ..Default::default()
        })
        .unwrap();
        let report = scanner.scan(&fixture.0).unwrap();
        assert_eq!(report.files.len(), expected.len());
        assert_eq!(report.summary.scanned, expected.len());
        assert_eq!(report.summary.errors, 0);
        let mut actual = std::collections::BTreeMap::new();
        for verdict in report.files {
            assert_eq!(verdict.status, FileStatus::Scanned);
            assert_eq!(verdict.score, 0);
            assert!(verdict.hashes.is_some());
            assert!(actual.insert(verdict.path, verdict.bytes_scanned).is_none());
        }
        assert_eq!(actual, expected);
    }
}

#[test]
fn nested_traversal_preserves_exclusions_size_and_depth_limits() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.0.join("a/deeper")).unwrap();
    fs::create_dir_all(fixture.0.join("excluded")).unwrap();
    for name in [
        "small.txt",
        "a/small.txt",
        "a/deeper/hidden.txt",
        "excluded/hidden.txt",
    ] {
        fs::write(fixture.0.join(name), b"ordinary").unwrap();
    }
    fs::write(fixture.0.join("large.txt"), [b' '; 65]).unwrap();
    for threads in [1, 2] {
        let scanner = Scanner::new(ScanConfig {
            threads,
            max_depth: 1,
            max_file_size: 64,
            profile: ScanProfile::QuickTriage,
            ..Default::default()
        })
        .unwrap()
        .with_exclusions(vec![fixture.0.join("excluded")])
        .unwrap();
        let report = scanner.scan(&fixture.0).unwrap();
        assert_eq!(report.summary.scanned, 1);
        assert_eq!(report.summary.skipped, 4);
        assert_eq!(report.summary.errors, 0);
        for (name, reason) in [
            ("a/small.txt", SkipReason::DepthLimit),
            ("a/deeper", SkipReason::DepthLimit),
            ("large.txt", SkipReason::TooLarge),
            ("excluded", SkipReason::Excluded),
        ] {
            let verdict = report
                .files
                .iter()
                .find(|f| f.path == fixture.0.join(name))
                .unwrap();
            assert_eq!(verdict.status, FileStatus::Skipped(reason));
            assert!(verdict.hashes.is_none());
        }
        assert!(!report.files.iter().any(|f| f.path.ends_with("hidden.txt")));
    }
}

#[test]
fn quick_profile_prunes_cache_subtrees_before_enumerating_children() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.0.join("node_modules/package")).unwrap();
    fs::write(fixture.0.join("ordinary.txt"), b"ordinary").unwrap();
    fs::write(
        fixture.0.join("node_modules/package/ignored.js"),
        b"ordinary",
    )
    .unwrap();
    let scanner = Scanner::new(ScanConfig {
        profile: ScanProfile::QuickTriage,
        threads: 2,
        ..Default::default()
    })
    .unwrap();
    let report = scanner.scan(&fixture.0).unwrap();
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.skipped, 1);
    assert_eq!(report.summary.errors, 0);
    assert!(report.files.iter().any(|file| {
        file.path == fixture.0.join("node_modules")
            && file.status == FileStatus::Skipped(SkipReason::Excluded)
    }));
    assert!(
        !report
            .files
            .iter()
            .any(|file| file.path.ends_with("ignored.js"))
    );
}

#[test]
fn batch_roots_deduplicate_overlaps_but_keep_explicit_images_under_pruned_caches() {
    let fixture = Fixture::new();
    let cache = fixture.0.join("Cache");
    fs::create_dir_all(&cache).unwrap();
    let ordinary = fixture.0.join("ordinary.txt");
    let active = cache.join("active.exe");
    fs::write(&ordinary, b"ordinary").unwrap();
    fs::write(&active, b"inert process image").unwrap();
    fs::write(cache.join("ignored.txt"), b"not read").unwrap();
    for profile in [ScanProfile::QuickTriage, ScanProfile::SmartScan] {
        let scanner = Scanner::new(ScanConfig {
            profile,
            threads: 2,
            ..Default::default()
        })
        .unwrap();
        let report = scanner
            .scan_many([
                fixture.0.clone(),
                ordinary.clone(),
                active.clone(),
                active.clone(),
                fixture.0.join("."),
            ])
            .unwrap();
        assert_eq!(
            report.summary.scanned,
            if profile == ScanProfile::QuickTriage {
                2
            } else {
                3
            }
        );
        assert_eq!(report.summary.errors, 0);
        assert_eq!(
            report
                .files
                .iter()
                .filter(|file| file.path == active)
                .count(),
            1
        );
        assert_eq!(
            report
                .files
                .iter()
                .filter(|file| file.path == ordinary)
                .count(),
            1
        );
        assert!(
            report
                .files
                .iter()
                .filter(|file| file.status == FileStatus::Scanned)
                .all(|file| file.hashes.is_some())
        );
    }
}

#[test]
fn directly_selected_cache_directory_is_scanned_while_nested_caches_are_pruned() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Cache");
    fs::create_dir_all(root.join("GPUCache")).unwrap();
    fs::write(root.join("selected.txt"), b"ordinary").unwrap();
    fs::write(root.join("GPUCache/ignored.txt"), b"not read").unwrap();
    let scanner = Scanner::new(ScanConfig {
        profile: ScanProfile::QuickTriage,
        threads: 2,
        ..Default::default()
    })
    .unwrap();
    let report = scanner.scan(&root).unwrap();
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.skipped, 1);
    assert_eq!(report.summary.errors, 0);
}

#[test]
fn explicit_cache_roots_cover_their_files_and_survive_a_selected_ancestor() {
    let fixture = Fixture::new();
    let cache = fixture.0.join("Cache");
    let nested = cache.join("GPUCache");
    fs::create_dir_all(&nested).unwrap();
    let ordinary = fixture.0.join("ordinary.txt");
    let active = cache.join("active.exe");
    let nested_active = nested.join("active.exe");
    for path in [&ordinary, &active, &nested_active] {
        fs::write(path, b"inert selected fixture").unwrap();
    }
    for threads in [1, 2] {
        let scanner = Scanner::new(ScanConfig {
            profile: ScanProfile::QuickTriage,
            threads,
            ..Default::default()
        })
        .unwrap();
        let report = scanner
            .scan_many([
                fixture.0.clone(),
                cache.clone(),
                active.clone(),
                nested.clone(),
                nested_active.clone(),
            ])
            .unwrap();
        assert_eq!(report.summary.scanned, 3);
        assert_eq!(report.summary.errors, 0);
        for path in [&ordinary, &active, &nested_active] {
            assert_eq!(
                report
                    .files
                    .iter()
                    .filter(|file| file.path == *path && file.status == FileStatus::Scanned)
                    .count(),
                1,
                "explicit target must be scanned exactly once: {}",
                path.display()
            );
        }
    }
}

#[test]
fn smart_primary_bytes_share_script_and_rule_evidence_with_complete_hashes() {
    let fixture = Fixture::new();
    let path = fixture.0.join("ordinary.ps1");
    let mut bytes = vec![b' '; crate::parsers::script::MAX_SCRIPT_BYTES + 32];
    bytes.extend_from_slice(b"INERT_SPRINT_MARKER");
    fs::write(&path, &bytes).unwrap();
    let rules = crate::RuleSet::compile(crate::masked!([
        40, 47, 54, 63, 122, 51, 52, 63, 40, 46, 5, 41, 42, 40, 51, 52, 46, 5, 55, 59, 40, 49, 63,
        40, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 19, 20,
        31, 8, 14, 5, 9, 10, 8, 19, 20, 14, 5, 23, 27, 8, 17, 31, 8, 120, 122, 57, 53, 52, 62, 51,
        46, 51, 53, 52, 96, 122, 126, 59, 122, 39
    ]))
    .unwrap();
    for with_rules in [false, true] {
        let mut scanner = Scanner::new(ScanConfig {
            profile: ScanProfile::SmartScan,
            threads: 1,
            read_buffer_size: 16384,
            ..Default::default()
        })
        .unwrap();
        if with_rules {
            scanner = scanner.with_rules(rules.clone());
        }
        let disk = scanner.scan(&path).unwrap();
        let memory = scanner.scan_bytes(path.to_str().unwrap(), &bytes).unwrap();
        assert_eq!(disk.summary.scanned, 1);
        assert_eq!(disk.files[0].bytes_scanned, bytes.len() as u64);
        assert_eq!(disk.files[0].hashes, memory.files[0].hashes);
        assert_eq!(disk.files[0].findings, memory.files[0].findings);
        assert!(
            disk.files[0]
                .findings
                .iter()
                .any(|finding| finding.rule_id == "script.analysis.limit")
        );
        assert_eq!(
            disk.files[0]
                .findings
                .iter()
                .any(|finding| finding.rule_id == "yara.inert_sprint_marker"),
            with_rules
        );
    }
}

#[test]
fn scan_many_shares_a_pool_and_keeps_root_failures_in_the_report() {
    let fixture = Fixture::new();
    let first = fixture.0.join("first.txt");
    let second = fixture.0.join("second.txt");
    fs::write(&first, b"first").unwrap();
    fs::write(&second, b"second").unwrap();
    let missing = fixture.0.join("missing.txt");
    let scanner = Scanner::new(ScanConfig {
        profile: ScanProfile::QuickTriage,
        threads: 2,
        ..Default::default()
    })
    .unwrap();
    let report = scanner
        .scan_many([first.clone(), missing.clone(), second.clone()])
        .unwrap();
    assert_eq!(report.summary.scanned, 2);
    assert_eq!(report.summary.errors, 1);
    let progress = scanner.progress().snapshot();
    assert_eq!(progress.scanned, report.summary.scanned as u64);
    assert_eq!(progress.skipped, report.summary.skipped as u64);
    assert_eq!(progress.errors, report.summary.errors as u64);
    assert_eq!(progress.bytes, report.summary.bytes_scanned);
    assert!(report.files.iter().any(|file| file.path == first));
    assert!(report.files.iter().any(|file| file.path == second));
    assert!(report.issues.iter().any(|issue| issue.path == missing));
}

#[test]
fn streaming_progress_matches_reports_across_profiles_and_reused_scans() {
    let fixture = Fixture::new();
    let data = fixture.0.join("data");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("empty.txt"), b"").unwrap();
    fs::write(data.join("small.txt"), b"ordinary").unwrap();
    fs::write(data.join("stream.bin"), vec![b'x'; 300 * 1024 + 7]).unwrap();
    fs::write(data.join("large.bin"), vec![b'x'; 400 * 1024]).unwrap();
    for profile in [
        ScanProfile::QuickTriage,
        ScanProfile::SmartScan,
        ScanProfile::DeepForensics,
    ] {
        let scanner = Scanner::new(ScanConfig {
            profile,
            threads: 2,
            max_file_size: 350 * 1024,
            ..Default::default()
        })
        .unwrap();
        for run in 1..=2 {
            let report = scanner
                .scan_many([data.clone(), fixture.0.join("absent.txt")])
                .unwrap();
            assert_eq!(report.summary.scanned, 3);
            assert_eq!(report.summary.skipped, 1);
            assert_eq!(report.summary.errors, 1);
            assert_eq!(report.summary.bytes_scanned, 300 * 1024 + 15);
            let snapshot = scanner.progress().snapshot();
            assert_eq!(snapshot.scanned, run * report.summary.scanned as u64);
            assert_eq!(snapshot.skipped, run * report.summary.skipped as u64);
            assert_eq!(snapshot.errors, run * report.summary.errors as u64);
            assert_eq!(snapshot.bytes, run * report.summary.bytes_scanned);
        }
    }
}

#[test]
fn missing_root_telemetry_is_complete_even_when_no_workers_start() {
    let fixture = Fixture::new();
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let report = scanner
        .scan_many([fixture.0.join("absent-a"), fixture.0.join("absent-b")])
        .unwrap();
    assert!(report.files.is_empty());
    assert_eq!(report.summary.errors, 2);
    assert_eq!(
        scanner.progress().snapshot(),
        super::ProgressSnapshot {
            errors: 2,
            ..Default::default()
        }
    );
}

#[test]
fn cancellation_during_root_discovery_stops_enumeration_and_retains_observed_errors() {
    let fixture = Fixture::new();
    let scanner = Scanner::new(ScanConfig {
        threads: 1,
        ..Default::default()
    })
    .unwrap();
    let cancellation = scanner.cancellation_token();
    let mut requested = 0;
    let roots = (0..1024).map(|index| {
        requested += 1;
        if index == 2 {
            cancellation.cancel();
        }
        fixture.0.join(format!("absent-{index}"))
    });
    let report = scanner.scan_many(roots).unwrap();
    assert!(report.cancelled);
    assert_eq!(requested, 3);
    assert!(report.files.is_empty());
    assert_eq!(report.summary.errors, 2);
    assert_eq!(scanner.progress().snapshot().errors, 2);
}

#[cfg(windows)]
#[test]
fn windows_junction_loop_is_skipped_and_cannot_be_used_for_vault_storage() {
    let fixture = Fixture::new();
    let junction = fixture.0.join("loop");
    let status = std::process::Command::new(crate::masked!([57, 55, 62, 116, 63, 34, 63]))
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&fixture.0)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    fs::write(fixture.0.join("ordinary.txt"), b"ordinary").unwrap();
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .scan(&fixture.0)
        .unwrap();
    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.skipped, 1);
    assert!(
        report
            .files
            .iter()
            .any(|f| f.path == junction && f.status == FileStatus::Skipped(SkipReason::Symlink))
    );
    assert!(crate::hardening::reject_link_ancestors(&junction.join("new.vq")).is_err());
    assert!(crate::hardening::open_read_only_regular(&junction).is_err());
    fs::remove_dir(junction).unwrap();
}

#[cfg(windows)]
#[test]
fn cached_directory_entry_does_not_bypass_file_open_validation() {
    let fixture = Fixture::new();
    let source = fixture.0.join("replaced.txt");
    fs::write(&source, b"ordinary").unwrap();
    let metadata = fs::read_dir(&fixture.0)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .metadata()
        .unwrap();
    fs::remove_file(&source).unwrap();
    fs::create_dir(&source).unwrap();
    let mut buffer = [0; 64];
    let verdict = super::walker::scan_file(
        source,
        metadata,
        &super::walker::WorkerContext {
            config: &ScanConfig::default(),
            cancellation: &CancellationToken::new(),
            database: None,
            rules: None,
            progress: &super::ScanProgress::default(),
        },
        &mut buffer,
        &mut Vec::new(),
    );
    assert!(matches!(verdict.status, FileStatus::Error(_)));
    assert!(verdict.hashes.is_none());
    assert_eq!(verdict.bytes_scanned, 0);
}
