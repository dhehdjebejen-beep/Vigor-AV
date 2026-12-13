use std::{
    collections::VecDeque,
    fs::{self, Metadata, ReadDir},
    path::PathBuf,
    time::Instant,
};

use crate::{
    db::HashDatabase,
    engine::Severity,
    hardening::open_read_only_regular_from_metadata,
    heuristics::{
        filename::analyze_filename,
        scorer::{ScoreAccumulator, ScoreFeature},
    },
};

use super::{
    CancellationToken, FileStatus, FileVerdict, ScanConfig, ScanIssue, SkipReason,
    analysis::AnalysisFailure,
    queue::{Job, WorkQueue},
    stream::{ReadFailure, hash_reader},
};

#[derive(Default)]
pub(super) struct WorkerOutput {
    pub files: Vec<FileVerdict>,
    pub issues: Vec<ScanIssue>,
    progress: std::sync::Arc<super::ScanProgress>,
    exclusions: std::sync::Arc<Vec<PathBuf>>,
    // Reuse the bounded rule/script prefix across this worker's files.
    primary_input: Vec<u8>,
}

impl WorkerOutput {
    fn push(&mut self, verdict: FileVerdict) {
        self.progress.record(&verdict);
        self.files.push(verdict);
    }

    fn issue(&mut self, issue: ScanIssue) {
        self.progress.error();
        self.issues.push(issue);
    }
}

struct DirectoryFrame {
    path: PathBuf,
    exclusion_path: Option<PathBuf>,
    depth: usize,
    entries: ReadDir,
}

/// Immutable analysis inputs shared by this worker's traversal frames.
pub(super) struct WorkerContext<'a> {
    pub config: &'a ScanConfig,
    pub cancellation: &'a CancellationToken,
    pub database: Option<&'a HashDatabase>,
    pub rules: Option<&'a crate::rules::RuleSet>,
    pub progress: &'a super::ScanProgress,
}

pub(super) fn run_worker(
    queue: &WorkQueue,
    config: &ScanConfig,
    cancellation: &CancellationToken,
    database: Option<&HashDatabase>,
    rules: Option<&crate::rules::RuleSet>,
    progress: std::sync::Arc<super::ScanProgress>,
    exclusions: std::sync::Arc<Vec<PathBuf>>,
) -> WorkerOutput {
    let mut output = WorkerOutput {
        progress: progress.clone(),
        exclusions,
        ..WorkerOutput::default()
    };
    let mut buffer = vec![0; config.read_buffer_size];
    let context = WorkerContext {
        config,
        cancellation,
        database,
        rules,
        progress: &progress,
    };
    let mut jobs = VecDeque::with_capacity(super::queue::JOB_BATCH);
    while let Some(_active) = queue.take_batch(cancellation, &mut jobs) {
        while let Some(job) = jobs.pop_front() {
            walk_job(job, queue, &context, &mut buffer, &mut output);
            if cancellation.is_cancelled() || queue.is_stopped() {
                return output;
            }
        }
    }
    output
}

fn walk_job(
    job: Job,
    queue: &WorkQueue,
    context: &WorkerContext<'_>,
    buffer: &mut [u8],
    output: &mut WorkerOutput,
) {
    let config = context.config;
    let cancellation = context.cancellation;
    // Only overflow work is kept locally, as open directory iterators rather than
    // all child paths. No recursion or directory-sized path allocations are used.
    let mut directories = Vec::new();
    let mut current = Some(job);
    loop {
        if cancellation.is_cancelled() || queue.is_stopped() {
            return;
        }
        if let Some(job) = current.take() {
            visit(job, context, buffer, &mut directories, output);
        }
        loop {
            if cancellation.is_cancelled() || queue.is_stopped() {
                return;
            }
            let Some(directory) = directories.last_mut() else {
                return;
            };
            match directory.entries.next() {
                Some(Ok(entry)) => {
                    let job = Job {
                        path: entry.path(),
                        exclusion_path: directory
                            .exclusion_path
                            .as_ref()
                            .map(|path| path.join(entry.file_name())),
                        depth: directory.depth + 1,
                        // Windows ReadDir already returned this metadata. Unix
                        // DirEntry::metadata performs an lstat, so leave the
                        // query at visit time on that platform.
                        metadata: entry_metadata(&entry),
                    };
                    // A single worker owns the entire DFS stack already. Do
                    // not publish work it would immediately take back itself.
                    let local = if config.threads == 1 {
                        Some(job)
                    } else {
                        queue.try_push(job)
                    };
                    if let Some(job) = local {
                        current = Some(job);
                        break;
                    }
                }
                Some(Err(error)) => output.issue(ScanIssue::new(
                    directory.path.clone(),
                    "read directory entry",
                    error,
                )),
                None => {
                    directories.pop();
                }
            }
        }
    }
}

fn visit(
    job: Job,
    context: &WorkerContext<'_>,
    buffer: &mut [u8],
    directories: &mut Vec<DirectoryFrame>,
    output: &mut WorkerOutput,
) {
    let config = context.config;
    let started = Instant::now();
    let excluded = if output.exclusions.is_empty() {
        false
    } else if let Some(absolute) = job.exclusion_path.as_ref() {
        output
            .exclusions
            .iter()
            .any(|root| absolute.starts_with(root))
    } else {
        let absolute = fs::canonicalize(&job.path)
            .unwrap_or_else(|_| std::env::current_dir().unwrap_or_default().join(&job.path));
        output
            .exclusions
            .iter()
            .any(|root| absolute.starts_with(root))
    };
    let mut verdict = if excluded {
        FileVerdict::new(job.path, 0, FileStatus::Skipped(SkipReason::Excluded))
    } else if job.depth > config.max_depth {
        FileVerdict::new(job.path, 0, FileStatus::Skipped(SkipReason::DepthLimit))
    } else {
        let metadata = match job
            .metadata
            .map_or_else(|| fs::symlink_metadata(&job.path), Ok)
        {
            Ok(metadata) => metadata,
            Err(error) => {
                let issue = ScanIssue::new(job.path.clone(), "read metadata", error);
                let mut verdict = FileVerdict::new(job.path, 0, FileStatus::Error(issue));
                verdict.elapsed = started.elapsed();
                output.push(verdict);
                return;
            }
        };
        if is_link(&metadata) {
            FileVerdict::new(
                job.path,
                metadata.len(),
                FileStatus::Skipped(SkipReason::Symlink),
            )
        } else if metadata.is_dir()
            && job.depth != 0
            && config.profile == super::ScanProfile::QuickTriage
            && crate::triage::is_cache_directory(&job.path)
        {
            FileVerdict::new(
                job.path,
                metadata.len(),
                FileStatus::Skipped(SkipReason::Excluded),
            )
        } else if metadata.is_dir() {
            match fs::read_dir(&job.path) {
                Ok(entries) => directories.push(DirectoryFrame {
                    path: job.path,
                    exclusion_path: job.exclusion_path,
                    depth: job.depth,
                    entries,
                }),
                Err(error) => output.issue(ScanIssue::new(job.path, "open directory", error)),
            }
            return;
        } else if metadata.is_file() {
            scan_file(
                job.path,
                metadata,
                context,
                buffer,
                &mut output.primary_input,
            )
        } else {
            FileVerdict::new(
                job.path,
                metadata.len(),
                FileStatus::Skipped(SkipReason::UnsupportedFileType),
            )
        }
    };
    verdict.elapsed = started.elapsed();
    output.push(verdict);
}

fn entry_metadata(entry: &fs::DirEntry) -> Option<Metadata> {
    #[cfg(windows)]
    {
        // Cache only leaf metadata: opening directories still checks their
        // current reparse attributes. File opens independently revalidate both
        // the current path and the opened handle in hardening.rs.
        entry.metadata().ok().filter(|metadata| !metadata.is_dir())
    }
    #[cfg(not(windows))]
    {
        let _ = entry;
        None
    }
}

pub(super) fn is_link(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Includes junctions and other reparse points, not just symbolic links.
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

pub(super) fn scan_file(
    path: PathBuf,
    metadata: Metadata,
    context: &WorkerContext<'_>,
    buffer: &mut [u8],
    primary_input: &mut Vec<u8>,
) -> FileVerdict {
    let WorkerContext {
        config,
        cancellation,
        database,
        rules,
        progress,
    } = *context;
    let mut verdict = FileVerdict::new(path, metadata.len(), FileStatus::Scanned);
    if cancellation.is_cancelled() {
        verdict.status = FileStatus::Skipped(SkipReason::Cancelled);
        return verdict;
    }
    if verdict.size > config.max_file_size {
        verdict.status = FileStatus::Skipped(SkipReason::TooLarge);
        return verdict;
    }
    let (mut file, before) = match open_read_only_regular_from_metadata(&verdict.path, &metadata) {
        Ok(opened) => opened,
        Err(error) => return fail(verdict, "open file", error),
    };
    // The open helper validates the path and handle metadata; reuse that result
    // rather than issuing another metadata query for every regular file.
    verdict.size = before.len();
    if !before.is_file() {
        verdict.status = FileStatus::Skipped(SkipReason::UnsupportedFileType);
        return verdict;
    }
    if verdict.size > config.max_file_size {
        verdict.status = FileStatus::Skipped(SkipReason::TooLarge);
        return verdict;
    }
    let mut quick_rules = matches!(
        config.profile,
        super::ScanProfile::QuickTriage | super::ScanProfile::SmartScan
    )
    .then(super::quick_rules::QuickRuleMatcher::new);
    let retain_rules = rules.is_some() && verdict.size <= super::rule_scan::MAX_RULE_INPUT;
    let input_limit = if retain_rules {
        verdict.size as usize
    } else if config.profile == super::ScanProfile::SmartScan {
        super::analysis::smart_input_limit(&verdict.path).unwrap_or(0)
    } else if config.profile == super::ScanProfile::DeepForensics {
        // Collect static URLs/IPs from the primary read, without reopening a
        // binary after its hashes and stability have been checked.
        // One extra byte lets the extractor reject a token cut at its ceiling.
        (verdict.size as usize).min(4 * 1024 * 1024 + 1)
    } else {
        0
    };
    // Rules and Smart's script parser share one bounded prefix, filled while
    // hashing. Growing files cannot grow this allocation beyond its budget.
    primary_input.clear();
    primary_input.reserve(input_limit.min(verdict.size as usize));
    let mut primary_reader = super::progress::ProgressReader::new(&mut file, progress);
    let read = if quick_rules.is_some() || input_limit != 0 {
        super::stream::hash_reader_with_observer(
            &mut primary_reader,
            buffer,
            config.max_file_size,
            cancellation,
            |chunk| {
                if let Some(matcher) = quick_rules.as_mut() {
                    matcher.update(chunk);
                }
                let keep = chunk.len().min(input_limit - primary_input.len());
                primary_input.extend_from_slice(&chunk[..keep]);
            },
        )
    } else {
        hash_reader(
            &mut primary_reader,
            buffer,
            config.max_file_size,
            cancellation,
        )
    };
    drop(primary_reader);
    verdict.bytes_scanned = read.bytes_read;
    match read.hashes {
        Ok(hashes) => {
            let analysis = match config.profile {
                super::ScanProfile::QuickTriage => Ok(Default::default()),
                super::ScanProfile::SmartScan => super::analysis::analyze_smart_bytes(
                    primary_input,
                    verdict.bytes_scanned,
                    &verdict.path,
                    &|| cancellation.is_cancelled(),
                ),
                super::ScanProfile::DeepForensics => {
                    // Deep parsers retain seek access through the worker's
                    // reusable window; fast profiles never reread the file.
                    let mut reader = super::read_window::ReadWindow::new(&mut file, buffer);
                    super::analysis::analyze_with_profile(
                        &mut reader,
                        verdict.bytes_scanned,
                        &verdict.path,
                        config.profile,
                        &|| cancellation.is_cancelled(),
                    )
                }
            };
            // Recheck stability after BOTH hashing and seek-based analysis.
            let after = match file.metadata() {
                Ok(metadata) => metadata,
                Err(error) => return fail(verdict, "verify file metadata", error),
            };
            if cancellation.is_cancelled() {
                verdict.status = FileStatus::Skipped(SkipReason::Cancelled);
            } else if changed(&before, &after, verdict.bytes_scanned) {
                verdict.status = FileStatus::Skipped(SkipReason::FileChanged);
            } else {
                match analysis {
                    Ok(content) => {
                        complete(&mut verdict, content, &hashes, database);
                        if config.profile == super::ScanProfile::DeepForensics {
                            verdict.intelligence.iocs = crate::ioc::extract(primary_input);
                            verdict.intelligence.iocs.complete &=
                                primary_input.len() as u64 == verdict.size;
                            crate::ioc::include_document_urls(
                                &mut verdict.intelligence.iocs,
                                &verdict.intelligence.phishing_iocs,
                            );
                        }
                        if let Some(matcher) = quick_rules.take() {
                            matcher.apply(&mut verdict, config.profile);
                        }
                        if let Some(rules) = rules {
                            if retain_rules {
                                super::rule_scan::apply(rules, primary_input, &mut verdict);
                            } else {
                                super::rule_scan::input_limit_finding(&mut verdict);
                            }
                        }
                    }
                    Err(error) => match error {
                        AnalysisFailure::Cancelled => {
                            verdict.status = FileStatus::Skipped(SkipReason::Cancelled);
                            return verdict;
                        }
                        AnalysisFailure::Io(error) => {
                            return fail(verdict, "analyze file", error);
                        }
                    },
                }
                verdict.hashes = Some(hashes);
            }
        }
        Err(ReadFailure::TooLarge) => verdict.status = FileStatus::Skipped(SkipReason::TooLarge),
        Err(ReadFailure::Cancelled) => verdict.status = FileStatus::Skipped(SkipReason::Cancelled),
        Err(ReadFailure::Io(error)) => return fail(verdict, "read file", error),
    }
    verdict
}

/// Shared evidence/scoring path for files and memory-only uploads.
pub(super) fn complete(
    verdict: &mut FileVerdict,
    content: super::analysis::ContentAnalysis,
    hashes: &crate::hashes::FileHashes,
    database: Option<&HashDatabase>,
) {
    let filename = analyze_filename(&verdict.path.to_string_lossy());
    if content.score > 0 {
        verdict.threat_family = Some(crate::ThreatFamily::Heuristic);
    }
    let mut score = ScoreAccumulator::default();
    score.add(ScoreFeature::new("content.heuristics", content.score, 1000));
    score.add(ScoreFeature::new(
        "filename.heuristics",
        filename.score,
        1000,
    ));
    verdict.findings = content.findings;
    verdict.intelligence = content.intelligence;
    verdict.findings.extend(filename.findings);
    if let Some(database) = database {
        for certificate in &content.certificate_fingerprints {
            if database.contains_certificate(&certificate.sha256) {
                score.add(ScoreFeature::new("hash.certificate", 85, 1000));
                verdict.findings.push(crate::engine::Finding {
                    engine: "hash-db".into(),
                    rule_id: "db.certificate.sha256".into(),
                    offset: Some(certificate.offset),
                    explanation: format!("Embedded DER certificate SHA-256 {} matches the local certificate feed; signer identity and trust were not validated", certificate.sha256),
                });
            }
        }
        if let Some(label) = database.lookup_sha256_label(&hashes.sha256) {
            score.add(ScoreFeature::new("hash.sha256", 100, 1000));
            verdict.findings.push(crate::engine::Finding {
                engine: "hash-db".into(),
                rule_id: "db.sha256".into(),
                offset: None,
                explanation: format!(
                    "Exact SHA-256 match in local IOC database{}",
                    label_suffix(label)
                ),
            });
        }
        if let Some(imphash) = content.imphash.as_deref()
            && let Some(label) = database.lookup_imphash_label(imphash)
        {
            // Import sets are shared by benign programs, so this
            // remains deliberately weaker than an exact hash.
            score.add(ScoreFeature::new("hash.imphash", 60, 400));
            verdict.findings.push(crate::engine::Finding {
                engine: "hash-db".into(),
                rule_id: "db.imphash".into(),
                offset: None,
                explanation: format!(
                    "PE import hash matches a local IOC database record{}",
                    label_suffix(label)
                ),
            });
        }
        if let Some((record, similarity)) = database.lookup_fuzzy_best(&hashes.fuzzy_hash, 80) {
            score.add(ScoreFeature::new("hash.fuzzy", similarity, 650));
            verdict.findings.push(crate::engine::Finding {
                engine: "hash-db".into(),
                rule_id: "db.fuzzy_similarity".into(),
                offset: None,
                explanation: format!(
                    "Piecewise fingerprint is {similarity}% similar to a local IOC record{}",
                    label_suffix(&record.label)
                ),
            });
        }
    }
    verdict.score = score.score();
    verdict.severity = Severity::from_score(verdict.score);
}

fn label_suffix(label: &str) -> String {
    if label.is_empty() {
        String::new()
    } else {
        format!(" ({label})")
    }
}

fn changed(before: &Metadata, after: &Metadata, bytes_read: u64) -> bool {
    before.len() != after.len()
        || after.len() != bytes_read
        || before.modified().ok() != after.modified().ok()
}

fn fail(mut verdict: FileVerdict, operation: &str, error: std::io::Error) -> FileVerdict {
    verdict.status = FileStatus::Error(ScanIssue::new(verdict.path.clone(), operation, error));
    verdict.hashes = None;
    verdict
}
