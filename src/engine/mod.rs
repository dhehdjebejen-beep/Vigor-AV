//! Bounded parallel traversal, streaming hashes and read-only format analysis.
//!
//! Symlinks (and Windows reparse points) encountered during traversal are skipped.
//! Filesystem metadata checks are best-effort: portable `std` does not provide an
//! atomic, cross-platform no-follow open or a snapshot of concurrently edited files.
//! Callers needing a consistent adversarial filesystem view should scan a snapshot.
//!
//! Each worker owns one input buffer and a bounded-depth stack of directory
//! iterators. At most four pending paths per worker are queued, and each worker
//! claims at most four paths per batch to amortize queue synchronization. The final report
//! deliberately retains one verdict per visited file and thus grows with the corpus.

mod analysis;
mod cancel;
mod config;
mod detail;
mod model;
mod progress;
mod queue;
mod quick_rules;
mod read_window;
mod rule_scan;
#[cfg(test)]
mod sprint_tests;
mod stream;
mod walker;

pub use cancel::CancellationToken;
pub use config::{
    ConfigError, MAX_DEPTH, MAX_READ_BUFFER_SIZE, MAX_THREADS, ScanConfig, ScanProfile,
};
pub use model::{
    DisassemblySummary, EntryInstruction, FileIntelligence, FileStatus, FileVerdict, Finding,
    PhishingIoc, ScanIssue, ScanReport, ScanSummary, SectionEntropy, Severity, SkipReason,
};
pub use progress::{ProgressSnapshot, ScanProgress};

use std::{
    fs, io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use crate::db::HashDatabase;

use queue::{Job, WorkQueue};
use walker::{WorkerOutput, run_worker};

/// Resolve each batch root once where exclusion setup already produced the
/// physical identity. Symlink roots retain their lexical identity and are
/// rejected by the worker, as before.
fn root_identity(job: &Job) -> PathBuf {
    if job.metadata.as_ref().is_some_and(walker::is_link) {
        std::path::absolute(&job.path).unwrap_or_else(|_| job.path.clone())
    } else {
        job.exclusion_path
            .clone()
            .or_else(|| fs::canonicalize(&job.path).ok())
            .unwrap_or_else(|| job.path.clone())
    }
}

/// Validated, reusable scan configuration with a shared cancellation token.
/// Cancelling this scanner also cancels concurrent scans using the same token.
#[derive(Clone, Debug)]
pub struct Scanner {
    config: ScanConfig,
    cancellation: CancellationToken,
    database: Option<std::sync::Arc<HashDatabase>>,
    rules: Option<std::sync::Arc<crate::rules::RuleSet>>,
    progress: std::sync::Arc<ScanProgress>,
    exclusions: std::sync::Arc<Vec<std::path::PathBuf>>,
}

impl Scanner {
    pub fn new(config: ScanConfig) -> Result<Self, ConfigError> {
        Self::with_cancellation_token(config, CancellationToken::new())
    }

    pub fn with_cancellation_token(
        config: ScanConfig,
        cancellation: CancellationToken,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            cancellation,
            database: None,
            rules: None,
            progress: Default::default(),
            exclusions: Default::default(),
        })
    }

    /// Add an optional local IOC database to each scanned file's evidence.
    pub fn with_database(mut self, database: HashDatabase) -> Self {
        self.database = Some(std::sync::Arc::new(database));
        self
    }

    /// Apply a caller-selected rule set during the existing file read.
    pub fn with_rules(mut self, rules: crate::rules::RuleSet) -> Self {
        self.rules = Some(std::sync::Arc::new(rules));
        self
    }

    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    pub fn progress(&self) -> std::sync::Arc<ScanProgress> {
        self.progress.clone()
    }

    /// Exclude exact files or directory subtrees before opening them. Resolve
    /// against the caller's working directory, preserving component boundaries.
    pub fn with_exclusions(mut self, paths: Vec<std::path::PathBuf>) -> io::Result<Self> {
        let cwd = std::env::current_dir()?;
        self.exclusions = std::sync::Arc::new(
            paths
                .into_iter()
                .map(|path| fs::canonicalize(&path).unwrap_or_else(|_| cwd.join(path)))
                .collect(),
        );
        Ok(self)
    }

    pub fn database_configured(&self) -> bool {
        self.database.is_some()
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    /// Analyze an immutable upload in memory. `name` is used only for format and
    /// filename heuristics; it is never opened, resolved or written.
    pub fn scan_bytes(&self, name: &str, bytes: &[u8]) -> io::Result<ScanReport> {
        let started = Instant::now();
        let path = std::path::PathBuf::from(name);
        let mut verdict = FileVerdict::new(path.clone(), bytes.len() as u64, FileStatus::Scanned);
        if self.cancellation.is_cancelled() {
            verdict.status = FileStatus::Skipped(SkipReason::Cancelled);
        } else if bytes.len() as u64 > self.config.max_file_size {
            verdict.status = FileStatus::Skipped(SkipReason::TooLarge);
        } else {
            let mut quick_rules = matches!(
                self.config.profile,
                ScanProfile::QuickTriage | ScanProfile::SmartScan
            )
            .then(quick_rules::QuickRuleMatcher::new);
            if let Some(matcher) = quick_rules.as_mut() {
                matcher.update(bytes);
            }
            let mut reader = io::Cursor::new(bytes);
            let read = stream::hash_bytes(bytes, &self.cancellation);
            verdict.bytes_scanned = read.bytes_read;
            match read.hashes {
                Ok(hashes) => {
                    let content = if self.config.profile == ScanProfile::SmartScan {
                        analysis::analyze_smart_bytes(bytes, bytes.len() as u64, &path, &|| {
                            self.cancellation.is_cancelled()
                        })
                    } else {
                        analysis::analyze_with_profile(
                            &mut reader,
                            bytes.len() as u64,
                            &path,
                            self.config.profile,
                            &|| self.cancellation.is_cancelled(),
                        )
                    };
                    match content {
                        Ok(content) => {
                            walker::complete(
                                &mut verdict,
                                content,
                                &hashes,
                                self.database.as_deref(),
                            );
                            if let Some(matcher) = quick_rules.take() {
                                matcher.apply(&mut verdict, self.config.profile);
                            }
                            if let Some(rules) = self.rules.as_deref() {
                                if bytes.len() as u64 > rule_scan::MAX_RULE_INPUT {
                                    rule_scan::input_limit_finding(&mut verdict);
                                } else {
                                    rule_scan::apply(rules, bytes, &mut verdict);
                                }
                            }
                            verdict.intelligence.iocs = crate::ioc::extract(bytes);
                            crate::ioc::include_document_urls(
                                &mut verdict.intelligence.iocs,
                                &verdict.intelligence.phishing_iocs,
                            );
                            verdict.hashes = Some(hashes);
                        }
                        Err(analysis::AnalysisFailure::Cancelled) => {
                            verdict.status = FileStatus::Skipped(SkipReason::Cancelled);
                        }
                        Err(analysis::AnalysisFailure::Io(error)) => return Err(error),
                    }
                }
                Err(stream::ReadFailure::Cancelled) => {
                    verdict.status = FileStatus::Skipped(SkipReason::Cancelled);
                }
                Err(stream::ReadFailure::TooLarge) => {
                    verdict.status = FileStatus::Skipped(SkipReason::TooLarge);
                }
                Err(stream::ReadFailure::Io(error)) => return Err(error),
            }
        }
        verdict.elapsed = started.elapsed();
        Ok(ScanReport::assemble(
            path,
            vec![verdict],
            Vec::new(),
            started.elapsed(),
            self.cancellation.is_cancelled(),
        ))
    }

    /// Scan a single file or directory tree without executing or writing inputs.
    ///
    /// Root metadata and worker startup failures return `Err`. Per-entry and
    /// directory-read failures are retained in the report, allowing other work to
    /// continue. Cancellation returns a partial report; undiscovered and queued
    /// entries are not claimed to have been scanned or individually enumerated.
    pub fn scan(&self, root: impl AsRef<Path>) -> io::Result<ScanReport> {
        let root = root.as_ref().to_path_buf();
        if self.cancellation.is_cancelled() {
            return Ok(ScanReport::assemble(
                root.clone(),
                Vec::new(),
                Vec::new(),
                Duration::ZERO,
                true,
            ));
        }
        // Preserve the single-root API's fail-fast behavior for an invalid root.
        fs::symlink_metadata(&root)?;
        self.scan_many_with_root(root.clone(), [root])
    }

    /// Scan independent roots with one bounded worker pool. Invalid roots are
    /// retained as issues while healthy roots continue, which suits process and
    /// autorun paths that can disappear between collection and inspection.
    pub fn scan_many(&self, roots: impl IntoIterator<Item = PathBuf>) -> io::Result<ScanReport> {
        self.scan_many_with_root(Path::new("scan-set").to_path_buf(), roots)
    }

    fn scan_many_with_root(
        &self,
        report_root: PathBuf,
        roots: impl IntoIterator<Item = PathBuf>,
    ) -> io::Result<ScanReport> {
        let started = Instant::now();
        if self.cancellation.is_cancelled() {
            return Ok(ScanReport::assemble(
                report_root,
                Vec::new(),
                Vec::new(),
                started.elapsed(),
                true,
            ));
        }
        let mut jobs = Vec::new();
        let mut issues = Vec::new();
        for root in roots {
            if self.cancellation.is_cancelled() {
                break;
            }
            match fs::symlink_metadata(&root) {
                Ok(metadata) => {
                    // Descendants inherit this physical root, avoiding a
                    // canonicalize syscall for every visited entry.
                    let exclusion_path = if self.exclusions.is_empty() {
                        None
                    } else {
                        fs::canonicalize(&root).ok()
                    };
                    jobs.push(Job {
                        path: root,
                        exclusion_path,
                        depth: 0,
                        metadata: Some(metadata),
                    });
                }
                Err(error) => {
                    self.progress.error();
                    issues.push(ScanIssue::new(root, "read root metadata", error));
                }
            }
        }
        if jobs.is_empty() {
            return Ok(ScanReport::assemble(
                report_root,
                Vec::new(),
                issues,
                started.elapsed(),
                self.cancellation.is_cancelled(),
            ));
        }
        if jobs.len() > 1 {
            // Batch roots may repeat or overlap. Normalize only the roots,
            // never every descendant, and share their existing metadata.
            let mut unique = std::collections::BTreeMap::new();
            let mut directories = std::collections::BTreeSet::new();
            for job in jobs {
                if self.cancellation.is_cancelled() {
                    break;
                }
                let identity = root_identity(&job);
                if job
                    .metadata
                    .as_ref()
                    .is_some_and(|metadata| metadata.is_dir() && !walker::is_link(metadata))
                {
                    directories.insert(identity.clone());
                }
                unique.entry(identity).or_insert(job);
            }
            jobs = unique
                .into_iter()
                .filter_map(|(identity, job)| {
                    let covered = crate::triage::covered_by_directory(
                        &identity,
                        job.metadata.as_ref().is_some_and(fs::Metadata::is_dir),
                        &directories,
                        self.config.profile == ScanProfile::QuickTriage,
                    );
                    (!covered).then_some(job)
                })
                .collect();
        }
        let queue = WorkQueue::new_many(jobs, self.config.threads * 4);
        let outputs = thread::scope(|scope| -> io::Result<Vec<WorkerOutput>> {
            let mut handles = Vec::with_capacity(self.config.threads);
            for index in 0..self.config.threads {
                let queue = &queue;
                match thread::Builder::new()
                    .name(format!("vigor-scan-{index}"))
                    .spawn_scoped(scope, move || {
                        run_worker(
                            queue,
                            &self.config,
                            &self.cancellation,
                            self.database.as_deref(),
                            self.rules.as_deref(),
                            self.progress.clone(),
                            self.exclusions.clone(),
                        )
                    }) {
                    Ok(handle) => handles.push(handle),
                    Err(error) => {
                        queue.stop();
                        for handle in handles {
                            let _ = handle.join();
                        }
                        return Err(error);
                    }
                }
            }
            let mut outputs = Vec::with_capacity(handles.len());
            let mut panicked = false;
            // Join every handle, including after an error, so no scoped worker
            // panic is accidentally rethrown by `thread::scope`.
            for handle in handles {
                match handle.join() {
                    Ok(output) => outputs.push(output),
                    Err(_) => {
                        queue.stop();
                        panicked = true;
                    }
                }
            }
            if panicked {
                Err(io::Error::other("scan worker panicked"))
            } else {
                Ok(outputs)
            }
        })?;
        let mut files = Vec::new();
        for mut output in outputs {
            files.append(&mut output.files);
            issues.append(&mut output.issues);
        }
        Ok(ScanReport::assemble(
            report_root,
            files,
            issues,
            started.elapsed(),
            self.cancellation.is_cancelled(),
        ))
    }
}
