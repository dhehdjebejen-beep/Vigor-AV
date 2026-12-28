//! Fast, read-only collection of likely execution and staging locations.

use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{ScanReport, Scanner};

#[cfg(windows)]
use std::{io::Read, time::Duration};

#[cfg(windows)]
mod windows;
const MAX_DOWNLOAD_DEPTH: usize = 8;
const MAX_DOWNLOAD_ENTRIES: usize = 16_384;

const DOWNLOAD_EXTENSIONS: &[&str] = &[
    "apk", "bat", "cab", "chm", "class", "cmd", "com", "csv", "doc", "docm", "docx", "dot", "dotm",
    "eml", "exe", "hta", "htm", "html", "jar", "js", "jse", "lnk", "mht", "mhtml", "msi", "msp",
    "odp", "ods", "odt", "pdf", "pot", "potm", "potx", "pps", "ppt", "pptm", "pptx", "ps1", "psm1",
    "py", "pyw", "reg", "rtf", "scr", "sct", "svg", "sh", "sys", "url", "vb", "vbe", "vbs", "ws",
    "wsc", "wsf", "wsh", "xls", "xlsb", "xlsm", "xlsx", "xlt", "xltm", "xltx", "zip", "txt",
];

const CACHE_DIRECTORIES: &[&str] = &[
    "cache",
    "code cache",
    "gpucache",
    "gpu cache",
    "shadercache",
    "dawncache",
    "service worker",
    "node_modules",
    ".cache",
    ".cargo",
    ".npm",
    ".nuget",
    ".rustup",
    "npm-cache",
    "yarn-cache",
    "pnpm-store",
    "pip-cache",
    "target",
    ".git",
    ".gradle",
    "cache_data",
];

struct QuickCandidates {
    paths: Vec<PathBuf>,
    downloads_limited: bool,
    live_process_audit: Option<crate::system_health::Audit>,
}

/// Fileless command-line observations have their own scope. Do not attach the
/// behavior of one invocation to the on-disk interpreter's file verdict, and
/// do not skip images merely because they sit under a familiar product path.
pub fn audit_live_processes() -> crate::system_health::Audit {
    let mut audit = crate::system_health::Audit::default();
    crate::system_health::processes::audit_system(&mut audit);
    audit
}

/// Returns candidate process images, autorun/service paths and common user
/// staging folders. Paths are normalized, deduplicated and kept read-only.
pub fn collect_quick_triage_paths() -> Vec<PathBuf> {
    collect_quick_candidates(|name| std::env::var_os(name), &|| false).paths
}

fn collect_quick_candidates(
    mut environment: impl FnMut(&str) -> Option<std::ffi::OsString>,
    cancelled: &impl Fn() -> bool,
) -> QuickCandidates {
    let mut candidates = BTreeSet::new();
    let mut downloads_limited = false;
    #[cfg(windows)]
    let mut live_process_audit = None;
    #[cfg(not(windows))]
    let live_process_audit = None;
    collect_user_locations(
        &mut candidates,
        &mut downloads_limited,
        &mut environment,
        cancelled,
    );
    #[cfg(windows)]
    if !cancelled() {
        let mut audit = collect_windows_locations(&mut candidates, cancelled);
        windows::select_startup_files(&mut candidates, &mut audit, cancelled);
        live_process_audit = Some(audit);
    }
    #[cfg(target_os = "linux")]
    if !cancelled() {
        collect_linux_processes(&mut candidates, cancelled);
    }
    QuickCandidates {
        paths: select_candidate_roots(candidates, |path| fs::symlink_metadata(path), cancelled),
        downloads_limited,
        live_process_audit,
    }
}

/// Read metadata once per candidate, then remove overlaps using lexical
/// ancestors. No filesystem probes or comparisons against every previous file
/// are needed for a wide Downloads/process inventory.
fn select_candidate_roots(
    candidates: BTreeSet<PathBuf>,
    mut metadata: impl FnMut(&Path) -> io::Result<fs::Metadata>,
    cancelled: &impl Fn() -> bool,
) -> Vec<PathBuf> {
    let mut directories = BTreeSet::new();
    let mut valid = Vec::new();
    for path in candidates {
        if cancelled() {
            break;
        }
        if let Ok(info) = metadata(&path)
            && !is_link(&info)
            && (info.is_file() || info.is_dir())
        {
            if info.is_dir() {
                directories.insert(path.clone());
            }
            valid.push((path, info.is_dir()));
        }
    }
    valid
        .into_iter()
        .filter_map(|(path, is_directory)| {
            (!covered_by_directory(&path, is_directory, &directories, true)).then_some(path)
        })
        .collect()
}

/// A selected directory is visited even when its own name is a cache name.
/// Only cache directories below that root prevent it from covering a target.
pub(crate) fn covered_by_directory(
    path: &Path,
    is_directory: bool,
    directories: &BTreeSet<PathBuf>,
    skip_caches: bool,
) -> bool {
    let mut beneath_cache = skip_caches && is_directory && is_cache_directory(path);
    path.ancestors().skip(1).any(|parent| {
        let covered = directories.contains(parent) && !beneath_cache;
        beneath_cache |= skip_caches && is_cache_directory(parent);
        covered
    })
}

/// Scans collected triage targets and an optional caller-selected path. Root
/// failures are retained in the report while healthy targets continue.
pub fn quick_triage_scan(
    scanner: &Scanner,
    additional_path: Option<&Path>,
) -> io::Result<ScanReport> {
    let started = Instant::now();
    let cancellation = scanner.cancellation_token();
    let collected = collect_quick_candidates(|name| std::env::var_os(name), &|| {
        cancellation.is_cancelled()
    });
    let mut targets: BTreeSet<PathBuf> = collected.paths.into_iter().collect();
    if let Some(path) = additional_path {
        targets.insert(path.to_path_buf());
    }
    let issues = if collected.downloads_limited {
        vec![crate::engine::ScanIssue::new(
            PathBuf::from("Downloads"),
            "enumerate quick triage downloads",
            io::Error::other("candidate limit reached; remaining entries were not enumerated"),
        )]
    } else {
        Vec::new()
    };
    let mut report = scan_target_paths_with_issues(scanner, targets, issues)?;
    report.live_process_audit = collected.live_process_audit;
    // Discovery (including bounded platform queries) is part of the user's
    // scan time, even when cancellation occurs before workers start.
    report.elapsed = started.elapsed().max(report.elapsed);
    Ok(report)
}

#[cfg(test)]
fn scan_target_paths(
    scanner: &Scanner,
    targets: impl IntoIterator<Item = PathBuf>,
) -> io::Result<ScanReport> {
    scan_target_paths_with_issues(scanner, targets, Vec::new())
}

fn scan_target_paths_with_issues(
    scanner: &Scanner,
    targets: impl IntoIterator<Item = PathBuf>,
    mut issues: Vec<crate::engine::ScanIssue>,
) -> io::Result<ScanReport> {
    let started = Instant::now();
    // Discovery issues belong to the same cumulative counters as worker/root
    // failures, even if cancellation prevents any file from being opened.
    for _ in &issues {
        scanner.progress().error();
    }
    let mut report = scanner.scan_many(targets)?;
    issues.append(&mut report.issues);
    Ok(ScanReport::assemble(
        PathBuf::from("quick-triage"),
        report.files,
        issues,
        started.elapsed().max(report.elapsed),
        report.cancelled,
    ))
}

fn collect_user_locations(
    output: &mut BTreeSet<PathBuf>,
    downloads_limited: &mut bool,
    environment: &mut impl FnMut(&str) -> Option<std::ffi::OsString>,
    cancelled: &impl Fn() -> bool,
) {
    if cancelled() {
        return;
    }
    // A misconfigured TEMP/TMP must never turn Quick Triage into a recursive
    // profile/AppData/system scan. Resolve only these few roots, not each file.
    let broad_roots: Vec<_> = ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "SystemRoot"]
        .into_iter()
        .filter_map(&mut *environment)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| directory_identity(&path))
        .collect();
    for name in ["TEMP", "TMP"] {
        if cancelled() {
            return;
        }
        if let Some(path) = environment(name) {
            let path = PathBuf::from(path);
            if path.is_absolute() {
                let identity = directory_identity(&path);
                if identity.parent().is_some()
                    && !broad_roots.iter().any(|root| root.starts_with(&identity))
                {
                    add_candidate(output, &path);
                }
            }
        }
    }
    if let Some(profile) = environment("USERPROFILE") {
        collect_download_files(
            output,
            &PathBuf::from(profile).join("Downloads"),
            downloads_limited,
            cancelled,
        );
    }
    if cancelled() {
        return;
    }
    #[cfg(windows)]
    {
        if let Some(roaming) = environment("APPDATA") {
            add_candidate(
                output,
                &PathBuf::from(roaming).join("Microsoft/Windows/Start Menu/Programs/Startup"),
            );
        }
        if let Some(program_data) = environment("ProgramData") {
            add_candidate(
                output,
                &PathBuf::from(program_data).join("Microsoft/Windows/Start Menu/Programs/Startup"),
            );
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(profile) = environment("HOME").or_else(|| environment("USERPROFILE")) {
        add_candidate(output, &PathBuf::from(profile).join(".config/autostart"));
    }
    #[cfg(target_os = "linux")]
    for path in ["/tmp", "/var/tmp", "/etc/xdg/autostart", "/etc/init.d"] {
        add_candidate(output, Path::new(path));
    }
}

fn directory_identity(path: &Path) -> PathBuf {
    let identity = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    let identity = PathBuf::from(identity.as_os_str().to_ascii_lowercase());
    identity
}

fn collect_download_files(
    output: &mut BTreeSet<PathBuf>,
    downloads: &Path,
    limited: &mut bool,
    cancelled: &impl Fn() -> bool,
) {
    *limited |=
        collect_download_files_with_limit(downloads, output, MAX_DOWNLOAD_ENTRIES, cancelled);
}

fn collect_download_files_with_limit(
    downloads: &Path,
    output: &mut BTreeSet<PathBuf>,
    entry_limit: usize,
    cancelled: &impl Fn() -> bool,
) -> bool {
    if cancelled()
        || !fs::symlink_metadata(downloads)
            .is_ok_and(|metadata| metadata.is_dir() && !is_link(&metadata))
    {
        return false;
    }
    let Ok(entries) = fs::read_dir(downloads) else {
        return true;
    };
    // Keep at most MAX_DOWNLOAD_DEPTH open iterators. Never collect/sort an
    // unbounded directory before enforcing the global enumeration ceiling.
    let mut pending = vec![(entries, 0usize)];
    let mut visited = 0usize;
    let mut limited = false;
    while let Some((entries, depth)) = pending.last_mut() {
        if cancelled() {
            return limited;
        }
        let Some(entry) = entries.next() else {
            pending.pop();
            continue;
        };
        if visited >= entry_limit {
            return true;
        }
        visited += 1;
        let Ok(entry) = entry else {
            limited = true;
            continue;
        };
        let path = entry.path();
        // DirEntry metadata does not follow links and reuses Windows directory
        // enumeration data; the scanner still validates targets when opening.
        let Ok(metadata) = entry.metadata() else {
            limited = true;
            continue;
        };
        if is_link(&metadata) {
            continue;
        }
        if metadata.is_dir() {
            if is_cache_directory(&path) {
                continue;
            }
            if *depth + 1 >= MAX_DOWNLOAD_DEPTH {
                limited = true;
                continue;
            }
            let next_depth = *depth + 1;
            match fs::read_dir(&path) {
                Ok(entries) => pending.push((entries, next_depth)),
                Err(_) => limited = true,
            }
        } else if metadata.is_file() && is_download_candidate(&path) {
            output.insert(path);
        }
    }
    limited
}

fn is_download_candidate(path: &Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| {
            DOWNLOAD_EXTENSIONS
                .iter()
                .any(|candidate| extension.eq_ignore_ascii_case(candidate))
        })
}

pub(crate) fn is_cache_directory(path: &Path) -> bool {
    path.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| {
            CACHE_DIRECTORIES
                .iter()
                .any(|cache| name.eq_ignore_ascii_case(cache))
        })
}

#[cfg(target_os = "linux")]
fn collect_linux_processes(output: &mut BTreeSet<PathBuf>, cancelled: &impl Fn() -> bool) {
    let Ok(processes) = fs::read_dir("/proc") else {
        return;
    };
    for entry in processes.flatten().take(4096) {
        if cancelled() {
            return;
        }
        if !entry
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        {
            continue;
        }
        if let Ok(image) = fs::read_link(entry.path().join("exe")) {
            add_candidate(output, &image);
        }
    }
}

#[cfg(windows)]
fn collect_windows_locations(
    output: &mut BTreeSet<PathBuf>,
    cancelled: &impl Fn() -> bool,
) -> crate::system_health::Audit {
    let (images, mut audit) = crate::system_health::processes::inventory(cancelled);
    output.extend(images);
    if !cancelled() {
        crate::system_health::audit_startup(&mut audit);
        // Autorun inventory below already checks IFEO in both registry views.
        crate::system_health::registry::audit_system(&mut audit, true);
    }
    windows::collect_autorun_images(output, &mut audit, cancelled);
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        collect_task_images(
            &PathBuf::from(system_root).join("System32/Tasks"),
            output,
            &mut audit,
            cancelled,
        );
    }
    audit
}

/// Scheduled task XML is inspected as data. Avoid starting another platform
/// service/query just to enumerate its executable actions.
#[cfg(windows)]
fn collect_task_images(
    root: &Path,
    output: &mut BTreeSet<PathBuf>,
    audit: &mut crate::system_health::Audit,
    cancelled: &impl Fn() -> bool,
) {
    const MAX_TASKS: usize = 2048;
    let mut remaining = 16 * 1024 * 1024u64;
    const MAX_TASK_BYTES: u64 = 128 * 1024;
    let started = Instant::now();
    let mut directories = vec![(root.to_path_buf(), 0)];
    let mut partial = false;
    let mut visited = 0;
    while let Some((directory, depth)) = directories.pop() {
        if cancelled() {
            return;
        }
        if !fs::symlink_metadata(&directory).is_ok_and(|m| m.is_dir() && !is_link(&m)) {
            continue;
        }
        let Ok(entries) = fs::read_dir(directory) else {
            partial = true;
            continue;
        };
        for entry in entries {
            if cancelled()
                || visited >= MAX_TASKS
                || started.elapsed() >= Duration::from_secs(2)
                || remaining == 0
            {
                audit
                    .issues
                    .push("Scheduled task discovery stopped early".into());
                return;
            }
            visited += 1;
            let Ok(entry) = entry else {
                continue;
            };
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if is_link(&metadata) {
                continue;
            }
            if metadata.is_dir() {
                if depth < 8 {
                    directories.push((entry.path(), depth + 1));
                } else {
                    partial = true;
                }
            } else if metadata.is_file() && metadata.len() > MAX_TASK_BYTES {
                partial = true;
            } else if metadata.is_file() {
                let Ok(mut file) = crate::hardening::open_read_only_regular(entry.path()) else {
                    partial = true;
                    continue;
                };
                let mut bytes = Vec::new();
                let cap = remaining.min(MAX_TASK_BYTES + 1);
                let read = file.by_ref().take(cap).read_to_end(&mut bytes);
                remaining -= bytes.len() as u64;
                if read.is_err()
                    || bytes.len() as u64 != metadata.len()
                    || bytes.len() as u64 > MAX_TASK_BYTES
                {
                    partial = true;
                    continue;
                }
                match task_actions(&bytes) {
                    Some(actions) => {
                        for (image, arguments) in actions {
                            let args = crate::system_health::processes::task_tokens(&arguments);
                            if crate::system_health::processes::suspicious_task(&image, &args) {
                                audit.observations.push(crate::system_health::Observation {
                                    rule_id: "task.suspicious_action".into(),
                                    location: entry.path().display().to_string(),
                                    explanation: "Scheduled action uses a temporary target or suspicious interpreter arguments. Review the task definition".into(),
                                });
                            }
                            windows::add_image(output, &image);
                        }
                    }
                    None => audit
                        .issues
                        .push(format!("Incomplete task XML: {}", entry.path().display())),
                }
            }
        }
    }
    if partial {
        audit
            .issues
            .push("Some scheduled tasks exceeded limits or could not be read".into());
    }
}

#[cfg(windows)]
fn task_actions(bytes: &[u8]) -> Option<Vec<(PathBuf, String)>> {
    let text = if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe]) {
        if !bytes.len().is_multiple_of(2) {
            return None;
        }
        String::from_utf16(
            &bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
        .ok()?
    } else {
        std::str::from_utf8(bytes).ok()?.to_owned()
    };
    Some(
        crate::parsers::markup::task_actions(&text)
            .ok()?
            .into_iter()
            .filter_map(|(command, args)| {
                let image = expand_windows_path(command.trim_matches('"'));
                (!image.is_empty()).then(|| (PathBuf::from(image), args))
            })
            .collect(),
    )
}

#[cfg(all(test, windows))]
fn task_command_paths(bytes: &[u8]) -> Vec<PathBuf> {
    task_actions(bytes)
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.0)
        .collect()
}

fn command_path(value: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let expanded = expand_windows_path(value);
    #[cfg(windows)]
    let value = expanded.as_str();
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let command = if let Some(quoted) = value.strip_prefix('"') {
        quoted.split_once('"')?.0
    } else if let Some(index) = value.to_ascii_lowercase().find(".exe") {
        &value[..index + 4]
    } else {
        value.split_whitespace().next()?
    };
    Some(PathBuf::from(command.trim()))
}

#[cfg(windows)]
fn expand_windows_path(value: &str) -> String {
    let mut expanded = String::new();
    let mut remaining = value;
    let mut substitutions = 0;
    while let Some(start) = remaining.find('%') {
        substitutions += 1;
        if substitutions > 64 || expanded.len() > 32768 {
            return String::new();
        }
        expanded.push_str(&remaining[..start]);
        let Some(end) = remaining[start + 1..].find('%') else {
            remaining = &remaining[start..];
            break;
        };
        let name = &remaining[start + 1..start + 1 + end];
        match std::env::var(name) {
            Ok(value) => expanded.push_str(&value),
            Err(_) => expanded.push_str(&remaining[start..start + end + 2]),
        }
        remaining = &remaining[start + end + 2..];
    }
    if expanded.len() + remaining.len() > 32768 {
        return String::new();
    }
    expanded.push_str(remaining);
    // Service ImagePath values also use these native Windows prefixes.
    if expanded.starts_with("\\??\\") {
        expanded.drain(..4);
    }
    if expanded
        .get(..12)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("\\SystemRoot\\"))
        && let Some(root) = std::env::var_os("SystemRoot")
    {
        return PathBuf::from(root)
            .join(&expanded[12..])
            .to_string_lossy()
            .into_owned();
    }
    expanded
}

fn add_candidate(output: &mut BTreeSet<PathBuf>, path: &Path) {
    // Collection is lexical. Validate once after deduplication instead of
    // probing the same process/autorun image for every discovery source.
    output.insert(path.to_path_buf());
}

fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScanConfig, ScanProfile, Scanner};
    use std::sync::atomic::{AtomicU64, Ordering};

    static FIXTURE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target/test-fixtures")
                .join(format!(
                    "quick-triage-{}-{}",
                    std::process::id(),
                    FIXTURE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, relative: &str) -> PathBuf {
            let path = self.0.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"ordinary synthetic fixture").unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn command_path_extracts_quoted_and_unquoted_executables() {
        assert_eq!(
            command_path("\"C:\\Program Files\\Agent\\agent.exe\" -service"),
            Some(PathBuf::from("C:\\Program Files\\Agent\\agent.exe"))
        );
        assert_eq!(
            command_path("C:\\Windows\\System32\\svc.exe /k"),
            Some(PathBuf::from("C:\\Windows\\System32\\svc.exe"))
        );
        assert_eq!(command_path("  "), None);
    }

    #[test]
    #[cfg(windows)]
    fn task_xml_commands_decode_utf16_entities_and_expand_service_paths() {
        let xml = "<Task><Actions><Exec><Command>&quot;C:\\Program Files\\Agent &amp; Tools\\agent.exe&quot;</Command></Exec></Actions></Task>";
        let mut wide = vec![0xff, 0xfe];
        for unit in xml.encode_utf16() {
            wide.extend_from_slice(&unit.to_le_bytes());
        }
        let expected = vec![PathBuf::from("C:\\Program Files\\Agent & Tools\\agent.exe")];
        assert_eq!(task_command_paths(xml.as_bytes()), expected);
        assert_eq!(task_command_paths(&wide), expected);
        assert!(task_command_paths(b"<Command>incomplete").is_empty());
        let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        assert_eq!(
            command_path("%SystemRoot%\\System32\\agent.exe /service"),
            Some(root.join("System32/agent.exe"))
        );
        assert_eq!(
            command_path("\\SystemRoot\\System32\\agent.exe /service"),
            Some(root.join("System32/agent.exe"))
        );
        assert_eq!(
            command_path("\\??\\C:\\Agent\\agent.exe"),
            Some(PathBuf::from("C:\\Agent\\agent.exe"))
        );
        assert_eq!(
            expand_windows_path("ordinary unmatched %"),
            "ordinary unmatched %"
        );
    }

    #[test]
    fn explicit_process_images_below_caches_survive_triage_overlap_removal() {
        let fixture = Fixture::new();
        let image = fixture.write("temp/Cache/active.exe");
        let covered = fixture.write("temp/ordinary.txt");
        let root = fixture.0.join("temp");
        let selected = select_candidate_roots(
            BTreeSet::from([root.clone(), covered, image.clone()]),
            |path| fs::symlink_metadata(path),
            &|| false,
        );
        assert_eq!(
            selected.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([root, image])
        );
    }

    #[test]
    fn explicitly_selected_cache_directory_covers_its_files_during_collection() {
        let fixture = Fixture::new();
        let image = fixture.write("temp/Cache/active.exe");
        let cache = image.parent().unwrap().to_path_buf();
        let root = fixture.0.join("temp");
        let selected = select_candidate_roots(
            BTreeSet::from([root.clone(), cache.clone(), image]),
            |path| fs::symlink_metadata(path),
            &|| false,
        );
        assert_eq!(
            selected.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([root, cache])
        );
    }

    #[test]
    fn scan_profiles_route_content_analysis_at_the_selected_depth() {
        let bytes = b"MZ";
        let quick = Scanner::new(ScanConfig {
            profile: ScanProfile::QuickTriage,
            ..ScanConfig::default()
        })
        .unwrap()
        .scan_bytes("image.bin", bytes)
        .unwrap();
        let smart = Scanner::new(ScanConfig {
            profile: ScanProfile::SmartScan,
            ..ScanConfig::default()
        })
        .unwrap()
        .scan_bytes("image.bin", bytes)
        .unwrap();
        let deep = Scanner::new(ScanConfig::default())
            .unwrap()
            .scan_bytes("image.bin", bytes)
            .unwrap();
        assert!(quick.files[0].findings.is_empty());
        assert!(smart.files[0].findings.is_empty());
        assert!(
            deep.files[0]
                .findings
                .iter()
                .any(|finding| finding.engine == "pe")
        );
    }

    #[test]
    fn profile_changes_content_depth_and_quick_scan_includes_explicit_target() {
        let target =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-fixtures/triage-profile.txt");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"ordinary text").unwrap();
        let config = ScanConfig {
            profile: ScanProfile::QuickTriage,
            threads: 1,
            ..ScanConfig::default()
        };
        let scanner = Scanner::new(config).unwrap();
        let report = scan_target_paths(&scanner, [target.clone()]).unwrap();
        assert!(report.files.iter().any(|file| file.path == target));
        assert_eq!(scanner.config().profile, ScanProfile::QuickTriage);
        let _ = fs::remove_file(target);
    }

    #[test]
    fn quick_triage_selects_temp_download_documents_and_startup_without_appdata_roots() {
        let fixture = Fixture::new();
        let temp = fixture.0.join("temp");
        let tmp = fixture.0.join("tmp");
        let profile = fixture.0.join("profile");
        let downloads = profile.join("Downloads");
        let local_app_data = fixture.0.join("local-app-data");
        let roaming_app_data = fixture.0.join("roaming-app-data");
        let program_data = fixture.0.join("program-data");
        fs::create_dir_all(&temp).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        let pdf = fixture.write("profile/Downloads/Invoices/invoice.PDF");
        let script = fixture.write("profile/Downloads/review.ps1");
        let text = fixture.write("profile/Downloads/readme.txt");
        fixture.write("profile/Downloads/ignore.bin");
        fixture.write("profile/Downloads/Cache/cached.exe");
        fixture.write("profile/Downloads/Code Cache/cached.js");
        fixture.write("profile/Downloads/GPUCache/cached.bin");
        fixture.write("profile/Downloads/node_modules/package/installer.js");
        fixture.write("local-app-data/Cache/chromium.exe");
        let user_startup = fixture
            .write("roaming-app-data/Microsoft/Windows/Start Menu/Programs/Startup/agent.lnk");
        let machine_startup =
            fixture.write("program-data/Microsoft/Windows/Start Menu/Programs/Startup/agent.lnk");

        let environment = std::collections::HashMap::from([
            ("TEMP", temp.clone().into_os_string()),
            ("TMP", tmp.clone().into_os_string()),
            ("USERPROFILE", profile.clone().into_os_string()),
            ("LOCALAPPDATA", local_app_data.clone().into_os_string()),
            ("APPDATA", roaming_app_data.clone().into_os_string()),
            ("ProgramData", program_data.clone().into_os_string()),
        ]);
        let mut candidates = BTreeSet::new();
        let mut limited = false;
        collect_user_locations(
            &mut candidates,
            &mut limited,
            &mut |name| environment.get(name).cloned(),
            &|| false,
        );

        assert!(!limited);
        assert!(candidates.contains(&temp));
        assert!(candidates.contains(&tmp));
        assert!(candidates.contains(&pdf));
        assert!(candidates.contains(&script));
        assert!(candidates.contains(&text));
        assert!(!candidates.contains(&downloads));
        assert!(!candidates.contains(&local_app_data));
        assert!(!candidates.contains(&roaming_app_data));
        assert!(!candidates.iter().any(|path| {
            path.to_string_lossy().contains("cached.")
                || path.to_string_lossy().contains("installer.js")
                || path.to_string_lossy().ends_with("ignore.bin")
        }));
        #[cfg(windows)]
        {
            assert!(candidates.contains(user_startup.parent().unwrap()));
            assert!(candidates.contains(machine_startup.parent().unwrap()));
            windows::select_startup_files(&mut candidates, &mut Default::default(), &|| false);
            assert!(candidates.contains(&user_startup));
            assert!(candidates.contains(&machine_startup));
            assert!(!candidates.contains(user_startup.parent().unwrap()));
        }
        #[cfg(target_os = "linux")]
        {
            let autostart = fixture.write("profile/.config/autostart/agent.desktop");
            let mut linux_candidates = BTreeSet::new();
            collect_user_locations(
                &mut linux_candidates,
                &mut limited,
                &mut |name| match name {
                    "HOME" => Some(profile.clone().into_os_string()),
                    _ => environment.get(name).cloned(),
                },
                &|| false,
            );
            assert!(linux_candidates.contains(autostart.parent().unwrap()));
        }
        #[cfg(not(windows))]
        {
            let _ = (user_startup, machine_startup);
        }
    }

    #[test]
    fn downloads_enumeration_is_depth_and_entry_bounded_and_reports_incompleteness() {
        let fixture = Fixture::new();
        let root = fixture.0.join("downloads");
        let first = fixture.write("downloads/01.txt");
        fixture.write("downloads/02.txt");
        fixture.write("downloads/03.txt");
        let mut bounded = BTreeSet::new();
        assert!(collect_download_files_with_limit(
            &root,
            &mut bounded,
            2,
            &|| false
        ));
        assert!(bounded.len() <= 2);

        let deep = (0..MAX_DOWNLOAD_DEPTH)
            .map(|depth| format!("level-{depth}"))
            .collect::<Vec<_>>()
            .join("/");
        fixture.write(&format!("downloads/{deep}/hidden.txt"));
        let mut all = BTreeSet::new();
        let mut limited = false;
        collect_download_files(&mut all, &root, &mut limited, &|| false);
        assert!(limited);
        assert!(all.contains(&first));
        assert!(!all.iter().any(|path| path.ends_with("hidden.txt")));
    }

    #[test]
    fn candidate_selection_checks_metadata_once_and_preserves_component_boundaries() {
        let fixture = Fixture::new();
        let covered = fixture.write("temp/nested/covered.txt");
        let sibling = fixture.write("temporary/keep.txt");
        let file = fixture.write("image.exe");
        let lookalike = fixture.write("image.exe-data/keep.txt");
        let missing = fixture.0.join("missing");
        let directory = fixture.0.join("temp");
        let candidates = BTreeSet::from([
            directory.clone(),
            covered,
            sibling.clone(),
            file.clone(),
            lookalike.clone(),
            missing,
        ]);
        let mut calls = BTreeSet::new();
        let selected = select_candidate_roots(
            candidates.clone(),
            |path| {
                assert!(calls.insert(path.to_path_buf()), "metadata queried twice");
                fs::symlink_metadata(path)
            },
            &|| false,
        );
        assert_eq!(calls, candidates);
        assert_eq!(
            selected.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([directory, sibling, file, lookalike,])
        );
    }

    #[test]
    fn candidate_selection_stops_metadata_queries_when_cancelled() {
        let fixture = Fixture::new();
        let candidates = (0..8)
            .map(|index| fixture.write(&format!("{index}.txt")))
            .collect();
        let cancellation = crate::CancellationToken::new();
        let mut calls = 0;
        let selected = select_candidate_roots(
            candidates,
            |path| {
                calls += 1;
                if calls == 3 {
                    cancellation.cancel();
                }
                fs::symlink_metadata(path)
            },
            &|| cancellation.is_cancelled(),
        );
        assert_eq!(calls, 3);
        assert_eq!(selected.len(), 3);
    }

    #[test]
    fn temporary_locations_cannot_expand_triage_into_profile_or_appdata_roots() {
        let fixture = Fixture::new();
        let profile = fixture.0.join("profile");
        let local = profile.join("AppData/Local");
        let roaming = profile.join("AppData/Roaming");
        let system = fixture.0.join("Windows");
        let temp = local.join("Temp");
        for directory in [&roaming, &system, &temp] {
            fs::create_dir_all(directory).unwrap();
        }
        for rejected in [&fixture.0, &profile, &local, &roaming, &system] {
            let mut paths = BTreeSet::new();
            collect_user_locations(
                &mut paths,
                &mut false,
                &mut |name| {
                    Some(match name {
                        "USERPROFILE" => profile.clone().into_os_string(),
                        "LOCALAPPDATA" => local.clone().into_os_string(),
                        "APPDATA" => roaming.clone().into_os_string(),
                        "SystemRoot" => system.clone().into_os_string(),
                        "TEMP" => rejected.clone().into_os_string(),
                        "TMP" => temp.clone().into_os_string(),
                        _ => return None,
                    })
                },
                &|| false,
            );
            assert!(
                !paths.contains(rejected),
                "broad temporary root: {rejected:?}"
            );
            assert!(paths.contains(&temp));
        }
        // Component boundaries matter: a sibling with a similar name is safe.
        let sibling = profile.join("AppData/Local-tools");
        fs::create_dir(&sibling).unwrap();
        assert!(!directory_identity(&local).starts_with(directory_identity(&sibling)));
    }

    #[test]
    fn download_discovery_obeys_zero_exact_and_cancelled_budgets() {
        let fixture = Fixture::new();
        let root = fixture.0.join("downloads");
        for index in 0..32 {
            fixture.write(&format!("downloads/{index}.pdf"));
        }
        let mut paths = BTreeSet::new();
        assert!(collect_download_files_with_limit(
            &root,
            &mut paths,
            0,
            &|| false
        ));
        assert!(paths.is_empty());
        assert!(!collect_download_files_with_limit(
            &root,
            &mut paths,
            32,
            &|| false
        ));
        assert_eq!(paths.len(), 32);
        paths.clear();
        assert!(!collect_download_files_with_limit(
            &root,
            &mut paths,
            usize::MAX,
            &|| true
        ));
        assert!(paths.is_empty());
        let checks = std::cell::Cell::new(0);
        assert!(!collect_download_files_with_limit(
            &root,
            &mut paths,
            usize::MAX,
            &|| {
                checks.set(checks.get() + 1);
                checks.get() > 4
            }
        ));
        assert!(!paths.is_empty());
        assert!(paths.len() < 4);
    }

    #[test]
    fn cancelled_quick_scan_skips_all_discovery_and_preserves_partial_status() {
        let scanner = Scanner::new(ScanConfig {
            threads: 1,
            ..Default::default()
        })
        .unwrap();
        scanner.cancellation_token().cancel();
        let mut environment_calls = 0;
        let collected = collect_quick_candidates(
            |_| {
                environment_calls += 1;
                None
            },
            &|| true,
        );
        assert_eq!(environment_calls, 0);
        assert!(collected.paths.is_empty());
        let report = quick_triage_scan(&scanner, None).unwrap();
        assert!(report.cancelled);
        assert!(report.files.is_empty());
        assert_eq!(report.summary.errors, 0);
    }

    #[test]
    fn discovery_issues_match_live_counters_with_and_without_worker_completion() {
        let fixture = Fixture::new();
        let target = fixture.write("ordinary.txt");
        for cancelled in [false, true] {
            let scanner = Scanner::new(ScanConfig {
                profile: ScanProfile::QuickTriage,
                threads: 1,
                ..Default::default()
            })
            .unwrap();
            if cancelled {
                scanner.cancellation_token().cancel();
            }
            let issue = crate::engine::ScanIssue::new(
                fixture.0.join("Downloads"),
                "enumerate quick triage downloads",
                io::Error::other("synthetic discovery limit"),
            );
            let report =
                scan_target_paths_with_issues(&scanner, [target.clone()], vec![issue]).unwrap();
            let snapshot = scanner.progress().snapshot();
            assert_eq!(report.cancelled, cancelled);
            assert_eq!(snapshot.scanned, u64::from(!cancelled));
            assert_eq!(snapshot.errors, 1);
            assert_eq!(snapshot.errors, report.summary.errors as u64);
            assert_eq!(snapshot.bytes, report.summary.bytes_scanned);
            assert_eq!(report.issues.len(), 1);
        }
    }

    #[test]
    fn wide_candidate_selection_matches_reference_and_profiles_filesystem_probes() {
        let fixture = Fixture::new();
        let candidates: BTreeSet<_> = (0..256)
            .map(|index| fixture.write(&format!("images/{index:04}.exe")))
            .collect();
        let started = Instant::now();
        let mut reference = Vec::new();
        for candidate in &candidates {
            if !reference.iter().any(|root: &PathBuf| {
                fs::metadata(root).is_ok_and(|info| info.is_dir()) && candidate.starts_with(root)
            }) {
                reference.push(candidate.clone());
            }
        }
        let previous_elapsed = started.elapsed();
        let started = Instant::now();
        let mut probes = 0;
        let selected = select_candidate_roots(
            candidates,
            |path| {
                probes += 1;
                fs::symlink_metadata(path)
            },
            &|| false,
        );
        assert_eq!(selected, reference);
        assert_eq!(probes, 256);
        eprintln!(
            "256 triage file roots: reference {previous_elapsed:?}, current {:?}; metadata probes 32640 -> {probes}",
            started.elapsed()
        );
    }
}
