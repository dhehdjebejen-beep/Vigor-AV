use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};

use vigor_scanner::{
    FileStatus, RuleSet, ScanConfig, ScanProfile, ScanReport, Scanner,
    db::{FeedDatabase, HashDatabase},
    hardening::{
        IntegrityState, open_read_only_regular, verify_self_integrity, write_database_manifest,
    },
    report,
    rules::ExternalRulePack,
};

mod desktop;
mod feed_startup;
mod system_commands;

const HELP: &str = "Vigor Scanner — read-only static analysis

Usage:
  vigor_scanner scan <path> [--profile quick|smart|deep] [--json FILE] [--html FILE] [--csv FILE] [--rules DIR] [--threads N] [--min-score N] [--max-file-size BYTES]
  vigor_scanner bench <path> [--iterations N] [--threads N] [--max-file-size BYTES]
  vigor_scanner rules-check [--external] [FILE_OR_DIR]
  vigor_scanner db-build <hashes.txt> <certs.txt> <output.vdb>
  vigor_scanner explain <file> [--rules DIR] [--threads N] [--max-file-size BYTES]
  vigor_scanner serve [--port 8787] [--rules DIR] [--external-rules DIR] [--db FILE] [--max-file-size BYTES]
  vigor_scanner gui
  vigor_scanner --system-audit [--fixture DIR]
  vigor_scanner --system-audit hosts|policies --live
  vigor_scanner --system-repair [hosts|registry|policies] --fixture DIR --expected-sha256 HASH --confirm [--restore-backup HASH]
  vigor_scanner --system-repair hosts|policies --live --backup-dir DIR --expected-sha256 HASH --confirm [--restore-backup HASH]
  vigor_scanner --verify-authenticode FILE
  vigor_scanner --network-connections
  vigor_scanner vault list|inspect|quarantine|restore|delete --directory DIR [--file FILE] [--sha256 HASH] [--score 0..100] [--confirm]
  vigor_scanner --help

Options:
  --profile MODE          quick indicators, smart fast analysis, or deep forensics
  --threads N             Worker count (1..2; defaults to available cores, capped at 2)
  --max-file-size BYTES   Maximum scanned file size (default: 104857600)
  --min-score N           Show files at or above this score (0..100; default: 0)
  --json FILE             Write the complete scan report as JSON
                          Use '-' for JSON-only stdout
  --progress-json         Stream measured progress as JSON lines on stderr
  --cancel-stdin          Accept 'cancel' on stdin for cooperative cancellation
  --system-triage         Collect system triage targets (requires quick profile)
  --target PATH           Add a scan root to the same worker pool (repeatable)
  --exclude PATH          Skip a file or subtree (repeatable)
  --no-forge              Disable automatic external YARA-Forge loading
  --ai-rules PATH         Load an optional, locally reviewed rule file
  --html FILE             Write a self-contained dark dashboard report
  --csv FILE              Write spreadsheet-safe RFC 4180 report records
  --rules DIR             Load .yar/.yara/.rule files and apply them to scanned files
  --external-rules DIR    Conservatively load external YARA; report unsupported rules
  --db FILE               Use a compact SHA-256/certificate feed built by db-build
  --port N                Local dashboard port (1..65535; default: 8787)
  --iterations N          Benchmark repetitions (1..100; default: 3)
  --                     Treat the next argument as the path, even if it starts with '-'

Static analysis never executes scanned files. Reports include hashes, scores,
severity, findings, explicit skips/errors and aggregate timings. Rule files are
validated with `rules-check`; report output files cannot replace scanned inputs.
Exit codes: 0 = completed/help, 1 = scan or I/O failure, 2 = invalid arguments.
";

#[derive(Debug)]
struct ScanOptions {
    path: PathBuf,
    additional_paths: Vec<PathBuf>,
    config: ScanConfig,
    min_score: u8,
    json: Option<PathBuf>,
    html: Option<PathBuf>,
    csv: Option<PathBuf>,
    rules: Option<PathBuf>,
    external_rules: Option<PathBuf>,
    db: Option<PathBuf>,
    profile_explicit: bool,
    progress_json: bool,
    cancel_stdin: bool,
    system_triage: bool,
    no_forge: bool,
    ai_rules: Option<PathBuf>,
    exclusions: Vec<PathBuf>,
}

#[derive(Debug)]
struct BenchOptions {
    path: PathBuf,
    config: ScanConfig,
    iterations: usize,
}

#[derive(Debug)]
struct ExplainOptions {
    path: PathBuf,
    config: ScanConfig,
    rules: Option<PathBuf>,
    external_rules: Option<PathBuf>,
    db: Option<PathBuf>,
}

#[derive(Debug)]
enum Command {
    Help,
    Gui,
    System(Vec<OsString>),
    Vault(Vec<OsString>),
    Scan(ScanOptions),
    Bench(BenchOptions),
    RulesCheck(Option<PathBuf>, bool),
    Explain(ExplainOptions),
    DbBuild(PathBuf, PathBuf, PathBuf),
    Serve(ServeOptions),
}

#[derive(Debug)]
enum AppError {
    Usage(String),
    Io(io::Error),
}

impl From<io::Error> for AppError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn main() -> ExitCode {
    if !startup_integrity_gate() {
        return ExitCode::FAILURE;
    }
    if std::env::var_os("VIGOR_PROCESS_HARDENING").is_some_and(|v| v == "1") {
        match vigor_scanner::hardening::harden_current_process() {
            Ok(true) => {}
            Ok(false) => eprintln!(
                "Engine process DACL protection unavailable; continuing with read-only scanning"
            ),
            Err(error) => eprintln!("Engine process DACL protection unavailable: {error}"),
        }
    }
    let stdout = io::stdout();
    let mut output = io::BufWriter::new(stdout.lock());
    let result = run(std::env::args_os().skip(1), &mut output).and_then(|code| {
        output.flush()?;
        Ok(code)
    });
    match result {
        Ok(code) => code,
        Err(AppError::Usage(message)) => {
            let _ = writeln!(io::stderr().lock(), "{message}\n\n{HELP}");
            ExitCode::from(2)
        }
        Err(AppError::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(AppError::Io(error)) => {
            let _ = writeln!(io::stderr().lock(), "Command failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return Ok(Command::Help);
    };
    if command == "--help" || command == "-h" || command == "help" {
        return if args.next().is_none() {
            Ok(Command::Help)
        } else {
            Err("Help does not accept additional arguments".to_owned())
        };
    }
    match command.to_str() {
        Some(
            "--system-audit"
            | "--system-repair"
            | "--verify-authenticode"
            | "--network-connections",
        ) => Ok(Command::System(
            std::iter::once(command).chain(args).collect(),
        )),
        Some("gui") if args.next().is_none() => Ok(Command::Gui),
        Some("vault") => Ok(Command::Vault(args.collect())),
        Some("serve") => parse_serve_args(args),
        Some("scan") => parse_scan_args(args),
        Some("bench") => parse_bench_args(args),
        Some("rules-check") => {
            let mut path = args.next();
            let external = path.as_ref().is_some_and(|arg| arg == "--external");
            if external {
                path = args.next();
            }
            if path
                .as_ref()
                .is_some_and(|arg| arg == "--help" || arg == "-h")
            {
                return if args.next().is_none() {
                    Ok(Command::Help)
                } else {
                    Err("rules-check help does not accept additional arguments".to_owned())
                };
            }
            let path = path.map(PathBuf::from);
            if args.next().is_some() {
                return Err("rules-check accepts at most one file or directory".to_owned());
            }
            if external && path.is_none() {
                return Err("external rules-check requires a path".into());
            }
            Ok(Command::RulesCheck(path, external))
        }
        Some("db-build") => {
            let hashes = PathBuf::from(required(args.next(), "hash feed")?);
            let certs = PathBuf::from(required(args.next(), "certificate feed")?);
            let output = PathBuf::from(required(args.next(), "database output")?);
            if args.next().is_some() {
                return Err("db-build requires exactly three paths".into());
            }
            Ok(Command::DbBuild(hashes, certs, output))
        }
        Some("explain") => parse_explain_args(args),
        _ => Err(format!("Unknown command: {}", command.to_string_lossy())),
    }
}

#[derive(Debug)]
struct ServeOptions {
    port: u16,
    config: ScanConfig,
    rules: Option<PathBuf>,
    external_rules: Option<PathBuf>,
    db: Option<PathBuf>,
}

fn parse_serve_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let mut options = ServeOptions {
        port: 8787,
        config: ScanConfig {
            threads: 1,
            max_file_size: vigor_scanner::web::MAX_UPLOAD_BYTES as u64,
            ..ScanConfig::default()
        },
        rules: None,
        external_rules: None,
        db: None,
    };
    let mut seen = std::collections::BTreeSet::new();
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Ok(Command::Help);
        }
        let flag = arg.to_str().ok_or("serve options must be UTF-8")?;
        if !seen.insert(flag.to_owned()) {
            return Err(format!("Duplicate option: {flag}"));
        }
        match flag {
            "--port" => {
                options.port = number(args.next(), flag)?;
                if options.port == 0 {
                    return Err("--port must be between 1 and 65535".into());
                }
            }
            "--max-file-size" => {
                options.config.max_file_size = number(args.next(), flag)?;
                if options.config.max_file_size > vigor_scanner::web::MAX_UPLOAD_BYTES as u64 {
                    return Err("serve upload ceiling is 32 MiB".into());
                }
            }
            "--rules" => options.rules = Some(PathBuf::from(required(args.next(), flag)?)),
            "--external-rules" => {
                options.external_rules = Some(PathBuf::from(required(args.next(), flag)?))
            }
            "--db" => options.db = Some(PathBuf::from(required(args.next(), flag)?)),
            _ => return Err(format!("Unknown serve option: {flag}")),
        }
    }
    options.config.validate().map_err(|e| e.to_string())?;
    Ok(Command::Serve(options))
}

fn run_serve(options: ServeOptions, output: &mut impl Write) -> Result<ExitCode, AppError> {
    let scanner = configured_scanner(options.config, options.db.as_deref())?;
    let mut dashboard = vigor_scanner::web::Dashboard::new(scanner);
    if let Some(path) = options.rules {
        dashboard = dashboard.with_rules(load_rule_set(&path)?);
    }
    if let Some(path) = options.external_rules {
        dashboard = dashboard.with_external_rules(load_rule_set_mode(&path, true)?);
    }
    let limit = dashboard.upload_limit();
    let server = vigor_scanner::web::DashboardServer::bind(options.port, dashboard)?;
    writeln!(
        output,
        "Vigor local dashboard: http://{}",
        server.local_addr()?
    )?;
    writeln!(
        output,
        "Uploads stay in memory; limit: {limit} bytes. Press Ctrl+C to stop."
    )?;
    output.flush()?;
    server.run(&vigor_scanner::CancellationToken::new())?;
    Ok(ExitCode::SUCCESS)
}

fn parse_scan_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let mut config = ScanConfig::default();
    let mut path = None;
    let mut additional_paths = Vec::new();
    let mut json = None;
    let mut html = None;
    let mut csv = None;
    let mut rules = None;
    let mut external_rules = None;
    let mut db = None;
    let mut min_score = 0;
    let mut profile_explicit = false;
    let mut progress_json = false;
    let mut cancel_stdin = false;
    let mut system_triage = false;
    let mut no_forge = false;
    let mut ai_rules = None;
    let mut exclusions = Vec::new();
    let mut seen_threads = false;
    let mut seen_limit = false;
    let mut seen_json = false;
    let mut seen_html = false;
    let mut seen_csv = false;
    let mut seen_rules = false;
    let mut seen_min = false;
    let mut literal_paths = false;
    while let Some(argument) = args.next() {
        if !literal_paths {
            if argument == "--progress-json" {
                unique(&mut progress_json, "--progress-json")?;
                continue;
            }
            if argument == "--cancel-stdin" {
                unique(&mut cancel_stdin, "--cancel-stdin")?;
                continue;
            }
            if argument == "--system-triage" {
                unique(&mut system_triage, "--system-triage")?;
                continue;
            }
            if argument == "--no-forge" {
                unique(&mut no_forge, "--no-forge")?;
                continue;
            }
            if argument == "--exclude" {
                if exclusions.len() >= 512 {
                    return Err("At most 512 exclusions are supported".into());
                }
                exclusions.push(PathBuf::from(required(args.next(), "--exclude")?));
                continue;
            }
            if argument == "--target" {
                if additional_paths.len() >= 511 {
                    return Err("At most 512 scan targets are supported".into());
                }
                additional_paths.push(PathBuf::from(required(args.next(), "--target")?));
                continue;
            }
            if argument == "--ai-rules" {
                if ai_rules.is_some() {
                    return Err("Duplicate --ai-rules".into());
                }
                ai_rules = Some(PathBuf::from(required(args.next(), "--ai-rules")?));
                continue;
            }
            if argument == "--external-rules" || argument == "--db" {
                let target = if argument == "--db" {
                    &mut db
                } else {
                    &mut external_rules
                };
                if target.is_some() {
                    return Err(format!("Duplicate option: {}", argument.to_string_lossy()));
                }
                *target = Some(PathBuf::from(required(
                    args.next(),
                    &argument.to_string_lossy(),
                )?));
                continue;
            }
            if argument == "--" {
                literal_paths = true;
                continue;
            }
            if argument == "--help" || argument == "-h" {
                return Ok(Command::Help);
            }
            if argument == "--threads" {
                unique(&mut seen_threads, "--threads")?;
                config.threads = number(args.next(), "--threads")?;
                continue;
            }
            if argument == "--max-file-size" {
                unique(&mut seen_limit, "--max-file-size")?;
                config.max_file_size = number(args.next(), "--max-file-size")?;
                continue;
            }
            if argument == "--profile" {
                unique(&mut profile_explicit, "--profile")?;
                config.profile = parse_scan_profile(
                    required(args.next(), "--profile")?
                        .to_str()
                        .ok_or("--profile must be UTF-8")?,
                )?;
                continue;
            }
            if argument == "--json" {
                unique(&mut seen_json, "--json")?;
                json = Some(PathBuf::from(required(args.next(), "--json")?));
                continue;
            }
            if argument == "--html" {
                unique(&mut seen_html, "--html")?;
                html = Some(PathBuf::from(required(args.next(), "--html")?));
                continue;
            }
            if argument == "--csv" {
                unique(&mut seen_csv, "--csv")?;
                csv = Some(PathBuf::from(required(args.next(), "--csv")?));
                continue;
            }
            if argument == "--rules" {
                unique(&mut seen_rules, "--rules")?;
                rules = Some(PathBuf::from(required(args.next(), "--rules")?));
                continue;
            }
            if argument == "--min-score" {
                unique(&mut seen_min, "--min-score")?;
                min_score = number(args.next(), "--min-score")?;
                if min_score > 100 {
                    return Err("--min-score must be between 0 and 100".to_owned());
                }
                continue;
            }
            if argument.to_string_lossy().starts_with('-') {
                return Err(format!(
                    "Unknown scan option: {}",
                    argument.to_string_lossy()
                ));
            }
        }
        if path.replace(PathBuf::from(argument)).is_some() {
            return Err("scan accepts exactly one path".to_owned());
        }
    }
    if config.profile == ScanProfile::QuickTriage && !seen_limit {
        config.max_file_size = config.max_file_size.min(32 * 1024 * 1024);
    }
    config.validate().map_err(|error| error.to_string())?;
    if system_triage && config.profile != ScanProfile::QuickTriage {
        return Err("--system-triage requires --profile quick".into());
    }
    if system_triage && !additional_paths.is_empty() {
        return Err("--target cannot be combined with --system-triage".into());
    }
    Ok(Command::Scan(ScanOptions {
        path: path.ok_or("scan requires a file or directory path")?,
        additional_paths,
        config,
        min_score,
        json,
        html,
        csv,
        rules,
        external_rules,
        db,
        profile_explicit,
        progress_json,
        cancel_stdin,
        system_triage,
        no_forge,
        ai_rules,
        exclusions,
    }))
}

fn parse_bench_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let mut config = ScanConfig::default();
    let mut path = None;
    let mut iterations = 3;
    let mut seen_threads = false;
    let mut seen_limit = false;
    let mut seen_iterations = false;
    let mut literal_paths = false;
    while let Some(argument) = args.next() {
        if !literal_paths {
            if argument == "--" {
                literal_paths = true;
                continue;
            }
            if argument == "--help" || argument == "-h" {
                return Ok(Command::Help);
            }
            if argument == "--threads" {
                unique(&mut seen_threads, "--threads")?;
                config.threads = number(args.next(), "--threads")?;
                continue;
            }
            if argument == "--max-file-size" {
                unique(&mut seen_limit, "--max-file-size")?;
                config.max_file_size = number(args.next(), "--max-file-size")?;
                continue;
            }
            if argument == "--iterations" {
                unique(&mut seen_iterations, "--iterations")?;
                iterations = number(args.next(), "--iterations")?;
                if !(1..=100).contains(&iterations) {
                    return Err("--iterations must be between 1 and 100".to_owned());
                }
                continue;
            }
            if argument.to_string_lossy().starts_with('-') {
                return Err(format!(
                    "Unknown bench option: {}",
                    argument.to_string_lossy()
                ));
            }
        }
        if path.replace(PathBuf::from(argument)).is_some() {
            return Err("bench accepts exactly one path".to_owned());
        }
    }
    config.validate().map_err(|error| error.to_string())?;
    Ok(Command::Bench(BenchOptions {
        path: path.ok_or("bench requires a file or directory path")?,
        config,
        iterations,
    }))
}

fn parse_explain_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let mut config = ScanConfig::default();
    let mut path = None;
    let mut rules = None;
    let mut external_rules = None;
    let mut db = None;
    let mut seen_threads = false;
    let mut seen_limit = false;
    let mut seen_rules = false;
    let mut literal_paths = false;
    while let Some(argument) = args.next() {
        if !literal_paths {
            if argument == "--external-rules" || argument == "--db" {
                let target = if argument == "--db" {
                    &mut db
                } else {
                    &mut external_rules
                };
                if target.is_some() {
                    return Err(format!("Duplicate option: {}", argument.to_string_lossy()));
                }
                *target = Some(PathBuf::from(required(
                    args.next(),
                    &argument.to_string_lossy(),
                )?));
                continue;
            }
            if argument == "--" {
                literal_paths = true;
                continue;
            }
            if argument == "--help" || argument == "-h" {
                return Ok(Command::Help);
            }
            if argument == "--threads" {
                unique(&mut seen_threads, "--threads")?;
                config.threads = number(args.next(), "--threads")?;
                continue;
            }
            if argument == "--max-file-size" {
                unique(&mut seen_limit, "--max-file-size")?;
                config.max_file_size = number(args.next(), "--max-file-size")?;
                continue;
            }
            if argument == "--rules" {
                unique(&mut seen_rules, "--rules")?;
                rules = Some(PathBuf::from(required(args.next(), "--rules")?));
                continue;
            }
            if argument.to_string_lossy().starts_with('-') {
                return Err(format!(
                    "Unknown explain option: {}",
                    argument.to_string_lossy()
                ));
            }
        }
        if path.replace(PathBuf::from(argument)).is_some() {
            return Err("explain accepts exactly one file".to_owned());
        }
    }
    config.validate().map_err(|error| error.to_string())?;
    Ok(Command::Explain(ExplainOptions {
        path: path.ok_or("explain requires a file path")?,
        config,
        rules,
        external_rules,
        db,
    }))
}

fn required(value: Option<OsString>, flag: &str) -> Result<OsString, String> {
    value.ok_or_else(|| format!("{flag} requires a value"))
}

fn number<T: std::str::FromStr>(value: Option<OsString>, flag: &str) -> Result<T, String> {
    required(value, flag)?
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| format!("{flag} requires a nonnegative integer"))
}

fn unique(seen: &mut bool, flag: &str) -> Result<(), String> {
    if *seen {
        Err(format!("{flag} may only be supplied once"))
    } else {
        *seen = true;
        Ok(())
    }
}

fn run(
    args: impl IntoIterator<Item = OsString>,
    output: &mut impl Write,
) -> Result<ExitCode, AppError> {
    match parse_args(args).map_err(AppError::Usage)? {
        Command::System(args) => system_commands::run(args, output),
        Command::Gui => desktop::launch_gui(output),
        Command::Vault(args) => desktop::vault(args, output),
        Command::Help => {
            write!(output, "{HELP}")?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Serve(options) => run_serve(options, output),
        Command::Scan(options) => run_scan(options, output),
        Command::Bench(options) => run_bench(options, output),
        Command::RulesCheck(path, external) => run_rules_check(path.as_deref(), external, output),
        Command::Explain(options) => run_explain(options, output),
        Command::DbBuild(hashes, certs, path) => {
            let database = FeedDatabase::from_text(
                io::BufReader::new(open_read_only_regular(hashes)?),
                io::BufReader::new(open_read_only_regular(certs)?),
            )?;
            let mut writer = io::BufWriter::new(File::create_new(&path)?);
            database.write_to(&mut writer)?;
            writer.flush()?;
            drop(writer);
            let mut manifest_name = path.as_os_str().to_os_string();
            manifest_name.push(".manifest");
            write_database_manifest(path, PathBuf::from(manifest_name))?;
            writeln!(
                output,
                "Database built: {} file hashes, {} certificate hashes; index heap: {} bytes",
                database.file_count(),
                database.certificate_count(),
                database.memory_bytes()
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_scan(options: ScanOptions, output: &mut impl Write) -> Result<ExitCode, AppError> {
    let mut scanner = configured_scanner(options.config.clone(), None)?
        .with_exclusions(options.exclusions.clone())?;
    let _progress = desktop::ProgressReporter::start(&scanner, options.progress_json)?;
    if options.cancel_stdin {
        desktop::listen_for_cancellation(scanner.cancellation_token());
    }
    // Telemetry and cooperative cancellation are active during feed/rule
    // preparation as well as discovery and file analysis.
    scanner = attach_database(scanner, options.db.as_deref())?;
    let rules = load_profile_rules(&options)?;
    let has_rules = rules.is_some();
    if let Some(rules) = rules {
        scanner = scanner.with_rules(rules);
    }
    let json_stdout = options.json.as_deref() == Some(Path::new("-"));
    let mut report = if options.system_triage {
        vigor_scanner::triage::quick_triage_scan(&scanner, None)?
    } else if options.additional_paths.is_empty() && !json_stdout {
        scanner.scan(&options.path)?
    } else {
        // JSON clients need the path and error kind even when the only
        // requested root disappeared. Preserve the single-root report name.
        let mut report = scanner.scan_many(
            std::iter::once(options.path.clone()).chain(options.additional_paths.iter().cloned()),
        )?;
        if options.additional_paths.is_empty() {
            report.root = options.path.clone();
        }
        report
    };
    report.cancelled |= scanner.cancellation_token().is_cancelled();
    ensure_distinct_report_targets(&options, &report)?;
    if json_stdout {
        report::write_json(&report, output)?;
        if let Some(path) = &options.html {
            report::write_html(&report, &mut File::create_new(path)?)?;
        }
        if let Some(path) = &options.csv {
            report::write_csv(&report, &mut File::create_new(path)?)?;
        }
        return Ok(if report.summary.errors == 0 && !report.cancelled {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
    if let Some(path) = &options.json {
        report::write_json(&report, &mut File::create_new(path)?)?;
    }
    if let Some(path) = &options.html {
        report::write_html(&report, &mut File::create_new(path)?)?;
    }
    if let Some(path) = &options.csv {
        report::write_csv(&report, &mut File::create_new(path)?)?;
    }
    writeln!(
        output,
        "Read-only static scan. Heuristic and structural findings are indicators for review, not proof of execution or maliciousness."
    )?;
    writeln!(output, "Scan profile: {}", options.config.profile.as_str())?;
    if has_rules {
        writeln!(output, "Signature rules: enabled")?;
    } else {
        writeln!(
            output,
            "Signature rules: disabled (pass --rules DIR to apply a rule pack)"
        )?;
    }
    for file in &report.files {
        if matches!(file.status, FileStatus::Scanned) && file.score < options.min_score {
            continue;
        }
        match &file.status {
            FileStatus::Scanned => {
                writeln!(
                    output,
                    "SCANNED {} ({} bytes)",
                    file.path.display(),
                    file.size
                )?;
                if let Some(family) = file.classification() {
                    writeln!(
                        output,
                        "  Classification: {}\n  {}",
                        family.as_str(),
                        file.summary_ru()
                    )?;
                }
                if let Some(hashes) = &file.hashes {
                    writeln!(
                        output,
                        "  SHA-256: {}\n  FNV-1a:  {}\n  Fuzzy:   {}",
                        hashes.sha256, hashes.fast_hash, hashes.fuzzy_hash
                    )?;
                }
                writeln!(
                    output,
                    "  Score: {}/100 | Severity: {:?}",
                    file.score, file.severity
                )?;
                for finding in &file.findings {
                    writeln!(
                        output,
                        "  [{}:{}]{} {}",
                        finding.engine,
                        finding.rule_id,
                        finding
                            .offset
                            .map_or_else(String::new, |offset| format!(" @ 0x{offset:x}")),
                        finding.explanation
                    )?;
                }
            }
            FileStatus::Skipped(reason) => {
                writeln!(output, "SKIPPED ({reason:?}) {}", file.path.display())?
            }
            FileStatus::Error(issue) => writeln!(
                output,
                "ERROR {} [{}]: {}",
                issue.path.display(),
                issue.operation,
                issue.message
            )?,
        }
    }
    if let Some(audit) = &report.live_process_audit {
        writeln!(
            output,
            "Running processes: {} | Invocation review items: {} | Unavailable command lines: {}",
            audit.processes_checked,
            audit.observations.len(),
            audit.commands_unavailable
        )?;
        for observation in &audit.observations {
            writeln!(
                output,
                "  [{}] {}: {}",
                observation.rule_id, observation.location, observation.explanation
            )?;
        }
        for issue in &audit.issues {
            writeln!(output, "  Process audit issue: {issue}")?;
        }
    }
    for issue in &report.issues {
        writeln!(
            output,
            "ERROR {} [{}]: {}",
            issue.path.display(),
            issue.operation,
            issue.message
        )?;
    }
    writeln!(
        output,
        "Scanned: {} | Skipped: {} | Errors: {} | Bytes read: {} | Elapsed: {:.3}s{}",
        report.summary.scanned,
        report.summary.skipped,
        report.summary.errors,
        report.summary.bytes_scanned,
        report.elapsed.as_secs_f64(),
        if report.cancelled { " | CANCELLED" } else { "" }
    )?;
    if let Some(path) = &options.json {
        writeln!(output, "JSON report: {}", path.display())?;
    }
    if let Some(path) = &options.html {
        writeln!(output, "HTML report: {}", path.display())?;
    }
    if let Some(path) = &options.csv {
        writeln!(output, "CSV report: {}", path.display())?;
    }
    Ok(if report.summary.errors == 0 && !report.cancelled {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run_rules_check(
    path: Option<&Path>,
    external: bool,
    output: &mut impl Write,
) -> Result<ExitCode, AppError> {
    let rules = if let Some(path) = path {
        load_rule_set_mode(path, external)?
    } else {
        vigor_scanner::builtin_rules()
    };
    writeln!(output, "Rules compiled: {}", rules.rules.len())?;
    for rule in &rules.rules {
        let category = rule
            .meta
            .get("category")
            .map(String::as_str)
            .unwrap_or("uncategorized");
        writeln!(
            output,
            "  {} | {} | {} pattern(s)",
            rule.name,
            category,
            rule.strings.len()
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn load_rule_set(path: &Path) -> Result<RuleSet, AppError> {
    load_rule_set_mode(path, false)
}

fn load_scan_rules(
    strict: Option<&Path>,
    external: Option<&Path>,
) -> Result<Option<RuleSet>, AppError> {
    let mut rules = strict.map(load_rule_set).transpose()?;
    if let Some(path) = external {
        let extra = load_rule_set_mode(path, true)?;
        if let Some(existing) = rules {
            let mut combined = existing.rules;
            let mut names: std::collections::BTreeSet<_> =
                combined.iter().map(|rule| rule.name.clone()).collect();
            for rule in extra.rules {
                if !names.insert(rule.name.clone()) {
                    return Err(AppError::Usage(format!(
                        "{0}{1}",
                        vigor_scanner::masked!([
                            30, 47, 42, 54, 51, 57, 59, 46, 63, 122, 40, 47, 54, 63, 122, 52, 59,
                            55, 63, 122, 51, 52, 122, 40, 47, 54, 63, 122, 42, 59, 57, 49, 96, 122
                        ]),
                        rule.name
                    )));
                }
                combined.push(rule);
            }
            rules = Some(RuleSet::new(combined));
        } else {
            rules = Some(extra);
        }
    }
    Ok(rules)
}

fn configured_scanner(config: ScanConfig, database: Option<&Path>) -> Result<Scanner, AppError> {
    let scanner = Scanner::new(config).map_err(|error| AppError::Usage(error.to_string()))?;
    attach_database(scanner, database)
}

fn attach_database(scanner: Scanner, database: Option<&Path>) -> Result<Scanner, AppError> {
    if let Some(path) = database {
        let fallback_pin = std::env::var("VIGOR_EXPECTED_DB_SHA256").ok();
        let loaded = feed_startup::load(path, fallback_pin.as_deref())?;
        if !loaded.anchored {
            eprintln!(
                "Database integrity is unanchored: no manifest or VIGOR_EXPECTED_DB_SHA256 pin is available."
            );
        }
        Ok(scanner.with_database(
            HashDatabase::new([])
                .map_err(|error| AppError::Usage(error.to_string()))?
                .with_feeds(loaded.database),
        ))
    } else {
        Ok(scanner)
    }
}

fn parse_scan_profile(value: &str) -> Result<ScanProfile, String> {
    match value.to_ascii_lowercase().as_str() {
        "quick" | "quick-triage" => Ok(ScanProfile::QuickTriage),
        "smart" | "smart-scan" => Ok(ScanProfile::SmartScan),
        "deep" | "deep-forensics" => Ok(ScanProfile::DeepForensics),
        _ => Err("--profile must be quick, smart or deep".to_owned()),
    }
}

fn load_profile_rules(options: &ScanOptions) -> Result<Option<RuleSet>, AppError> {
    let mut supplied =
        load_scan_rules(options.rules.as_deref(), options.external_rules.as_deref())?;
    if let Some(path) = &options.ai_rules {
        let extra = load_rule_set(path)?;
        supplied = Some(match supplied {
            Some(base) => merge_rule_sets(base, extra)?,
            None => extra,
        });
    }
    if !options.profile_explicit {
        return Ok(supplied);
    }
    let profile_rules = match options.config.profile {
        ScanProfile::QuickTriage | ScanProfile::SmartScan => None,
        ScanProfile::DeepForensics => {
            let mut rules = vigor_scanner::builtin_rules();
            let executable = std::env::current_exe()?;
            let base = executable.parent().unwrap_or(Path::new("."));
            let root = if base.file_name().is_some_and(|name| name == "engine") {
                base.parent().unwrap_or(base)
            } else {
                base
            };
            let forge_path = root.join("rules/yara_forge");
            let forge_path = if forge_path.is_dir() {
                forge_path
            } else {
                PathBuf::from("rules/yara_forge")
            };
            if !options.no_forge && options.external_rules.is_none() && forge_path.is_dir() {
                let forge = load_rule_set_mode(&forge_path, true)?;
                rules = merge_rule_sets(rules, forge)?;
            }
            Some(rules)
        }
    };
    match (profile_rules, supplied) {
        (None, rules) => Ok(rules),
        (Some(rules), None) => Ok(Some(rules)),
        (Some(rules), Some(extra)) => Ok(Some(merge_rule_sets(rules, extra)?)),
    }
}

fn merge_rule_sets(mut base: RuleSet, extra: RuleSet) -> Result<RuleSet, AppError> {
    let mut names: std::collections::BTreeSet<_> =
        base.rules.iter().map(|rule| rule.name.clone()).collect();
    for rule in extra.rules {
        if !names.insert(rule.name.clone()) {
            return Err(AppError::Usage(format!(
                "Duplicate rule name: {}",
                rule.name
            )));
        }
        base.rules.push(rule);
    }
    Ok(RuleSet::new(base.rules))
}

fn startup_integrity_gate() -> bool {
    if let Ok(executable) = std::env::current_exe()
        && let Some(base) = executable.parent()
    {
        let root = if base.file_name().is_some_and(|name| name == "engine") {
            base.parent().unwrap_or(base)
        } else {
            base
        };
        let packaged = root.join("integrity.json").exists();
        for name in ["rules/builtin.pack.xor", "data/feeds.vdb"] {
            let primary = root.join(name);
            let manifest = root.join(format!("{name}.manifest"));
            let recovery = root.join(".recovery").join(name);
            // Removing a sidecar must not disable a packaged resource guard.
            // Feeds remain optional when neither packaged copy is present.
            let required = packaged
                && (name == "rules/builtin.pack.xor" || primary.exists() || recovery.exists());
            if required || manifest.try_exists().unwrap_or(true) {
                match vigor_scanner::hardening::check_recovery_copy(&primary, &recovery, &manifest)
                {
                    Ok(check) if check.primary_verified => {
                        if !check.backup_verified {
                            eprintln!("Resource recovery copy unavailable or invalid: {name}");
                        }
                    }
                    Ok(check) => {
                        eprintln!(
                            "Resource integrity failed: {name}; verified recovery copy available: {}. Restore only from a reviewed package",
                            check.recovery_available
                        );
                        return false;
                    }
                    Err(error) => {
                        eprintln!("Resource recovery check failed: {name}: {error}");
                        return false;
                    }
                }
            }
        }
    }
    let expected = std::env::var("VIGOR_EXPECTED_SELF_SHA256").ok();
    match verify_self_integrity(expected.as_deref()) {
        Ok(report) if report.state == IntegrityState::Mismatch => {
            eprintln!("Self-integrity check failed for {}", report.path.display());
            false
        }
        Ok(report) if report.state == IntegrityState::Unanchored => {
            eprintln!(
                "Self SHA-256: {} (unanchored; set VIGOR_EXPECTED_SELF_SHA256 to verify against a trusted pin)",
                report.actual_sha256
            );
            true
        }
        Ok(_) => true,
        Err(error) => {
            eprintln!("Could not verify executable integrity: {error}");
            false
        }
    }
}

fn load_rule_set_mode(path: &Path, external: bool) -> Result<RuleSet, AppError> {
    const MAX_FILES: usize = 256;
    const MAX_DIRECTORY_ENTRIES: usize = 16_384;
    let max_source_bytes: u64 = if external {
        16 * 1024 * 1024
    } else {
        1024 * 1024
    };
    const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
    let metadata = fs::symlink_metadata(path)?;
    if rule_path_is_link(&metadata) {
        return Err(AppError::Usage(
            "Rule paths may not be symbolic links".to_owned(),
        ));
    }
    let mut sources = Vec::new();
    if metadata.is_file() {
        sources.push(path.to_path_buf());
    } else if metadata.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        let mut visited_entries = 0_usize;
        while let Some(directory) = stack.pop() {
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                visited_entries = visited_entries.saturating_add(1);
                if visited_entries > MAX_DIRECTORY_ENTRIES {
                    return Err(AppError::Usage(format!(
                        "Rule directory exceeds the {MAX_DIRECTORY_ENTRIES}-entry limit"
                    )));
                }
                let entry_path = entry.path();
                let metadata = fs::symlink_metadata(&entry_path)?;
                if rule_path_is_link(&metadata) {
                    continue;
                }
                if metadata.is_dir() {
                    if !external
                        && entry
                            .file_name()
                            .to_string_lossy()
                            .eq_ignore_ascii_case("yara_forge")
                    {
                        eprintln!(
                            "External rule directory {} is opt-in; use --external-rules DIR (or rules-check --external DIR)",
                            entry_path.display()
                        );
                        continue;
                    }
                    stack.push(entry_path);
                } else if metadata.is_file() && is_rule_file(&entry_path) {
                    sources.push(entry_path);
                    if sources.len() > MAX_FILES {
                        return Err(AppError::Usage(format!(
                            "Rule pack exceeds the {MAX_FILES}-file limit"
                        )));
                    }
                }
            }
        }
        sources.sort();
    } else {
        return Err(AppError::Usage(
            "Rules path must be a regular file or directory".to_owned(),
        ));
    }
    if sources.is_empty() {
        return Err(AppError::Usage(
            "No .yar, .yara, or .rule files found".to_owned(),
        ));
    }
    let mut total_bytes = 0_u64;
    let mut compiled = Vec::new();
    let mut rule_names = std::collections::BTreeSet::new();
    for source_path in sources {
        let metadata = fs::metadata(&source_path)?;
        if metadata.len() > max_source_bytes {
            return Err(AppError::Usage(format!(
                "Rule source exceeds the {} MiB limit: {}",
                max_source_bytes / (1024 * 1024),
                source_path.display()
            )));
        }
        // Bound the actual read too: a concurrently growing source must not
        // bypass the metadata guard and allocate an arbitrarily large string.
        let file = open_read_only_regular(&source_path)?;
        if !file.metadata()?.is_file() {
            return Err(AppError::Usage("Rule source is not a regular file".into()));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(max_source_bytes + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max_source_bytes {
            return Err(AppError::Usage(format!(
                "Rule source exceeds the {} MiB limit: {}",
                max_source_bytes / (1024 * 1024),
                source_path.display()
            )));
        }
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(AppError::Usage(
                "Rule pack exceeds the 16 MiB source limit".to_owned(),
            ));
        }
        let source = String::from_utf8(bytes).map_err(|_| {
            AppError::Usage(format!(
                "Rule source is not UTF-8: {}",
                source_path.display()
            ))
        })?;
        let rules = if external {
            let loaded = ExternalRulePack::compile(&source)
                .map_err(|error| AppError::Usage(format!("{}: {error}", source_path.display())))?;
            if loaded.has_global_rules {
                return Err(AppError::Usage(format!(
                    "{}: external pack contains unsupported global namespace guards; no rules enabled",
                    source_path.display()
                )));
            }
            eprintln!(
                "External rules {}: {} compiled, {} skipped (unsupported syntax/modules; conditions are never weakened)",
                source_path.display(),
                loaded.rules.rules.len(),
                loaded.skipped.len()
            );
            let mut reasons = std::collections::BTreeMap::<&str, usize>::new();
            for skip in &loaded.skipped {
                *reasons.entry(&skip.reason).or_default() += 1;
            }
            for (reason, count) in reasons {
                eprintln!("  skipped {count}: {reason}");
            }
            loaded.rules
        } else {
            RuleSet::compile(&source)
                .map_err(|error| AppError::Usage(format!("{}: {error}", source_path.display())))?
        };
        for rule in rules.rules {
            if !rule_names.insert(rule.name.clone()) {
                return Err(AppError::Usage(format!(
                    "{0}{1}",
                    vigor_scanner::masked!([
                        30, 47, 42, 54, 51, 57, 59, 46, 63, 122, 40, 47, 54, 63, 122, 52, 59, 55,
                        63, 122, 51, 52, 122, 40, 47, 54, 63, 122, 42, 59, 57, 49, 96, 122
                    ]),
                    rule.name
                )));
            }
            compiled.push(rule);
        }
    }
    if compiled.is_empty() {
        return Err(AppError::Usage(
            "No rules were declared in the supplied rule sources".to_owned(),
        ));
    }
    Ok(RuleSet::new(compiled))
}

fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "yar" | "yara" | "rule"
            )
        })
}

fn rule_path_is_link(metadata: &fs::Metadata) -> bool {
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

fn run_bench(options: BenchOptions, output: &mut impl Write) -> Result<ExitCode, AppError> {
    let scanner =
        Scanner::new(options.config).map_err(|error| AppError::Usage(error.to_string()))?;
    let started = Instant::now();
    let mut total_files = 0_usize;
    let mut total_bytes = 0_u64;
    let mut errors = 0_usize;
    for iteration in 1..=options.iterations {
        let report = scanner.scan(&options.path)?;
        total_files = total_files.saturating_add(report.summary.scanned);
        total_bytes = total_bytes.saturating_add(report.summary.bytes_scanned);
        errors = errors.saturating_add(report.summary.errors);
        writeln!(
            output,
            "Run {iteration}/{}: {} files, {} bytes, {:.3}s",
            options.iterations,
            report.summary.scanned,
            report.summary.bytes_scanned,
            report.elapsed.as_secs_f64()
        )?;
        if report.cancelled {
            return Ok(ExitCode::FAILURE);
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    let throughput = if elapsed > 0.0 {
        total_bytes as f64 / elapsed / (1024.0 * 1024.0)
    } else {
        0.0
    };
    writeln!(
        output,
        "Total: {} files | {} bytes | {:.3}s | {:.2} MiB/s | {} error(s)",
        total_files, total_bytes, elapsed, throughput, errors
    )?;
    Ok(if errors == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run_explain(options: ExplainOptions, output: &mut impl Write) -> Result<ExitCode, AppError> {
    let metadata = fs::metadata(&options.path)?;
    if !metadata.is_file() {
        return Err(AppError::Usage(
            "explain requires a regular file".to_owned(),
        ));
    }
    let rules = load_scan_rules(options.rules.as_deref(), options.external_rules.as_deref())?;
    let mut scanner = configured_scanner(options.config, options.db.as_deref())?;
    if let Some(rules) = rules {
        scanner = scanner.with_rules(rules);
    }
    let report = scanner.scan(&options.path)?;
    let Some(file) = report.files.iter().find(|file| file.path == options.path) else {
        writeln!(
            output,
            "No file verdict was produced for {}",
            options.path.display()
        )?;
        return Ok(ExitCode::FAILURE);
    };
    writeln!(output, "File: {}", file.path.display())?;
    writeln!(output, "Status: {:?}", file.status)?;
    writeln!(
        output,
        "Size: {} bytes | Read: {} bytes",
        file.size, file.bytes_scanned
    )?;
    writeln!(
        output,
        "Score: {}/100 | Severity: {:?}",
        file.score, file.severity
    )?;
    if let Some(hashes) = &file.hashes {
        writeln!(output, "SHA-256: {}", hashes.sha256)?;
        writeln!(output, "FNV-1a:  {}", hashes.fast_hash)?;
        writeln!(output, "Fuzzy:   {}", hashes.fuzzy_hash)?;
    }
    if file.findings.is_empty() {
        writeln!(output, "Findings: none")?;
    } else {
        writeln!(output, "Findings:")?;
        for finding in &file.findings {
            writeln!(
                output,
                "  [{}:{}]{} {}",
                finding.engine,
                finding.rule_id,
                finding
                    .offset
                    .map_or_else(String::new, |offset| format!(" @ 0x{offset:x}")),
                finding.explanation
            )?;
        }
    }
    Ok(if report.summary.errors == 0 && !report.cancelled {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn ensure_distinct_report_targets(
    options: &ScanOptions,
    report: &ScanReport,
) -> Result<(), AppError> {
    let targets = options
        .json
        .iter()
        .filter(|path| path.as_path() != Path::new("-"))
        .chain(options.html.iter())
        .chain(options.csv.iter())
        .map(|path| normalized_target(path));
    let mut normalized = Vec::<PathBuf>::new();
    for target in targets {
        let target = target?;
        if normalized
            .iter()
            .any(|path| same_destination(path, &target))
        {
            return Err(AppError::Usage(
                "--json, --html, and --csv must use different output paths".to_owned(),
            ));
        }
        // Missing roots have no file verdict. Creating one as an export would
        // make the next scan read the report in place of the requested input.
        for issue in &report.issues {
            if issue.kind == io::ErrorKind::NotFound
                && normalized_target(&issue.path).is_ok_and(|path| same_destination(&path, &target))
            {
                return Err(AppError::Usage(format!(
                    "Report output would create a missing scan input: {}",
                    issue.path.display()
                )));
            }
        }
        for file in &report.files {
            if fs::canonicalize(&file.path).ok().as_ref() == Some(&target) {
                return Err(AppError::Usage(format!(
                    "Report output would replace a scanned input: {}",
                    file.path.display()
                )));
            }
        }
        // A distinct pathname may still be a hard link to an input. Refuse
        // existing outputs and also use create_new at the actual write to
        // close the check/open race without platform-specific unsafe APIs.
        match fs::symlink_metadata(&target) {
            Ok(_) => {
                return Err(AppError::Usage(format!(
                    "Report output already exists; choose a new path: {}",
                    target.display()
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        normalized.push(target);
    }
    Ok(())
}

fn same_destination(left: &Path, right: &Path) -> bool {
    // The parent is canonical, but a missing leaf retains the caller's spelling.
    #[cfg(windows)]
    {
        let key = |path: &Path| {
            path.to_string_lossy()
                .trim_end_matches(['.', ' '])
                .to_uppercase()
        };
        key(left) == key(right)
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

fn normalized_target(path: &Path) -> Result<PathBuf, AppError> {
    if path.exists() {
        return Ok(fs::canonicalize(path)?);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| {
        AppError::Usage(format!("Invalid report output path: {}", path.display()))
    })?;
    Ok(fs::canonicalize(parent)?.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn help_and_command_options_parse() {
        assert!(matches!(parse(&[]), Ok(Command::Help)));
        assert!(matches!(parse(&["--help"]), Ok(Command::Help)));
        let Command::Scan(scan) = parse(&[
            "scan",
            "--threads",
            "2",
            "--max-file-size",
            "0",
            "--min-score",
            "50",
            "--json",
            "out.json",
            "--html",
            "out.html",
            "--csv",
            "out.csv",
            "--rules",
            "rules",
            "--",
            "-file.bin",
        ])
        .unwrap() else {
            panic!("expected scan")
        };
        assert_eq!(scan.path, PathBuf::from("-file.bin"));
        assert_eq!(scan.config.threads, 2);
        assert_eq!(scan.config.max_file_size, 0);
        assert_eq!(scan.min_score, 50);
        assert_eq!(scan.json, Some(PathBuf::from("out.json")));
        assert_eq!(scan.html, Some(PathBuf::from("out.html")));
        assert_eq!(scan.csv, Some(PathBuf::from("out.csv")));
        assert_eq!(scan.rules, Some(PathBuf::from("rules")));
        assert!(matches!(
            parse(&["bench", "src", "--iterations", "2"]),
            Ok(Command::Bench(_))
        ));
        assert!(matches!(
            parse(&["rules-check"]),
            Ok(Command::RulesCheck(None, false))
        ));
        assert!(matches!(
            parse(&["explain", "file"]),
            Ok(Command::Explain(_))
        ));
    }

    #[test]
    fn explicit_scan_profiles_parse_and_reject_invalid_values() {
        for (value, expected) in [
            ("quick", ScanProfile::QuickTriage),
            ("smart", ScanProfile::SmartScan),
            ("deep", ScanProfile::DeepForensics),
        ] {
            let Command::Scan(options) =
                parse(&["scan", "sample.bin", "--profile", value]).unwrap()
            else {
                panic!("expected scan command")
            };
            assert!(options.profile_explicit);
            assert_eq!(options.config.profile, expected);
            if expected == ScanProfile::QuickTriage {
                assert_eq!(options.config.max_file_size, 32 * 1024 * 1024);
            }
        }
        assert!(parse(&["scan", "sample.bin", "--profile", "fast"]).is_err());
        assert!(
            parse(&[
                "scan",
                "sample.bin",
                "--profile",
                "quick",
                "--profile",
                "smart"
            ])
            .is_err()
        );
    }

    #[test]
    fn scan_target_batches_are_bounded_and_system_collection_is_explicit() {
        let Command::Scan(options) = parse(&[
            "scan",
            "first",
            "--profile",
            "quick",
            "--target",
            "second",
            "--target",
            "-literal",
        ])
        .unwrap() else {
            panic!("expected scan")
        };
        assert!(!options.system_triage);
        assert_eq!(
            options.additional_paths,
            [PathBuf::from("second"), PathBuf::from("-literal")]
        );
        assert!(parse(&["scan", "first", "--target"]).is_err());
        assert!(
            parse(&[
                "scan",
                "first",
                "--profile",
                "quick",
                "--system-triage",
                "--target",
                "second"
            ])
            .is_err()
        );
        let mut args = vec!["scan", "first"];
        for _ in 0..511 {
            args.extend(["--target", "other"]);
        }
        assert!(parse(&args).is_ok());
        args.extend(["--target", "overflow"]);
        assert!(parse(&args).is_err());
    }

    #[test]
    fn rejects_unknown_duplicate_and_out_of_range_arguments() {
        for args in [
            vec!["unknown"],
            vec!["scan"],
            vec!["scan", "a", "b"],
            vec!["scan", "a", "--threads"],
            vec!["scan", "a", "--threads", "0"],
            vec!["scan", "a", "--threads", "1", "--threads", "2"],
            vec!["scan", "a", "--max-file-size", "-1"],
            vec!["scan", "a", "--json"],
            vec!["scan", "a", "--min-score", "101"],
            vec!["bench", "a", "--iterations", "0"],
            vec!["rules-check", "a", "b"],
            vec!["explain"],
            vec!["scan", "a", "--unknown"],
        ] {
            assert!(parse(&args).is_err(), "unexpectedly accepted {args:?}");
        }
    }

    #[test]
    fn dashboard_command_defaults_and_strict_options() {
        let Command::Serve(options) = parse(&["serve"]).unwrap() else {
            panic!("expected serve")
        };
        assert_eq!(options.port, 8787);
        assert_eq!(options.config.threads, 1);
        assert!(matches!(
            parse(&[
                "serve",
                "--port",
                "9001",
                "--db",
                "test.vdb",
                "--rules",
                "rules",
                "--external-rules",
                "external"
            ]),
            Ok(Command::Serve(_))
        ));
        assert!(matches!(parse(&["serve", "--help"]), Ok(Command::Help)));
        for args in [
            vec!["serve", "--port", "0"],
            vec!["serve", "--port", "65536"],
            vec!["serve", "--port", "-1"],
            vec!["serve", "--port"],
            vec!["serve", "--port", "8787", "--port", "9000"],
            vec!["serve", "--host", "0.0.0.0"],
            vec!["serve", "file.bin"],
            vec!["serve", "--max-file-size", "33554433"],
            vec!["serve", "--db"],
        ] {
            assert!(parse(&args).is_err(), "accepted {args:?}");
        }
    }

    #[test]
    fn rule_severity_mapping_is_bounded_and_case_insensitive() {
        assert_eq!(vigor_scanner::rules::severity_score(Some("CRITICAL")), 85);
        assert_eq!(vigor_scanner::rules::severity_score(Some("suspicious")), 25);
        assert_eq!(
            vigor_scanner::rules::severity_score(Some("informational")),
            0
        );
        assert_eq!(vigor_scanner::rules::severity_score(None), 60);
    }
}
