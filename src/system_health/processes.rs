//! Live command lines are observations, never executable input or file verdicts.
use super::{Audit, Observation};
use std::path::Path;

const MAX_COMMAND: usize = 32768;

/// Match complete switches/tokens. An executable basename selects the relevant
/// interpreter; a browser argument containing its name cannot select a rule.
pub fn inspect(pid: u32, image: &Path, arguments: &[String]) -> Vec<Observation> {
    if arguments.len() > 1024 || arguments.iter().map(String::len).sum::<usize>() > MAX_COMMAND {
        return Vec::new();
    }
    let filename = image
        .to_string_lossy()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let normalized: Vec<_> = arguments
        .iter()
        .map(|arg| unquote_argument(arg).to_ascii_lowercase())
        .collect();
    // sysinfo includes argv[0]; callers of the pure inspector may omit it.
    // An interpreter installed below a directory named after a script token
    // must not turn that installation path into inline command evidence.
    let skip_image = normalized.first().is_some_and(|arg| {
        arg == &filename
            || arg.replace('\\', "/")
                == image
                    .to_string_lossy()
                    .replace('\\', "/")
                    .to_ascii_lowercase()
    });
    let args = &normalized[usize::from(skip_image)..];
    let reason = if filename == crate::masked!([57, 55, 62, 116, 63, 34, 63]) {
        cmd_tokens(args).and_then(|tokens| {
            let first = tokens.first()?;
            let program = first.rsplit(['\\', '/']).next().unwrap_or(first);
            let executable = if program.contains('.') {
                program.to_owned()
            } else {
                format!("{program}.exe")
            };
            invocation_reason(&executable, &tokens[1..]).map(|_| "process.shell_command")
        })
    } else {
        invocation_reason(&filename, args)
    };
    reason.map(|id| vec![Observation { rule_id: id.into(), location: format!("pid:{pid} ({})", image.display()),
        explanation: "Interpreter command line contains an encoded, hidden, dynamic or remote-content indicator; review authorized automation. Command text is omitted to avoid exposing secrets".into() }]).unwrap_or_default()
}

/// Review a single invocation. CMD wrappers reuse these rules once, without
/// recursive shell parsing or treating later command data as another program.
fn invocation_reason(filename: &str, args: &[String]) -> Option<&'static str> {
    let powershell = is_powershell(filename);
    if powershell && shell_indicator(args) {
        Some("process.script_command")
    // Only the first HTML target is interpreted. Later arguments are data
    // exposed to that document, even when they contain URLs or script schemes.
    } else if filename == crate::masked!([55, 41, 50, 46, 59, 116, 63, 34, 63])
        && args.first().is_some_and(|target| {
            remote_url(target)
                || target.starts_with(crate::masked!([48, 59, 44, 59, 41, 57, 40, 51, 42, 46, 96]))
                || target.starts_with(crate::masked!([44, 56, 41, 57, 40, 51, 42, 46, 96]))
        })
    {
        Some("process.html_command")
    } else if filename == crate::masked!([57, 63, 40, 46, 47, 46, 51, 54, 116, 63, 34, 63])
        && transfer_indicator(args)
    {
        Some("process.transfer_command")
    } else if (filename == crate::masked!([45, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63])
        || filename == crate::masked!([57, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63]))
        && script_host_indicator(args)
    {
        Some("process.script_host_command")
    } else {
        lolbin_reason(filename, args)
    }
}

/// Consume known global options before reviewing the certificate utility's
/// operation. Passwords, provider configuration and operands are argument data;
/// never search later arguments for something resembling a transfer verb.
fn transfer_indicator(args: &[String]) -> bool {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        if matches!(arg.as_str(), "-p" | "-pin" | "-config" | "-sid" | "-t") {
            if args.get(index + 1).is_none() {
                return false;
            }
            index += 2;
        } else if matches!(
            arg.as_str(),
            "-f" | "-user"
                | "-enterprise"
                | "-grouppolicy"
                | "-silent"
                | "-split"
                | "-v"
                | "-unicode"
                | "-gmt"
                | "-seconds"
                | "-privatekey"
                | "-urlfetch"
        ) {
            index += 1;
        } else {
            return arg == crate::masked!([119, 47, 40, 54, 57, 59, 57, 50, 63])
                || arg == crate::masked!([119, 62, 63, 57, 53, 62, 63])
                || arg == crate::masked!([119, 62, 63, 57, 53, 62, 63, 50, 63, 34]);
        }
    }
    false
}

fn script_host_indicator(args: &[String]) -> bool {
    // Script-host options use //; only the first script target is code input.
    // URLs/temp paths supplied to an ordinary local script are argument data.
    let Some(target) = args.iter().find(|arg| !arg.starts_with("//")) else {
        return false;
    };
    target.starts_with("https://")
        || target.starts_with("http://")
        || target
            .split(['\\', '/'])
            .any(|part| part == crate::masked!([46, 63, 55, 42]))
}

fn unquote_argument(arg: &str) -> &str {
    arg.strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .filter(|value| !value.contains('"'))
        .unwrap_or(arg)
}

fn is_powershell(filename: &str) -> bool {
    filename == crate::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63])
        || filename == crate::masked!([42, 45, 41, 50, 116, 63, 34, 63])
        || filename == crate::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54])
        || filename == crate::masked!([42, 45, 41, 50])
}

fn shell_indicator(args: &[String]) -> bool {
    let invocation = shell_arguments(args);
    let dynamic = invocation.code.iter().any(|arg| {
        arg.contains(crate::masked!([
            51, 52, 44, 53, 49, 63, 119, 63, 34, 42, 40, 63, 41, 41, 51, 53, 52
        ]))
    }) || invocation.code.iter().any(|arg| {
        arg.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|token| token == crate::masked!([51, 63, 34]))
    });
    let remote = invocation.code.iter().any(|arg| {
        arg.contains(crate::masked!([
            62, 53, 45, 52, 54, 53, 59, 62, 41, 46, 40, 51, 52, 61
        ]))
    });
    invocation.encoded || dynamic || remote || invocation.hidden
}

/// Match invocation modes and destinations, keeping ordinary local utilities quiet.
fn lolbin_reason(filename: &str, args: &[String]) -> Option<&'static str> {
    if filename == crate::masked!([40, 63, 61, 41, 44, 40, 105, 104, 116, 63, 34, 63]) {
        let remote_scriptlet = args
            .iter()
            .any(|arg| arg.strip_prefix("/i:").is_some_and(remote_url))
            && args.iter().any(|arg| {
                arg.rsplit(['\\', '/']).next()
                    == Some(crate::masked!([41, 57, 40, 53, 56, 48, 116, 62, 54, 54]))
            });
        if remote_scriptlet {
            return Some("process.registration_command");
        }
    // The module/entry-point pair precedes arguments passed to the export.
    // A network path in those arguments does not select the loaded module.
    } else if filename == crate::masked!([40, 47, 52, 62, 54, 54, 105, 104, 116, 63, 34, 63])
        && args.first().is_some_and(|target| {
            target.starts_with(crate::masked!([48, 59, 44, 59, 41, 57, 40, 51, 42, 46, 96]))
                || target.starts_with(crate::masked!([44, 56, 41, 57, 40, 51, 42, 46, 96]))
                || target
                    .split_once(',')
                    .is_some_and(|(module, entry)| module.starts_with("\\\\") && !entry.is_empty())
        })
    {
        return Some("process.library_command");
    }
    None
}

fn remote_url(target: &str) -> bool {
    target.starts_with("https://") || target.starts_with("http://")
}

/// CMD accepts a command immediately after /c or /k, including quoted paths.
/// Stop at an unrecognized host argument instead of searching argument data
/// for something that resembles an invocation mode.
fn cmd_tokens(args: &[String]) -> Option<Vec<String>> {
    for (index, arg) in args.iter().enumerate() {
        if let Some(tail) = arg.strip_prefix("/c").or_else(|| arg.strip_prefix("/k")) {
            return Some(command_tokens(
                // A detached mode has no command tail. Only this synthetic
                // empty slice is omitted; actual empty argv values matter.
                std::iter::once(tail)
                    .filter(|tail| !tail.is_empty())
                    .chain(args[index + 1..].iter().map(String::as_str)),
            ));
        }
        if !matches!(
            arg.as_str(),
            "/d" | "/q"
                | "/a"
                | "/u"
                | "/s"
                | "/e:on"
                | "/e:off"
                | "/f:on"
                | "/f:off"
                | "/v:on"
                | "/v:off"
        ) {
            break;
        }
    }
    None
}

/// Parse only the first CMD command, retaining quoted paths and argument data.
/// This is a bounded observation parser, never a shell or an execution path.
fn command_tokens<'a>(args: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut tokens = Vec::new();
    for arg in args {
        if arg.is_empty() {
            tokens.push(String::new());
            continue;
        }
        // Native argv preserves spaces inside one argument. Only split an
        // argument after the command has been joined into one CMD string;
        // otherwise a password or path containing spaces could become a new
        // option/operation merely because it was observed through CMD.
        if !tokens.is_empty()
            && !arg
                .chars()
                .any(|c| matches!(c, '"' | '&' | '|' | '(' | ')'))
        {
            tokens.push(arg.to_owned());
            continue;
        }
        // Native argv may already have removed quotes from one executable path.
        let basename = arg.rsplit(['\\', '/']).next().unwrap_or(arg);
        let absolute = arg.as_bytes().get(1) == Some(&b':') || arg.starts_with(['\\', '/']);
        let path_only = !arg
            .chars()
            .any(|c| matches!(c, '"' | '&' | '|' | '(' | ')'));
        if tokens.is_empty()
            && (is_powershell(basename) || (absolute && path_only && basename.ends_with(".exe")))
            && (arg == basename || (absolute && path_only))
        {
            tokens.push(arg.to_owned());
            continue;
        }
        let mut token = String::new();
        let mut quoted = false;
        // An empty quoted target/option value still occupies its argv slot.
        // Dropping it promotes later data or consumes a real invocation flag.
        let mut started = false;
        // CMD passes semicolons through to its target. Treating them as
        // command separators drops subsequent inline-script evidence or
        // invocation flags following a semicolon-bearing option value.
        for character in arg.chars() {
            if character == '"' {
                quoted = !quoted;
                started = true;
            } else if !quoted && matches!(character, '&' | '|' | '(' | ')') {
                if started {
                    tokens.push(token);
                }
                return tokens;
            } else if !quoted && character.is_whitespace() {
                if started {
                    tokens.push(std::mem::take(&mut token));
                    started = false;
                }
            } else {
                token.push(character);
                started = true;
            }
        }
        if started {
            tokens.push(token);
        }
    }
    tokens
}

fn option_prefix(arg: &str, full: &str, minimum: usize) -> bool {
    arg.len() >= minimum && full.starts_with(arg)
}

fn host_option_takes_value(arg: &str) -> bool {
    // Recognize unambiguous prefixes as well as the documented short aliases.
    // Their values are data even when they resemble invocation switches/code.
    [
        ("-workingdirectory", 3),
        ("-configurationname", 7),
        ("-configurationfile", 8),
        ("-executionpolicy", 3),
        ("-inputformat", 3),
        ("-outputformat", 3),
        ("-settingsfile", 4),
        ("-version", 2),
    ]
    .iter()
    .any(|(full, minimum)| option_prefix(arg, full, *minimum))
        || matches!(arg, "-wd" | "-ep" | "-if" | "-o" | "-of")
        || option_prefix(
            arg,
            crate::masked!([
                119, 63, 52, 57, 53, 62, 63, 62, 59, 40, 61, 47, 55, 63, 52, 46, 41
            ]),
            9,
        )
        || arg == crate::masked!([119, 63, 59])
}

#[derive(Default)]
struct ShellArguments<'a> {
    encoded: bool,
    hidden: bool,
    code: &'a [String],
}

/// Consume host options with their values before interpreting invocation modes.
/// A working directory/configuration name can itself resemble a switch or code.
/// File arguments and encoded payloads are never treated as inline commands.
fn shell_arguments(args: &[String]) -> ShellArguments<'_> {
    let mut invocation = ShellArguments::default();
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        if option_prefix(arg, "-file", 2) {
            break;
        }
        if option_prefix(arg, "-command", 2) || matches!(arg.as_str(), "-commandwithargs" | "-cwa")
        {
            invocation.code = &args[index + 1..];
            break;
        }
        if option_prefix(
            arg,
            crate::masked!([119, 63, 52, 57, 53, 62, 63, 62, 57, 53, 55, 55, 59, 52, 62]),
            3,
        ) || arg == crate::masked!([119, 63])
            || arg == crate::masked!([119, 63, 57])
        {
            invocation.encoded = true;
            break;
        }
        if option_prefix(
            arg,
            crate::masked!([119, 45, 51, 52, 62, 53, 45, 41, 46, 35, 54, 63]),
            2,
        ) {
            invocation.hidden |= args
                .get(index + 1)
                .is_some_and(|value| value == crate::masked!([50, 51, 62, 62, 63, 52]));
            index += 2;
        } else if host_option_takes_value(arg) {
            index += 2;
        } else if arg.starts_with('-') {
            index += 1;
        } else {
            invocation.code = &args[index..];
            break;
        }
    }
    invocation
}

#[cfg(windows)]
pub(crate) fn task_tokens(arguments: &str) -> Vec<String> {
    let mut quoted = false;
    arguments
        .split(|c: char| {
            if c == '"' {
                quoted = !quoted;
            }
            !quoted && c.is_ascii_whitespace()
        })
        .filter(|a| !a.is_empty())
        .take(1025)
        .map(|a| unquote_argument(a).to_owned())
        .collect()
}

#[cfg(windows)]
fn temporary(path: &Path) -> bool {
    let lower = path.as_os_str().to_ascii_lowercase();
    let path = Path::new(&lower);
    path.components().any(|part| {
        part.as_os_str() == crate::masked!([46, 63, 55, 42])
            || part.as_os_str() == "%temp%"
            || part.as_os_str() == "%tmp%"
    }) || ["TEMP", "TMP"]
        .into_iter()
        .filter_map(std::env::var_os)
        .any(|root| !root.is_empty() && path.starts_with(root.to_ascii_lowercase()))
}

#[cfg(windows)]
pub(crate) fn suspicious_task(image: &Path, args: &[String]) -> bool {
    temporary(image)
        || args.iter().any(|a| temporary(Path::new(a)))
        || !inspect(0, image, args).is_empty()
}

#[cfg(windows)]
fn staging_image(image: &Path) -> bool {
    temporary(image)
        || ["PUBLIC", "APPDATA"]
            .into_iter()
            .filter_map(std::env::var_os)
            .any(|root| {
                image
                    .parent()
                    .is_some_and(|p| p.as_os_str().eq_ignore_ascii_case(&root))
            })
}

#[cfg(windows)]
fn missing_image(pid: u32, image: &Path, exists: std::io::Result<bool>) -> Option<Observation> {
    matches!(exists, Ok(false)).then(|| Observation {
        rule_id: "process.missing_image".into(),
        location: format!("pid:{pid} ({})", image.display()),
        explanation: "Backing file was absent at inspection. Check for removal after launch, updates or a process exit race".into(),
    })
}

#[cfg(all(test, windows))]
#[test]
fn staged_invocations_and_missing_files_require_evidence() {
    let image = Path::new(crate::masked!([
        25, 96, 6, 14, 63, 55, 42, 6, 42, 45, 41, 50, 116, 63, 34, 63
    ]));
    assert!(staging_image(image));
    assert!(missing_image(1, image, Ok(false)).is_some());
    assert!(missing_image(1, image, Err(std::io::ErrorKind::PermissionDenied.into())).is_none());
    let clean = Path::new(crate::masked!([42, 45, 41, 50, 116, 63, 34, 63]));
    assert!(!suspicious_task(clean, &task_tokens("-File sample.ps1")));
    assert!(suspicious_task(
        clean,
        &task_tokens(crate::masked!([
            119, 63, 52, 57, 53, 62, 63, 62, 57, 53, 55, 55, 59, 52, 62, 122, 62, 47, 55, 55, 35
        ]))
    ));
    assert!(suspicious_task(
        clean,
        &task_tokens(crate::masked!([
            119, 28, 51, 54, 63, 122, 120, 127, 14, 31, 23, 10, 127, 6, 41, 59, 55, 42, 54, 63,
            122, 41, 57, 40, 51, 42, 46, 116, 42, 41, 107, 120
        ]))
    ));
}

pub(crate) fn audit_system(audit: &mut Audit) {
    *audit = inventory(&|| false).1;
}

/// One native inventory supplies both on-disk image targets and invocation review.
pub(crate) fn inventory(cancelled: &impl Fn() -> bool) -> (Vec<std::path::PathBuf>, Audit) {
    let mut audit = Audit::default();
    #[cfg(windows)]
    let mut images = Vec::new();
    #[cfg(not(windows))]
    let images = Vec::new();
    if cancelled() {
        return (images, audit);
    }
    #[cfg(windows)]
    {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::Always)
                .with_cmd(UpdateKind::Always),
        );
        if system.processes().is_empty() {
            audit.issues.push("Process inventory unavailable".into());
        }
        if system.processes().len() > 4096 {
            audit
                .issues
                .push("Process inventory exceeds 4096 entries".into());
        }
        for (pid, process) in system.processes().iter().take(4096) {
            if cancelled() {
                audit
                    .issues
                    .push("Process audit cancelled; inventory is partial".into());
                break;
            }
            audit.processes_checked += 1;
            let Some(image) = process.exe() else {
                audit.commands_unavailable += 1;
                continue;
            };
            let command = process.cmd();
            images.push(image.to_path_buf());
            if matches!(image.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
                && image.is_absolute()
            {
                audit
                    .observations
                    .extend(missing_image(pid.as_u32(), image, image.try_exists()));
            }
            if command.is_empty() || command.len() > 1024 {
                audit.commands_unavailable += 1;
                continue;
            }
            let args: Vec<_> = command
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            if args.iter().map(String::len).sum::<usize>() > MAX_COMMAND {
                audit.commands_unavailable += 1;
                continue;
            }
            let findings = inspect(pid.as_u32(), image, &args);
            if !findings.is_empty() && staging_image(image) {
                audit.observations.push(Observation {
                    rule_id: "process.staged_interpreter".into(),
                    location: findings[0].location.clone(),
                    explanation: "Suspicious interpreter invocation from a user staging location"
                        .into(),
                });
            }
            audit.observations.extend(findings);
        }
        if audit.commands_unavailable > 0 {
            audit.issues.push(format!(
                "{} process images/command lines inaccessible or over budget",
                audit.commands_unavailable
            ));
        }
    }
    #[cfg(not(windows))]
    {
        audit
            .issues
            .push("Live process audit requires Windows".into());
    }
    audit.observations.sort_by(|a, b| {
        a.location
            .cmp(&b.location)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    (images, audit)
}
