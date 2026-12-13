//! Bounded diagnostics and explicitly reviewed hosts/tool-policy recovery.
use crate::AppError;
use std::{
    ffi::OsString,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};
use vigor_scanner::{hardening, system_health};

pub fn run(args: Vec<OsString>, output: &mut impl Write) -> Result<ExitCode, AppError> {
    if args[0] == "--verify-authenticode" {
        if args.len() != 2 {
            return Err(AppError::Usage(
                "--verify-authenticode requires one file".into(),
            ));
        }
        return desktop_helper("--verify-authenticode", Some(&args[1]), output);
    }
    if args[0] == "--network-connections" {
        if args.len() != 1 {
            return Err(AppError::Usage(
                "--network-connections accepts no arguments".into(),
            ));
        }
        return desktop_helper("--network-connections", None, output);
    }
    let repair = args[0] == "--system-repair";
    let mut args = args.into_iter().skip(1).peekable();
    let target = if args
        .peek()
        .is_some_and(|s| !s.to_string_lossy().starts_with("--"))
    {
        args.next()
            .and_then(|s| s.into_string().ok())
            .ok_or_else(|| AppError::Usage("Invalid repair target".into()))?
    } else {
        "registry".into()
    };
    if !matches!(target.as_str(), "registry" | "hosts" | "policies") {
        return Err(AppError::Usage(
            "Repair target must be hosts, registry or policies".into(),
        ));
    }
    let mut fixture = None;
    let mut expected = None;
    let mut restore = None;
    let mut confirmed = false;
    let mut live = false;
    let mut backup_directory = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--live") if !live => live = true,
            Some("--backup-dir") if backup_directory.is_none() && repair => {
                backup_directory =
                    Some(PathBuf::from(args.next().ok_or_else(|| {
                        AppError::Usage("--backup-dir requires a directory".into())
                    })?));
            }
            Some("--fixture") if fixture.is_none() => {
                fixture = Some(PathBuf::from(args.next().ok_or_else(|| {
                    AppError::Usage("--fixture requires a directory".into())
                })?))
            }
            Some("--expected-sha256") if expected.is_none() && repair => {
                expected = Some(
                    args.next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or_else(|| {
                            AppError::Usage("--expected-sha256 requires a digest".into())
                        })?,
                )
            }
            Some("--confirm") if !confirmed && repair => confirmed = true,
            Some("--restore-backup") if restore.is_none() && repair => {
                restore = Some(args.next().and_then(|s| s.into_string().ok()).ok_or_else(
                    || {
                        AppError::Usage(
                            "--restore-backup requires the reviewed backup SHA-256".into(),
                        )
                    },
                )?);
            }
            _ => {
                return Err(AppError::Usage(
                    "Unknown or duplicate system diagnostic option".into(),
                ));
            }
        }
    }
    if live {
        if fixture.is_some() {
            return Err(AppError::Usage(
                "--live and --fixture are mutually exclusive".into(),
            ));
        }
        let target = system_health::live_repair::Target::parse(&target)?;
        let backup = if repair {
            let directory = backup_directory.as_deref().ok_or_else(|| {
                AppError::Usage("Live repair requires an existing --backup-dir".into())
            })?;
            let pin = expected.as_deref().ok_or_else(|| {
                AppError::Usage("Live repair requires --expected-sha256 and --confirm".into())
            })?;
            system_health::live_repair::repair(
                target,
                directory,
                pin,
                confirmed,
                restore.as_deref(),
            )?
        } else {
            None
        };
        let (pin, changed) = system_health::live_repair::audit(target)?;
        writeln!(
            output,
            "{{\"scope\":{},\"target\":{},\"sha256\":{},\"status\":{},\"backup\":{}}}",
            json(if repair {
                "live_repair"
            } else {
                "live_read_only"
            }),
            json(target.name()),
            json(&pin),
            json(if changed {
                "review_required"
            } else {
                "healthy"
            }),
            backup
                .as_ref()
                .map(|path| json(&path.to_string_lossy()))
                .unwrap_or_else(|| "null".into())
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    if backup_directory.is_some() {
        return Err(AppError::Usage("--backup-dir requires --live".into()));
    }
    let backup = if repair {
        let directory = fixture.as_ref().ok_or_else(|| {
            AppError::Usage(
                "Supply --fixture DIR or explicitly select --live hosts/policies recovery".into(),
            )
        })?;
        let expected = expected.ok_or_else(|| {
            AppError::Usage("Repair requires --expected-sha256 and --confirm".into())
        })?;
        if !confirmed {
            return Err(AppError::Usage("Repair requires explicit --confirm".into()));
        }
        if std::iter::once(expected.as_str())
            .chain(restore.as_deref())
            .any(|pin| pin.len() != 64 || !pin.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(AppError::Usage(
                "Repair hashes must be 64 hexadecimal characters".into(),
            ));
        }
        let workspace = std::env::current_exe()?
            .ancestors()
            .find(|p| p.join("MISSION.md").is_file() && p.join("Cargo.toml").is_file())
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                AppError::Usage(
                    "Offline repair is only available inside the project workspace".into(),
                )
            })?;
        // A restore intentionally accepts a damaged current target: its bytes
        // are pinned separately and its replacement is validated from backup.
        inspect_fixtures(
            directory,
            &target,
            restore.as_ref().map(|_| target.as_str()),
        )?;
        Some(if let Some(pin) = restore {
            system_health::restore_target(
                &target, directory, &workspace, &expected, &pin, confirmed,
            )?
        } else {
            system_health::repair_target(&target, directory, &workspace, &expected, confirmed)?
        })
    } else {
        None
    };
    let (mut audit, digest, targets) = if let Some(directory) = &fixture {
        inspect_fixtures(directory, &target, None)?
    } else {
        (system_health::audit_system(), None, Vec::new())
    };
    // Native IP Helper/SCM queries live in the desktop boundary; Rust remains
    // safe and never shells out to inspect a target or change a service.
    let mut network = Vec::new();
    if fixture.is_none() {
        match desktop_helper("--network-connections", None, &mut network) {
            Ok(code) if code == ExitCode::SUCCESS => {}
            Ok(_) => audit
                .issues
                .push("Network/service activity is incomplete; review the snapshot errors".into()),
            Err(error) => {
                let message = match error {
                    AppError::Io(error) => error.to_string(),
                    AppError::Usage(message) => message,
                };
                audit
                    .issues
                    .push(format!("Network/service activity: {message}"));
                network.clear();
            }
        }
    }
    let network = std::str::from_utf8(&network).unwrap_or_default().trim();
    writeln!(
        output,
        "{{\"scope\":{},\"status\":{},\"sha256\":{},\"backup\":{},\"review_items\":[{}],\"observations\":[{}],\"issues\":[{}],\"targets\":[{}],\"processes_checked\":{},\"commands_unavailable\":{},\"network_activity\":{}}}",
        json(if fixture.is_some() {
            "offline_fixture"
        } else {
            "live_read_only"
        }),
        json(if !audit.observations.is_empty() {
            "review_required"
        } else if !audit.issues.is_empty() {
            "incomplete"
        } else {
            "healthy"
        }),
        digest.as_deref().map(json).unwrap_or_else(|| "null".into()),
        backup
            .as_ref()
            .map(|p| json(&p.to_string_lossy()))
            .unwrap_or_else(|| "null".into()),
        audit
            .observations
            .iter()
            .map(|item| json(&item.rule_id))
            .collect::<Vec<_>>()
            .join(","),
        audit
            .observations
            .iter()
            .map(|item| format!(
                "{{\"rule_id\":{},\"location\":{},\"explanation\":{}}}",
                json(&item.rule_id),
                json(&item.location),
                json(&item.explanation)
            ))
            .collect::<Vec<_>>()
            .join(","),
        audit
            .issues
            .iter()
            .map(|s| json(s))
            .collect::<Vec<_>>()
            .join(","),
        targets.join(","),
        audit.processes_checked,
        audit.commands_unavailable,
        if network.is_empty() { "null" } else { network },
    )?;
    Ok(ExitCode::SUCCESS)
}

// Validate every supplied snapshot before publishing any offline repair.
// Otherwise a malformed sibling could make the CLI fail after changing a target.
fn inspect_fixtures(
    directory: &Path,
    target: &str,
    excluded: Option<&str>,
) -> io::Result<(system_health::Audit, Option<String>, Vec<String>)> {
    let mut audit = system_health::Audit::default();
    let mut digest = None;
    let mut targets = Vec::new();
    hardening::reject_link_ancestors(directory)?;
    for name in ["registry", "hosts", "policies"] {
        if excluded == Some(name) {
            continue;
        }
        let path = directory.join(format!("{name}.vsh"));
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        let hash = if name == "registry" {
            let (snapshot, hash) = system_health::read_fixture(directory)?;
            let windows = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
            audit.observations.extend(snapshot.deviations(&windows).into_iter().map(|id| system_health::Observation {
                rule_id: id.into(), location: path.display().to_string(), explanation: "Startup value differs from the Windows default; review administrator intent".into(),
            }));
            hash
        } else {
            let (text, hash) = system_health::read_masked(&path)?;
            audit.observations.extend(if name == "hosts" {
                system_health::hosts::inspect(&text)?
            } else {
                system_health::registry::inspect(&system_health::registry::decode(&text)?)
            });
            hash
        };
        if name == target || digest.is_none() {
            digest = Some(hash.clone());
        }
        targets.push(format!(
            "{{\"target\":{},\"sha256\":{}}}",
            json(name),
            json(&hash)
        ));
    }
    if targets.is_empty() && excluded.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No masked health fixtures found",
        ));
    }
    Ok((audit, digest, targets))
}

fn json(value: &str) -> String {
    let mut result = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            c if c.is_control() => result.push_str(&format!("\\u{:04x}", c as u32)),
            c => result.push(c),
        }
    }
    result.push('"');
    result
}

fn desktop_helper(
    flag: &str,
    file: Option<&OsString>,
    output: &mut impl Write,
) -> Result<ExitCode, AppError> {
    let executable = std::env::current_exe()?;
    let base = executable.parent().unwrap_or(Path::new("."));
    let root = executable
        .ancestors()
        .find(|p| p.join("Cargo.toml").is_file());
    let mut candidates = vec![base.join("VigorScanner.exe")];
    if base.file_name().is_some_and(|name| name == "engine")
        && let Some(parent) = base.parent()
    {
        candidates.push(parent.join("VigorScanner.exe"));
    }
    if let Some(root) = root {
        candidates.push(root.join("VigorGui/bin/Release/net8.0-windows/VigorScanner.exe"));
    }
    let helper = candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "This diagnostic requires the Windows desktop helper alongside the engine",
            )
        })?;
    hardening::reject_link_ancestors(&helper)?;
    let mut command = Command::new(helper);
    command.arg(flag);
    if let Some(file) = file {
        command.arg(std::path::absolute(file)?);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let limit = if file.is_some() {
        65536
    } else {
        8 * 1024 * 1024
    };
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < Duration::from_secs(15) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(AppError::Io(result.err().unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Desktop diagnostic exceeded 15 seconds",
                    )
                })));
            }
        }
    };
    let bytes = reader
        .join()
        .map_err(|_| io::Error::other("desktop diagnostic reader failed"))??;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err(io::Error::other("invalid desktop diagnostic response").into());
    }
    output.write_all(&bytes)?;
    Ok(ExitCode::from(
        status.code().unwrap_or(1).clamp(0, 255) as u8
    ))
}
