//! Structured desktop bridge. Only the dedicated, explicitly confirmed vault
//! command mutates targets; scan and telemetry remain read-only.
mod inspection;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use crate::{AppError, ServeOptions};
use vigor_scanner::{CancellationToken, Scanner, engine::ScanProgress, hardening};

pub struct ProgressReporter(Option<(mpsc::Sender<()>, thread::JoinHandle<()>)>);

impl ProgressReporter {
    pub fn start(scanner: &Scanner, enabled: bool) -> io::Result<Self> {
        if !enabled {
            return Ok(Self(None));
        }
        let progress = scanner.progress();
        let (sender, receiver) = mpsc::channel();
        let handle = thread::Builder::new()
            .name("vigor-telemetry".into())
            .spawn(move || {
                let started = Instant::now();
                emit_progress(&progress, started);
                loop {
                    let done = !matches!(
                        receiver.recv_timeout(Duration::from_millis(150)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    );
                    emit_progress(&progress, started);
                    if done {
                        break;
                    }
                }
            })?;
        Ok(Self(Some((sender, handle))))
    }
}

impl Drop for ProgressReporter {
    fn drop(&mut self) {
        if let Some((sender, handle)) = self.0.take() {
            let _ = sender.send(());
            let _ = handle.join();
        }
    }
}

fn emit_progress(progress: &Arc<ScanProgress>, started: Instant) {
    let snapshot = progress.snapshot();
    let seconds = started.elapsed().as_secs_f64().max(0.001);
    let _ = writeln!(
        io::stderr().lock(),
        "{{\"type\":\"progress\",\"scanned\":{},\"skipped\":{},\"errors\":{},\"bytes_scanned\":{},\"elapsed_ms\":{:.3},\"files_per_second\":{:.3},\"mib_per_second\":{:.3}}}",
        snapshot.scanned,
        snapshot.skipped,
        snapshot.errors,
        snapshot.bytes,
        seconds * 1000.0,
        snapshot.scanned as f64 / seconds,
        snapshot.bytes as f64 / (1024.0 * 1024.0) / seconds
    );
}

pub fn listen_for_cancellation(token: CancellationToken) {
    let _ = thread::Builder::new()
        .name("vigor-cancellation".into())
        .spawn(move || {
            // Bound the command length even if another caller supplies arbitrary stdin.
            let mut reader = io::stdin().lock();
            let mut command = Vec::new();
            if std::io::Read::take(&mut reader, 32)
                .read_until(b'\n', &mut command)
                .is_ok()
                && command.as_slice().trim_ascii() == b"cancel"
            {
                token.cancel();
            }
        });
}

pub fn launch_gui(output: &mut impl Write) -> Result<ExitCode, AppError> {
    let executable = std::env::current_exe()?;
    let base = executable.parent().unwrap_or(Path::new("."));
    let mut candidates = vec![base.join("VigorScanner.exe")];
    if base.file_name().is_some_and(|name| name == "engine")
        && let Some(parent) = base.parent()
    {
        candidates.push(parent.join("VigorScanner.exe"));
    }
    if let Some(root) = base.parent().and_then(Path::parent) {
        candidates.push(root.join("VigorGui/bin/Release/net8.0-windows/VigorScanner.exe"));
        candidates.push(root.join("dist/VigorScanner.exe"));
    }
    for path in candidates {
        if path.is_file() && fs::canonicalize(&path).ok() != fs::canonicalize(&executable).ok() {
            hardening::reject_link_ancestors(&path)?;
            std::process::Command::new(path).spawn()?;
            return Ok(ExitCode::SUCCESS);
        }
    }
    writeln!(
        output,
        "Desktop executable was not found; starting the loopback dashboard."
    )?;
    crate::run_serve(
        ServeOptions {
            port: 8787,
            config: vigor_scanner::ScanConfig {
                threads: 1,
                max_file_size: vigor_scanner::web::MAX_UPLOAD_BYTES as u64,
                ..Default::default()
            },
            rules: None,
            external_rules: None,
            db: None,
        },
        output,
    )
}

fn json(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch <= '\u{1f}' => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

pub fn vault(args: Vec<OsString>, output: &mut impl Write) -> Result<ExitCode, AppError> {
    let mut args = args.into_iter();
    let action = args
        .next()
        .and_then(|arg| arg.into_string().ok())
        .ok_or_else(|| AppError::Usage("vault requires an action".into()))?;
    let mut values = BTreeMap::new();
    let mut confirmed = false;
    while let Some(flag) = args.next() {
        let flag = flag
            .into_string()
            .map_err(|_| AppError::Usage("Invalid vault flag".into()))?;
        if flag == "--confirm" {
            if confirmed {
                return Err(AppError::Usage("Duplicate --confirm".into()));
            }
            confirmed = true;
            continue;
        }
        if !matches!(
            flag.as_str(),
            "--directory"
                | "--file"
                | "--sha256"
                | "--destination"
                | "--score"
                | "--external-rules"
                | "--ai-rules"
                | "--db"
        ) {
            return Err(AppError::Usage(format!("Unknown vault option: {flag}")));
        }
        let value = args
            .next()
            .ok_or_else(|| AppError::Usage(format!("{flag} requires a value")))?;
        if values.insert(flag, value).is_some() {
            return Err(AppError::Usage("Duplicate vault option".into()));
        }
    }
    let directory = PathBuf::from(
        values
            .remove("--directory")
            .ok_or_else(|| AppError::Usage("--directory is required".into()))?,
    );
    hardening::reject_link_ancestors(&directory)?;
    if hardening::is_protected_system_path(&directory) {
        return Err(AppError::Usage("Protected system vault directory".into()));
    }
    if action == "list" {
        if !values.is_empty() || confirmed {
            return Err(AppError::Usage("list accepts only --directory".into()));
        }
        let mut entries = Vec::new();
        if directory.exists() {
            for item in fs::read_dir(&directory)? {
                let item = item?;
                if !item
                    .path()
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("vq"))
                {
                    continue;
                }
                if entries.len() == 4096 {
                    return Err(AppError::Usage(
                        "Vault listing limit reached (4096 entries)".into(),
                    ));
                }
                let name = item.file_name().to_string_lossy().into_owned();
                match hardening::inspect_quarantine(&item.path()) {
                    Ok(entry) => entries.push(inspection::entry_json(&name, &entry)),
                    Err(error) => entries.push(format!(
                        "{{\"file\":{},\"error\":{}}}",
                        json(&name),
                        json(&error.to_string())
                    )),
                }
            }
        }
        entries.sort();
        writeln!(output, "{{\"entries\":[{}]}}", entries.join(","))?;
        return Ok(ExitCode::SUCCESS);
    }
    if action == "inspect" {
        if confirmed {
            return Err(AppError::Usage(
                "inspect is read-only and accepts no --confirm".into(),
            ));
        }
        return inspection::run(&directory, values, output);
    }
    if !matches!(action.as_str(), "quarantine" | "restore" | "delete") {
        return Err(AppError::Usage("Unknown vault action".into()));
    }
    if !confirmed {
        return Err(AppError::Usage(
            "Vault mutations require explicit --confirm".into(),
        ));
    }
    let file = PathBuf::from(
        values
            .remove("--file")
            .ok_or_else(|| AppError::Usage("--file is required".into()))?,
    );
    let digest = values
        .remove("--sha256")
        .and_then(|value| value.into_string().ok())
        .ok_or_else(|| AppError::Usage("--sha256 of the reviewed item is required".into()))?;
    let destination = values.remove("--destination").map(PathBuf::from);
    let score = values
        .remove("--score")
        .map(|value| {
            value
                .to_str()
                .and_then(|s| s.parse::<u8>().ok())
                .filter(|&score| score <= 100)
                .ok_or_else(|| AppError::Usage("--score must be 0..100".into()))
        })
        .transpose()?;
    if !values.is_empty()
        || (destination.is_some() && action != "restore")
        || (score.is_some() && action != "quarantine")
    {
        return Err(AppError::Usage("Invalid vault action options".into()));
    }
    let result = if action == "quarantine" {
        if let Some(score) = score {
            hardening::quarantine_file_reviewed(&file, &directory, &digest, score)?
        } else {
            hardening::quarantine_file_checked(&file, &directory, &digest)?
        }
    } else {
        if file.components().count() != 1
            || file.file_name().is_none()
            || !file
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("vq"))
        {
            return Err(AppError::Usage(
                "Vault item must be a .vq filename inside the selected directory".into(),
            ));
        }
        let path = directory.join(file);
        if action == "restore" {
            // Keep the vault copy as recovery evidence. A separate confirmed
            // delete action is required to remove it after successful restore.
            hardening::restore_quarantine_checked(&path, destination.as_deref(), &digest)?
        } else {
            hardening::delete_quarantine_checked(&path, &digest)?;
            path
        }
    };
    writeln!(output, "{{\"path\":{}}}", json(&result.to_string_lossy()))?;
    Ok(ExitCode::SUCCESS)
}
