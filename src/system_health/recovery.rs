//! Offline transactions only. Masked fixtures/backups are never registry hives
//! or executable payloads. No path supplied here can select a live system file.
use super::{Snapshot, digest, hosts, invalid, registry};
use crate::hardening::{self, DirectoryGuard};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAGIC: &[u8] = b"VIGSH2";
pub const MAX_BYTES: usize = 1024 * 1024;

pub fn write_masked(value: &str) -> io::Result<Vec<u8>> {
    if value.len() > MAX_BYTES || value.contains('\0') {
        return Err(invalid("invalid health fixture text"));
    }
    let mut bytes = MAGIC.to_vec();
    bytes.extend(value.bytes().map(|byte| byte ^ 0x5a));
    Ok(bytes)
}

pub fn read_masked(path: &Path) -> io::Result<(String, String)> {
    let bytes = read_bytes(path)?;
    Ok((decode_masked(&bytes)?, digest(&bytes)))
}

fn decode_masked(bytes: &[u8]) -> io::Result<String> {
    if bytes.len() > MAX_BYTES + MAGIC.len() || !bytes.starts_with(MAGIC) {
        return Err(invalid("invalid masked health fixture"));
    }
    let text = String::from_utf8(bytes[MAGIC.len()..].iter().map(|b| b ^ 0x5a).collect())
        .map_err(|_| invalid("health fixture is not UTF-8"))?;
    if text.contains('\0') {
        return Err(invalid("health fixture contains NUL"));
    }
    Ok(text)
}

fn read_bytes(path: &Path) -> io::Result<Vec<u8>> {
    hardening::reject_link_ancestors(path)?;
    let mut bytes = Vec::new();
    hardening::open_read_only_regular(path)?
        .take((MAX_BYTES + MAGIC.len() + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES + MAGIC.len() {
        return Err(invalid("health fixture exceeds size limit"));
    }
    Ok(bytes)
}

/// Reuse only an exact recovery copy, keeping it read-locked until publication.
/// Failed writes and repeated repair/restore cycles must not overwrite backups.
pub(super) fn verified_backup(path: &Path, original: &[u8]) -> io::Result<fs::File> {
    match fs::File::create_new(path) {
        Ok(mut output) => {
            output.write_all(original)?;
            output.sync_all()?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let mut recovery = hardening::open_read_only_regular(path)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut recovery)
        .take((MAX_BYTES + MAGIC.len() + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes != original {
        return Err(invalid("Recovery backup verification failed"));
    }
    Ok(recovery)
}

fn target_name(target: &str) -> io::Result<&'static str> {
    match target {
        "hosts" => Ok("hosts.vsh"),
        "policies" => Ok("policies.vsh"),
        "registry" => Ok("registry.vsh"),
        _ => Err(invalid("repair target must be hosts, registry or policies")),
    }
}

fn validate_directory(directory: &Path, workspace: &Path) -> io::Result<PathBuf> {
    hardening::reject_link_ancestors(directory)?;
    hardening::reject_link_ancestors(workspace)?;
    let directory = fs::canonicalize(directory)?;
    let workspace = fs::canonicalize(workspace)?;
    if directory == workspace
        || !directory.starts_with(&workspace)
        || !workspace.join("MISSION.md").is_file()
        || !workspace.join("Cargo.toml").is_file()
    {
        return Err(invalid(
            "repair fixture must be a child of the project workspace",
        ));
    }
    Ok(directory)
}

pub fn repair_target(
    target: &str,
    directory: &Path,
    workspace: &Path,
    expected: &str,
    confirmed: bool,
) -> io::Result<PathBuf> {
    let directory = validate_request(directory, workspace, expected, confirmed)?;
    let name = target_name(target)?;
    let bytes = read_bytes(&directory.join(name))?;
    if !digest(&bytes).eq_ignore_ascii_case(expected) {
        return Err(invalid("health fixture SHA-256 changed; audit again"));
    }
    let repaired = match target {
        "registry" => {
            Snapshot::decode(&bytes)?;
            Snapshot::defaults().encode()?
        }
        "hosts" => write_masked(&hosts::repair(&decode_masked(&bytes)?)?)?,
        "policies" => write_masked(&registry::encode(&registry::repair(&registry::decode(
            &decode_masked(&bytes)?,
        )?)))?,
        _ => unreachable!(),
    };
    transact(name, &directory, workspace, expected, confirmed, &repaired)
}

/// Restore only the deterministic, same-directory backup of this target.
/// The current file and backup each need the operator's reviewed digest.
pub fn restore_target(
    target: &str,
    directory: &Path,
    workspace: &Path,
    expected: &str,
    backup_hash: &str,
    confirmed: bool,
) -> io::Result<PathBuf> {
    let directory = validate_request(directory, workspace, expected, confirmed)?;
    let name = target_name(target)?;
    if backup_hash.len() != 64 || !backup_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid backup SHA-256"));
    }
    let backup = directory.join(format!("{}-{}.bak", name, backup_hash.to_ascii_lowercase()));
    // Legacy registry backups retain their VIGSH1 naming and wire format.
    let backup = if target == "registry" {
        directory.join(format!(
            "registry-{}.vsh.bak",
            backup_hash.to_ascii_lowercase()
        ))
    } else {
        backup
    };
    let bytes = read_bytes(&backup)?;
    if digest(&bytes) != backup_hash.to_ascii_lowercase() {
        return Err(invalid("backup SHA-256 changed"));
    }
    match target {
        "registry" => {
            Snapshot::decode(&bytes)?;
        }
        "hosts" => {
            hosts::inspect(&decode_masked(&bytes)?)?;
        }
        "policies" => {
            registry::decode(&decode_masked(&bytes)?)?;
        }
        _ => unreachable!(),
    }
    transact(name, &directory, workspace, expected, confirmed, &bytes)
}

fn validate_request(
    directory: &Path,
    workspace: &Path,
    expected: &str,
    confirmed: bool,
) -> io::Result<PathBuf> {
    if !confirmed || expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("repair requires --confirm and --expected-sha256"));
    }
    validate_directory(directory, workspace)
}

fn transact(
    name: &str,
    directory: &Path,
    workspace: &Path,
    expected: &str,
    confirmed: bool,
    replacement: &[u8],
) -> io::Result<PathBuf> {
    let directory = validate_request(directory, workspace, expected, confirmed)?;
    let path = directory.join(name);
    let guard = DirectoryGuard::parent(&path)?;
    let mut source = hardening::open_read_only_regular(&path)?;
    let mut original = Vec::new();
    Read::by_ref(&mut source)
        .take((MAX_BYTES + 7) as u64)
        .read_to_end(&mut original)?;
    let pin = digest(&original);
    if original.len() > MAX_BYTES + MAGIC.len() || !pin.eq_ignore_ascii_case(expected) {
        return Err(invalid("health fixture SHA-256 changed; audit again"));
    }
    let backup = directory.join(if name == "registry.vsh" {
        format!("registry-{pin}.vsh.bak")
    } else {
        format!("{name}-{pin}.bak")
    });
    let stage = directory.join(if name == "registry.vsh" {
        format!("registry-{pin}.vsh.stage")
    } else {
        format!("{name}-{pin}.stage")
    });
    match fs::symlink_metadata(&stage) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "health stage already exists",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let _recovery = verified_backup(&backup, &original)?;
    let mut output = fs::File::create_new(&stage)?;
    let staged = output
        .write_all(replacement)
        .and_then(|()| output.sync_all());
    drop(output);
    let result = (|| {
        staged?;
        drop(source);
        if digest(&read_bytes(&path)?) != pin {
            return Err(invalid("health fixture changed before publication"));
        }
        let _publication = DirectoryGuard::for_publication(&path)?;
        drop(guard);
        hardening::reject_link_ancestors(&path)?;
        fs::rename(&stage, &path)
    })();
    if result.is_err() {
        // Only our create_new stage is removed. Pre-existing stages and all
        // recovery copies remain untouched, including on publication failure.
        let _ = fs::remove_file(&stage);
    }
    result?;
    Ok(backup)
}
