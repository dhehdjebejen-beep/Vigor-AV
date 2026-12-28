//! Read-only Windows health checks, offline recovery and explicit hosts/tool repair.
//! A deviation is a review item, never a malware verdict. Live writes require
//! the separate confirmation and hash-pinned boundary in `live_repair`.
pub mod hosts;
pub mod live_repair;
pub mod network;
pub mod processes;
mod recovery;
pub mod registry;
pub use recovery::{read_masked, repair_target, restore_target, write_masked};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub rule_id: String,
    pub location: String,
    pub explanation: String,
}

#[derive(Clone, Default, Debug, Eq, PartialEq)]
pub struct Audit {
    pub observations: Vec<Observation>,
    pub issues: Vec<String>,
    pub processes_checked: usize,
    pub commands_unavailable: usize,
}

/// Never run a scanned image or start a shell to collect health information.
pub fn audit_system() -> Audit {
    let mut audit = Audit::default();
    audit_startup(&mut audit);
    registry::audit_system(&mut audit, false);
    hosts::audit_system(&mut audit);
    let processes = crate::triage::audit_live_processes();
    audit.processes_checked = processes.processes_checked;
    audit.commands_unavailable = processes.commands_unavailable;
    audit.observations.extend(processes.observations);
    audit.issues.extend(processes.issues);
    audit
}

pub(crate) fn audit_startup(audit: &mut Audit) {
    match read_system() {
        Ok(snapshot) => {
            let windows = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
            audit.observations.extend(snapshot.deviations(&windows).into_iter().map(|name| Observation {
                rule_id: name.into(), location: "Windows startup registry".into(),
                explanation: "Startup value differs from the Windows default; review custom administration before repair".into(),
            }));
        }
        Err(error) => audit.issues.push(format!("Startup registry: {error}")),
    }
}
use crate::{hardening, hashes::Sha256};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAGIC: &[u8] = b"VIGSH1";
const LIMIT: u64 = 32 * 1024;
pub const NAMES: [&str; 3] = ["winlogon.shell", "winlogon.userinit", "exefile.open"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot(pub [String; 3]);

impl Snapshot {
    pub fn defaults() -> Self {
        Self([
            crate::masked!([63, 34, 42, 54, 53, 40, 63, 40, 116, 63, 34, 63]).into(),
            crate::masked!([
                127, 9, 35, 41, 46, 63, 55, 8, 53, 53, 46, 127, 6, 41, 35, 41, 46, 63, 55, 105,
                104, 6, 47, 41, 63, 40, 51, 52, 51, 46, 116, 63, 34, 63, 118
            ])
            .into(),
            crate::masked!([120, 127, 107, 120, 122, 127, 112]).into(),
        ])
    }

    /// Length-delimited UTF-8, XOR masked at rest; never a loadable registry hive.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut bytes = MAGIC.to_vec();
        for value in &self.0 {
            if value.len() > 8192 || value.contains('\0') {
                return Err(invalid("invalid health value"));
            }
            bytes.extend((value.len() as u32).to_le_bytes().map(|b| b ^ 0x5a));
            bytes.extend(value.bytes().map(|b| b ^ 0x5a));
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() as u64 > LIMIT || !bytes.starts_with(MAGIC) {
            return Err(invalid("invalid health fixture header/size"));
        }
        let decoded: Vec<u8> = bytes[MAGIC.len()..].iter().map(|b| b ^ 0x5a).collect();
        let mut input = decoded.as_slice();
        let mut values = Vec::new();
        for _ in NAMES {
            let mut length = [0; 4];
            input.read_exact(&mut length)?;
            let length = u32::from_le_bytes(length) as usize;
            if length > 8192 || length > input.len() {
                return Err(invalid("invalid health value length"));
            }
            let value = std::str::from_utf8(&input[..length])
                .map_err(|_| invalid("health value is not UTF-8"))?;
            if value.contains('\0') {
                return Err(invalid("health value contains NUL"));
            }
            values.push(value.to_owned());
            input = &input[length..];
        }
        if !input.is_empty() {
            return Err(invalid("trailing health fixture data"));
        }
        Ok(Self(
            values
                .try_into()
                .map_err(|_| invalid("invalid health value count"))?,
        ))
    }

    pub fn deviations(&self, windows: &str) -> Vec<&'static str> {
        let normalize = |value: &str| {
            value
                .trim()
                .to_ascii_lowercase()
                .replace("%systemroot%", &windows.to_ascii_lowercase())
                .replace("%windir%", &windows.to_ascii_lowercase())
        };
        let defaults = Self::defaults();
        NAMES
            .into_iter()
            .enumerate()
            .filter_map(|(i, name)| {
                let value = normalize(&self.0[i]);
                let expected = normalize(&defaults.0[i]);
                let matches = value == expected
                    || (i == 0
                        && value.trim_matches('"')
                            == format!(
                                "{}{}",
                                windows.to_ascii_lowercase(),
                                crate::masked!([
                                    6, 63, 34, 42, 54, 53, 40, 63, 40, 116, 63, 34, 63
                                ])
                            ));
                (!matches).then_some(name)
            })
            .collect()
    }
}

pub fn read_fixture(directory: &Path) -> io::Result<(Snapshot, String)> {
    let path = directory.join("registry.vsh");
    hardening::reject_link_ancestors(&path)?;
    let mut input = hardening::open_read_only_regular(path)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut input)
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    Ok((Snapshot::decode(&bytes)?, digest(&bytes)))
}

/// Repair only a project-local, non-link snapshot. Backup and staging files are
/// create-new, and the original must still match the operator's reviewed hash.
pub fn repair_fixture(
    directory: &Path,
    workspace: &Path,
    expected: &str,
    confirmed: bool,
) -> io::Result<PathBuf> {
    recovery::repair_target("registry", directory, workspace, expected, confirmed)
}

#[cfg(windows)]
pub fn read_system() -> io::Result<Snapshot> {
    use winreg::{
        RegKey,
        enums::{HKEY_CLASSES_ROOT, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY},
    };
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        crate::masked!([
            9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52, 62,
            53, 45, 41, 122, 20, 14, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6,
            13, 51, 52, 54, 53, 61, 53, 52
        ]),
        KEY_READ | KEY_WOW64_64KEY,
    )?;
    let association = RegKey::predef(HKEY_CLASSES_ROOT).open_subkey_with_flags(
        crate::masked!([
            63, 34, 63, 60, 51, 54, 63, 6, 41, 50, 63, 54, 54, 6, 53, 42, 63, 52, 6, 57, 53, 55,
            55, 59, 52, 62
        ]),
        KEY_READ | KEY_WOW64_64KEY,
    )?;
    Ok(Snapshot([
        key.get_value("Shell")?,
        key.get_value("Userinit")?,
        association.get_value("")?,
    ]))
}

#[cfg(not(windows))]
pub fn read_system() -> io::Result<Snapshot> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "live audit requires Windows; use --fixture",
    ))
}

fn digest(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
