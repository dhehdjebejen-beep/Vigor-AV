//! Read-only platform inventory without starting a shell, WMI or a service.
//! sysinfo's optional parallelism and unrelated hardware collectors are disabled.

use std::{collections::BTreeSet, path::PathBuf};

use winreg::{
    RegKey, RegValue,
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ},
};

const MAX_REGISTRY_VALUES: usize = 1024;
fn run_keys() -> &'static [&'static str] {
    crate::masked_slice![
        crate::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52,
            62, 53, 45, 41, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 8, 47,
            52
        ]),
        crate::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52,
            62, 53, 45, 41, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 8, 47,
            52, 21, 52, 57, 63
        ]),
        crate::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 13, 21, 13, 108, 110, 105, 104, 20, 53, 62, 63, 6,
            23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52, 62, 53, 45, 41, 6, 25, 47, 40, 40,
            63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 8, 47, 52
        ]),
        crate::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 13, 21, 13, 108, 110, 105, 104, 20, 53, 62, 63, 6,
            23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52, 62, 53, 45, 41, 6, 25, 47, 40, 40,
            63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 8, 47, 52, 21, 52, 57, 63
        ]),
    ]
}

pub(super) fn collect_autorun_images(
    output: &mut BTreeSet<PathBuf>,
    cancelled: &impl Fn() -> bool,
) {
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let hive = RegKey::predef(hive);
        for name in run_keys() {
            if cancelled() {
                return;
            }
            let Ok(key) = hive.open_subkey_with_flags(name, KEY_READ) else {
                continue;
            };
            for entry in key.enum_values().take(MAX_REGISTRY_VALUES) {
                if cancelled() {
                    return;
                }
                if let Ok((_, value)) = entry {
                    add_registry_image(output, &value);
                }
            }
        }
    }
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(services) =
        machine.open_subkey_with_flags("SYSTEM\\CurrentControlSet\\Services", KEY_READ)
    else {
        return;
    };
    for entry in services.enum_keys().take(MAX_REGISTRY_VALUES) {
        if cancelled() {
            return;
        }
        let Ok(name) = entry else {
            continue;
        };
        let Ok(key) = services.open_subkey_with_flags(name, KEY_READ) else {
            continue;
        };
        if let Ok(value) = key.get_raw_value("ImagePath") {
            add_registry_image(output, &value);
        }
    }
}

fn add_registry_image(output: &mut BTreeSet<PathBuf>, value: &RegValue) {
    if let Some(command) = registry_command(value)
        && let Some(path) = super::command_path(&command)
    {
        super::add_candidate(output, &path);
    }
}

fn registry_command(value: &RegValue) -> Option<String> {
    // Do not interpret binary, multi-string or malformed registry values as
    // commands. Environment expansion remains in the shared lexical parser.
    if !matches!(value.vtype, REG_SZ | REG_EXPAND_SZ)
        || !value.bytes.len().is_multiple_of(2)
        || value.bytes.len() > 64 * 1024
    {
        return None;
    }
    let mut units: Vec<_> = value
        .bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    if units.contains(&0) {
        return None;
    }
    String::from_utf16(&units).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::{REG_BINARY, REG_MULTI_SZ};

    fn value(command: &str) -> RegValue<'static> {
        RegValue {
            bytes: command
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect(),
            vtype: REG_EXPAND_SZ,
        }
    }

    #[test]
    fn registry_inventory_decodes_unicode_paths_without_running_commands() {
        let mut output = BTreeSet::new();
        add_registry_image(
            &mut output,
            &value("\"C:\\Program Files\\Тест\\agent.exe\" /service"),
        );
        assert_eq!(
            output,
            BTreeSet::from([PathBuf::from("C:\\Program Files\\Тест\\agent.exe")])
        );
        for kind in [REG_BINARY, REG_MULTI_SZ] {
            let mut invalid = value("C:\\ignored.exe");
            invalid.vtype = kind;
            assert!(registry_command(&invalid).is_none());
        }
        for bytes in [
            vec![1],
            vec![0, 0xd8],
            vec![b'a', 0, 0, 0, b'b', 0],
            vec![0; 65538],
        ] {
            assert!(
                registry_command(&RegValue {
                    bytes: bytes.into(),
                    vtype: REG_SZ
                })
                .is_none()
            );
        }
    }

    #[test]
    fn native_inventory_contains_this_process_and_observes_precancellation() {
        let mut output = BTreeSet::new();
        output.extend(crate::system_health::processes::inventory(&|| true).0);
        collect_autorun_images(&mut output, &|| true);
        assert!(output.is_empty());
        let started = std::time::Instant::now();
        output.extend(crate::system_health::processes::inventory(&|| false).0);
        eprintln!(
            "Native process inventory: {} unique images in {:?}",
            output.len(),
            started.elapsed()
        );
        let current = std::env::current_exe().unwrap();
        assert!(
            output
                .iter()
                .any(|path| path.as_os_str().eq_ignore_ascii_case(current.as_os_str())),
            "current image missing from {output:?}"
        );
    }
}
