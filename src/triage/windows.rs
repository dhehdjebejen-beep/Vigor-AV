//! Read-only platform inventory without starting a shell, WMI or a service.
//! sysinfo's optional parallelism and unrelated hardware collectors are disabled.

use std::{collections::BTreeSet, path::PathBuf};

use winreg::{
    RegKey, RegValue,
    enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        REG_EXPAND_SZ, REG_SZ,
    },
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

/// Startup executes direct entries. Do not recurse through unrelated subfolders.
pub(super) fn select_startup_files(
    output: &mut BTreeSet<PathBuf>,
    audit: &mut crate::system_health::Audit,
    cancelled: &impl Fn() -> bool,
) {
    let folders: Vec<_> = output
        .iter()
        .filter(|p| p.ends_with("Microsoft/Windows/Start Menu/Programs/Startup"))
        .cloned()
        .collect();
    for folder in folders {
        output.remove(&folder);
        if cancelled()
            || !std::fs::symlink_metadata(&folder).is_ok_and(|m| m.is_dir() && !super::is_link(&m))
        {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&folder) else {
            audit
                .issues
                .push(format!("Cannot read Startup folder {}", folder.display()));
            continue;
        };
        for (index, entry) in entries.take(1025).enumerate() {
            if cancelled() {
                return;
            }
            if index == 1024 {
                audit
                    .issues
                    .push(format!("Startup limit reached for {}", folder.display()));
                break;
            }
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if matches!(
                ext.to_ascii_lowercase().as_str(),
                "lnk"
                    | "vbs"
                    | "vbe"
                    | "js"
                    | "jse"
                    | "bat"
                    | "cmd"
                    | "ps1"
                    | "exe"
                    | "com"
                    | "scr"
                    | "url"
                    | "hta"
                    | "wsf"
                    | "wsh"
            ) && entry
                .metadata()
                .is_ok_and(|m| m.is_file() && !super::is_link(&m))
            {
                output.insert(path);
            }
        }
    }
}

pub(super) fn collect_autorun_images(
    output: &mut BTreeSet<PathBuf>,
    audit: &mut crate::system_health::Audit,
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
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            if cancelled() {
                return;
            }
            let root = RegKey::predef(hive);
            let flags = KEY_READ | view;
            if let Ok(key) = root.open_subkey_with_flags(
                crate::masked!([
                    9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51,
                    52, 62, 53, 45, 41, 122, 20, 14, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41,
                    51, 53, 52, 6, 13, 51, 52, 54, 53, 61, 53, 52
                ]),
                flags,
            ) {
                for name in [
                    crate::masked!([9, 50, 63, 54, 54]),
                    crate::masked!([15, 41, 63, 40, 51, 52, 51, 46]),
                ] {
                    if let Ok(raw) = key.get_raw_value(name)
                        && let Some(list) = registry_command(&raw)
                    {
                        for command in list.split(',').take(32) {
                            if let Some(path) = super::command_path(command) {
                                add_image(output, &path);
                            }
                        }
                    }
                }
            }
            if hive == HKEY_LOCAL_MACHINE
                && let Ok(key) = root.open_subkey_with_flags(
                    crate::masked!([
                        9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13,
                        51, 52, 62, 53, 45, 41, 122, 20, 14, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63,
                        40, 41, 51, 53, 52, 6, 13, 51, 52, 62, 53, 45, 41
                    ]),
                    flags,
                )
                && let Ok(raw) = key.get_raw_value(crate::masked!([
                    27, 42, 42, 19, 52, 51, 46, 5, 30, 22, 22, 41
                ]))
                && let Some(list) = registry_command(&raw)
                && !list.trim().is_empty()
            {
                for item in crate::system_health::processes::task_tokens(&list.replace(',', " "))
                    .iter()
                    .take(64)
                {
                    add_image(
                        output,
                        std::path::Path::new(&super::expand_windows_path(item)),
                    );
                }
                observe(
                    audit,
                    "registry.appinit",
                    format!("Machine DLL list (view {view:#x})"),
                );
            }
            for (path, value, rule) in [
                (
                    crate::masked!([
                        9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 27,
                        57, 46, 51, 44, 63, 122, 9, 63, 46, 47, 42, 6, 19, 52, 41, 46, 59, 54, 54,
                        63, 62, 122, 25, 53, 55, 42, 53, 52, 63, 52, 46, 41
                    ]),
                    crate::masked!([9, 46, 47, 56, 10, 59, 46, 50]),
                    "",
                ),
                (
                    crate::masked!([
                        9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13,
                        51, 52, 62, 53, 45, 41, 122, 20, 14, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63,
                        40, 41, 51, 53, 52, 6, 19, 55, 59, 61, 63, 122, 28, 51, 54, 63, 122, 31,
                        34, 63, 57, 47, 46, 51, 53, 52, 122, 21, 42, 46, 51, 53, 52, 41
                    ]),
                    crate::masked!([30, 63, 56, 47, 61, 61, 63, 40]),
                    "registry.debugger_override",
                ),
                (
                    crate::masked!([
                        9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13,
                        51, 52, 62, 53, 45, 41, 122, 20, 14, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63,
                        40, 41, 51, 53, 52, 6, 9, 51, 54, 63, 52, 46, 10, 40, 53, 57, 63, 41, 41,
                        31, 34, 51, 46
                    ]),
                    crate::masked!([23, 53, 52, 51, 46, 53, 40, 10, 40, 53, 57, 63, 41, 41]),
                    "registry.exit_monitor",
                ),
            ] {
                if hive != HKEY_LOCAL_MACHINE && !rule.is_empty() {
                    continue;
                }
                let Ok(parent) = root.open_subkey_with_flags(path, flags) else {
                    continue;
                };
                for name in parent.enum_keys().take(MAX_REGISTRY_VALUES).flatten() {
                    if cancelled() {
                        return;
                    }
                    let Ok(child) = parent.open_subkey_with_flags(&name, flags) else {
                        continue;
                    };
                    if let Ok(raw) = child.get_raw_value(value)
                        && registry_command(&raw).is_some_and(|v| !v.trim().is_empty())
                    {
                        add_registry_image(output, &raw);
                        if !rule.is_empty() {
                            observe(audit, rule, format!("{name} (view {view:#x})"));
                        }
                    }
                    if rule == "registry.debugger_override"
                        && let Ok(raw) = child
                            .get_raw_value(crate::masked!([29, 54, 53, 56, 59, 54, 28, 54, 59, 61]))
                        && monitors_exit(&raw)
                    {
                        observe(
                            audit,
                            "registry.exit_monitor_flag",
                            format!("{name} (view {view:#x})"),
                        );
                    }
                }
            }
        }
    }
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(services) = machine.open_subkey_with_flags(
        crate::masked!([
            9, 3, 9, 14, 31, 23, 6, 25, 47, 40, 40, 63, 52, 46, 25, 53, 52, 46, 40, 53, 54, 9, 63,
            46, 6, 9, 63, 40, 44, 51, 57, 63, 41
        ]),
        KEY_READ,
    ) else {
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
        if let Ok(value) = key.get_raw_value(crate::masked!([19, 55, 59, 61, 63, 10, 59, 46, 50])) {
            add_registry_image(output, &value);
        }
        if let Ok(parameters) = key.open_subkey_with_flags(
            crate::masked!([10, 59, 40, 59, 55, 63, 46, 63, 40, 41]),
            KEY_READ,
        ) && let Ok(raw) =
            parameters.get_raw_value(crate::masked!([9, 63, 40, 44, 51, 57, 63, 30, 54, 54]))
            && let Some(dll) = registry_command(&raw)
        {
            add_image(
                output,
                std::path::Path::new(&super::expand_windows_path(dll.trim_matches('"'))),
            );
        }
    }
}

fn observe(audit: &mut crate::system_health::Audit, rule: &str, location: String) {
    audit.observations.push(crate::system_health::Observation {
        rule_id: rule.into(),
        location,
        explanation:
            "Review the configured startup or process monitoring override with the administrator"
                .into(),
    });
}

fn monitors_exit(raw: &RegValue) -> bool {
    let flags = if raw.vtype == winreg::enums::REG_DWORD {
        raw.bytes.as_ref().try_into().ok().map(u32::from_le_bytes)
    } else {
        registry_command(raw).and_then(|s| {
            let s = s.trim();
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                s.parse().ok()
            }
        })
    };
    flags.is_some_and(|bits| bits & 0x200 != 0)
}

/// Never let untrusted command text select a directory, network share or device.
pub(super) fn add_image(output: &mut BTreeSet<PathBuf>, path: &std::path::Path) {
    use std::path::{Component, Prefix};
    if output.len() >= 32768
        || path.as_os_str().len() > 4096
        || path.extension().is_none()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return;
    }
    let resolved = if path.components().count() == 1 {
        let Some(root) = std::env::var_os("SystemRoot") else {
            return;
        };
        let root = PathBuf::from(root);
        if path
            .as_os_str()
            .eq_ignore_ascii_case(std::ffi::OsStr::new(crate::masked!([
                63, 34, 42, 54, 53, 40, 63, 40, 116, 63, 34, 63
            ])))
        {
            root.join(path)
        } else if path
            .as_os_str()
            .eq_ignore_ascii_case(std::ffi::OsStr::new(crate::masked!([
                42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63
            ])))
        {
            root.join("System32/WindowsPowerShell/v1.0").join(path)
        } else {
            root.join("System32").join(path)
        }
    } else {
        path.to_owned()
    };
    if resolved.is_absolute()
        && matches!(resolved.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
        && !resolved.to_string_lossy()[2..].contains(':')
        && !std::fs::symlink_metadata(&resolved).is_ok_and(|m| m.is_dir() || super::is_link(&m))
    {
        output.insert(resolved);
    }
}

fn add_registry_image(output: &mut BTreeSet<PathBuf>, value: &RegValue) {
    if let Some(command) = registry_command(value)
        && let Some(path) = super::command_path(&command)
    {
        add_image(output, &path);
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
    fn exit_monitor_bit_requires_the_correct_mask() {
        assert!(monitors_exit(&value("0x00000200")));
        assert!(!monitors_exit(&value("0x00000010")));
        assert!(monitors_exit(&RegValue {
            bytes: 512u32.to_le_bytes().to_vec().into(),
            vtype: winreg::enums::REG_DWORD
        }));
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
        collect_autorun_images(&mut output, &mut Default::default(), &|| true);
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

#[test]
fn wave3_task_action_scope_and_command_limits() {
    use crate::parsers::markup::task_actions;
    let task = crate::masked!([
        102, 46, 96, 14, 59, 41, 49, 100, 102, 25, 53, 55, 55, 59, 52, 62, 100, 51, 61, 52, 53, 40,
        63, 62, 102, 117, 25, 53, 55, 55, 59, 52, 62, 100, 102, 27, 57, 46, 51, 53, 52, 41, 100,
        102, 31, 34, 63, 57, 100, 102, 25, 53, 55, 55, 59, 52, 62, 100, 53, 52, 63, 116, 63, 34,
        63, 102, 117, 25, 53, 55, 55, 59, 52, 62, 100, 102, 27, 40, 61, 47, 55, 63, 52, 46, 41,
        100, 102, 123, 1, 25, 30, 27, 14, 27, 1, 53, 52, 63, 122, 124, 122, 46, 45, 53, 7, 7, 100,
        102, 117, 27, 40, 61, 47, 55, 63, 52, 46, 41, 100, 102, 117, 31, 34, 63, 57, 100, 102, 31,
        34, 63, 57, 100, 102, 25, 53, 55, 55, 59, 52, 62, 100, 46, 45, 53, 116, 63, 34, 63, 102,
        117, 25, 53, 55, 55, 59, 52, 62, 100, 102, 117, 31, 34, 63, 57, 100, 102, 117, 27, 57, 46,
        51, 53, 52, 41, 100, 102, 117, 46, 96, 14, 59, 41, 49, 100
    ]);
    assert_eq!(
        task_actions(task).unwrap(),
        [
            ("one.exe".into(), "one & two".into()),
            ("two.exe".into(), String::new())
        ]
    );
    let many = format!(
        "<Task><Actions>{}</Actions></Task>",
        "<Exec><Command>a.exe</Command></Exec>".repeat(33)
    );
    assert!(task_actions(&many).is_err());
    let mut output = BTreeSet::new();
    for invalid in [
        r"\\remote\share\sample.exe",
        r"C:\folder\..\sample.exe",
        r"C:\file:other.exe",
        r"C:\",
    ] {
        add_image(&mut output, std::path::Path::new(invalid));
    }
    assert!(output.is_empty());
}
