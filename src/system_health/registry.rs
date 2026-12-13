//! Registry policy observations, separated from file verdicts and live writes.
use super::{Audit, Observation, invalid};
use std::io;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub hive: String,
    pub key: String,
    pub name: String,
    /// Typed text: `dword:0`, `text:...`, or `unsupported`.
    pub value: String,
}

pub(super) fn locations() -> &'static [&'static str] {
    crate::masked_slice![
        crate::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52,
            62, 53, 45, 41, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 10, 53,
            54, 51, 57, 51, 63, 41, 6, 9, 35, 41, 46, 63, 55
        ]),
        crate::masked!([
            9, 53, 60, 46, 45, 59, 40, 63, 6, 10, 53, 54, 51, 57, 51, 63, 41, 6, 23, 51, 57, 40,
            53, 41, 53, 60, 46, 6, 13, 51, 52, 62, 53, 45, 41, 6, 9, 35, 41, 46, 63, 55
        ]),
        crate::masked!([
            9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52, 62,
            53, 45, 41, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 10, 53, 54,
            51, 57, 51, 63, 41, 6, 9, 35, 41, 46, 63, 55
        ]),
        crate::masked!([
            9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52, 62,
            53, 45, 41, 122, 20, 14, 6, 25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6,
            19, 55, 59, 61, 63, 122, 28, 51, 54, 63, 122, 31, 34, 63, 57, 47, 46, 51, 53, 52, 122,
            21, 42, 46, 51, 53, 52, 41
        ]),
    ]
}

fn expected(entry: &Entry) -> Option<&'static str> {
    let keys = locations();
    if entry.hive != "HKCU" && entry.hive != "HKLM" {
        return None;
    }
    if entry.key.eq_ignore_ascii_case(keys[0]) {
        if entry.name.eq_ignore_ascii_case(crate::masked!([
            30, 51, 41, 59, 56, 54, 63, 14, 59, 41, 49, 23, 61, 40
        ])) || entry.name.eq_ignore_ascii_case(crate::masked!([
            30, 51, 41, 59, 56, 54, 63, 8, 63, 61, 51, 41, 46, 40, 35, 14, 53, 53, 54, 41
        ])) {
            return Some("dword:0");
        }
        if entry.hive == "HKLM"
            && entry
                .name
                .eq_ignore_ascii_case(crate::masked!([31, 52, 59, 56, 54, 63, 22, 15, 27]))
        {
            return Some("dword:1");
        }
    }
    if entry.key.eq_ignore_ascii_case(keys[1])
        && entry
            .name
            .eq_ignore_ascii_case(crate::masked!([30, 51, 41, 59, 56, 54, 63, 25, 23, 30]))
    {
        return Some("dword:0");
    }
    if entry.hive == "HKLM"
        && entry
            .name
            .eq_ignore_ascii_case(crate::masked!([30, 63, 56, 47, 61, 61, 63, 40]))
        && entry
            .key
            .get(..keys[3].len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(keys[3]))
        && entry.key.as_bytes().get(keys[3].len()) == Some(&b'\\')
        && !entry.key[keys[3].len() + 1..].is_empty()
    {
        return Some("text:");
    }
    None
}

pub fn inspect(entries: &[Entry]) -> Vec<Observation> {
    entries.iter().filter_map(|entry| {
        let default = expected(entry)?;
        (entry.value != default).then(|| Observation {
            rule_id: if entry.name.eq_ignore_ascii_case(crate::masked!([30, 63, 56, 47, 61, 61, 63, 40])) { "registry.debugger_override" } else { "registry.tool_policy" }.into(),
            location: format!("{}\\{}\\{}", entry.hive, entry.key, entry.name),
            explanation: format!("Configured value {:?} differs from default {default}; administrative policy/debugging may be intentional", entry.value),
        })
    }).collect()
}

pub fn repair(entries: &[Entry]) -> Vec<Entry> {
    entries
        .iter()
        .map(|entry| {
            let mut result = entry.clone();
            if let Some(default) = expected(entry) {
                result.value = default.into();
            }
            result
        })
        .collect()
}

/// Four tab-separated, escaped fields. Only this masked offline format is writable.
pub fn encode(entries: &[Entry]) -> String {
    fn escape(value: &str) -> String {
        value
            .replace('\\', "\\\\")
            .replace('\t', "\\t")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    }
    entries
        .iter()
        .map(|entry| {
            [&entry.hive, &entry.key, &entry.name, &entry.value]
                .map(|s| escape(s))
                .join("\t")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn decode(text: &str) -> io::Result<Vec<Entry>> {
    fn unescape(value: &str) -> io::Result<String> {
        let mut out = String::new();
        let mut chars = value.chars();
        while let Some(c) = chars.next() {
            out.push(if c == '\\' {
                match chars.next() {
                    Some('\\') => '\\',
                    Some('t') => '\t',
                    Some('n') => '\n',
                    Some('r') => '\r',
                    _ => return Err(invalid("invalid registry fixture escape")),
                }
            } else {
                c
            });
        }
        Ok(out)
    }
    if text.len() > super::recovery::MAX_BYTES || text.contains('\0') {
        return Err(invalid("invalid registry fixture size/encoding"));
    }
    let mut entries = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        if entries.len() >= 4096 {
            return Err(invalid("registry fixture entry limit"));
        }
        let fields = line
            .split('\t')
            .map(unescape)
            .collect::<io::Result<Vec<_>>>()?;
        let [hive, key, name, value]: [String; 4] = fields
            .try_into()
            .map_err(|_| invalid("registry fixture requires four fields"))?;
        if !matches!(hive.as_str(), "HKLM" | "HKCU")
            || key.is_empty()
            || key.len() > 4096
            || name.len() > 1024
            || value.len() > 8192
            || !seen.insert((
                hive.clone(),
                key.to_ascii_lowercase(),
                name.to_ascii_lowercase(),
            ))
        {
            return Err(invalid("invalid or duplicate registry fixture entry"));
        }
        entries.push(Entry {
            hive,
            key,
            name,
            value,
        });
    }
    Ok(entries)
}

pub(super) fn audit_system(audit: &mut Audit) {
    #[cfg(windows)]
    {
        use winreg::{
            RegKey,
            enums::{
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
                REG_DWORD, REG_EXPAND_SZ, REG_SZ,
            },
        };
        fn value(key: &RegKey, name: &str) -> io::Result<String> {
            let raw = key.get_raw_value(name)?;
            if raw.vtype == REG_DWORD && raw.bytes.len() == 4 {
                return Ok(format!(
                    "dword:{}",
                    u32::from_le_bytes(raw.bytes[..4].try_into().expect("DWORD"))
                ));
            }
            if matches!(raw.vtype, REG_SZ | REG_EXPAND_SZ)
                && raw.bytes.len() <= 16384
                && raw.bytes.len().is_multiple_of(2)
            {
                let mut units: Vec<_> = raw
                    .bytes
                    .chunks_exact(2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .collect();
                if units.last() == Some(&0) {
                    units.pop();
                }
                if !units.contains(&0) {
                    return String::from_utf16(&units)
                        .map(|s| format!("text:{s}"))
                        .map_err(|_| invalid("invalid UTF-16 registry value"));
                }
            }
            Ok("unsupported".into())
        }
        fn inspect_value(
            audit: &mut Audit,
            hive: &str,
            path: &str,
            key: &RegKey,
            name: &str,
            view: u32,
        ) {
            match value(key, name) {
                Ok(value) => {
                    let entry = Entry {
                        hive: hive.into(),
                        key: path.into(),
                        name: name.into(),
                        value,
                    };
                    let mut observations = inspect(&[entry]);
                    for item in &mut observations {
                        item.location.push_str(&format!(" (view {view:#x})"));
                    }
                    audit.observations.extend(observations);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => audit
                    .issues
                    .push(format!("{hive}\\{path}\\{name}: {error}")),
            }
        }
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            for (hive_name, hive) in [("HKCU", HKEY_CURRENT_USER), ("HKLM", HKEY_LOCAL_MACHINE)] {
                let root = RegKey::predef(hive);
                for (index, names) in [
                    (
                        0,
                        &[
                            crate::masked!([
                                30, 51, 41, 59, 56, 54, 63, 14, 59, 41, 49, 23, 61, 40
                            ]),
                            crate::masked!([
                                30, 51, 41, 59, 56, 54, 63, 8, 63, 61, 51, 41, 46, 40, 35, 14, 53,
                                53, 54, 41
                            ]),
                            crate::masked!([31, 52, 59, 56, 54, 63, 22, 15, 27]),
                        ][..],
                    ),
                    (
                        1,
                        &[crate::masked!([30, 51, 41, 59, 56, 54, 63, 25, 23, 30])][..],
                    ),
                ] {
                    let path = locations()[index];
                    match root.open_subkey_with_flags(path, KEY_READ | view) {
                        Ok(key) => {
                            for name in names {
                                inspect_value(audit, hive_name, path, &key, name, view);
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => audit.issues.push(format!("{hive_name}\\{path}: {error}")),
                    }
                }
                if hive_name != "HKLM" {
                    continue;
                }
                let path = locations()[3];
                match root.open_subkey_with_flags(path, KEY_READ | view) {
                    Ok(key) => {
                        for (index, child) in key.enum_keys().enumerate() {
                            if index >= 4096 {
                                audit
                                    .issues
                                    .push("Debugger registry audit entry limit reached".into());
                                break;
                            }
                            match child.and_then(|name| {
                                key.open_subkey_with_flags(&name, KEY_READ | view)
                                    .map(|child| (name, child))
                            }) {
                                Ok((name, child)) => inspect_value(
                                    audit,
                                    hive_name,
                                    &format!("{path}\\{name}"),
                                    &child,
                                    crate::masked!([30, 63, 56, 47, 61, 61, 63, 40]),
                                    view,
                                ),
                                Err(error) => {
                                    audit.issues.push(format!("Debugger registry: {error}"))
                                }
                            }
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => audit.issues.push(format!("Debugger registry: {error}")),
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = audit;
    }
}
