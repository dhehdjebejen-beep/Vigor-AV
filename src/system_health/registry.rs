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

// This table feeds inspection only. None of these settings are repair targets.
#[derive(Clone, Copy, PartialEq)]
enum Policy {
    RealTime,
    Tamper,
    Firewall,
    Path,
    Extension,
    Process,
}

fn posture_locations() -> Vec<(String, Policy)> {
    let mut paths = Vec::new();
    for base in [
        crate::masked!([
            9, 21, 28, 14, 13, 27, 8, 31, 6, 23, 51, 57, 40, 53, 41, 53, 60, 46, 6, 13, 51, 52, 62,
            53, 45, 41, 122, 30, 63, 60, 63, 52, 62, 63, 40
        ]),
        crate::masked!([
            9, 21, 28, 14, 13, 27, 8, 31, 6, 10, 53, 54, 51, 57, 51, 63, 41, 6, 23, 51, 57, 40, 53,
            41, 53, 60, 46, 6, 13, 51, 52, 62, 53, 45, 41, 122, 30, 63, 60, 63, 52, 62, 63, 40
        ]),
    ] {
        for (suffix, kind) in [
            (
                crate::masked!([
                    8, 63, 59, 54, 119, 14, 51, 55, 63, 122, 10, 40, 53, 46, 63, 57, 46, 51, 53, 52
                ]),
                Policy::RealTime,
            ),
            (
                crate::masked!([28, 63, 59, 46, 47, 40, 63, 41]),
                Policy::Tamper,
            ),
            (
                crate::masked!([
                    31, 34, 57, 54, 47, 41, 51, 53, 52, 41, 6, 10, 59, 46, 50, 41
                ]),
                Policy::Path,
            ),
            (
                crate::masked!([
                    31, 34, 57, 54, 47, 41, 51, 53, 52, 41, 6, 31, 34, 46, 63, 52, 41, 51, 53, 52,
                    41
                ]),
                Policy::Extension,
            ),
            (
                crate::masked!([
                    31, 34, 57, 54, 47, 41, 51, 53, 52, 41, 6, 10, 40, 53, 57, 63, 41, 41, 63, 41
                ]),
                Policy::Process,
            ),
        ] {
            paths.push((format!("{base}\\{suffix}"), kind));
        }
    }
    for base in [
        crate::masked!([
            9, 3, 9, 14, 31, 23, 6, 25, 47, 40, 40, 63, 52, 46, 25, 53, 52, 46, 40, 53, 54, 9, 63,
            46, 6, 9, 63, 40, 44, 51, 57, 63, 41, 6, 9, 50, 59, 40, 63, 62, 27, 57, 57, 63, 41, 41,
            6, 10, 59, 40, 59, 55, 63, 46, 63, 40, 41, 6, 28, 51, 40, 63, 45, 59, 54, 54, 10, 53,
            54, 51, 57, 35
        ]),
        crate::masked!([
            9, 21, 28, 14, 13, 27, 8, 31, 6, 10, 53, 54, 51, 57, 51, 63, 41, 6, 23, 51, 57, 40, 53,
            41, 53, 60, 46, 6, 13, 51, 52, 62, 53, 45, 41, 28, 51, 40, 63, 45, 59, 54, 54
        ]),
    ] {
        for profile in [
            crate::masked!([30, 53, 55, 59, 51, 52, 10, 40, 53, 60, 51, 54, 63]),
            crate::masked!([9, 46, 59, 52, 62, 59, 40, 62, 10, 40, 53, 60, 51, 54, 63]),
            crate::masked!([10, 47, 56, 54, 51, 57, 10, 40, 53, 60, 51, 54, 63]),
            crate::masked!([10, 40, 51, 44, 59, 46, 63, 10, 40, 53, 60, 51, 54, 63]),
        ] {
            paths.push((format!("{base}\\{profile}"), Policy::Firewall));
        }
    }
    paths
}

impl Policy {
    fn name(self) -> Option<&'static str> {
        match self {
            Self::RealTime => Some(crate::masked!([
                30, 51, 41, 59, 56, 54, 63, 8, 63, 59, 54, 46, 51, 55, 63, 23, 53, 52, 51, 46, 53,
                40, 51, 52, 61
            ])),
            Self::Tamper => Some(crate::masked!([
                14, 59, 55, 42, 63, 40, 10, 40, 53, 46, 63, 57, 46, 51, 53, 52
            ])),
            Self::Firewall => Some(crate::masked!([
                31, 52, 59, 56, 54, 63, 28, 51, 40, 63, 45, 59, 54, 54
            ])),
            _ => None,
        }
    }
    fn review(self, entry: &Entry) -> Option<Observation> {
        if entry.hive != "HKLM"
            || self
                .name()
                .is_some_and(|name| !entry.name.eq_ignore_ascii_case(name))
        {
            return None;
        }
        let (id, reason) = match self {
            Self::RealTime if entry.value == "dword:1" => (
                "registry.defender_realtime",
                "Real-time monitoring is configured off",
            ),
            Self::Tamper if matches!(entry.value.as_str(), "dword:4" | "dword:0") => {
                ("registry.defender_tamper", "Tamper protection may be off")
            }
            Self::Firewall if entry.value == "dword:0" => (
                "registry.firewall_disabled",
                "A firewall profile is configured off",
            ),
            Self::Path | Self::Extension | Self::Process
                if matches!(entry.value.as_str(), "dword:0" | "text:0" | "text:")
                    && self.risky(&entry.name) =>
            {
                (
                    "registry.defender_exclusion",
                    "Broad or execution-related antivirus exclusion",
                )
            }
            _ => return None,
        };
        Some(Observation {
            rule_id: id.into(),
            location: format!("HKLM\\{}\\{}", entry.key, entry.name),
            explanation: format!(
                "{reason}. Verify effective policy and authorized security software"
            ),
        })
    }
    fn risky(self, name: &str) -> bool {
        let name = name.trim().to_ascii_lowercase().replace('/', "\\");
        let target = name.trim_end_matches('\\');
        if target.contains(['*', '?']) {
            return true;
        }
        let staging = target.split('\\').any(|part| {
            matches!(
                part,
                "temp"
                    | "%temp%"
                    | "%tmp%"
                    | "downloads"
                    | "public"
                    | "%public%"
                    | "%appdata%"
                    | "appdata"
            )
        });
        match self {
            Self::Path => {
                staging
                    || target.ends_with(':')
                    || matches!(target, "%systemdrive%" | "%systemroot%" | "%userprofile%")
                    || target.strip_prefix("c:\\").is_some_and(|p| {
                        matches!(p, "users" | "windows" | "programdata" | "windows\\system32")
                    })
            }
            Self::Extension => matches!(
                target.trim_start_matches('.'),
                "exe"
                    | "dll"
                    | "js"
                    | "vbs"
                    | "hta"
                    | "ps1"
                    | "bat"
                    | "cmd"
                    | "scr"
                    | "msi"
                    | "sys"
                    | "lnk"
            ),
            Self::Process => {
                staging
                    || [
                        crate::masked!([42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63]),
                        crate::masked!([42, 45, 41, 50, 116, 63, 34, 63]),
                        crate::masked!([57, 55, 62, 116, 63, 34, 63]),
                        crate::masked!([45, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63]),
                        crate::masked!([57, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63]),
                        crate::masked!([55, 41, 50, 46, 59, 116, 63, 34, 63]),
                        crate::masked!([40, 47, 52, 62, 54, 54, 105, 104, 116, 63, 34, 63]),
                        crate::masked!([40, 63, 61, 41, 44, 40, 105, 104, 116, 63, 34, 63]),
                        crate::masked!([63, 34, 42, 54, 53, 40, 63, 40, 116, 63, 34, 63]),
                    ]
                    .contains(&target.rsplit('\\').next().unwrap_or_default())
            }
            _ => false,
        }
    }
}

pub fn inspect(entries: &[Entry]) -> Vec<Observation> {
    let posture = posture_locations();
    entries.iter().filter_map(|entry| {
        if let Some((_,kind)) = posture.iter().find(|(path,_)|path.eq_ignore_ascii_case(&entry.key)) {
            return kind.review(entry);
        }
        let default = expected(entry)?;
        let rule=if entry.name.eq_ignore_ascii_case(crate::masked!([30,63,56,47,61,61,63,40])) { "registry.debugger_override" } else { "registry.tool_policy" };
        (entry.value != default).then(|| Observation {
            rule_id: rule.into(),
            location: format!("{}\\{}\\{}", entry.hive, entry.key, entry.name),
            explanation: format!("Configured value {:?} differs from default {default}. Administrative policy or debugging may be intentional", entry.value),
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

pub(crate) fn audit_system(audit: &mut Audit, posture_only: bool) {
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
        let root = RegKey::predef(HKEY_LOCAL_MACHINE);
        for (path, kind) in posture_locations() {
            match root.open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY) {
                Ok(key) => {
                    if let Some(name) = kind.name() {
                        inspect_value(audit, "HKLM", &path, &key, name, KEY_WOW64_64KEY);
                    } else {
                        for (index, row) in key.enum_values().take(513).enumerate() {
                            if index == 512 {
                                audit
                                    .issues
                                    .push(format!("Exclusion limit reached for {path}"));
                                break;
                            }
                            match row {
                                Ok((name, _)) if name.len() <= 1024 && kind.risky(&name) => {
                                    inspect_value(
                                        audit,
                                        "HKLM",
                                        &path,
                                        &key,
                                        &name,
                                        KEY_WOW64_64KEY,
                                    )
                                }
                                Err(e) => {
                                    audit.issues.push(format!("{path}: {e}"));
                                    break;
                                }
                                _ => (),
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => audit.issues.push(format!("{path}: {e}")),
            }
        }
        if posture_only {
            return;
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
        let _ = (audit, posture_only);
    }
}

#[cfg(test)]
#[test]
fn posture_is_typed_scoped_and_never_repaired() {
    for (key, kind) in posture_locations() {
        let (bad, good) = match kind {
            Policy::RealTime => ("dword:1", "dword:0"),
            Policy::Tamper => ("dword:4", "dword:5"),
            Policy::Firewall => ("dword:0", "dword:1"),
            _ => ("dword:0", "unsupported"),
        };
        let mut row = Entry {
            hive: "HKLM".into(),
            key,
            name: kind.name().unwrap_or("*").into(),
            value: bad.into(),
        };
        assert_eq!(inspect(std::slice::from_ref(&row)).len(), 1);
        assert_eq!(repair(std::slice::from_ref(&row))[0], row);
        row.value = good.into();
        assert!(inspect(&[row]).is_empty());
    }
    assert!(Policy::Extension.risky(".exe"));
    assert!(Policy::Process.risky(crate::masked!([
        42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63
    ])));
    assert!(!Policy::Path.risky(r"C:\Program Files\Vendor\data.db"));
}
