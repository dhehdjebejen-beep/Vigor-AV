use super::*;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use winreg::{
    RegKey,
    enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY,
        KEY_WOW64_64KEY, REG_DWORD,
    },
};

pub(super) enum Native {
    Hosts(PathBuf),
    Policies,
}

pub(super) fn open(target: Target) -> io::Result<Native> {
    match target {
        Target::Policies => Ok(Native::Policies),
        Target::Hosts => {
            // The machine's Windows directory comes from the native registry,
            // never a caller-controlled SystemRoot environment variable.
            let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                KEY_READ | KEY_WOW64_64KEY,
            )?;
            let windows: String = key.get_value("SystemRoot")?;
            let root = PathBuf::from(windows);
            if !root.is_absolute() {
                return Err(invalid("Invalid Windows directory"));
            }
            let path = root.join("System32/drivers/etc/hosts");
            hardening::reject_link_ancestors(&path)?;
            Ok(Native::Hosts(path))
        }
    }
}

fn read_hosts(file: &mut fs::File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take((super::super::recovery::MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > super::super::recovery::MAX_BYTES {
        return Err(invalid("Hosts file exceeds repair budget"));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| invalid("Hosts encoding is unsupported; automatic repair refused"))?;
    super::super::hosts::inspect(&text)?;
    Ok(text)
}

fn publish_hosts(file: &mut fs::File, text: &str) -> io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.write_all(text.as_bytes())?;
    file.set_len(text.len() as u64)?;
    file.sync_all()
}

fn default_hosts(original: &str) -> io::Result<String> {
    super::super::hosts::inspect(original)?;
    // An ordinary default hosts file is already healthy, regardless of comments.
    let modified = original.lines().any(|line| {
        let mapping = line
            .trim_start_matches('\u{feff}')
            .split('#')
            .next()
            .unwrap_or("")
            .trim();
        let mut fields = mapping.split_whitespace();
        let address = fields.next();
        let alias = fields.next();
        let is_default_localhost = matches!(address, Some("127.0.0.1" | "::1"))
            && alias.is_some_and(|name| name.eq_ignore_ascii_case("localhost"))
            && fields.next().is_none();
        !mapping.is_empty() && !is_default_localhost
    });
    Ok(if modified {
        DEFAULT_HOSTS.into()
    } else {
        original.into()
    })
}

impl Store for Native {
    fn read(&self) -> io::Result<String> {
        match self {
            Self::Policies => Ok(encode(&policies()?)),
            Self::Hosts(path) => read_hosts(&mut hardening::open_read_only_regular(path)?),
        }
    }
    fn replacement(&self, original: &str) -> io::Result<String> {
        match self {
            Self::Hosts(_) => default_hosts(original),
            Self::Policies => {
                let mut values = decode(original)?;
                for value in &mut values {
                    value.value = 0;
                }
                Ok(encode(&values))
            }
        }
    }
    fn compare_replace(&self, original: &str, replacement: &str) -> io::Result<()> {
        match self {
            Self::Policies => replace_policies(original, replacement),
            Self::Hosts(path) => {
                super::super::hosts::inspect(replacement)?;
                let _guard = hardening::DirectoryGuard::parent(path)?;
                // Exclusive sharing locks this exact file against replacement.
                // Writing its existing handle preserves owner, ACLs and attributes.
                let mut file = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .custom_flags(0x00200000)
                    .open(path)?; // FILE_FLAG_OPEN_REPARSE_POINT
                hardening::reject_link_ancestors(path)?;
                if !file.metadata()?.is_file() || read_hosts(&mut file)? != original {
                    return Err(invalid("Hosts file changed; audit again"));
                }
                let write = publish_hosts(&mut file, replacement).and_then(|()| {
                    if read_hosts(&mut file)? != replacement {
                        return Err(invalid("Hosts write verification failed"));
                    }
                    Ok(())
                });
                if let Err(error) = write {
                    if let Err(rollback) = publish_hosts(&mut file, original) {
                        return Err(io::Error::other(format!(
                            "Hosts write failed: {error}; rollback failed: {rollback}; use the verified backup"
                        )));
                    }
                    return Err(error);
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Policy {
    view: u32,
    hive: usize,
    slot: usize,
    value: u32,
}

fn policy_location(slot: usize) -> (&'static str, &'static str) {
    let keys = super::super::registry::locations();
    match slot {
        0 => (
            keys[0],
            crate::masked!([30, 51, 41, 59, 56, 54, 63, 14, 59, 41, 49, 23, 61, 40]),
        ),
        1 => (
            keys[0],
            crate::masked!([
                30, 51, 41, 59, 56, 54, 63, 8, 63, 61, 51, 41, 46, 40, 35, 14, 53, 53, 54, 41
            ]),
        ),
        2 => (
            keys[1],
            crate::masked!([30, 51, 41, 59, 56, 54, 63, 25, 23, 30]),
        ),
        _ => unreachable!("validated policy slot"),
    }
}

fn policy_key(policy: &Policy, write: bool) -> io::Result<RegKey> {
    let hive = if policy.hive == 0 {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    };
    RegKey::predef(hive).open_subkey_with_flags(
        policy_location(policy.slot).0,
        KEY_READ | policy.view | if write { KEY_SET_VALUE } else { 0 },
    )
}

fn policy_value(key: &RegKey, name: &str) -> io::Result<u32> {
    let raw = key.get_raw_value(name)?;
    if raw.vtype != REG_DWORD || raw.bytes.len() != 4 {
        return Err(invalid(
            "Tool policy has an unsupported type; automatic repair refused",
        ));
    }
    Ok(u32::from_le_bytes(
        raw.bytes.as_ref().try_into().expect("DWORD"),
    ))
}

fn policies() -> io::Result<Vec<Policy>> {
    let mut result = Vec::new();
    // These policy keys are shared between registry views on supported Windows;
    // use the native view once to avoid duplicate writes to the same value.
    for hive in 0..2 {
        for slot in 0..3 {
            let mut policy = Policy {
                view: KEY_WOW64_64KEY,
                hive,
                slot,
                value: 0,
            };
            let read = policy_key(&policy, false)
                .and_then(|key| policy_value(&key, policy_location(slot).1));
            match read {
                Ok(value) => {
                    policy.value = value;
                    result.push(policy);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(result)
}

fn encode(values: &[Policy]) -> String {
    values
        .iter()
        .map(|p| format!("{}\t{}\t{}\t{}\n", p.view, p.hive, p.slot, p.value))
        .collect()
}

fn decode(text: &str) -> io::Result<Vec<Policy>> {
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        let fields = line
            .split('\t')
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("Invalid policy backup"))?;
        let [view, hive, slot, value]: [u32; 4] = fields
            .try_into()
            .map_err(|_| invalid("Invalid policy fields"))?;
        if !matches!(view, KEY_WOW64_64KEY | KEY_WOW64_32KEY)
            || hive > 1
            || slot > 2
            || !seen.insert((view, hive, slot))
        {
            return Err(invalid("Invalid or duplicate policy location"));
        }
        result.push(Policy {
            view,
            hive: hive as usize,
            slot: slot as usize,
            value,
        });
    }
    Ok(result)
}

fn replace_policies(original: &str, replacement: &str) -> io::Result<()> {
    let before = decode(original)?;
    let after = decode(replacement)?;
    if before.len() != after.len()
        || before
            .iter()
            .zip(&after)
            .any(|(a, b)| (a.view, a.hive, a.slot) != (b.view, b.hive, b.slot))
    {
        return Err(invalid(
            "Policy restore locations differ; automatic restore refused",
        ));
    }
    if encode(&policies()?) != original {
        return Err(invalid("Policies changed; audit again"));
    }
    // Preflight every write handle before changing any value (including HKLM).
    let changes = before
        .iter()
        .zip(&after)
        .filter(|(a, b)| a.value != b.value)
        .map(|(a, b)| Ok((a, b, policy_key(a, true)?)))
        .collect::<io::Result<Vec<_>>>()?;
    apply_policy_changes(&changes)
}

trait PolicyValue {
    fn read(&self, slot: usize) -> io::Result<u32>;
    fn write(&self, slot: usize, value: u32) -> io::Result<()>;
}

impl PolicyValue for RegKey {
    fn read(&self, slot: usize) -> io::Result<u32> {
        policy_value(self, policy_location(slot).1)
    }
    fn write(&self, slot: usize, value: u32) -> io::Result<()> {
        self.set_value(policy_location(slot).1, &value)
    }
}

// Use the same verified update/rollback algorithm with native handles and
// in-memory fault-injection handles. Tests never create live Windows policies.
fn apply_policy_changes<K: PolicyValue>(changes: &[(&Policy, &Policy, K)]) -> io::Result<()> {
    for (index, (a, b, key)) in changes.iter().enumerate() {
        let mut attempted_write = false;
        let write = key.read(a.slot).and_then(|value| {
            if value != a.value {
                return Err(invalid("Policy changed before write"));
            }
            attempted_write = true;
            key.write(a.slot, b.value)?;
            if key.read(a.slot)? != b.value {
                return Err(invalid("Policy write verification failed"));
            }
            Ok(())
        });
        if let Err(error) = write {
            let mut failures = Vec::new();
            // Include the current value only after attempting a write: a
            // backend can fail after mutation, but a pre-write conflict belongs
            // to another actor even if it equals our desired replacement.
            let rollback_end = index + usize::from(attempted_write);
            for (previous, written, key) in changes[..rollback_end].iter().rev() {
                let rollback = (|| {
                    let current = key.read(previous.slot)?;
                    if current == previous.value {
                        return Ok(());
                    }
                    if current != written.value {
                        return Err(invalid("Concurrent policy change; rollback refused"));
                    }
                    key.write(previous.slot, previous.value)?;
                    if key.read(previous.slot)? != previous.value {
                        return Err(invalid("Policy rollback verification failed"));
                    }
                    Ok(())
                })();
                if let Err(rollback) = rollback {
                    failures.push(format!("policy {}: {rollback}", previous.slot));
                }
            }
            return if failures.is_empty() {
                Err(error)
            } else {
                Err(io::Error::other(format!(
                    "{error}; rollback errors: {}; use verified backup",
                    failures.join("; ")
                )))
            };
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct MockPolicy {
        value: Cell<u32>,
        fail_after_write: bool,
        fail_rollback: bool,
    }
    impl PolicyValue for MockPolicy {
        fn read(&self, _: usize) -> io::Result<u32> {
            Ok(self.value.get())
        }
        fn write(&self, _: usize, value: u32) -> io::Result<()> {
            if value != 0 && self.fail_rollback {
                return Err(io::Error::other("rollback unavailable"));
            }
            self.value.set(value);
            if value == 0 && self.fail_after_write {
                return Err(io::Error::other("write failed after mutation"));
            }
            Ok(())
        }
    }

    #[test]
    fn tool_policy_updates_verify_writes_and_rollback_partial_failures() {
        let before: Vec<_> = (0..3)
            .map(|slot| Policy {
                view: KEY_WOW64_64KEY,
                hive: 0,
                slot,
                value: 1,
            })
            .collect();
        let mut after = before.clone();
        for policy in &mut after {
            policy.value = 0;
        }
        for fail_at in [None, Some(0), Some(1), Some(2)] {
            let changes: Vec<_> = before
                .iter()
                .zip(&after)
                .enumerate()
                .map(|(index, (a, b))| {
                    (
                        a,
                        b,
                        MockPolicy {
                            value: Cell::new(1),
                            fail_after_write: fail_at == Some(index),
                            fail_rollback: false,
                        },
                    )
                })
                .collect();
            assert_eq!(apply_policy_changes(&changes).is_err(), fail_at.is_some());
            for (_, _, key) in &changes {
                assert_eq!(key.value.get(), u32::from(fail_at.is_some()));
            }
        }
        let changes: Vec<_> = before
            .iter()
            .zip(&after)
            .enumerate()
            .map(|(index, (a, b))| {
                (
                    a,
                    b,
                    MockPolicy {
                        value: Cell::new(1),
                        fail_after_write: index == 1,
                        fail_rollback: index == 0,
                    },
                )
            })
            .collect();
        let error = apply_policy_changes(&changes).unwrap_err().to_string();
        assert!(error.contains("rollback errors"));
        assert!(error.contains("use verified backup"));
        assert_eq!(changes[0].2.value.get(), 0);
        assert_eq!(changes[1].2.value.get(), 1);
        assert_eq!(changes[2].2.value.get(), 1);
    }
    #[test]
    fn policy_backups_only_address_the_three_allowed_tool_policies() {
        for text in [
            "512\t0\t3\t1\n",
            "512\t2\t0\t1\n",
            "0\t0\t0\t1\n",
            "512\t0\t0\t1\n512\t0\t0\t2\n",
        ] {
            assert!(decode(text).is_err());
        }
        let values = decode("256\t0\t0\t1\n").unwrap();
        assert_eq!(encode(&values), "256\t0\t0\t1\n");
    }

    #[test]
    fn policy_conflicts_before_a_write_are_never_rolled_back_as_our_own_changes() {
        let before: Vec<_> = (0..3)
            .map(|slot| Policy {
                view: KEY_WOW64_64KEY,
                hive: 0,
                slot,
                value: 1,
            })
            .collect();
        let mut after = before.clone();
        for policy in &mut after {
            policy.value = 0;
        }
        for conflict_at in 0..3 {
            // A concurrent actor already changed this policy to our desired
            // value after preflight. We must undo only our earlier writes.
            let changes: Vec<_> = before
                .iter()
                .zip(&after)
                .enumerate()
                .map(|(index, (a, b))| {
                    (
                        a,
                        b,
                        MockPolicy {
                            value: Cell::new(u32::from(index != conflict_at)),
                            fail_after_write: false,
                            fail_rollback: false,
                        },
                    )
                })
                .collect();
            let error = apply_policy_changes(&changes).unwrap_err();
            assert!(error.to_string().contains("Policy changed before write"));
            for (index, (_, _, key)) in changes.iter().enumerate() {
                assert_eq!(key.value.get(), u32::from(index != conflict_at));
            }
        }
    }
    #[test]
    fn hosts_defaults_preserve_ordinary_comments_and_reset_custom_mappings() {
        let ordinary = "# ordinary\r\n127.0.0.1 localhost\r\n";
        assert_eq!(default_hosts(ordinary).unwrap(), ordinary);
        let spaced = "# ordinary\n127.0.0.1\tLOCALHOST # local\n::1    localhost\n";
        assert_eq!(default_hosts(spaced).unwrap(), spaced);
        assert_eq!(
            default_hosts("127.0.0.1 custom.test\n").unwrap(),
            DEFAULT_HOSTS
        );
        assert!(default_hosts("malformed").is_err());
    }

    #[test]
    fn native_hosts_transaction_repairs_and_restores_only_a_workspace_file() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("native-hosts-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("hosts.txt");
        let original = "# ordinary custom mapping\r\n127.0.0.1 local.test\r\n";
        fs::write(&path, original).unwrap();
        let store = Native::Hosts(path.clone());
        let pin = digest(original.as_bytes());
        assert!(
            transact(
                &store,
                Target::Hosts,
                &directory,
                &"0".repeat(64),
                true,
                None
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        transact(&store, Target::Hosts, &directory, &pin, true, None).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), DEFAULT_HOSTS);
        transact(
            &store,
            Target::Hosts,
            &directory,
            &digest(DEFAULT_HOSTS.as_bytes()),
            true,
            Some(&pin),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        fs::remove_dir_all(directory).unwrap();
    }
}
