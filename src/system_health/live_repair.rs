//! Explicit, hash-pinned recovery. Native writes are confined to hosts and three
//! tool-blocking DWORD policies; tests exercise the transaction with local stores.
use super::{digest, invalid};
use crate::hardening;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Hosts,
    Policies,
}

impl Target {
    pub fn parse(name: &str) -> io::Result<Self> {
        match name {
            "hosts" => Ok(Self::Hosts),
            "policies" => Ok(Self::Policies),
            _ => Err(invalid("Live repair supports only hosts or policies")),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Hosts => "hosts",
            Self::Policies => "policies",
        }
    }
}

pub const DEFAULT_HOSTS: &str = "# Default Windows hosts file restored by Vigor.\r\n# Localhost name resolution is handled within DNS itself.\r\n# 127.0.0.1 localhost\r\n# ::1 localhost\r\n";

/// Backends recheck the reviewed state before writing and roll back write errors.
trait Store {
    fn read(&self) -> io::Result<String>;
    fn replacement(&self, original: &str) -> io::Result<String>;
    fn compare_replace(&self, original: &str, replacement: &str) -> io::Result<()>;
}

fn transact(
    store: &impl Store,
    target: Target,
    directory: &Path,
    expected: &str,
    confirmed: bool,
    restore: Option<&str>,
) -> io::Result<Option<PathBuf>> {
    if !confirmed || !valid_hash(expected) || restore.is_some_and(|hash| !valid_hash(hash)) {
        return Err(invalid(
            "Live repair requires --confirm and reviewed SHA-256 hashes",
        ));
    }
    hardening::reject_link_ancestors(directory)?;
    let directory = fs::canonicalize(directory)?;
    if !directory.is_dir() {
        return Err(invalid("Backup directory must already exist"));
    }
    let original = store.read()?;
    if !digest(original.as_bytes()).eq_ignore_ascii_case(expected) {
        return Err(invalid("Live target changed; audit and review it again"));
    }
    let replacement = if let Some(pin) = restore {
        let backup = directory.join(format!(
            "live-{}-{}.vsh.bak",
            target.name(),
            pin.to_ascii_lowercase()
        ));
        let (text, _) = super::read_masked(&backup)?;
        if !digest(text.as_bytes()).eq_ignore_ascii_case(pin) {
            return Err(invalid("Live backup hash mismatch"));
        }
        text
    } else {
        store.replacement(&original)?
    };
    if replacement == original {
        return Ok(None);
    }
    let backup = directory.join(format!(
        "live-{}-{}.vsh.bak",
        target.name(),
        expected.to_ascii_lowercase()
    ));
    // Reuse only an exact verified backup. A failed native write or a later
    // repair/restore cycle must be retryable without deleting recovery data.
    let _guard = hardening::DirectoryGuard::parent(&backup)?;
    let masked = super::write_masked(&original)?;
    // Retain the read-only handle through the native transaction. On Windows
    // it denies writes/replacement of the recovery copy while it is in use.
    let recovery = super::recovery::verified_backup(&backup, &masked)?;
    store.compare_replace(&original, &replacement)?;
    drop(recovery);
    Ok(Some(backup))
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn audit(target: Target) -> io::Result<(String, bool)> {
    let store = native::open(target)?;
    let original = store.read()?;
    let changed = store.replacement(&original)? != original;
    Ok((digest(original.as_bytes()), changed))
}

pub fn repair(
    target: Target,
    directory: &Path,
    expected: &str,
    confirmed: bool,
    restore: Option<&str>,
) -> io::Result<Option<PathBuf>> {
    transact(
        &native::open(target)?,
        target,
        directory,
        expected,
        confirmed,
        restore,
    )
}

#[cfg(windows)]
mod native;

#[cfg(not(windows))]
mod native {
    use super::*;
    pub fn open(_: Target) -> io::Result<Unavailable> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Live repair requires Windows",
        ))
    }
    pub struct Unavailable;
    impl Store for Unavailable {
        fn read(&self) -> io::Result<String> {
            unreachable!()
        }
        fn replacement(&self, _: &str) -> io::Result<String> {
            unreachable!()
        }
        fn compare_replace(&self, _: &str, _: &str) -> io::Result<()> {
            unreachable!()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Memory {
        text: RefCell<String>,
        raced: bool,
    }
    impl Store for Memory {
        fn read(&self) -> io::Result<String> {
            Ok(self.text.borrow().clone())
        }
        fn replacement(&self, _: &str) -> io::Result<String> {
            Ok(DEFAULT_HOSTS.into())
        }
        fn compare_replace(&self, original: &str, replacement: &str) -> io::Result<()> {
            if self.raced || *self.text.borrow() != original {
                return Err(invalid("concurrent modification"));
            }
            *self.text.borrow_mut() = replacement.into();
            Ok(())
        }
    }
    #[test]
    fn live_transaction_requires_review_preserves_masked_backup_and_restores_exact_bytes() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("live-repair-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let store = Memory {
            text: RefCell::new("# custom\r\n127.0.0.1 local.test\r\n".into()),
            raced: false,
        };
        let original = store.read().unwrap();
        let pin = digest(original.as_bytes());
        for (hash, confirmed) in [(&pin, false), (&"0".repeat(64), true)] {
            assert!(transact(&store, Target::Hosts, &directory, hash, confirmed, None).is_err());
            assert_eq!(store.read().unwrap(), original);
        }
        let backup = transact(&store, Target::Hosts, &directory, &pin, true, None)
            .unwrap()
            .unwrap();
        assert_eq!(store.read().unwrap(), DEFAULT_HOSTS);
        assert_eq!(super::super::read_masked(&backup).unwrap().0, original);
        assert!(
            !fs::read(&backup)
                .unwrap()
                .windows(original.len())
                .any(|w| w == original.as_bytes())
        );
        let current = digest(DEFAULT_HOSTS.as_bytes());
        assert!(
            transact(
                &store,
                Target::Hosts,
                &directory,
                &current,
                true,
                Some(&"1".repeat(64))
            )
            .is_err()
        );
        transact(
            &store,
            Target::Hosts,
            &directory,
            &current,
            true,
            Some(&pin),
        )
        .unwrap();
        assert_eq!(store.read().unwrap(), original);

        // A second repair/restore cycle reuses the same pinned backups without
        // replacing either recovery copy or requiring manual deletion.
        let preserved = fs::read(&backup).unwrap();
        transact(&store, Target::Hosts, &directory, &pin, true, None).unwrap();
        transact(
            &store,
            Target::Hosts,
            &directory,
            &current,
            true,
            Some(&pin),
        )
        .unwrap();
        assert_eq!(store.read().unwrap(), original);
        assert_eq!(fs::read(&backup).unwrap(), preserved);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);

        // An existing corrupted backup is never overwritten or trusted.
        fs::write(&backup, super::super::write_masked("# unrelated").unwrap()).unwrap();
        assert!(transact(&store, Target::Hosts, &directory, &pin, true, None).is_err());
        assert_eq!(store.read().unwrap(), original);
        assert_eq!(super::super::read_masked(&backup).unwrap().0, "# unrelated");
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn failed_native_compare_keeps_target_and_recoverable_backup() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("live-repair-race-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let mut store = Memory {
            text: RefCell::new("# unchanged".into()),
            raced: true,
        };
        let pin = digest(store.read().unwrap().as_bytes());
        assert!(transact(&store, Target::Hosts, &directory, &pin, true, None).is_err());
        assert_eq!(store.read().unwrap(), "# unchanged");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        store.raced = false;
        transact(&store, Target::Hosts, &directory, &pin, true, None).unwrap();
        assert_eq!(store.read().unwrap(), DEFAULT_HOSTS);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn verified_backup_stays_locked_until_native_update_returns() {
        struct LockedBackup {
            backup: PathBuf,
        }
        impl Store for LockedBackup {
            fn read(&self) -> io::Result<String> {
                Ok("# original".into())
            }
            fn replacement(&self, _: &str) -> io::Result<String> {
                Ok(DEFAULT_HOSTS.into())
            }
            fn compare_replace(&self, _: &str, _: &str) -> io::Result<()> {
                assert!(
                    fs::OpenOptions::new()
                        .write(true)
                        .open(&self.backup)
                        .is_err()
                );
                assert!(fs::rename(&self.backup, self.backup.with_extension("moved")).is_err());
                Err(io::Error::other("simulated native failure"))
            }
        }
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("live-repair-lock-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let pin = digest(b"# original");
        let backup = directory.join(format!("live-hosts-{pin}.vsh.bak"));
        let store = LockedBackup {
            backup: backup.clone(),
        };
        for _ in 0..2 {
            let error = transact(&store, Target::Hosts, &directory, &pin, true, None).unwrap_err();
            assert!(error.to_string().contains("simulated native failure"));
            // Error paths release the lock, allowing the next verified retry.
            assert!(fs::OpenOptions::new().write(true).open(&backup).is_ok());
            assert_eq!(super::super::read_masked(&backup).unwrap().0, "# original");
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
