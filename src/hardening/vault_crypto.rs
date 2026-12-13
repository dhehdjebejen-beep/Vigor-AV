//! Installation-local key storage. Windows persists only a user-scoped DPAPI
//! blob; the key is never compiled into the engine or written in plaintext.
use super::*;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use std::sync::Arc;
use zeroize::Zeroizing;

const KEY_MAGIC: &[u8] = b"VIGKEY1";
#[cfg(windows)]
const KEY_ENTROPY: &[u8] = b"Vigor quarantine installation key v1";
const MAX_KEY_FILE: u64 = 4096;

pub(super) struct KeyPin {
    _input: File,
    _guard: DirectoryGuard,
}

pub(super) struct VaultKey(Zeroizing<[u8; 32]>, Arc<KeyPin>);

impl VaultKey {
    pub(super) fn load(vault: &Path, create: bool) -> io::Result<Self> {
        let directory = vault
            .parent()
            .ok_or_else(|| invalid_vault("vault installation directory is missing"))?
            .join(".vigor");
        let _guard = DirectoryGuard::directory(&directory, create)?;
        let path = directory.join("quarantine.key");
        match Self::read_available(&path) {
            Ok(key) => return Ok(key),
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if existing_vault_requires_key(vault)? {
            return Err(invalid_vault(
                "installation key is missing for an existing vault; restore the key backup",
            ));
        }
        let mut secret = Zeroizing::new([0; 32]);
        getrandom::fill(secret.as_mut()).map_err(io::Error::other)?;
        let protected = Zeroizing::new(protect(secret.as_ref())?);
        // A create-only exclusive handle serializes initialization. Readers
        // wait briefly for a concurrent writer, then fail closed; a crash leaves
        // an invalid key, which is never silently overwritten or regenerated.
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Set privacy atomically: chmod after creation briefly exposes a
            // plaintext Unix key under the caller's potentially permissive umask.
            options.mode(0o600);
        }
        let mut output = match options.open(&path) {
            Ok(output) => output,
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    || error.raw_os_error() == Some(32) =>
            {
                return Self::read_available(&path);
            }
            Err(error) => return Err(error),
        };
        let result = (|| {
            output.write_all(KEY_MAGIC)?;
            output.write_all(&protected)?;
            output.sync_all()?;
            Ok(())
        })();
        drop(output);
        if let Err(error) = result {
            let _ = fs::remove_file(&path);
            return Err(error);
        }
        Self::read_available(&path)
    }

    fn read_available(path: &Path) -> io::Result<Self> {
        for attempt in 0..20 {
            match Self::read(path) {
                Err(error) if error.raw_os_error() == Some(32) && attempt < 19 => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                result => return result,
            }
        }
        unreachable!()
    }

    fn read(path: &Path) -> io::Result<Self> {
        let guard = DirectoryGuard::parent(path)?;
        let mut input = open_read_only_regular(path)?;
        let size = input.metadata()?.len();
        if size <= KEY_MAGIC.len() as u64 || size > MAX_KEY_FILE {
            return Err(invalid_vault("invalid installation key length"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if input.metadata()?.permissions().mode() & 0o077 != 0 {
                return Err(invalid_vault(
                    "installation key permissions are not private",
                ));
            }
        }
        let mut bytes = Zeroizing::new(vec![0; size as usize]);
        input.read_exact(&mut bytes)?;
        if input.read(&mut [0])? != 0 || !bytes.starts_with(KEY_MAGIC) {
            return Err(invalid_vault("invalid installation key file"));
        }
        let secret = Zeroizing::new(unprotect(&bytes[KEY_MAGIC.len()..])?);
        if secret.len() != 32 {
            return Err(invalid_vault("invalid installation key size"));
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&secret);
        Ok(Self(
            key,
            Arc::new(KeyPin {
                _input: input,
                _guard: guard,
            }),
        ))
    }

    pub(super) fn authentication_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive(b"Vigor VQM3 header authentication")
    }

    fn derive(&self, domain: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(domain);
        hash.update(self.0.as_ref());
        Zeroizing::new(hash.finalize())
    }

    pub(super) fn stream(&self, nonce: &[u8; 16]) -> PayloadStream {
        let key = self.derive(b"Vigor VQM3 payload encryption");
        PayloadStream::Protected(
            Box::new(chacha20::ChaCha20::new(
                key.as_ref().into(),
                (&nonce[..12]).into(),
            )),
            self.1.clone(),
        )
    }
}

fn existing_vault_requires_key(vault: &Path) -> io::Result<bool> {
    let mut count = 0;
    for item in fs::read_dir(vault)? {
        let path = item?.path();
        if !path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("vq"))
        {
            continue;
        }
        count += 1;
        if count > 4096 {
            return Err(invalid_vault(
                "vault entry limit reached during key initialization",
            ));
        }
        let mut input = open_read_only_regular(&path)?;
        let mut fixed = [0; QUARANTINE_FIXED_HEADER];
        input.read_exact(&mut fixed)?;
        if &fixed[..5] != QUARANTINE_MAGIC {
            return Err(invalid_vault("bad magic during key initialization"));
        }
        let field = u32::from_le_bytes(fixed[45..49].try_into().unwrap());
        let length = (field & !METADATA_FLAG) as usize;
        if length == 0 || length > MAX_STORED_PATH {
            return Err(invalid_vault("invalid path during key initialization"));
        }
        if field & METADATA_FLAG != 0 {
            input.seek(SeekFrom::Start((QUARANTINE_FIXED_HEADER + length) as u64))?;
            let mut version = [0; 4];
            input.read_exact(&mut version)?;
            if &version == PROTECTED_METADATA_VERSION {
                return Ok(true);
            }
            if &version != AUTHENTICATED_METADATA_VERSION && &version != b"VQM1" {
                return Err(invalid_vault(
                    "unsupported version during key initialization",
                ));
            }
        }
    }
    Ok(false)
}

pub(super) enum PayloadStream {
    Legacy(XorStream),
    Protected(Box<chacha20::ChaCha20>, Arc<KeyPin>),
}

impl PayloadStream {
    pub(super) fn apply(&mut self, bytes: &mut [u8]) {
        match self {
            Self::Legacy(stream) => stream.apply(bytes),
            Self::Protected(stream, _pin) => stream.apply_keystream(bytes),
        }
    }
}

pub(super) fn random_nonce() -> io::Result<[u8; 16]> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    Ok(nonce)
}

#[cfg(windows)]
fn protect(secret: &[u8]) -> io::Result<Vec<u8>> {
    windows_dpapi::encrypt_data(secret, windows_dpapi::Scope::User, Some(KEY_ENTROPY))
        .map_err(|_| invalid_vault("Windows could not protect the installation key"))
}

#[cfg(windows)]
fn unprotect(protected: &[u8]) -> io::Result<Vec<u8>> {
    windows_dpapi::decrypt_data(protected, windows_dpapi::Scope::User, Some(KEY_ENTROPY)).map_err(
        |_| invalid_vault("installation key is damaged or belongs to another Windows user"),
    )
}

// Unix deployments use an owner-only key file. Do not imply DPAPI portability.
#[cfg(unix)]
fn protect(secret: &[u8]) -> io::Result<Vec<u8>> {
    Ok(secret.to_vec())
}

#[cfg(unix)]
fn unprotect(protected: &[u8]) -> io::Result<Vec<u8>> {
    Ok(protected.to_vec())
}

#[cfg(not(any(windows, unix)))]
fn protect(_: &[u8]) -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS key storage unavailable",
    ))
}

#[cfg(not(any(windows, unix)))]
fn unprotect(_: &[u8]) -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS key storage unavailable",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_keys_are_random_protected_and_published_once_under_concurrency() {
        let directory = super::super::tests::TestDir::new();
        let vault = directory.0.join("vault");
        fs::create_dir(&vault).unwrap();
        let keys: Vec<_> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..2)
                .map(|_| scope.spawn(|| VaultKey::load(&vault, true).unwrap()))
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect()
        });
        assert_eq!(keys[0].0.as_ref(), keys[1].0.as_ref());
        let second = directory.0.join("other/vault");
        fs::create_dir_all(&second).unwrap();
        let other = VaultKey::load(&second, true).unwrap();
        assert_ne!(keys[0].0.as_ref(), other.0.as_ref());
        let path = directory.0.join(".vigor/quarantine.key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let saved = fs::read(&path).unwrap();
        #[cfg(windows)]
        assert!(!saved.windows(32).any(|part| part == keys[0].0.as_ref()));
        #[cfg(windows)]
        {
            assert!(fs::write(&path, [0]).is_err());
            assert!(fs::remove_file(&path).is_err());
            let stream = keys[0].stream(&[0; 16]);
            drop(keys);
            assert!(fs::write(&path, [0]).is_err());
            drop(stream);
        }
        #[cfg(not(windows))]
        drop(keys);
        assert_eq!(fs::read_dir(directory.0.join(".vigor")).unwrap().count(), 1);
        let mut corrupt = saved.clone();
        corrupt[0] ^= 1;
        fs::write(&path, &corrupt).unwrap();
        assert!(VaultKey::load(&vault, true).is_err());
        assert_eq!(fs::read(&path).unwrap(), corrupt);
        #[cfg(windows)]
        {
            let mut corrupt = saved.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            fs::write(&path, corrupt).unwrap();
            assert!(VaultKey::load(&vault, false).is_err());
        }
        fs::remove_file(&path).unwrap();
        assert!(VaultKey::load(&vault, false).is_err());
        assert!(!path.exists());
        fs::write(&path, saved).unwrap();
        assert!(VaultKey::load(&vault, false).is_ok());
    }
}
