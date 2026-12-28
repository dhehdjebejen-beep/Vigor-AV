//! Read-only file guards, integrity checks and reversible quarantine containers.
//!
//! New quarantine payloads use ChaCha20 and authenticated metadata with an
//! installation key protected by Windows DPAPI. Legacy XOR containers remain
//! readable, with complete payload verification before any successful action.

mod vault_crypto;
use vault_crypto::{PayloadStream, VaultKey};

use std::{
    borrow::Cow,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::hashes::Sha256;

const QUARANTINE_MAGIC: &[u8; 5] = b"VIGQ1";
const QUARANTINE_FIXED_HEADER: usize = 5 + 8 + 32 + 4 + 16;
// The high path-length bit introduces a versioned metadata record. Unflagged
// VIGQ1 containers retain their original layout and remain readable.
const METADATA_FLAG: u32 = 1 << 31;
const METADATA_SIZE: usize = 13;
const HEADER_AUTH_SIZE: usize = 32;
const AUTHENTICATED_METADATA_VERSION: &[u8; 4] = b"VQM2";
const PROTECTED_METADATA_VERSION: &[u8; 4] = b"VQM3";
pub const MAX_VAULT_ANALYSIS_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_VAULT_PREVIEW_BYTES: usize = 4096;
const MAX_QUARANTINE_FILE_SIZE: u64 = 512 * 1024 * 1024;
const MAX_STORED_PATH: usize = 32 * 1024;
// Bound the complete on-disk container before parsing variable-length fields.
// The largest valid record includes the payload, path and authenticated header.
const MAX_QUARANTINE_CONTAINER_SIZE: u64 = MAX_QUARANTINE_FILE_SIZE
    + MAX_STORED_PATH as u64
    + QUARANTINE_FIXED_HEADER as u64
    + METADATA_SIZE as u64
    + HEADER_AUTH_SIZE as u64;
const IO_BUFFER: usize = 64 * 1024;
const PROTECTED_WINDOWS_DIRECTORIES: [&str; 6] = [
    "system32",
    "syswow64",
    "sysnative",
    "winsxs",
    "boot",
    "drivers",
];
const XOR_KEY: [u8; 32] = [
    0x39, 0xA7, 0x14, 0xE2, 0x5B, 0xC1, 0x08, 0x6D, 0xF3, 0x42, 0x91, 0x2C, 0xD8, 0x75, 0x0B, 0xAE,
    0x63, 0x19, 0xF0, 0x84, 0x3E, 0xCA, 0x57, 0xB2, 0x06, 0xDD, 0x28, 0x9C, 0x41, 0xEF, 0x70, 0x13,
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntegrityState {
    Verified,
    Mismatch,
    Unanchored,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntegrityReport {
    pub path: PathBuf,
    pub actual_sha256: String,
    pub expected_sha256: Option<String>,
    pub state: IntegrityState,
}

/// Opens a regular file for reading only, rejecting symlink/reparse-point paths.
/// The handle is checked again after opening to reduce path replacement races.
pub fn open_read_only_regular(path: impl AsRef<Path>) -> io::Result<File> {
    open_read_only_regular_with_metadata(path).map(|(file, _)| file)
}

/// Open a regular read-only file and return the already-validated handle
/// metadata so scanner callers do not repeat the same metadata system call.
pub(crate) fn open_read_only_regular_with_metadata(
    path: impl AsRef<Path>,
) -> io::Result<(File, Metadata)> {
    let [path] = absolute_storage_paths([path.as_ref()])?;
    // Validate before even asking for metadata: Win32 can resolve an alternate
    // stream, device namespace or ambiguous filename as a regular file. The
    // scanner's direct read-only opens need the same spelling restrictions as
    // integrity and quarantine operations, without walking every ancestor for
    // each file in the scanner's hot path.
    let before = fs::symlink_metadata(&path)?;
    open_regular_checked(&path, &before)
}

/// Refresh metadata immediately before opening, then also validate the earlier
/// directory-enumeration snapshot. This narrows the stale-path window while the
/// handle's no-follow attributes and metadata are checked by the common opener.
pub(crate) fn open_read_only_regular_from_metadata(
    path: &Path,
    discovered: &Metadata,
) -> io::Result<(File, Metadata)> {
    let (file, opened) = open_read_only_regular_with_metadata(path)?;
    if changed(discovered, &opened) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file changed since directory discovery",
        ));
    }
    Ok((file, opened))
}

fn open_regular_checked(path: &Path, before: &Metadata) -> io::Result<(File, Metadata)> {
    if is_link(before) || !before.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "read-only analysis requires a regular, non-link file",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open the reparse point itself if the leaf changes after the path
        // check, then reject it using handle attributes below.
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        // Keep a verified stream immutable while it is being read. In
        // particular, restoring a vault must not race an in-place header edit.
        options.share_mode(0x0000_0001); // FILE_SHARE_READ
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if is_link(&opened) || !opened.is_file() || changed(before, &opened) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file changed while opening for read-only analysis",
        ));
    }
    Ok((file, opened))
}

fn create_new_exclusive(path: &Path, read: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).read(read).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    options.open(path)
}

/// Hashes a regular file without retaining it in memory.
pub fn sha256_file(path: impl AsRef<Path>) -> io::Result<String> {
    let [path] = absolute_storage_paths([path.as_ref()])?;
    // Integrity pins must identify the same storage boundary as manifests and
    // vaults. A checked leaf alone can still hash through a junction parent.
    let _guard = DirectoryGuard::parent(&path)?;
    let mut file = open_read_only_regular(&path)?;
    let before = file.metadata()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; IO_BUFFER];
    // A concurrently growing file must not turn an integrity check into an
    // unbounded read. Hash the discovered length, then check EOF and metadata.
    let mut remaining = before.len();
    while remaining > 0 {
        let count = remaining.min(IO_BUFFER as u64) as usize;
        file.read_exact(&mut buffer[..count])?;
        hasher.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if file.read(&mut buffer[..1])? != 0 || changed(&before, &file.metadata()?) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file changed during integrity verification",
        ));
    }
    Ok(hex(&hasher.finalize()))
}

/// Computes the current executable hash and compares it with an independently
/// provisioned pin. Without a pin the report is explicitly unanchored.
pub fn verify_self_integrity(expected_sha256: Option<&str>) -> io::Result<IntegrityReport> {
    verify_file(std::env::current_exe()?, expected_sha256)
}

pub fn verify_file(
    path: impl AsRef<Path>,
    expected_sha256: Option<&str>,
) -> io::Result<IntegrityReport> {
    let expected = expected_sha256.map(normalize_digest).transpose()?;
    // Keep the reported identity bound to the same working-directory snapshot
    // as the hash. A caller may retain this report after CWD changes.
    let [path] = absolute_storage_paths([path.as_ref()])?;
    let actual_sha256 = sha256_file(&path)?;
    let state = match expected.as_deref() {
        Some(value) if value == actual_sha256 => IntegrityState::Verified,
        Some(_) => IntegrityState::Mismatch,
        None => IntegrityState::Unanchored,
    };
    Ok(IntegrityReport {
        path: path.into_owned(),
        actual_sha256,
        expected_sha256: expected,
        state,
    })
}

/// An immutable, bounded manifest pin held throughout resource consumption.
/// On Windows the file and ancestor handles deny write/delete sharing. Other
/// platforms additionally re-read the pin and check metadata before release.
pub struct DatabaseManifestPin {
    manifest: File,
    before: Metadata,
    expected: String,
    _guard: DirectoryGuard,
}

impl DatabaseManifestPin {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let [path] = absolute_storage_paths([path.as_ref()])?;
        let guard = DirectoryGuard::parent(&path)?;
        let mut manifest = open_read_only_regular(&path)?;
        let before = manifest.metadata()?;
        if before.len() > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "database manifest exceeds 128 bytes",
            ));
        }
        let expected = read_database_manifest(&mut manifest)?;
        Ok(Self {
            manifest,
            before,
            expected,
            _guard: guard,
        })
    }

    pub fn expected_sha256(&self) -> &str {
        &self.expected
    }

    pub fn verify_unchanged(&mut self) -> io::Result<()> {
        self.manifest.rewind()?;
        if read_database_manifest(&mut self.manifest)? != self.expected
            || changed(&self.before, &self.manifest.metadata()?)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "database manifest changed during verification",
            ));
        }
        Ok(())
    }
}

/// Checks a database against a small sidecar manifest containing its pinned hash.
/// The manifest format is `VIGORM1` followed by one lowercase SHA-256 line.
pub fn verify_database_manifest(
    database_path: impl AsRef<Path>,
    manifest_path: impl AsRef<Path>,
) -> io::Result<IntegrityReport> {
    let [database_path, manifest_path] =
        absolute_storage_paths([database_path.as_ref(), manifest_path.as_ref()])?;
    let mut manifest = DatabaseManifestPin::open(&manifest_path)?;
    let report = verify_file(database_path, Some(manifest.expected_sha256()))?;
    manifest.verify_unchanged()?;
    Ok(report)
}

#[derive(Debug)]
pub struct RecoveryCheck {
    pub primary_verified: bool,
    pub backup_verified: bool,
    pub recovery_available: bool,
    pub primary_error: Option<String>,
}

/// Verify both copies against the *primary* resource's pin. A backup's own
/// manifest cannot grant it trust. This check never restores or changes files.
pub fn check_recovery_copy(
    primary: &Path,
    backup: &Path,
    manifest: &Path,
) -> io::Result<RecoveryCheck> {
    let mut pin = DatabaseManifestPin::open(manifest)?;
    let primary = verify_file(primary, Some(pin.expected_sha256()));
    let backup = verify_file(backup, Some(pin.expected_sha256()));
    pin.verify_unchanged()?;
    let primary_verified = primary
        .as_ref()
        .is_ok_and(|r| r.state == IntegrityState::Verified);
    let backup_verified = backup
        .as_ref()
        .is_ok_and(|r| r.state == IntegrityState::Verified);
    Ok(RecoveryCheck {
        primary_verified,
        backup_verified,
        recovery_available: !primary_verified && backup_verified,
        primary_error: match primary {
            Err(error) => Some(error.to_string()),
            Ok(r) if r.state != IntegrityState::Verified => {
                Some("resource SHA-256 mismatch".into())
            }
            _ => None,
        },
    })
}

/// Keep Rust entirely safe: the desktop's small Windows native boundary sets
/// this process's DACL. Opt-in by the GUI (or VIGOR_PROCESS_HARDENING=1).
/// Unsupported/missing helpers are reported, never described as protection.
pub fn harden_current_process() -> io::Result<bool> {
    #[cfg(windows)]
    {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let executable = std::env::current_exe()?;
        let base = executable
            .parent()
            .ok_or_else(|| io::Error::other("executable directory unavailable"))?;
        let root = if base.file_name().is_some_and(|name| name == "engine") {
            base.parent().unwrap_or(base)
        } else {
            base
        };
        let helper = root.join("VigorScanner.exe");
        if !helper.is_file() {
            return Ok(false);
        }
        reject_link_ancestors(&helper)?;
        let mut command = Command::new(helper);
        command
            .args([
                "--harden-engine",
                &std::process::id().to_string(),
                &sha256_file(&executable)?,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        let mut child = command.spawn()?;
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status.success());
            }
            if started.elapsed() >= Duration::from_secs(5) {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

fn read_database_manifest(reader: impl Read) -> io::Result<String> {
    // The path can grow after its metadata check. Cap the actual read as well,
    // including one sentinel byte so an oversized manifest cannot be accepted.
    let mut manifest = String::new();
    reader.take(129).read_to_string(&mut manifest)?;
    if manifest.len() > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "database manifest exceeds 128 bytes",
        ));
    }
    let mut lines = manifest.lines();
    if lines.next() != Some("VIGORM1") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid database manifest header",
        ));
    }
    let expected = lines.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "database manifest has no digest",
        )
    })?;
    if lines.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "database manifest contains trailing fields",
        ));
    }
    normalize_digest(expected)
}

/// Writes a create-new SHA-256 manifest beside a database. Existing manifests
/// are never overwritten, so updates require an explicit operator action.
pub fn write_database_manifest(
    database_path: impl AsRef<Path>,
    manifest_path: impl AsRef<Path>,
) -> io::Result<IntegrityReport> {
    let [database_path, manifest_path] =
        absolute_storage_paths([database_path.as_ref(), manifest_path.as_ref()])?;
    let database_path = database_path.as_ref();
    let manifest_path = manifest_path.as_ref();
    // Creation must enforce the same path boundary as verification. A
    // create-new leaf alone does not prevent writes through a junction parent.
    let _database_guard = DirectoryGuard::parent(database_path)?;
    let _manifest_guard = DirectoryGuard::parent(manifest_path)?;
    let report = verify_file(database_path, None)?;
    let mut output = create_new_exclusive(manifest_path, false)?;
    if let Err(error) =
        write!(output, "VIGORM1\n{}\n", report.actual_sha256).and_then(|()| output.sync_all())
    {
        drop(output);
        let _ = fs::remove_file(manifest_path);
        return Err(error);
    }
    Ok(report)
}

/// Returns true for Windows installation directories and core system binaries.
pub fn is_protected_system_path(path: impl AsRef<Path>) -> bool {
    let path = path.as_ref();
    // A launcher controls the child's environment. Retain the registered
    // installation as an independent protection boundary even when both
    // environment roots are absent, relative or point somewhere else.
    #[cfg(windows)]
    if registered_root_protects_path(path, registered_windows_root()) {
        return true;
    }
    let roots = std::env::var_os("WINDIR")
        .into_iter()
        .chain(std::env::var_os("SystemRoot"))
        .map(PathBuf::from);
    roots
        .into_iter()
        .any(|root| is_protected_system_path_under(path, &root))
}

#[cfg(windows)]
fn registered_root_protects_path(path: &Path, root: Option<&Path>) -> bool {
    // Missing or malformed machine configuration cannot make caller-controlled
    // environment roots authoritative. Deny mutations until the independent
    // installation boundary is available; read-only analysis remains usable.
    root.filter(|root| root.is_absolute())
        .is_none_or(|root| is_protected_system_path_under(path, root))
}

#[cfg(windows)]
fn registered_windows_root() -> Option<&'static Path> {
    use std::sync::OnceLock;
    use winreg::{
        RegKey,
        enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY},
    };

    // Query only: no registry writes or additional native/unsafe code. Cache
    // the small value, not a registry handle, so repeated vault operations
    // neither retain handles nor repeatedly open the installation key.
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    if let Some(root) = ROOT.get() {
        return Some(root);
    }
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
        )
        .ok()?;
    let root = PathBuf::from(key.get_value::<String, _>("SystemRoot").ok()?);
    if !root.is_absolute() {
        return None;
    }
    // Cache successful discovery only. A transient registry failure must fail
    // closed for that operation without permanently disabling vault actions.
    Some(ROOT.get_or_init(|| root))
}

/// Testable Windows-path protection check using an explicitly supplied root.
pub fn is_protected_system_path_under(path: &Path, windows_root: &Path) -> bool {
    let lexical_root = normalize_windows_root(windows_root);
    // Check both spellings. A missing restore leaf must not discard a resolved
    // Windows-root alias (including short names and junctions).
    protected_components(path, &lexical_root)
        || protected_components(
            &resolve_existing_parent(path),
            &normalize_windows_root(&resolve_existing_parent(windows_root)),
        )
}

/// Environment-provided Windows roots can be malformed or accidentally point
/// inside a protected installation subtree. Infer the installation boundary
/// above the first protected component, even if arbitrary descendants follow
/// it. Use the same conservative case/alias handling as target protection.
/// This only broadens denial for suspicious roots; it never changes a path
/// being inspected or authorizes a destructive action.
fn normalize_windows_root(windows_root: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let boundary = windows_root
            .ancestors()
            .filter(|ancestor| {
                ancestor.file_name().is_some_and(|name| {
                    let name = name.to_string_lossy();
                    let key = protected_case_key(name.trim_end_matches(['.', ' ']));
                    PROTECTED_WINDOWS_DIRECTORIES.contains(&key.as_str())
                })
            })
            .last();
        if let Some(root) = boundary.and_then(Path::parent) {
            return root.to_path_buf();
        }
    }
    windows_root.to_path_buf()
}

fn resolve_existing_parent(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        if let Ok(mut resolved) = fs::canonicalize(ancestor)
            && let Ok(suffix) = path.strip_prefix(ancestor)
        {
            resolved.push(suffix);
            return resolved;
        }
    }
    path.to_path_buf()
}

fn protected_components(path: &Path, windows_root: &Path) -> bool {
    #[cfg(windows)]
    let administrative_path = windows_installation_share_alias(path, windows_root);
    #[cfg(windows)]
    let path = administrative_path.as_deref().unwrap_or(path);
    let path = normalized_components(path);
    let root = normalized_components(windows_root);
    // Boot/runtime files at the volume root are protected as well as files
    // beneath the Windows installation directory.
    if root.len() >= 2 && path.len() >= 3 && path[..2] == root[..2] {
        let top = path[2].as_str();
        if matches!(top, "boot" | "recovery" | "system volume information")
            || (path.len() == 3
                && matches!(
                    top,
                    "bootmgr" | "ntldr" | "pagefile.sys" | "hiberfil.sys" | "swapfile.sys"
                ))
        {
            return true;
        }
    }
    if path.len() < root.len() || path[..root.len()] != root {
        return false;
    }
    let first = path.get(root.len()).map(String::as_str).unwrap_or_default();
    if PROTECTED_WINDOWS_DIRECTORIES
        .iter()
        .any(|name| first.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let filename = path.last().map(String::as_str).unwrap_or_default();
    let critical = [
        "csrss.exe",
        crate::masked!([54, 41, 59, 41, 41, 116, 63, 34, 63]),
        "smss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "svchost.exe",
        "system",
        "ntoskrnl.exe",
        "bootmgr",
    ];
    critical
        .iter()
        .any(|name| filename.eq_ignore_ascii_case(name))
}

#[cfg(windows)]
fn windows_installation_share_alias(path: &Path, windows_root: &Path) -> Option<PathBuf> {
    use std::path::Prefix;

    let mut components = path.components();
    let Component::Prefix(prefix) = components.next()? else {
        return None;
    };
    let (Prefix::UNC(_, share) | Prefix::VerbatimUNC(_, share)) = prefix.kind() else {
        return None;
    };
    if !share.to_str()?.eq_ignore_ascii_case("ADMIN$")
        || components.next() != Some(Component::RootDir)
    {
        return None;
    }
    // ADMIN$ names the installation root. Only broaden the protection
    // comparison; never connect to the share or rewrite an I/O destination.
    Some(windows_root.join(components.as_path()))
}

/// Stores a source in a `.vq` container, then removes the source only after the
/// container has been flushed and validated against a complete streaming hash.
pub fn quarantine_file(
    source_path: impl AsRef<Path>,
    vault_directory: impl AsRef<Path>,
) -> io::Result<PathBuf> {
    quarantine_file_inner(source_path.as_ref(), vault_directory.as_ref(), None, None)
}

/// Desktop actions pin the exact digest reviewed by the operator. A different
/// file at the same path must be scanned again before it can be removed.
pub fn quarantine_file_checked(
    source_path: &Path,
    vault_directory: &Path,
    expected_sha256: &str,
) -> io::Result<PathBuf> {
    let expected = normalize_digest(expected_sha256)?;
    quarantine_file_inner(source_path, vault_directory, Some(&expected), None)
}

/// Persists the operator-reviewed score, separately from later reanalysis.
pub fn quarantine_file_reviewed(
    source_path: &Path,
    vault_directory: &Path,
    expected_sha256: &str,
    score: u8,
) -> io::Result<PathBuf> {
    if score > 100 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reviewed score must be 0..100",
        ));
    }
    let expected = normalize_digest(expected_sha256)?;
    quarantine_file_inner(source_path, vault_directory, Some(&expected), Some(score))
}

fn validate_quarantine_source(metadata: &Metadata) -> io::Result<()> {
    if is_link(metadata) || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "quarantine requires a regular, non-link file",
        ));
    }
    #[cfg(not(windows))]
    if metadata.permissions().readonly() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "quarantine cannot remove a read-only source",
        ));
    }
    if metadata.len() > MAX_QUARANTINE_FILE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file exceeds the quarantine size limit",
        ));
    }
    Ok(())
}

// Tag only source errors. A busy key or vault requires different advice.
fn quarantine_source_error(error: io::Error) -> io::Error {
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(32 | 33)) {
        return io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!("[quarantine_source_locked] source file is in use ({error})"),
        );
    }
    error
}

fn quarantine_file_inner(
    source_path: &Path,
    vault_directory: &Path,
    expected_sha256: Option<&str>,
    reviewed_score: Option<u8>,
) -> io::Result<PathBuf> {
    let [source_path, vault_directory] = absolute_storage_paths([source_path, vault_directory])?;
    let source_path = source_path.as_ref();
    let vault_directory = vault_directory.as_ref();
    let _source_guard = DirectoryGuard::parent(source_path)?;
    reject_link_ancestors(vault_directory)?;
    if is_protected_system_path(source_path) || is_protected_system_path(vault_directory) {
        return Err(protected_path_error());
    }
    if fs::canonicalize(source_path).ok()
        == std::env::current_exe()
            .ok()
            .and_then(|p| fs::canonicalize(p).ok())
    {
        return Err(protected_path_error());
    }
    let source_metadata = fs::symlink_metadata(source_path).map_err(quarantine_source_error)?;
    validate_quarantine_source(&source_metadata)?;
    let source_absolute = absolute_or_canonical(source_path)?;
    validate_vault_original_path(&source_absolute)?;
    let vault_absolute = absolute_or_canonical(vault_directory)?;
    let installation_key = vault_absolute
        .parent()
        .ok_or_else(|| invalid_vault("vault installation directory is missing"))?
        .join(".vigor/quarantine.key");
    if installation_key.exists() && source_absolute == absolute_or_canonical(&installation_key)? {
        return Err(invalid_vault("the installation key cannot be quarantined"));
    }
    if source_absolute.starts_with(&vault_absolute) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a vault file cannot be quarantined into the same vault",
        ));
    }
    let (mut input, opened) =
        open_read_only_regular_with_metadata(source_path).map_err(quarantine_source_error)?;
    validate_quarantine_source(&opened)?;
    if changed(&source_metadata, &opened) {
        return Err(invalid_vault("source changed before quarantine"));
    }
    let stored_path = source_absolute
        .to_str()
        .ok_or_else(|| invalid_vault("original path cannot be represented losslessly as UTF-8"))?
        .as_bytes()
        .to_vec();
    if stored_path.len() > MAX_STORED_PATH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "original path exceeds the quarantine metadata limit",
        ));
    }
    // Validate and open the source before creating any vault directories. A
    // locked, replaced or unrepresentable source must leave storage untouched.
    // DirectoryGuard validates the newly created directory on its pinned handle.
    let _vault_guard = DirectoryGuard::directory(vault_directory, true)?;
    let key = VaultKey::load(vault_directory, true)?;
    let nonce = vault_crypto::random_nonce()?;
    let destination = unique_vault_path(vault_directory)?;
    let mut output = create_new_exclusive(&destination, true)?;

    let result = (|| -> io::Result<String> {
        output.write_all(QUARANTINE_MAGIC)?;
        output.write_all(&0u64.to_le_bytes())?;
        output.write_all(&[0u8; 32])?;
        output.write_all(&(stored_path.len() as u32 | METADATA_FLAG).to_le_bytes())?;
        output.write_all(&nonce)?;
        output.write_all(&stored_path)?;
        output.write_all(PROTECTED_METADATA_VERSION)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid_vault("system clock precedes the Unix epoch"))?
            .as_millis()
            .min(u64::MAX as u128) as u64;
        output.write_all(&timestamp.to_le_bytes())?;
        output.write_all(&[reviewed_score.unwrap_or(255)])?;
        output.write_all(&[0; HEADER_AUTH_SIZE])?;

        let total = opened.len();
        let digest = write_quarantine_payload_with_stream(
            &mut input,
            &mut output,
            key.stream(&nonce),
            total,
        )?;
        let after = input.metadata()?;
        if changed(&opened, &after) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source changed during quarantine",
            ));
        }
        output.seek(SeekFrom::Start(5))?;
        output.write_all(&total.to_le_bytes())?;
        output.write_all(&digest)?;
        let mut fixed = [0; QUARANTINE_FIXED_HEADER];
        output.seek(SeekFrom::Start(0))?;
        output.read_exact(&mut fixed)?;
        let mut metadata = [0; METADATA_SIZE];
        output.seek(SeekFrom::Start(
            (QUARANTINE_FIXED_HEADER + stored_path.len()) as u64,
        ))?;
        output.read_exact(&mut metadata)?;
        let authentication = authenticate_vault_header_with_key(
            &fixed,
            &stored_path,
            &metadata,
            &key.authentication_key(),
        );
        output.seek(SeekFrom::Start(
            (QUARANTINE_FIXED_HEADER + stored_path.len() + METADATA_SIZE) as u64,
        ))?;
        output.write_all(&authentication)?;
        output.flush()?;
        output.sync_all()?;
        Ok(hex(&digest))
    })();
    let expected_hash = match result {
        Ok(hash) => hash,
        Err(error) => {
            drop(output);
            let _ = fs::remove_file(&destination);
            return Err(error);
        }
    };
    if expected_sha256.is_some_and(|expected| expected != expected_hash) {
        drop(output);
        let _ = fs::remove_file(&destination);
        return Err(invalid_vault(
            "source no longer matches the reviewed SHA-256; scan again",
        ));
    }
    // Verify the actual create-new handle and retain its exclusive sharing
    // through source removal. Closing and reopening by name would let another
    // process replace or corrupt the only recoverable copy in between checks.
    let validation = output.rewind().and_then(|()| {
        let metadata = output.metadata()?;
        verify_quarantine_input(
            &mut output,
            &metadata,
            vault_directory,
            Some(&expected_hash),
            false,
        )
    });
    if let Err(error) = validation {
        drop(output);
        let _ = fs::remove_file(&destination);
        return Err(error);
    }
    match sha256_file(source_path).map_err(quarantine_source_error) {
        Ok(current_hash) if current_hash == expected_hash => {}
        Ok(_) => {
            drop(output);
            let _ = fs::remove_file(&destination);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source path changed before quarantine could remove it",
            ));
        }
        Err(error) => {
            drop(output);
            let _ = fs::remove_file(&destination);
            return Err(error);
        }
    }
    // Windows denies deletion while the immutable source handle is alive.
    // Keep all ancestor handles pinned until path-based removal finishes.
    drop(input);
    // Windows std uses delete disposition with IGNORE_READONLY_ATTRIBUTE.
    // Hidden/system bits do not prevent removal. Never clear attributes by
    // path (including on hard links), even if the filesystem refuses deletion.
    if let Err(error) = fs::remove_file(source_path).map_err(quarantine_source_error) {
        drop(output);
        let cleanup = fs::remove_file(&destination);
        return match cleanup {
            Ok(()) => Err(error),
            Err(cleanup_error) => Err(io::Error::other(format!(
                "could not remove source after quarantine ({error}); vault cleanup also failed ({cleanup_error})"
            ))),
        };
    }
    Ok(destination)
}

/// Consume only the discovered length plus one growth sentinel. A growing
/// source must not make us fill the vault up to the global file-size limit.
#[cfg(test)]
fn write_quarantine_payload(
    input: &mut impl Read,
    output: &mut impl Write,
    nonce: &[u8; 16],
    size: u64,
) -> io::Result<[u8; 32]> {
    write_quarantine_payload_with_stream(
        input,
        output,
        PayloadStream::Legacy(XorStream::new(nonce)),
        size,
    )
}

fn write_quarantine_payload_with_stream(
    input: &mut impl Read,
    output: &mut impl Write,
    mut stream: PayloadStream,
    size: u64,
) -> io::Result<[u8; 32]> {
    let mut digest = Sha256::new();
    let mut buffer = [0; IO_BUFFER];
    let mut remaining = size;
    while remaining > 0 {
        let count = remaining.min(IO_BUFFER as u64) as usize;
        input.read_exact(&mut buffer[..count])?;
        digest.update(&buffer[..count]);
        stream.apply(&mut buffer[..count]);
        output.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    if input.read(&mut buffer[..1])? != 0 {
        return Err(invalid_vault("source grew during quarantine"));
    }
    Ok(digest.finalize())
}

/// Restores and hash-validates a `.vq` file without overwriting an existing path.
/// The original path is used when `destination` is `None`.
pub fn restore_quarantine(
    vault_path: impl AsRef<Path>,
    destination: Option<&Path>,
) -> io::Result<PathBuf> {
    restore_quarantine_inner(vault_path.as_ref(), destination, None)
}

/// Binds the reviewed digest to the immutable handle used for verification and
/// restore. Callers must not inspect by path and then reopen an unpinned item.
pub fn restore_quarantine_checked(
    vault_path: &Path,
    destination: Option<&Path>,
    expected_sha256: &str,
) -> io::Result<PathBuf> {
    let expected = normalize_digest(expected_sha256)?;
    restore_quarantine_inner(vault_path, destination, Some(&expected))
}

fn restore_quarantine_inner(
    vault_path: &Path,
    destination: Option<&Path>,
    expected: Option<&str>,
) -> io::Result<PathBuf> {
    let [vault_path] = absolute_storage_paths([vault_path])?;
    let vault_path = vault_path.as_ref();
    let _vault_guard = DirectoryGuard::parent(vault_path)?;
    let (mut input, before) = open_read_only_regular_with_metadata(vault_path)?;
    // Verify before creating a plaintext destination, including for corrupt
    // containers whose stored path would otherwise expose executable content.
    let directory = vault_path
        .parent()
        .ok_or_else(|| invalid_vault("missing vault directory"))?;
    let verified = verify_quarantine_input(&mut input, &before, directory, expected, false)?;
    input.rewind()?;
    let (entry, stream) = read_quarantine_header(&mut input, before.len(), directory)?;
    if entry != verified.entry || changed(&before, &input.metadata()?) {
        return Err(invalid_vault("metadata changed before restore"));
    }
    let destination = destination.unwrap_or(&entry.original_path);
    validate_vault_original_path(destination)?;
    let _destination_guard = DirectoryGuard::parent(destination)?;
    if is_protected_system_path(destination) {
        return Err(protected_path_error());
    }
    let destination_parent = destination.parent().unwrap_or(Path::new("."));
    let parent_metadata = fs::symlink_metadata(destination_parent)?;
    if is_link(&parent_metadata) || !parent_metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "restore parent must be a regular directory",
        ));
    }
    let mut output = create_new_exclusive(destination, false)?;
    let result = (|| {
        verify_quarantine_payload(&mut input, &before, &entry, stream, |chunk| {
            output.write_all(chunk)
        })?;
        output.flush()?;
        output.sync_all()
    })();
    drop(output);
    if let Err(error) = result {
        let _ = fs::remove_file(destination);
        return Err(error);
    }
    Ok(destination.to_path_buf())
}

/// Deletes only a regular `.vq` file outside protected system locations.
pub fn delete_quarantine(vault_path: impl AsRef<Path>) -> io::Result<()> {
    delete_quarantine_inner(vault_path.as_ref(), None)
}

/// Verifies the reviewed digest and complete payload on the same handle before
/// deletion, including when a manager's previously listed item has changed.
pub fn delete_quarantine_checked(vault_path: &Path, expected_sha256: &str) -> io::Result<()> {
    let expected = normalize_digest(expected_sha256)?;
    delete_quarantine_inner(vault_path, Some(&expected))
}

fn delete_quarantine_inner(vault_path: &Path, expected: Option<&str>) -> io::Result<()> {
    let [vault_path] = absolute_storage_paths([vault_path])?;
    let vault_path = vault_path.as_ref();
    let _guard = DirectoryGuard::parent(vault_path)?;
    if is_protected_system_path(vault_path)
        || !vault_path
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.eq_ignore_ascii_case("vq"))
    {
        return Err(protected_path_error());
    }
    let (mut input, metadata) = open_read_only_regular_with_metadata(vault_path)?;
    if metadata.permissions().readonly() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot delete a read-only quarantine file",
        ));
    }
    // A forged header must not turn any arbitrary .vq file into deletable
    // quarantine evidence. Validate the payload on the same immutable handle.
    verify_quarantine_input(
        &mut input,
        &metadata,
        vault_path
            .parent()
            .ok_or_else(|| invalid_vault("missing vault directory"))?,
        expected,
        false,
    )?;
    drop(input);
    fs::remove_file(vault_path)
}

fn unique_vault_path(directory: &Path) -> io::Result<PathBuf> {
    for _ in 0..128 {
        let path = directory.join(format!("item-{}.vq", hex(&vault_crypto::random_nonce()?)));
        if !path.exists() {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique quarantine name",
    ))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantineEntry {
    pub original_path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub quarantined_at_unix_ms: Option<u64>,
    pub reviewed_score: Option<u8>,
}

/// Verifies the complete payload using bounded streaming memory. A successful
/// listing must never label a header-valid, corrupt payload as healthy.
pub fn inspect_quarantine(path: &Path) -> io::Result<QuarantineEntry> {
    verify_quarantine(path, None, false).map(|verified| verified.entry)
}

fn read_quarantine_header(
    input: &mut impl Read,
    length: u64,
    directory: &Path,
) -> io::Result<(QuarantineEntry, PayloadStream)> {
    if length > MAX_QUARANTINE_CONTAINER_SIZE {
        return Err(invalid_vault("quarantine container exceeds the size limit"));
    }
    let mut fixed = [0; QUARANTINE_FIXED_HEADER];
    input.read_exact(&mut fixed)?;
    if &fixed[..5] != QUARANTINE_MAGIC {
        return Err(invalid_vault("bad magic"));
    }
    let size = u64::from_le_bytes(fixed[5..13].try_into().unwrap());
    let path_field = u32::from_le_bytes(fixed[45..49].try_into().unwrap());
    let extended = path_field & METADATA_FLAG != 0;
    let path_length = (path_field & !METADATA_FLAG) as usize;
    if size > MAX_QUARANTINE_FILE_SIZE || path_length == 0 || path_length > MAX_STORED_PATH {
        return Err(invalid_vault("invalid metadata length"));
    }
    // Reject impossible layouts before allocating or reading attacker-sized
    // variable fields. Extended records have exactly one of the two supported
    // metadata lengths; the version-specific check below still binds that size
    // to VQM1, VQM2 or VQM3. All terms are bounded before this addition.
    let base_length = (QUARANTINE_FIXED_HEADER + path_length) as u64 + size;
    let valid_length = if extended {
        let legacy_length = base_length + METADATA_SIZE as u64;
        length == legacy_length || length == legacy_length + HEADER_AUTH_SIZE as u64
    } else {
        length == base_length
    };
    if !valid_length {
        return Err(invalid_vault("invalid metadata length"));
    }
    let mut path = vec![0; path_length];
    input.read_exact(&mut path)?;
    let path_text = String::from_utf8(path).map_err(|_| invalid_vault("invalid original path"))?;
    let original_path = PathBuf::from(&path_text);
    validate_vault_original_path(&original_path)?;
    let mut protected_key = None;
    let (quarantined_at_unix_ms, reviewed_score) = if extended {
        let mut metadata = [0; METADATA_SIZE];
        input.read_exact(&mut metadata)?;
        let timestamp = u64::from_le_bytes(metadata[4..12].try_into().unwrap());
        if timestamp > 253_402_300_799_999 || (metadata[12] > 100 && metadata[12] != 255) {
            return Err(invalid_vault("invalid versioned metadata"));
        }
        let metadata_start = (QUARANTINE_FIXED_HEADER + path_length) as u64;
        let version = &metadata[..4];
        if version == b"VQM1" {
            let expected = metadata_start + METADATA_SIZE as u64 + size;
            if length != expected {
                return Err(invalid_vault("invalid metadata length"));
            }
        } else if version == AUTHENTICATED_METADATA_VERSION || version == PROTECTED_METADATA_VERSION
        {
            let expected = metadata_start + METADATA_SIZE as u64 + HEADER_AUTH_SIZE as u64 + size;
            if length != expected {
                return Err(invalid_vault("invalid metadata length"));
            }
            let mut stored_authentication = [0; HEADER_AUTH_SIZE];
            input.read_exact(&mut stored_authentication)?;
            let expected_authentication = if version == PROTECTED_METADATA_VERSION {
                let key = VaultKey::load(directory, false)?;
                let authentication = authenticate_vault_header_with_key(
                    &fixed,
                    path_text.as_bytes(),
                    &metadata,
                    &key.authentication_key(),
                );
                protected_key = Some(key);
                authentication
            } else {
                authenticate_vault_header(&fixed, path_text.as_bytes(), &metadata)
            };
            if !constant_time_equal(&stored_authentication, &expected_authentication) {
                return Err(invalid_vault("header authentication failed"));
            }
        } else {
            return Err(invalid_vault("unsupported metadata version"));
        }
        (
            Some(timestamp),
            (metadata[12] != 255).then_some(metadata[12]),
        )
    } else {
        (None, None)
    };
    let nonce = fixed[49..65].try_into().unwrap();
    let stream = match protected_key {
        Some(key) => key.stream(nonce),
        None => PayloadStream::Legacy(XorStream::new(nonce)),
    };
    Ok((
        QuarantineEntry {
            original_path,
            size,
            sha256: hex(&fixed[13..45]),
            quarantined_at_unix_ms,
            reviewed_score,
        },
        stream,
    ))
}

/// Legacy VQM2 authentication, retained only for reading old containers.
fn authenticate_vault_header(
    fixed: &[u8; QUARANTINE_FIXED_HEADER],
    path: &[u8],
    metadata: &[u8; METADATA_SIZE],
) -> [u8; 32] {
    authenticate_vault_header_with_key(fixed, path, metadata, &XOR_KEY)
}

fn authenticate_vault_header_with_key(
    fixed: &[u8; QUARANTINE_FIXED_HEADER],
    path: &[u8],
    metadata: &[u8; METADATA_SIZE],
    key: &[u8; 32],
) -> [u8; 32] {
    let mut inner_pad = [0x36; 64];
    let mut outer_pad = [0x5c; 64];
    for (index, key_byte) in key.iter().enumerate() {
        inner_pad[index] ^= key_byte;
        outer_pad[index] ^= key_byte;
    }
    let mut inner = Sha256::new();
    inner.update(&inner_pad);
    inner.update(fixed);
    inner.update(path);
    inner.update(metadata);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&outer_pad);
    outer.update(&inner_digest);
    outer.finalize()
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
}

pub struct QuarantineInspection {
    pub entry: QuarantineEntry,
    /// Absent above the fixed analysis ceiling; never analyze a partial payload.
    pub bytes: Option<Vec<u8>>,
    pub preview: Vec<u8>,
}

/// Decodes only into bounded memory on one read-only handle. The whole payload
/// must match the reviewed digest before any preview or analysis is returned.
pub fn read_quarantine_for_inspection(
    path: &Path,
    expected: &str,
) -> io::Result<QuarantineInspection> {
    let expected = normalize_digest(expected)?;
    verify_quarantine(path, Some(&expected), true)
}

fn verify_quarantine(
    path: &Path,
    expected: Option<&str>,
    retain: bool,
) -> io::Result<QuarantineInspection> {
    let [path] = absolute_storage_paths([path])?;
    let _guard = DirectoryGuard::parent(&path)?;
    let (mut input, before) = open_read_only_regular_with_metadata(&path)?;
    verify_quarantine_input(
        &mut input,
        &before,
        path.parent()
            .ok_or_else(|| invalid_vault("missing vault directory"))?,
        expected,
        retain,
    )
}

fn verify_quarantine_input(
    input: &mut File,
    before: &Metadata,
    directory: &Path,
    expected: Option<&str>,
    retain: bool,
) -> io::Result<QuarantineInspection> {
    let (entry, stream) = read_quarantine_header(input, before.len(), directory)?;
    if expected.is_some_and(|value| value != entry.sha256) {
        return Err(invalid_vault("item changed; refresh the vault"));
    }
    let mut bytes = (retain && entry.size <= MAX_VAULT_ANALYSIS_BYTES as u64)
        .then(|| Vec::with_capacity(entry.size as usize));
    let mut preview = Vec::new();
    verify_quarantine_payload(input, before, &entry, stream, |chunk| {
        if let Some(bytes) = &mut bytes {
            bytes.extend_from_slice(chunk);
        }
        if retain && preview.len() < MAX_VAULT_PREVIEW_BYTES {
            let count = chunk.len().min(MAX_VAULT_PREVIEW_BYTES - preview.len());
            preview.extend_from_slice(&chunk[..count]);
        }
        Ok(())
    })?;
    Ok(QuarantineInspection {
        entry,
        bytes,
        preview,
    })
}

fn verify_quarantine_payload(
    input: &mut File,
    before: &Metadata,
    entry: &QuarantineEntry,
    mut stream: PayloadStream,
    mut consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut hash = Sha256::new();
    let mut buffer = [0; IO_BUFFER];
    let mut remaining = entry.size;
    while remaining > 0 {
        let count = remaining.min(IO_BUFFER as u64) as usize;
        input.read_exact(&mut buffer[..count])?;
        stream.apply(&mut buffer[..count]);
        hash.update(&buffer[..count]);
        consume(&buffer[..count])?;
        remaining -= count as u64;
    }
    if hex(&hash.finalize()) != entry.sha256
        || input.read(&mut buffer[..1])? != 0
        || changed(before, &input.metadata()?)
    {
        return Err(invalid_vault("payload SHA-256 mismatch"));
    }
    Ok(())
}

/// Capture one working-directory snapshot for the entire operation. Checking an
/// absolute ancestor chain and later using a relative spelling would let a
/// concurrent working-directory change redirect reads, writes or removal. Paired
/// paths (source/vault and database/manifest) must share the same snapshot too.
fn absolute_storage_paths<const N: usize>(paths: [&Path; N]) -> io::Result<[Cow<'_, Path>; N]> {
    // Validate the spelling before any filesystem call can interpret Win32
    // aliases, alternate streams or a device namespace as ordinary storage.
    for path in paths {
        if path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
        {
            return Err(invalid_vault("storage path contains traversal"));
        }
        #[cfg(windows)]
        validate_windows_storage_components(path)?;
    }
    let working_directory = if paths.iter().any(|path| !path.is_absolute()) {
        let directory = std::env::current_dir()?;
        // The implicit prefix must obey the same spelling restrictions as an
        // explicit absolute path, including verbatim trailing-dot/space names.
        #[cfg(windows)]
        validate_windows_storage_components(&directory)?;
        directory
    } else {
        PathBuf::new()
    };
    Ok(paths.map(|path| {
        if path.is_absolute() {
            // Most scanner inputs are already absolute. Borrow them so the
            // shared security check adds no path allocation to each file open.
            Cow::Borrowed(path)
        } else {
            Cow::Owned(working_directory.join(path))
        }
    }))
}

/// Reject links anywhere in the path, including junction ancestors. Callers that
/// mutate files also hold DirectoryGuard handles for the operation's duration.
pub fn reject_link_ancestors(path: &Path) -> io::Result<()> {
    let [absolute] = absolute_storage_paths([path])?;
    for ancestor in absolute.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) if is_link(&metadata) => {
                return Err(invalid_vault("link or junction ancestor is not allowed"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// On Windows, pin every ancestor from the root down without write/delete
/// sharing. This prevents directory renames and reparse-point replacement after
/// validation. Handles are released on every return path. Other platforms keep
/// the portable no-link check; std does not provide openat/unlinkat semantics.
/// Leaf removal remains path-based, so this is not a boundary against a process
/// with the same rights replacing a leaf after its final handle is closed.
pub(crate) struct DirectoryGuard {
    #[cfg(windows)]
    _handles: Vec<File>,
}

impl DirectoryGuard {
    /// Atomic file replacement needs directory write sharing on Windows. Keep
    /// delete sharing disabled so ancestors cannot be renamed/replaced while
    /// publishing. Ordinary vault operations retain their stricter guard.
    pub(crate) fn for_publication(path: &Path) -> io::Result<Self> {
        let [absolute] = absolute_storage_paths([path])?;
        reject_link_ancestors(&absolute)?;
        Self::directory_with_sharing(
            absolute
                .parent()
                .ok_or_else(|| invalid_vault("file has no parent directory"))?,
            false,
            true,
        )
    }

    pub(crate) fn parent(path: &Path) -> io::Result<Self> {
        let [absolute] = absolute_storage_paths([path])?;
        reject_link_ancestors(&absolute)?;
        Self::directory(
            absolute
                .parent()
                .ok_or_else(|| invalid_vault("file has no parent directory"))?,
            false,
        )
    }

    fn directory(path: &Path, create: bool) -> io::Result<Self> {
        Self::directory_with_sharing(path, create, false)
    }

    fn directory_with_sharing(path: &Path, create: bool, publish: bool) -> io::Result<Self> {
        let [absolute] = absolute_storage_paths([path])?;
        reject_link_ancestors(&absolute)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let mut handles = Vec::new();
            for directory in absolute.ancestors().collect::<Vec<_>>().into_iter().rev() {
                if create && !directory.try_exists()? {
                    match fs::create_dir(directory) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(error),
                    }
                }
                let handle = OpenOptions::new()
                    // Metadata-only access is exempt from Windows sharing
                    // checks. FILE_LIST_DIRECTORY makes the sharing deny real
                    // without requesting any directory write permissions.
                    .access_mode(0x0000_0001)
                    .share_mode(if publish { 0x0000_0003 } else { 0x0000_0001 })
                    .custom_flags(0x0220_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
                    .open(directory)?;
                let metadata = handle.metadata()?;
                if is_link(&metadata) || !metadata.is_dir() {
                    return Err(invalid_vault("directory is a link or not a directory"));
                }
                handles.push(handle);
            }
            Ok(Self { _handles: handles })
        }
        #[cfg(not(windows))]
        {
            let _ = publish;
            if create {
                fs::create_dir_all(&absolute)?;
            }
            reject_link_ancestors(&absolute)?;
            if !fs::metadata(&absolute)?.is_dir() {
                return Err(invalid_vault("parent is not a directory"));
            }
            Ok(Self {})
        }
    }
}

struct XorStream {
    state: u64,
    word: u64,
    used: u8,
}

impl XorStream {
    fn new(nonce: &[u8; 16]) -> Self {
        let mut hash = Sha256::new();
        hash.update(&XOR_KEY);
        hash.update(nonce);
        let digest = hash.finalize();
        let seed = u64::from_le_bytes(digest[..8].try_into().unwrap()).max(1);
        Self {
            state: seed,
            word: 0,
            used: 8,
        }
    }

    fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            if self.used == 8 {
                self.state ^= self.state >> 12;
                self.state ^= self.state << 25;
                self.state ^= self.state >> 27;
                self.word = self.state.wrapping_mul(0x2545_f491_4f6c_dd1d);
                self.used = 0;
            }
            *byte ^= (self.word >> (self.used * 8)) as u8;
            self.used += 1;
        }
    }
}

fn normalize_digest(digest: &str) -> io::Result<String> {
    if digest.len() != 64 || !digest.bytes().all(|value| value.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected SHA-256 must be 64 hexadecimal characters",
        ));
    }
    Ok(digest.to_ascii_lowercase())
}

fn absolute_or_canonical(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path).or_else(|_| {
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            std::env::current_dir().map(|cwd| cwd.join(path))
        }
    })
}

/// Metadata is untrusted. Preserve Unicode (including bidirectional characters)
/// exactly, but reject paths with traversal, NULs, streams or device aliases.
fn validate_vault_original_path(path: &Path) -> io::Result<()> {
    let raw = path
        .to_str()
        .ok_or_else(|| invalid_vault("invalid original path"))?;
    if !path.is_absolute()
        || raw.contains('\0')
        || raw.ends_with(std::path::is_separator)
        || !matches!(path.components().next_back(), Some(Component::Normal(_)))
    {
        return Err(invalid_vault(
            "original path must name an absolute regular file",
        ));
    }
    // Path::components normalizes interior `.` segments and trailing separators
    // on ordinary paths. Check the original spelling before that information is
    // lost; a stored file path must not silently name a directory or an alias.
    if raw
        .split(std::path::is_separator)
        .any(|part| matches!(part, "." | ".."))
    {
        return Err(invalid_vault("original path contains traversal"));
    }
    #[cfg(windows)]
    validate_windows_storage_components(path)?;
    Ok(())
}

#[cfg(windows)]
fn validate_windows_storage_components(path: &Path) -> io::Result<()> {
    use std::path::Prefix;

    // `C:child` uses the drive's process-local current directory. Joining it
    // to our current directory can replace the checked ancestor chain, and
    // even `C:` alone can silently select a different storage boundary.
    if !path.is_absolute()
        && (path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))))
    {
        return Err(invalid_vault("storage path is not fully qualified"));
    }
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                    // Host and share names are not DOS device aliases, but
                    // must not smuggle stream/namespace syntax into a prefix.
                    windows_storage_name(server)?;
                    windows_storage_name(share)?;
                }
                _ => return Err(invalid_vault("storage path uses a device namespace")),
            },
            Component::Normal(name) => validate_windows_storage_name(name)?,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_windows_storage_name(name: &std::ffi::OsStr) -> io::Result<()> {
    let name = windows_storage_name(name)?;
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let numbered_device = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered_device
    {
        return Err(invalid_vault("storage path uses a Windows device alias"));
    }
    Ok(())
}

#[cfg(windows)]
fn windows_storage_name(name: &std::ffi::OsStr) -> io::Result<&str> {
    let name = name
        .to_str()
        .ok_or_else(|| invalid_vault("invalid Windows storage path"))?;
    if name.is_empty()
        || name.ends_with(['.', ' '])
        || name.chars().any(|ch| {
            ch.is_ascii_control()
                || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        return Err(invalid_vault(
            "storage path uses an ambiguous Windows filename",
        ));
    }
    Ok(name)
}

fn normalized_components(path: &Path) -> Vec<String> {
    let mut normalized = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if normalized
                    .last()
                    .is_some_and(|part: &String| part != "/" && !part.ends_with(':'))
                {
                    normalized.pop();
                }
            }
            Component::RootDir => normalized.push("/".to_owned()),
            Component::Prefix(prefix) => {
                #[cfg(windows)]
                {
                    use std::path::Prefix;
                    let value = match prefix.kind() {
                        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                            format!("{}:", char::from(drive).to_ascii_lowercase())
                        }
                        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                            let share_name = share.to_string_lossy();
                            let bytes = share_name.as_bytes();
                            // Drive administrative shares can name the same
                            // system files through loopback or a machine name.
                            // Conservatively protect equivalent remote system
                            // paths too, without resolving a host or share.
                            if bytes.len() == 2
                                && bytes[0].is_ascii_alphabetic()
                                && bytes[1] == b'$'
                            {
                                format!("{}:", char::from(bytes[0]).to_ascii_lowercase())
                            } else {
                                format!(
                                    r"\\{}\{}",
                                    protected_case_key(&server.to_string_lossy()),
                                    protected_case_key(&share_name)
                                )
                            }
                        }
                        Prefix::DeviceNS(name) => protected_case_key(&name.to_string_lossy()),
                        _ => protected_case_key(&prefix.as_os_str().to_string_lossy()),
                    };
                    normalized.push(value);
                }
                #[cfg(not(windows))]
                {
                    let raw = prefix.as_os_str().to_string_lossy();
                    let raw = raw
                        .strip_prefix("\\\\?\\")
                        .or_else(|| raw.strip_prefix("\\\\.\\"))
                        .unwrap_or(&raw);
                    normalized.push(raw.to_ascii_lowercase());
                }
            }
            other => {
                let part = other.as_os_str().to_string_lossy();
                let part: &str = &part;
                // Win32 strips trailing dots/spaces in ordinary path segments.
                // Be conservative for verbatim paths too when protecting an
                // as-yet nonexistent restore destination.
                #[cfg(windows)]
                let part = part.trim_end_matches(['.', ' ']);
                normalized.push(protected_case_key(part));
            }
        }
    }
    normalized
}

fn protected_case_key(value: &str) -> String {
    #[cfg(windows)]
    {
        // Windows compares filenames using Unicode case mappings. Cover
        // Unicode installation roots and missing leaves that cannot yet be
        // canonicalized. This deliberately also blocks case spellings (such
        // as long-s) that some filesystem upcase tables keep distinct: it can
        // only deny a destructive action, never authorize one or rewrite a
        // stored path. Common ASCII paths need only one allocation.
        if value.is_ascii() {
            value.to_ascii_lowercase()
        } else {
            value.to_uppercase().to_lowercase()
        }
    }
    #[cfg(not(windows))]
    {
        value.to_ascii_lowercase()
    }
}

fn is_link(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn changed(before: &Metadata, after: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != after.dev() || before.ino() != after.ino() {
            return true;
        }
    }
    before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
        || before.created().ok() != after.created().ok()
}

fn invalid_vault(message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid quarantine container: {message}"),
    )
}

fn protected_path_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "operation is blocked for a protected system path",
    )
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    pub(super) struct TestDir(pub(super) PathBuf);

    impl TestDir {
        pub(super) fn new() -> Self {
            let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("test-fixtures");
            fs::create_dir_all(&parent).unwrap();
            loop {
                let path = parent.join(format!(
                    "hardening-{}-{}",
                    std::process::id(),
                    TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("cannot create fixture directory: {error}"),
                }
            }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_only_guard_rejects_directories_and_hashes_regular_files() {
        let directory = TestDir::new();
        let path = directory.0.join("plain.bin");
        fs::write(&path, b"hello").unwrap();
        let (mut opened, metadata) = open_read_only_regular_with_metadata(&path).unwrap();
        assert_eq!(metadata.len(), 5);
        let mut content = Vec::new();
        opened.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"hello");
        assert_eq!(
            sha256_file(&path).unwrap(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(
            open_read_only_regular(&directory.0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn integrity_pin_detects_changes_and_unpinned_files_are_explicitly_unanchored() {
        let directory = TestDir::new();
        let path = directory.0.join("file");
        fs::write(&path, b"hello").unwrap();
        let pinned = verify_file(
            &path,
            Some("2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"),
        )
        .unwrap();
        assert_eq!(pinned.state, IntegrityState::Verified);
        fs::write(&path, b"changed").unwrap();
        assert_eq!(
            verify_file(&path, Some(&pinned.actual_sha256))
                .unwrap()
                .state,
            IntegrityState::Mismatch
        );
        assert_eq!(
            verify_file(&path, None).unwrap().state,
            IntegrityState::Unanchored
        );
    }

    #[test]
    fn database_manifest_round_trips_and_detects_tampering() {
        let directory = TestDir::new();
        let database = directory.0.join("feeds.vdb");
        let manifest = directory.0.join("feeds.vdb.manifest");
        fs::write(&database, b"sample database").unwrap();
        write_database_manifest(&database, &manifest).unwrap();
        assert_eq!(
            verify_database_manifest(&database, &manifest)
                .unwrap()
                .state,
            IntegrityState::Verified
        );
        fs::write(&database, b"changed database").unwrap();
        assert_eq!(
            verify_database_manifest(&database, &manifest)
                .unwrap()
                .state,
            IntegrityState::Mismatch
        );
    }

    #[test]
    fn manifest_reads_are_bounded_even_if_the_file_grows_after_discovery() {
        let bytes = vec![b' '; 1024 * 1024];
        let mut reader = io::Cursor::new(bytes);
        assert_eq!(
            read_database_manifest(&mut reader).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(reader.position(), 129);
        let digest = "ab".repeat(32);
        for text in [
            format!("VIGORM1\n{digest}\n"),
            format!("VIGORM1\r\n{}\r\n", digest.to_uppercase()),
        ] {
            assert_eq!(read_database_manifest(text.as_bytes()).unwrap(), digest);
        }
        for text in [
            String::new(),
            "VIGORM1\ninvalid\n".into(),
            format!("VIGORM1\n{digest}\nextra"),
            format!("VIGORM1\n{digest}\n\n"),
            format!("VIGORM1\n{}", "z".repeat(64)),
            format!("WRONG\n{digest}\n"),
        ] {
            assert!(read_database_manifest(text.as_bytes()).is_err());
        }
        let directory = TestDir::new();
        // Invalid pins fail before opening or hashing an unrelated database.
        assert_eq!(
            verify_file(directory.0.join("absent"), Some("invalid"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_manifest_pin_locks_identity_until_resource_consumption_finishes() {
        let directory = TestDir::new();
        let database = directory.0.join("feeds.vdb");
        let manifest = directory.0.join("feeds.vdb.manifest");
        fs::write(&database, b"ordinary inert feed bytes").unwrap();
        write_database_manifest(&database, &manifest).unwrap();
        let original = fs::read(&manifest).unwrap();
        let mut pin = DatabaseManifestPin::open(&manifest).unwrap();
        assert_eq!(pin.expected_sha256(), sha256_file(&database).unwrap());
        assert!(OpenOptions::new().write(true).open(&manifest).is_err());
        assert!(fs::remove_file(&manifest).is_err());
        let moved = directory.0.join("renamed.manifest");
        let rename = fs::rename(&manifest, &moved);
        if rename.is_ok() {
            fs::rename(&moved, &manifest).unwrap();
        }
        assert!(rename.is_err());
        pin.verify_unchanged().unwrap();
        pin.verify_unchanged().unwrap();
        drop(pin);
        assert_eq!(fs::read(&manifest).unwrap(), original);
        fs::write(&manifest, b"invalid pin").unwrap();
        assert!(DatabaseManifestPin::open(&manifest).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_locked_database_manifest_fails_without_rewriting_any_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = TestDir::new();
        let database = directory.0.join("feeds.vdb");
        let manifest = directory.0.join("feeds.vdb.manifest");
        fs::write(&database, b"ordinary database fixture").unwrap();
        write_database_manifest(&database, &manifest).unwrap();
        let original = fs::read(&manifest).unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&manifest)
            .unwrap();
        assert!(verify_database_manifest(&database, &manifest).is_err());
        drop(lock);
        assert_eq!(fs::read(&manifest).unwrap(), original);
        assert_eq!(fs::read(&database).unwrap(), b"ordinary database fixture");
        assert_eq!(
            verify_database_manifest(&database, &manifest)
                .unwrap()
                .state,
            IntegrityState::Verified
        );
    }

    #[test]
    fn quarantine_payload_reads_stop_at_discovered_length_even_for_endless_sources() {
        for size in [0, 1, IO_BUFFER - 1, IO_BUFFER, IO_BUFFER + 1] {
            let limit = size as u64 + 10 * IO_BUFFER as u64;
            let mut source = io::repeat(0xa7).take(limit);
            let mut output = Vec::new();
            let error = write_quarantine_payload(&mut source, &mut output, &[0; 16], size as u64)
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(limit - source.limit(), size as u64 + 1);
            assert_eq!(output.len(), size);
        }
    }

    #[test]
    fn quarantine_payload_handles_short_reads_and_never_accepts_a_shrinking_source() {
        struct Fragmented<'a>(&'a [u8]);
        impl Read for Fragmented<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                let count = bytes.len().min(7);
                self.0.read(&mut bytes[..count])
            }
        }
        let content = vec![0xa7; IO_BUFFER + 1];
        let mut expected = Sha256::new();
        expected.update(&content);
        let mut output = Vec::new();
        let digest = write_quarantine_payload(
            &mut Fragmented(&content),
            &mut output,
            &[0; 16],
            content.len() as u64,
        )
        .unwrap();
        assert_eq!(digest, expected.finalize());
        let mut decoded = Vec::new();
        let mut stream = XorStream::new(&[0; 16]);
        for chunk in output.chunks_mut(13) {
            stream.apply(chunk);
            decoded.extend_from_slice(chunk);
        }
        assert_eq!(decoded, content);
        for size in [0, 1, IO_BUFFER - 1, IO_BUFFER] {
            let error = write_quarantine_payload(
                &mut Fragmented(&content[..size]),
                &mut io::sink(),
                &[0; 16],
                content.len() as u64,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    fn quarantine_round_trip_is_xor_encoded_and_hash_checked() {
        let directory = TestDir::new();
        let source = directory.0.join("sample.bin");
        let vault = directory.0.join("vault");
        let restored = directory.0.join("restored.bin");
        let content = (0..=255).cycle().take(150_000).collect::<Vec<_>>();
        fs::write(&source, &content).unwrap();
        let container = quarantine_file(&source, &vault).unwrap();
        assert!(!source.exists());
        let encoded = fs::read(&container).unwrap();
        assert!(encoded.starts_with(QUARANTINE_MAGIC));
        assert!(
            !encoded
                .windows(64)
                .any(|window| window == content.as_slice().get(..64).unwrap_or_default())
        );
        restore_quarantine(&container, Some(&restored)).unwrap();
        assert_eq!(fs::read(&restored).unwrap(), content);
        delete_quarantine(&container).unwrap();
        assert!(!container.exists());
    }

    #[test]
    fn restore_rejects_corrupt_payload_and_preserves_no_partial_output() {
        let directory = TestDir::new();
        let source = directory.0.join("source");
        let vault = directory.0.join("vault");
        let restored = directory.0.join("restored");
        fs::write(&source, b"safe test payload").unwrap();
        let container = quarantine_file(&source, &vault).unwrap();
        let mut bytes = fs::read(&container).unwrap();
        *bytes.last_mut().unwrap() ^= 0x80;
        fs::write(&container, bytes).unwrap();
        assert_eq!(
            restore_quarantine(&container, Some(&restored))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(!restored.exists());
    }

    #[test]
    fn inspection_retains_exact_metadata_and_bounded_preview_without_restoring() {
        let directory = TestDir::new();
        let source = directory.0.join("original ü.bin");
        let content: Vec<u8> = (0..=255).cycle().take(150_000).collect();
        fs::write(&source, &content).unwrap();
        let digest = sha256_file(&source).unwrap();
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let container =
            quarantine_file_reviewed(&source, &directory.0.join("vault"), &digest, 62).unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let encoded = fs::read(&container).unwrap();
        let result = read_quarantine_for_inspection(&container, &digest.to_uppercase()).unwrap();
        assert!((before..=after).contains(&result.entry.quarantined_at_unix_ms.unwrap()));
        assert_eq!(result.entry.reviewed_score, Some(62));
        assert_eq!(result.bytes.as_deref(), Some(content.as_slice()));
        assert_eq!(result.preview, content[..MAX_VAULT_PREVIEW_BYTES]);
        File::options()
            .write(true)
            .open(&container)
            .unwrap()
            .set_times(
                fs::FileTimes::new().set_modified(UNIX_EPOCH + std::time::Duration::from_secs(1)),
            )
            .unwrap();
        assert_eq!(inspect_quarantine(&container).unwrap(), result.entry);
        assert_eq!(fs::read(&container).unwrap(), encoded);
        assert!(!source.exists());
        assert_eq!(fs::read_dir(directory.0.join("vault")).unwrap().count(), 1);
    }

    #[test]
    fn legacy_containers_inspect_and_restore_without_inventing_metadata() {
        let directory = TestDir::new();
        let source = directory.0.join("legacy.txt");
        fs::write(&source, b"inert legacy content").unwrap();
        let container = quarantine_file(&source, directory.0.join("vault")).unwrap();
        let mut encoded = fs::read(&container).unwrap();
        let path_length = u32::from_le_bytes(encoded[45..49].try_into().unwrap()) & !METADATA_FLAG;
        encoded[45..49].copy_from_slice(&path_length.to_le_bytes());
        let at = QUARANTINE_FIXED_HEADER + path_length as usize;
        encoded.truncate(at);
        let mut ciphertext = Vec::new();
        write_quarantine_payload(
            &mut b"inert legacy content".as_slice(),
            &mut ciphertext,
            encoded[49..65].try_into().unwrap(),
            b"inert legacy content".len() as u64,
        )
        .unwrap();
        encoded.extend_from_slice(&ciphertext);
        fs::write(&container, encoded).unwrap();
        let entry = inspect_quarantine(&container).unwrap();
        assert_eq!(entry.quarantined_at_unix_ms, None);
        assert_eq!(entry.reviewed_score, None);
        let result = read_quarantine_for_inspection(&container, &entry.sha256).unwrap();
        assert_eq!(result.bytes.unwrap(), b"inert legacy content");
        assert!(!source.exists());
        restore_quarantine(&container, None).unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"inert legacy content");
    }

    #[test]
    fn legacy_vqm2_authentication_and_payloads_work_without_an_installation_key() {
        let directory = TestDir::new();
        let source = directory.0.join("legacy-vqm2.bin");
        let content = [0x41 ^ 0x5a; 4097];
        fs::write(&source, content).unwrap();
        let container = quarantine_file(&source, directory.0.join("vault")).unwrap();
        let mut encoded = fs::read(&container).unwrap();
        let length = u32::from_le_bytes(encoded[45..49].try_into().unwrap()) & !METADATA_FLAG;
        let at = QUARANTINE_FIXED_HEADER + length as usize;
        encoded[at..at + 4].copy_from_slice(AUTHENTICATED_METADATA_VERSION);
        let authentication = authenticate_vault_header(
            encoded[..QUARANTINE_FIXED_HEADER].try_into().unwrap(),
            &encoded[QUARANTINE_FIXED_HEADER..at],
            encoded[at..at + METADATA_SIZE].try_into().unwrap(),
        );
        encoded[at + METADATA_SIZE..at + METADATA_SIZE + HEADER_AUTH_SIZE]
            .copy_from_slice(&authentication);
        encoded.truncate(at + METADATA_SIZE + HEADER_AUTH_SIZE);
        let mut ciphertext = Vec::new();
        write_quarantine_payload(
            &mut content.as_slice(),
            &mut ciphertext,
            encoded[49..65].try_into().unwrap(),
            content.len() as u64,
        )
        .unwrap();
        encoded.extend_from_slice(&ciphertext);
        fs::write(&container, &encoded).unwrap();
        fs::remove_file(directory.0.join(".vigor/quarantine.key")).unwrap();
        let entry = inspect_quarantine(&container).unwrap();
        assert_eq!(
            read_quarantine_for_inspection(&container, &entry.sha256)
                .unwrap()
                .bytes
                .unwrap(),
            content
        );
        restore_quarantine(&container, None).unwrap();
        assert_eq!(fs::read(&source).unwrap(), content);
        *encoded.last_mut().unwrap() ^= 1;
        fs::write(&container, encoded).unwrap();
        assert!(inspect_quarantine(&container).is_err());
        let new_source = directory.0.join("new.bin");
        fs::write(&new_source, [0x41 ^ 0x5a]).unwrap();
        let new_container = quarantine_file(&new_source, directory.0.join("vault")).unwrap();
        assert_eq!(inspect_quarantine(&new_container).unwrap().size, 1);
    }

    #[cfg(windows)]
    #[test]
    fn windows_unc_prefix_validation_distinguishes_share_names_from_file_devices() {
        for path in [r"\\aux\NUL\leaf.txt", r"\\?\UNC\con\COM1\leaf.txt"] {
            assert!(
                validate_vault_original_path(Path::new(path)).is_ok(),
                "{path}"
            );
        }
        for path in [
            r"\\server:stream\share\leaf.txt",
            r"\\server\share:stream\leaf.txt",
            r"\\?\UNC\server\share.\leaf.txt",
            r"\\?\UNC\server\share \leaf.txt",
            r"\\?\UNC\server\..\leaf.txt",
        ] {
            assert!(
                validate_vault_original_path(Path::new(path)).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn inspection_rejects_stale_digests_corruption_and_malformed_metadata() {
        let directory = TestDir::new();
        let source = directory.0.join("original");
        fs::write(&source, b"inert test content").unwrap();
        let container = quarantine_file(&source, directory.0.join("vault")).unwrap();
        let original = fs::read(&container).unwrap();
        let entry = inspect_quarantine(&container).unwrap();
        assert!(read_quarantine_for_inspection(&container, &"0".repeat(64)).is_err());
        assert!(read_quarantine_for_inspection(&container, "invalid").is_err());
        for length in 0..original.len() {
            fs::write(&container, &original[..length]).unwrap();
            assert!(read_quarantine_for_inspection(&container, &entry.sha256).is_err());
        }
        let field = u32::from_le_bytes(original[45..49].try_into().unwrap()) & !METADATA_FLAG;
        let at = QUARANTINE_FIXED_HEADER + field as usize;
        for offset in [at, at + 11, at + 12, original.len() - 1] {
            let mut altered = original.clone();
            altered[offset] ^= 0x80;
            fs::write(&container, altered).unwrap();
            assert!(read_quarantine_for_inspection(&container, &entry.sha256).is_err());
        }
        assert!(!source.exists());
    }

    #[test]
    fn oversized_vault_payload_is_fully_verified_but_only_preview_is_retained() {
        let directory = TestDir::new();
        let source = directory.0.join("large.bin");
        File::create(&source)
            .unwrap()
            .set_len(MAX_VAULT_ANALYSIS_BYTES as u64 + 1)
            .unwrap();
        let container = quarantine_file(&source, directory.0.join("vault")).unwrap();
        let entry = inspect_quarantine(&container).unwrap();
        let result = read_quarantine_for_inspection(&container, &entry.sha256).unwrap();
        assert!(result.bytes.is_none());
        assert_eq!(result.preview, vec![0; MAX_VAULT_PREVIEW_BYTES]);
        assert!(!source.exists());
    }

    #[test]
    fn quarantine_blocks_system_directories_and_critical_images() {
        let windows = Path::new("C:/Windows");
        for path in [
            "C:/Windows/System32/kernel32.dll",
            "C:/Windows/SysWOW64/example.dll",
            "C:/Windows/WinSxS/component.dll",
            "C:/Windows/Boot/bootmgr",
            "C:/Windows/System32/drivers/sample.sys",
            crate::masked!([
                25, 96, 117, 13, 51, 52, 62, 53, 45, 41, 117, 53, 46, 50, 63, 40, 117, 54, 41, 59,
                41, 41, 116, 63, 34, 63
            ]),
        ] {
            assert!(
                is_protected_system_path_under(Path::new(path), windows),
                "{path}"
            );
        }
        assert!(!is_protected_system_path_under(
            Path::new(crate::masked!([
                25, 96, 117, 15, 41, 63, 40, 41, 117, 46, 63, 41, 46, 117, 54, 41, 59, 41, 41, 116,
                63, 34, 63
            ])),
            windows
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_administrative_share_spellings_keep_system_path_protection() {
        let root = Path::new(r"C:\VigorSyntheticWindows");
        for path in [
            r"\\localhost\C$\VigorSyntheticWindows\System32\absent.bin",
            r"\\127.0.0.1\c$\VigorSyntheticWindows\WinSxS\absent.bin",
            r"\\?\UNC\localhost\C$\VigorSyntheticWindows\SysWOW64\absent.bin",
            r"\\localhost\ADMIN$\System32\absent.bin",
            r"\\?\UNC\localhost\admin$\WinSxS\absent.bin",
            r"\\localhost\C$\Boot\absent.bin",
        ] {
            // Pure lexical comparisons: never connect to an administrative
            // share or perform an operation in the real Windows installation.
            assert!(protected_components(Path::new(path), root), "{path}");
        }
        for path in [
            r"\\localhost\C$\VigorSyntheticWindows\Temp\ordinary.bin",
            r"\\localhost\ADMIN$\Temp\ordinary.bin",
            r"\\localhost\D$\VigorSyntheticWindows\System32\ordinary.bin",
            r"\\localhost\C$backup\VigorSyntheticWindows\System32\ordinary.bin",
        ] {
            assert!(!protected_components(Path::new(path), root), "{path}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn unavailable_registered_windows_root_fails_closed_without_touching_storage() {
        let directory = TestDir::new();
        let windows = directory.0.join("SyntheticWindows");
        let ordinary = directory.0.join("ordinary.bin");
        fs::write(&ordinary, b"ordinary synthetic text").unwrap();
        let protected = windows.join("System32/absent.bin");
        for root in [None, Some(Path::new("")), Some(Path::new("relative"))] {
            for path in [&ordinary, &protected] {
                assert!(registered_root_protects_path(path, root));
            }
        }
        assert!(registered_root_protects_path(&protected, Some(&windows)));
        assert!(!registered_root_protects_path(&ordinary, Some(&windows)));
        assert!(!windows.exists());
        assert_eq!(fs::read(&ordinary).unwrap(), b"ordinary synthetic text");
        // The resolver and its failure paths must retain no file handles.
        fs::rename(&ordinary, directory.0.join("released.bin")).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_protection_covers_restore_aliases_without_touching_system_files() {
        let root = Path::new("C:/VigorSyntheticWindows");
        for path in [
            r"C:\VigorSyntheticWindows\SYSTEM32\not-created.bin",
            r"C:\VigorSyntheticWindows\System32. \not-created.bin",
            r"C:\VigorSyntheticWindows\other\..\WinSxS\not-created.bin",
            r"\\?\C:\VigorSyntheticWindows\SysWOW64\not-created.bin",
            r"\\.\C:\VigorSyntheticWindows\Boot\not-created.bin",
        ] {
            assert!(
                is_protected_system_path_under(Path::new(path), root),
                "{path}"
            );
        }
        for path in [
            r"C:\VigorSyntheticWindows-other\System32\sample.bin",
            r"C:\VigorSyntheticWindows\System32-backup\sample.bin",
            r"C:\Users\sample.bin",
        ] {
            assert!(
                !is_protected_system_path_under(Path::new(path), root),
                "{path}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_exclusive_lock_returns_an_error_without_altering_the_input() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = TestDir::new();
        let source = directory.0.join("locked.bin");
        fs::write(&source, b"ordinary locked fixture").unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&source)
            .unwrap();
        assert!(open_read_only_regular(&source).is_err());
        let error = quarantine_file(&source, directory.0.join("vault")).unwrap_err();
        assert!(error.to_string().contains("[quarantine_source_locked]"));
        assert!(!directory.0.join("vault").exists());
        drop(lock);
        assert_eq!(fs::read(source).unwrap(), b"ordinary locked fixture");
    }

    #[cfg(windows)]
    #[test]
    fn windows_discovery_metadata_is_checked_against_the_opened_handle() {
        let directory = TestDir::new();
        let source = directory.0.join("changed.bin");
        fs::write(&source, b"ordinary").unwrap();
        let discovered = fs::symlink_metadata(&source).unwrap();
        File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_times(
                fs::FileTimes::new().set_modified(UNIX_EPOCH + std::time::Duration::from_secs(1)),
            )
            .unwrap();
        assert_eq!(
            open_read_only_regular_from_metadata(&source, &discovered)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let current = fs::symlink_metadata(&source).unwrap();
        let (mut file, opened) = open_read_only_regular_from_metadata(&source, &current).unwrap();
        assert_eq!(opened.len(), 8);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"ordinary");
        assert_eq!(fs::read(&source).unwrap(), bytes);
    }

    #[cfg(windows)]
    #[test]
    fn windows_junction_ancestors_block_all_vault_operations_without_mutating_payloads() {
        let directory = TestDir::new();
        let real = directory.0.join("real");
        fs::create_dir(&real).unwrap();
        let source = real.join("ordinary.txt");
        fs::write(&source, b"ordinary inert fixture").unwrap();
        let digest = sha256_file(&source).unwrap();
        let container = quarantine_file(&source, real.join("vault")).unwrap();
        let encoded = fs::read(&container).unwrap();
        let junction = directory.0.join("alias");
        let result = std::process::Command::new(crate::masked!([57, 55, 62, 116, 63, 34, 63]))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let alias = junction.join("vault").join(container.file_name().unwrap());
        assert!(inspect_quarantine(&alias).is_err());
        assert!(read_quarantine_for_inspection(&alias, &digest).is_err());
        assert!(delete_quarantine(&alias).is_err());
        assert!(restore_quarantine(&alias, Some(&source)).is_err());
        assert!(restore_quarantine(&container, Some(&junction.join("restored.txt"))).is_err());
        let ordinary = real.join("another.txt");
        fs::write(&ordinary, b"ordinary second fixture").unwrap();
        assert!(quarantine_file(&ordinary, junction.join("new-vault")).is_err());
        assert!(quarantine_file(junction.join("another.txt"), real.join("vault")).is_err());
        assert_eq!(fs::read(&ordinary).unwrap(), b"ordinary second fixture");
        assert_eq!(fs::read(&container).unwrap(), encoded);
        assert!(!source.exists());
        assert!(!real.join("restored.txt").exists());
        assert!(!real.join("new-vault").exists());
        fs::remove_dir(junction).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_analysis_sharing_blocks_writers_rename_and_delete_until_closed() {
        let directory = TestDir::new();
        let source = directory.0.join("ordinary.txt");
        let renamed = directory.0.join("renamed.txt");
        fs::write(&source, b"ordinary stable fixture").unwrap();
        let reader = open_read_only_regular(&source).unwrap();
        assert!(open_read_only_regular(&source).is_ok());
        assert!(OpenOptions::new().write(true).open(&source).is_err());
        assert!(fs::rename(&source, &renamed).is_err());
        assert!(fs::remove_file(&source).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"ordinary stable fixture");
        drop(reader);
        let writer = OpenOptions::new().write(true).open(&source).unwrap();
        assert!(open_read_only_regular(&source).is_err());
        drop(writer);
        fs::rename(&source, &renamed).unwrap();
        fs::remove_file(&renamed).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_analysis_handle_has_no_write_access() {
        let directory = TestDir::new();
        let source = directory.0.join("ordinary.txt");
        fs::write(&source, b"ordinary read-only fixture").unwrap();
        let mut handle = open_read_only_regular(&source).unwrap();
        assert!(handle.write_all(b"modified").is_err());
        assert!(handle.set_len(0).is_err());
        assert_eq!(fs::read(source).unwrap(), b"ordinary read-only fixture");
    }

    #[cfg(windows)]
    #[test]
    fn windows_directory_guards_block_concurrent_replacement_and_release_every_handle() {
        use std::os::windows::fs::OpenOptionsExt;

        let fixture = TestDir::new();
        let directory = fixture.0.join("guarded");
        fs::create_dir(&directory).unwrap();
        let source = directory.join("ordinary.txt");
        fs::write(&source, b"ordinary guard fixture").unwrap();
        let renamed = fixture.0.join("renamed");
        let guard = DirectoryGuard::parent(&source).unwrap();
        let from = directory.clone();
        let to = renamed.clone();
        assert!(
            std::thread::spawn(move || fs::rename(from, to))
                .join()
                .unwrap()
                .is_err()
        );
        // Setting a reparse point requires a write-capable directory handle.
        assert!(
            OpenOptions::new()
                .write(true)
                .share_mode(7)
                .custom_flags(0x0220_0000)
                .open(&directory)
                .is_err()
        );
        drop(guard);
        // An error after opening several ancestors must release those too.
        assert!(DirectoryGuard::directory(&source, false).is_err());
        fs::rename(&directory, &renamed).unwrap();
        assert_eq!(
            fs::read(renamed.join("ordinary.txt")).unwrap(),
            b"ordinary guard fixture"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_only_guard_rejects_symlinks() {
        let directory = TestDir::new();
        let source = directory.0.join("source");
        let link = directory.0.join("link");
        fs::write(&source, b"input").unwrap();
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert_eq!(
            open_read_only_regular(&link).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
