//! Installation isolation and full-listing verification using inert masked data.
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use vigor_scanner::hardening::{
    delete_quarantine, delete_quarantine_checked, inspect_quarantine, quarantine_file_reviewed,
    read_quarantine_for_inspection, restore_quarantine, restore_quarantine_checked, sha256_file,
};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!(
                "vault-installation-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn contain(&self, installation: &str, size: usize) -> (PathBuf, String, Vec<u8>) {
        let root = self.0.join(installation);
        fs::create_dir_all(&root).unwrap();
        let source = root.join("inert.bin");
        let content = vec![0x3c ^ 0x5a; size];
        fs::write(&source, &content).unwrap();
        let digest = sha256_file(&source).unwrap();
        let path = quarantine_file_reviewed(&source, &root.join("vault"), &digest, 73).unwrap();
        (path, digest, content)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn another_installation_key_and_missing_or_damaged_keys_never_release_payloads() {
    let fixture = Fixture::new();
    let (vault, digest, content) = fixture.contain("first", 65537);
    let (other, _, _) = fixture.contain("second", 65537);
    let key_path = fixture.0.join("first/.vigor/quarantine.key");
    let saved_key = fs::read(&key_path).unwrap();
    let saved = fs::read(&vault).unwrap();
    assert!(
        quarantine_file_reviewed(
            &key_path,
            vault.parent().unwrap(),
            &sha256_file(&key_path).unwrap(),
            73,
        )
        .is_err()
    );
    assert_eq!(fs::read(&key_path).unwrap(), saved_key);
    let foreign = other.parent().unwrap().join("foreign.vq");
    fs::copy(&vault, &foreign).unwrap();
    let destination = fixture.0.join("must-not-exist.bin");
    assert!(inspect_quarantine(&foreign).is_err());
    assert!(read_quarantine_for_inspection(&foreign, &digest).is_err());
    assert!(restore_quarantine(&foreign, Some(&destination)).is_err());
    assert!(delete_quarantine(&foreign).is_err());
    assert!(!destination.exists());

    fs::remove_file(&key_path).unwrap();
    let new_source = fixture.0.join("first/new-inert.bin");
    fs::write(&new_source, [0x41 ^ 0x5a]).unwrap();
    assert!(
        quarantine_file_reviewed(
            &new_source,
            vault.parent().unwrap(),
            &sha256_file(&new_source).unwrap(),
            73
        )
        .is_err()
    );
    assert!(new_source.exists());
    assert!(!key_path.exists());
    for mode in 0..3 {
        if mode == 1 {
            fs::write(&key_path, [0x41 ^ 0x5a]).unwrap();
        }
        if mode == 2 {
            fs::write(
                &key_path,
                fs::read(fixture.0.join("second/.vigor/quarantine.key")).unwrap(),
            )
            .unwrap();
        }
        assert!(inspect_quarantine(&vault).is_err());
        assert!(read_quarantine_for_inspection(&vault, &digest).is_err());
        assert!(restore_quarantine(&vault, Some(&destination)).is_err());
        assert!(delete_quarantine(&vault).is_err());
        assert!(!destination.exists());
        assert_eq!(fs::read(&vault).unwrap(), saved);
        if mode == 0 {
            assert!(!key_path.exists());
        }
    }
    fs::write(&key_path, saved_key).unwrap();
    assert_eq!(inspect_quarantine(&vault).unwrap().reviewed_score, Some(73));
    assert_eq!(
        read_quarantine_for_inspection(&vault, &digest)
            .unwrap()
            .bytes
            .unwrap(),
        content
    );
    restore_quarantine(&vault, Some(&destination)).unwrap();
    assert_eq!(fs::read(destination).unwrap(), content);
}

#[test]
fn listing_checks_empty_and_multichunk_containers_and_never_trusts_only_the_preview() {
    let fixture = Fixture::new();
    for size in [0, 1, 4097, 65537] {
        let (vault, _, _) = fixture.contain(&format!("size-{size}"), size);
        let saved = fs::read(&vault).unwrap();
        assert_eq!(inspect_quarantine(&vault).unwrap().size, size as u64);
        for offset in [13, 49, saved.len() - 1] {
            let mut corrupt = saved.clone();
            corrupt[offset] ^= 1;
            fs::write(&vault, &corrupt).unwrap();
            assert!(inspect_quarantine(&vault).is_err());
            assert_eq!(fs::read(&vault).unwrap(), corrupt);
        }
        fs::write(&vault, &saved).unwrap();
        assert!(inspect_quarantine(&vault).is_ok());
    }
}

#[test]
fn fresh_nonces_and_keyed_authentication_prevent_payload_and_digest_forgery() {
    let fixture = Fixture::new();
    let (first, _, content) = fixture.contain("installation", 8193);
    let (second, _, _) = fixture.contain("installation", content.len());
    let original = fs::read(&first).unwrap();
    let repeated = fs::read(&second).unwrap();
    let payload_offset = original.len() - content.len();
    assert_ne!(&original[49..65], &repeated[49..65]);
    assert_ne!(&original[payload_offset..], content);
    assert_ne!(
        &original[payload_offset..],
        &repeated[repeated.len() - content.len()..]
    );

    // A stream-cipher bit flip changes a known plaintext byte. Recomputing the
    // public SHA-256 must still fail: only the installation key can authenticate
    // that replacement digest. An unkeyed payload checksum would accept it.
    let mut replacement = content;
    replacement[0] ^= 1;
    let reviewed = fixture.0.join("replacement-inert.bin");
    fs::write(&reviewed, replacement).unwrap();
    let replacement_digest = sha256_file(&reviewed).unwrap();
    let mut forged = original.clone();
    forged[payload_offset] ^= 1;
    for index in 0..32 {
        forged[13 + index] =
            u8::from_str_radix(&replacement_digest[index * 2..index * 2 + 2], 16).unwrap();
    }
    fs::write(&first, &forged).unwrap();
    let error = inspect_quarantine(&first).unwrap_err();
    assert!(error.to_string().contains("header authentication failed"));
    assert!(read_quarantine_for_inspection(&first, &replacement_digest).is_err());
    let destination = fixture.0.join("must-not-restore.bin");
    assert!(restore_quarantine(&first, Some(&destination)).is_err());
    assert!(delete_quarantine(&first).is_err());
    assert!(!destination.exists());
    assert_eq!(fs::read(&first).unwrap(), forged);
    assert!(inspect_quarantine(&second).is_ok());
}

#[test]
fn reviewed_mutations_reject_replaced_items_and_preserve_retryable_recovery() {
    let fixture = Fixture::new();
    let (vault, reviewed, content) = fixture.contain("installation", 65537);
    let saved = fs::read(&vault).unwrap();
    let key_path = fixture.0.join("installation/.vigor/quarantine.key");
    let key = fs::read(&key_path).unwrap();
    // A valid replacement is different from corrupt ciphertext: its own digest,
    // authentication and payload all pass, but it was not the reviewed item.
    let (replacement, replacement_digest, _) = fixture.contain("installation", 8193);
    let replaced = fs::read(&replacement).unwrap();
    fs::write(&vault, &replaced).unwrap();
    assert_eq!(
        inspect_quarantine(&vault).unwrap().sha256,
        replacement_digest
    );
    let destination = fixture.0.join("restored.bin");
    for expected in [&reviewed[..], "", "../invalid", &"0".repeat(64)] {
        assert!(restore_quarantine_checked(&vault, Some(&destination), expected).is_err());
        assert!(delete_quarantine_checked(&vault, expected).is_err());
        assert!(!destination.exists());
        assert_eq!(fs::read(&vault).unwrap(), replaced);
        assert_eq!(fs::read(&key_path).unwrap(), key);
    }

    fs::write(&vault, &saved).unwrap();
    let mut corrupt = saved.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&vault, &corrupt).unwrap();
    assert!(restore_quarantine_checked(&vault, Some(&destination), &reviewed).is_err());
    assert!(delete_quarantine_checked(&vault, &reviewed).is_err());
    assert!(!destination.exists());
    assert_eq!(fs::read(&vault).unwrap(), corrupt);

    fs::write(&vault, &saved).unwrap();
    // Digest spelling is case-insensitive, consistent with the desktop bridge.
    let expected = reviewed.to_ascii_uppercase();
    restore_quarantine_checked(&vault, Some(&destination), &expected).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), content);
    assert_eq!(fs::read(&vault).unwrap(), saved);
    delete_quarantine_checked(&vault, &expected).unwrap();
    assert!(!vault.exists());
    assert_eq!(fs::read(&destination).unwrap(), content);
    assert_eq!(fs::read(&key_path).unwrap(), key);
    assert!(inspect_quarantine(&replacement).is_ok());
}
