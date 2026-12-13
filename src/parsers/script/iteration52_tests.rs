use super::*;

fn find<'a>(a: &'a ScriptAnalysis, kind: IocKind, value: &str) -> &'a ScriptIoc {
    a.iocs
        .iter()
        .find(|ioc| ioc.kind == kind && ioc.value == value)
        .unwrap_or_else(|| panic!("missing {value}: {:?}", a.iocs))
}

#[test]
fn remote_file_transfer_urls_and_unc_paths_keep_original_host_offsets_without_scoring() {
    let text = "文 'SFTP://User@files[.]invalid:22/guide' ftps://203.0.113.8/guide smb://share.invalid/docs ssh://[2001:db8::8]:22/ file://remote.invalid/share/note '\\\\storage(.)invalid\\share\\note.txt'";
    let a = ScriptAnalyzer::analyze(text.as_bytes(), ScriptLanguage::Unknown);
    assert!(a.complete);
    assert_eq!(a.score, 0);
    for (value, spelling) in [
        ("sftp://User@files.invalid:22/guide", "SFTP"),
        ("ftps://203.0.113.8/guide", "ftps"),
        ("smb://share.invalid/docs", "smb"),
        ("ssh://[2001:db8::8]:22/", "ssh"),
        ("file://remote.invalid/share/note", "file://"),
        ("file://storage.invalid/share/note.txt", "\\\\"),
    ] {
        assert_eq!(
            find(&a, IocKind::Url, value).offset,
            Some(text.find(spelling).unwrap() as u64)
        );
    }
    for (kind, value, spelling) in [
        (IocKind::Domain, "files.invalid", "files[.]"),
        (IocKind::Ipv4, "203.0.113.8", "203"),
        (IocKind::Ipv6, "2001:db8::8", "2001"),
        (IocKind::Domain, "storage.invalid", "storage(.)"),
    ] {
        assert_eq!(
            find(&a, kind, value).offset,
            Some(text.find(spelling).unwrap() as u64)
        );
    }
    assert!(a.iocs.iter().all(|i| i.kind != IocKind::Email));
}

#[test]
fn defanged_and_unicode_emails_preserve_local_case_and_source_provenance() {
    let text = "文 'Desk+Tag[@]MAIL[.]invalid' next='User@host(.)invalid'; other='Name@почта.invalid' O'Hara@mail.invalid";
    let direct = ScriptAnalyzer::analyze(text.as_bytes(), ScriptLanguage::Unknown);
    assert!(direct.complete);
    assert_eq!(direct.score, 0);
    for (value, spelling) in [
        ("Desk+Tag@mail.invalid", "Desk+Tag"),
        ("User@host.invalid", "User@"),
        ("Name@почта.invalid", "Name@"),
        ("O'Hara@mail.invalid", "O'Hara"),
    ] {
        assert_eq!(
            find(&direct, IocKind::Email, value).offset,
            Some(text.find(spelling).unwrap() as u64)
        );
    }
    let source = format!("'{}'", super::tests::encode(text.as_bytes()));
    let decoded = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    for ioc in direct.iocs.iter().filter(|i| i.kind == IocKind::Email) {
        assert!(find(&decoded, ioc.kind, &ioc.value).offset.is_none());
    }
    let wide: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let wide = ScriptAnalyzer::analyze(&wide, ScriptLanguage::Unknown);
    assert!(
        find(&wide, IocKind::Email, "Desk+Tag@mail.invalid")
            .offset
            .is_none()
    );
}

#[test]
fn url_credentials_local_files_devices_and_invalid_emails_do_not_fabricate_iocs() {
    let text = "https://User:Password@host.invalid/ HXXPS[:]//User@host[.]invalid/a sftp://User:Password@host.invalid/a file:///C:/guide.txt file://localhost/share/note '\\\\?\\C:\\note' '\\\\.\\device' invalid..local[@]host.invalid user[@]bad..invalid user[@]-bad.invalid user[@]host.invalid@other.invalid '.invalid[@]host.invalid' user[@]host.invalid[@]other.invalid";
    let a = ScriptAnalyzer::analyze(text.as_bytes(), ScriptLanguage::Unknown);
    assert!(a.complete);
    assert_eq!(a.score, 0);
    assert!(
        a.iocs.iter().all(|i| i.kind != IocKind::Email),
        "{:?}",
        a.iocs
    );
    assert!(
        a.urls.iter().all(|u| !u.starts_with("file:")),
        "{:?}",
        a.urls
    );
}

#[test]
fn enriched_iocs_share_limits_deduplication_and_nested_archive_provenance() {
    let overlong = format!(
        "'\\\\files.invalid\\share\\{}'",
        "x".repeat(super::super::network::MAX_URL_BYTES)
    );
    let a = ScriptAnalyzer::analyze(overlong.as_bytes(), ScriptLanguage::Unknown);
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    assert!(a.urls.is_empty());
    let source = format!(
        "{}Desk[@]mail[.]invalid",
        "'\\\\files.invalid\\share\\note' ".repeat(300)
    );
    let a = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    assert!(a.complete);
    assert_eq!(a.urls.len(), 1);
    find(&a, IocKind::Email, "Desk@mail.invalid");
    let many = (0..MAX_IOCS + 1)
        .map(|i| format!("user{i}[@]mail[.]invalid "))
        .collect::<String>();
    let a = ScriptAnalyzer::analyze(many.as_bytes(), ScriptLanguage::Unknown);
    assert!(!a.complete);
    assert_eq!(a.iocs.len(), MAX_IOCS);
    assert_eq!(a.score, 0);
    let script = "'\\\\files.invalid\\share\\note' 'Desk[@]mail[.]invalid'";
    use crate::parsers::{
        archive::ArchiveInspector,
        test_support::{ZipEntry, zip},
    };
    let bytes = zip(&[ZipEntry::stored(
        "nested.zip",
        &zip(&[ZipEntry::stored("note.py", script.as_bytes())]),
    )]);
    let a = ArchiveInspector::analyze(&bytes).unwrap();
    assert!(a.complete);
    assert_eq!(a.score, 0);
    assert!(
        a.iocs
            .iter()
            .any(|i| i.entry_path == "nested.zip!/note.py" && i.value == "Desk@mail.invalid")
    );
    assert!(
        a.iocs.iter().any(|i| i.entry_path == "nested.zip!/note.py"
            && i.value == "file://files.invalid/share/note")
    );
}

#[test]
fn new_ioc_spellings_handle_unicode_prefixes_and_deterministic_mutations() {
    let source =
        "文 'Desk[@]почта[.]invalid' '\\\\files(.)invalid\\share\\note' sftp://[2001:db8::8]/guide";
    for end in 0..=source.len() {
        if source.is_char_boundary(end) {
            let a = ScriptAnalyzer::analyze(&source.as_bytes()[..end], ScriptLanguage::Unknown);
            assert!(a.iocs.iter().all(|i| {
                i.offset
                    .is_none_or(|offset| source.is_char_boundary(offset as usize))
            }));
        }
    }
    for seed in 0..512usize {
        let mut bytes = source.as_bytes().to_vec();
        let at = seed % bytes.len();
        bytes[at] ^= (seed / bytes.len() + 1) as u8;
        let a = ScriptAnalyzer::analyze(&bytes, ScriptLanguage::Unknown);
        assert!(a.iocs.len() <= MAX_IOCS);
        assert!(
            a.iocs
                .iter()
                .all(|i| i.value.len() <= super::super::network::MAX_URL_BYTES)
        );
    }
}
