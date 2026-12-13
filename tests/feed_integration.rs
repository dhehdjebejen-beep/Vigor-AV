#[path = "support/pe.rs"]
#[allow(dead_code)]
mod pe;
mod support;

use std::{ffi::OsStr, fs, io::BufReader, path::Path, process::Command};
use support::TestDir;
use vigor_scanner::{
    ScanConfig, Scanner,
    db::{FeedDatabase, HashDatabase},
    hashes::Sha256,
    parsers::pe::PeAnalyzer,
    rules::ExternalRulePack,
};

fn sha256(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn cli(args: &[&OsStr]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vigor_scanner"))
        .args(args)
        .output()
        .unwrap()
}

fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() < 128);
    let mut result = vec![tag, bytes.len() as u8];
    result.extend_from_slice(bytes);
    result
}

fn signed_pe(plus: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // Structurally inert DER certificate and PKCS#7 SignedData, never signed or
    // executable. A known certificate is evidence of presence, not of trust.
    let cert = tlv(0x30, &[0x30, 0, 0x30, 0, 3, 1, 0]);
    let mut signed = vec![2, 1, 1, 0x31, 0, 0x30, 0];
    signed.extend(tlv(0xa0, &cert));
    signed.extend([0x31, 0]);
    let mut content = tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2]);
    content.extend(tlv(0xa0, &tlv(0x30, &signed)));
    let pkcs7 = tlv(0x30, &content);
    let mut bytes = pe::minimal(plus);
    let offset = bytes.len().div_ceil(8) * 8;
    let record_size = pkcs7.len() + 8;
    let size = record_size.div_ceil(8) * 8;
    bytes.resize(offset + size, 0);
    pe::directory(&mut bytes, plus, 4, offset as u32, size as u32);
    pe::put32(&mut bytes, offset, record_size as u32);
    pe::put16(&mut bytes, offset + 4, 0x200);
    pe::put16(&mut bytes, offset + 6, 2);
    bytes[offset + 8..offset + record_size].copy_from_slice(&pkcs7);
    (bytes, cert, pkcs7)
}

#[test]
fn certificate_feed_reaches_scanner_without_confusing_file_or_pkcs7_hashes() {
    let dir = TestDir::new("certificate-feed");
    for plus in [false, true] {
        let (bytes, certificate, pkcs7) = signed_pe(plus);
        let parsed = PeAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(parsed.certificate_fingerprints.len(), 1);
        let cert = &parsed.certificate_fingerprints[0];
        assert_eq!(cert.sha256, sha256(&certificate));
        assert_eq!(
            &bytes[cert.offset as usize..cert.offset as usize + certificate.len()],
            certificate
        );
        let path = dir.write(if plus { "image64.bin" } else { "image32.bin" }, &bytes);
        for (certificate_hash, detected) in [
            (sha256(&certificate), true),
            (sha256(&pkcs7), false),
            (sha256(&bytes), false),
        ] {
            let feeds = FeedDatabase::from_text(&b""[..], certificate_hash.as_bytes()).unwrap();
            let scanner = Scanner::new(ScanConfig::default())
                .unwrap()
                .with_database(HashDatabase::new([]).unwrap().with_feeds(feeds));
            let report = scanner.scan(&path).unwrap();
            let upload = scanner
                .scan_bytes("certificate-upload.exe", &bytes)
                .unwrap();
            assert_eq!(upload.files[0].findings, report.files[0].findings);
            assert_eq!(upload.files[0].score, report.files[0].score);
            assert_eq!(
                upload.files[0].intelligence.certificate_sha256,
                [sha256(&certificate)]
            );
            let verdict = &report.files[0];
            assert_eq!(
                verdict
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == "db.certificate.sha256"),
                detected
            );
            assert_eq!(verdict.hashes.as_ref().unwrap().sha256, sha256(&bytes));
            if detected {
                assert!(verdict.score >= 85);
            }
            assert!(
                verdict
                    .findings
                    .iter()
                    .all(|finding| finding.rule_id != "db.sha256")
            );
        }
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn cli_builds_and_uses_binary_feeds_and_preserves_existing_outputs() {
    let dir = TestDir::new("feed-cli");
    let content = b"inert exact-match fixture";
    let input = dir.write("input.bin", content);
    let hashes = dir.write("hashes.txt", sha256(content).as_bytes());
    let certs = dir.write("certs.txt", b"# no certificates\n");
    let database = dir.path().join("index.vdb");
    let result = cli(&[
        "db-build".as_ref(),
        hashes.as_os_str(),
        certs.as_os_str(),
        database.as_os_str(),
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("1 file hashes, 0 certificate hashes")
    );
    let original = fs::read(&database).unwrap();
    let report = dir.path().join("result.json");
    let result = cli(&[
        "scan".as_ref(),
        input.as_os_str(),
        "--db".as_ref(),
        database.as_os_str(),
        "--json".as_ref(),
        report.as_os_str(),
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(fs::read_to_string(report).unwrap().contains("db.sha256"));
    let result = cli(&[
        "explain".as_ref(),
        input.as_os_str(),
        "--db".as_ref(),
        database.as_os_str(),
    ]);
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("db.sha256"));
    assert!(
        !cli(&[
            "db-build".as_ref(),
            hashes.as_os_str(),
            certs.as_os_str(),
            database.as_os_str()
        ])
        .status
        .success()
    );
    assert_eq!(fs::read(&database).unwrap(), original);
    assert_eq!(fs::read(input).unwrap(), content);
    let malformed = dir.write("bad.txt", b"not-a-hash");
    let absent = dir.path().join("absent.vdb");
    assert!(
        !cli(&[
            "db-build".as_ref(),
            malformed.as_os_str(),
            certs.as_os_str(),
            absent.as_os_str()
        ])
        .status
        .success()
    );
    assert!(!absent.exists());
    let corrupt = dir.write("corrupt.vdb", b"invalid");
    assert!(
        !cli(&[
            "scan".as_ref(),
            hashes.as_os_str(),
            "--db".as_ref(),
            corrupt.as_os_str()
        ])
        .status
        .success()
    );
}

#[test]
fn external_rule_cli_skips_complete_unsupported_conditions_and_preserves_strict_mode() {
    let dir = TestDir::new("external-cli");
    let source = dir.write(
        "external.yar",
        vigor_scanner::masked_bytes!([
            80, 122, 122, 122, 122, 122, 122, 122, 122, 51, 55, 42, 53, 40, 46, 122, 120, 42, 63,
            120, 80, 122, 122, 122, 122, 122, 122, 122, 122, 40, 47, 54, 63, 122, 47, 52, 41, 47,
            42, 42, 53, 40, 46, 63, 62, 122, 33, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 59,
            103, 120, 41, 35, 52, 46, 50, 63, 46, 51, 57, 119, 40, 47, 54, 63, 119, 55, 59, 40, 49,
            63, 40, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 59, 122, 53, 40,
            122, 42, 63, 116, 51, 41, 5, 42, 63, 122, 39, 80, 122, 122, 122, 122, 122, 122, 122,
            122, 40, 47, 54, 63, 122, 41, 47, 42, 42, 53, 40, 46, 63, 62, 122, 33, 122, 41, 46, 40,
            51, 52, 61, 41, 96, 122, 126, 59, 103, 120, 41, 35, 52, 46, 50, 63, 46, 51, 57, 119,
            40, 47, 54, 63, 119, 55, 59, 40, 49, 63, 40, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53,
            52, 96, 122, 126, 59, 122, 39, 80, 122, 122, 122, 122
        ]),
    );
    let input = dir.write("input.txt", b"synthetic-rule-marker");
    let result = cli(&[
        "rules-check".as_ref(),
        "--external".as_ref(),
        source.as_os_str(),
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stderr).contains("1 compiled, 1 skipped"));
    assert!(
        !cli(&["rules-check".as_ref(), source.as_os_str()])
            .status
            .success()
    );
    for command in ["scan", "explain"] {
        let result = cli(&[
            command.as_ref(),
            input.as_os_str(),
            "--external-rules".as_ref(),
            source.as_os_str(),
        ]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let output = String::from_utf8_lossy(&result.stdout);
        assert!(output.contains("yara.supported"));
        assert!(!output.contains("yara.unsupported"));
    }
    for arguments in [
        vec!["scan", "x", "--db"],
        vec!["scan", "x", "--external-rules"],
        vec!["scan", "x", "--db", "a", "--db", "b"],
        vec![
            "explain",
            "x",
            "--external-rules",
            "a",
            "--external-rules",
            "b",
        ],
    ] {
        assert_eq!(
            cli(&arguments.iter().map(OsStr::new).collect::<Vec<_>>())
                .status
                .code(),
            Some(2)
        );
    }
}

#[test]
fn installed_external_pack_and_real_feeds_are_compatible_when_available() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let forge = root.join("rules/yara_forge/packages/core/yara-rules-core.yar");
    if forge.exists() {
        let source = fs::read_to_string(forge).unwrap();
        let declared: usize = source
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("* Number of Rules:")
                    .and_then(|value| value.trim().parse().ok())
            })
            .unwrap();
        let pack = ExternalRulePack::compile(&source).unwrap();
        assert_eq!(pack.rules.rules.len() + pack.skipped.len(), declared);
        assert!(pack.rules.rules.len() > 1000);
        assert!(!pack.skipped.is_empty());
        assert!(
            pack.rules
                .scan(b"ordinary inert integration fixture\n")
                .is_empty()
        );
    }
    let hashes = root.join("data/hashes.txt");
    let certs = root.join("data/certs.txt");
    if hashes.exists() && certs.exists() {
        let feeds = FeedDatabase::from_text(
            BufReader::new(fs::File::open(&hashes).unwrap()),
            BufReader::new(fs::File::open(&certs).unwrap()),
        )
        .unwrap();
        assert!(feeds.file_count() >= 1_000_000);
        assert!(feeds.certificate_count() > 0);
        assert!(feeds.memory_bytes() < 64 * 1024 * 1024);
    }
}
