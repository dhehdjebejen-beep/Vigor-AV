#[path = "support/pe.rs"]
#[allow(dead_code)]
mod pe_fixture;
#[allow(dead_code)]
mod support;

use support::TestDir;
use vigor_scanner::{
    ScanConfig, Scanner,
    db::{HashDatabase, IocRecord},
    hashes::{FuzzyHasher, StreamingHasher},
    parsers::pe::PeAnalyzer,
};

fn digest(bytes: &[u8]) -> vigor_scanner::hashes::FileHashes {
    let mut hasher = StreamingHasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

#[test]
fn scanner_applies_exact_sha256_iocs_and_retains_hashes() {
    let dir = TestDir::new("db-sha256");
    let data = b"synthetic inert database match fixture";
    let hashes = digest(data);
    let database = HashDatabase::new([IocRecord::new(hashes.sha256.clone(), "unit-test")]).unwrap();
    let path = dir.write("fixture.bin", data);
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .with_database(database)
        .scan(path)
        .unwrap();
    let verdict = &report.files[0];
    assert_eq!(verdict.score, 100);
    assert_eq!(verdict.severity, vigor_scanner::Severity::Critical);
    assert_eq!(verdict.hashes.as_ref().unwrap().sha256, hashes.sha256);
    assert!(
        verdict
            .findings
            .iter()
            .any(|finding| { finding.engine == "hash-db" && finding.rule_id == "db.sha256" })
    );
}

#[test]
fn scanner_uses_pe_imphash_records_as_weighted_evidence() {
    let dir = TestDir::new("db-imphash");
    let data = pe_fixture::with_imports(false, &[("kernel32.dll", &["GetModuleHandleA"])]);
    let imphash = PeAnalyzer::analyze(&data).unwrap().imphash.unwrap();
    let database = HashDatabase::new([IocRecord {
        sha256: digest(b"a different inert sample").sha256,
        imphash: Some(imphash),
        fuzzy_hash: None,
        label: "synthetic import profile".into(),
    }])
    .unwrap();
    let path = dir.write("fixture.exe", &data);
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .with_database(database)
        .scan(path)
        .unwrap();
    let verdict = &report.files[0];
    assert_eq!(verdict.score, 24);
    assert!(
        verdict
            .findings
            .iter()
            .any(|finding| { finding.engine == "hash-db" && finding.rule_id == "db.imphash" })
    );
}

#[test]
fn scanner_uses_piecewise_similarity_and_avoids_unrelated_matches() {
    let dir = TestDir::new("db-fuzzy");
    let source: Vec<u8> = (0..40_000)
        .map(|index| {
            let value = (index as u32)
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            (value >> 16) as u8
        })
        .collect();
    let mut modified = source.clone();
    modified.splice(16_000..16_000, (0..96).map(|value| (value * 13) as u8));
    let source_hashes = digest(&source);
    let record = IocRecord {
        sha256: source_hashes.sha256,
        imphash: None,
        fuzzy_hash: Some(source_hashes.fuzzy_hash),
        label: "synthetic fuzzy family".into(),
    };
    let db = HashDatabase::new([record]).unwrap();
    let path = dir.write("modified.bin", &modified);
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .with_database(db.clone())
        .scan(path)
        .unwrap();
    let verdict = &report.files[0];
    assert!(verdict.score >= 52);
    assert!(verdict.findings.iter().any(|finding| {
        finding.engine == "hash-db" && finding.rule_id == "db.fuzzy_similarity"
    }));

    let unrelated: Vec<u8> = (0..40_000)
        .map(|index| (index as u8).wrapping_mul(97).wrapping_add(23))
        .collect();
    let path = dir.write("unrelated.bin", &unrelated);
    let report = Scanner::new(ScanConfig::default())
        .unwrap()
        .with_database(db)
        .scan(path)
        .unwrap();
    assert!(
        report.files[0]
            .findings
            .iter()
            .all(|finding| finding.engine != "hash-db")
    );

    let mut hasher = FuzzyHasher::new();
    hasher.update(&modified);
    assert!(hasher.finalize().chunk_count() >= 4);
}
