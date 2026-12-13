use crate::{
    corpus,
    fixture::{self, ZipEntry, deep, zip},
    support::TestDir,
};
use vigor_scanner::{FileStatus, ScanConfig, Scanner, Severity, rules::builtin_rules};

// Keep the complete synthetic resources outside the executable. They remain
// XOR masked on disk; neither tests nor the scanner execute their contents.
fn resource(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/support/iteration7")
        .join(format!("{name}.xor"));
    vigor_scanner::masked::decode(&std::fs::read(path).unwrap())
}

fn resource_text(name: &str) -> String {
    String::from_utf8(resource(name)).unwrap()
}

fn resource_methods(name: &str) -> Vec<(String, String)> {
    resource_text(name)
        .lines()
        .map(|line| {
            let (owner, member) = line.split_once('\t').unwrap();
            (owner.to_owned(), member.to_owned())
        })
        .collect()
}

fn text(key: &str) -> &'static str {
    static VALUES: std::sync::OnceLock<std::collections::HashMap<String, String>> =
        std::sync::OnceLock::new();
    VALUES
        .get_or_init(|| {
            resource_text("names")
                .lines()
                .map(|line| {
                    let (key, value) = line.split_once('\t').unwrap();
                    (key.to_owned(), value.to_owned())
                })
                .collect()
        })
        .get(key)
        .expect("missing synthetic resource name")
}

fn scanner() -> Scanner {
    Scanner::new(ScanConfig {
        threads: 2,
        ..Default::default()
    })
    .unwrap()
}

fn word(xml: &str) -> Vec<u8> {
    zip(&[
        ZipEntry::stored(text("content-types"), b"<Types/>"),
        ZipEntry::deflated(text("word-document"), xml.as_bytes()),
    ])
}

fn pe(code: &[u8]) -> Vec<u8> {
    let mut bytes = fixture::pe_minimal();
    bytes[0x200..].fill(resource("padding")[0]);
    // The complete instruction resource is decoded only in memory.
    bytes[0x200..0x200 + code.len()].copy_from_slice(code);
    bytes
}

fn threat_corpus() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let methods = resource_methods("native-methods");
    let refs: Vec<_> = methods
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect();
    let class = deep::java(&refs, &[]);
    let methods = resource_methods("bridge-methods");
    let refs: Vec<_> = methods
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect();
    let dex = deep::dex(&refs, &[]);
    vec![
        (
            text("native-class"),
            class.clone(),
            text("native-class-rule"),
        ),
        (
            text("native-archive"),
            zip(&[ZipEntry::deflated(text("archive-member"), &class)]),
            text("native-archive-rule"),
        ),
        (text("bridge-file"), dex.clone(), text("bridge-file-rule")),
        (
            text("bridge-archive"),
            zip(&[
                ZipEntry::stored(text("manifest-member"), b"<manifest/>"),
                ZipEntry::deflated(text("bytecode-member"), &dex),
            ]),
            text("bridge-archive-rule"),
        ),
        (
            text("form-file"),
            deep::xfa_pdf(&resource_text("form")),
            text("form-rule"),
        ),
        (
            text("split-field-file"),
            word(&resource_text("split-field")),
            text("split-field-rule"),
        ),
        (
            text("simple-field-file"),
            word(&resource_text("simple-field")),
            text("simple-field-rule"),
        ),
        (
            text("predicate-file"),
            pe(&resource("predicate")),
            text("predicate-rule"),
        ),
    ]
}

#[test]
fn every_new_detector_matches_uploads_without_touching_same_named_files() {
    let scanner = scanner();
    let dir = TestDir::new("iteration7-threats");
    for (name, bytes, rule) in threat_corpus() {
        corpus::assert_detection(&scanner, &dir, name, &bytes, rule);
    }
}

#[test]
fn iteration7_benign_corpus_has_zero_scores_findings_and_builtin_matches() {
    let scanner = scanner();
    let rules = builtin_rules();
    let dir = TestDir::new("iteration7-benign");
    let mut cases = vec![
        (
            text("password-control").to_owned(),
            deep::xfa_pdf(&resource_text("password-only")),
        ),
        (
            text("contact-control").to_owned(),
            deep::xfa_pdf(&resource_text("ordinary-form")),
        ),
        (
            text("instructions-control").to_owned(),
            word(&resource_text("instructions")),
        ),
        (text("routine-control").to_owned(), pe(&resource("routine"))),
    ];
    for (extension, methods) in [
        ("class", resource_methods("native-methods")),
        ("dex", resource_methods("bridge-methods")),
    ] {
        for missing in 0..methods.len() {
            let refs: Vec<_> = methods
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, (o, n))| (o.as_str(), n.as_str()))
                .collect();
            let bytes = if extension == "class" {
                deep::java(&refs, &[])
            } else {
                deep::dex(&refs, &[])
            };
            cases.push((format!("partial{missing}.{extension}"), bytes));
        }
        let literals: Vec<_> = methods
            .iter()
            .flat_map(|(o, n)| [o.as_str(), n.as_str()])
            .collect();
        let bytes = if extension == "class" {
            deep::java(&[], &literals)
        } else {
            deep::dex(&[], &literals)
        };
        cases.push((format!("documentation.{extension}"), bytes));
    }
    for (name, bytes) in &cases {
        assert!(rules.scan(bytes).is_empty(), "signature in {name}");
        dir.write(name, bytes);
        let report = scanner.scan_bytes(name, bytes).unwrap();
        assert_eq!(
            report.files[0].score, 0,
            "{name}: {:?}",
            report.files[0].findings
        );
        assert!(report.files[0].findings.is_empty());
    }
    let report = scanner.scan(dir.path()).unwrap();
    assert_eq!(report.files.len(), cases.len());
    assert_eq!(report.summary.errors, 0);
    for file in &report.files {
        assert_eq!(file.status, FileStatus::Scanned);
        assert_eq!(file.severity, Severity::Clean);
        assert_eq!(
            file.score,
            0,
            "{}: {:?}",
            file.path.display(),
            file.findings
        );
        assert!(file.findings.is_empty());
        assert!(file.hashes.is_some());
    }
    println!(
        "iteration 7 benign corpus: {} files, zero false positives",
        cases.len()
    );
}

#[test]
fn new_format_paths_survive_deterministic_mutations_and_truncations() {
    use vigor_scanner::parsers::{
        dex::DexAnalyzer, java::JavaAnalyzer, office::OfficeAnalyzer, pdf::PdfAnalyzer,
    };
    for (name, bytes, _) in threat_corpus() {
        let extension = name.rsplit('.').next().unwrap();
        if matches!(extension, "jar" | "exe") {
            continue;
        }
        let analyze = |input: &[u8]| match extension {
            "pdf" => {
                let _ = PdfAnalyzer::analyze(input);
            }
            "class" => {
                let _ = JavaAnalyzer::analyze(input);
            }
            "dex" | "apk" => {
                let _ = DexAnalyzer::analyze(input);
            }
            "docx" => {
                let _ = OfficeAnalyzer::analyze(input);
            }
            _ => unreachable!(),
        };
        for n in 0..64 {
            analyze(&bytes[..bytes.len() * n / 64]);
        }
        let mut state = 0x1357_2468u32;
        for _ in 0..128 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut mutated = bytes.clone();
            let position = state as usize % mutated.len();
            mutated[position] ^= ((state >> 16) as u8).max(1);
            analyze(&mutated);
        }
    }
}
