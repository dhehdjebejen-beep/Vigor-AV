use crate::{fixture as fixtures, support::TestDir};
use std::fs;
use vigor_scanner::{
    ScanConfig, Scanner, Severity,
    db::{HashDatabase, IocRecord},
    parsers::pe::{ImportModule, ImportName, ImportSymbol},
};

#[test]
fn malformed_pdf_and_disguised_filename_remain_suspicious_without_payload() {
    let directory = TestDir::new("iteration25-pdf");
    // Inert broken xref/stream structures, with no actions or executable data.
    let bytes = vigor_scanner::masked_bytes!([
        127, 10, 30, 28, 119, 107, 116, 109, 80, 107, 122, 106, 122, 53, 56, 48, 122, 102, 102,
        122, 117, 14, 35, 42, 63, 122, 117, 25, 59, 46, 59, 54, 53, 61, 122, 100, 100, 122, 63, 52,
        62, 53, 56, 48, 80, 104, 122, 106, 122, 53, 56, 48, 122, 102, 102, 122, 117, 22, 63, 52,
        61, 46, 50, 122, 99, 99, 99, 122, 100, 100, 122, 41, 46, 40, 63, 59, 55, 80, 53, 40, 62,
        51, 52, 59, 40, 35, 122, 62, 53, 57, 47, 55, 63, 52, 46, 122, 46, 63, 34, 46, 80, 63, 52,
        62, 41, 46, 40, 63, 59, 55, 80, 63, 52, 62, 53, 56, 48, 80
    ]);
    let path = directory.write("notice.pdf.exe", bytes);
    let scanner = Scanner::new(ScanConfig::default())
        .unwrap()
        .with_rules(vigor_scanner::builtin_rules());
    let disk = scanner.scan(directory.path()).unwrap();
    let memory = scanner.scan_bytes("notice.pdf.exe", bytes).unwrap();
    for file in [&disk.files[0], &memory.files[0]] {
        assert!(
            (35..=40).contains(&file.score),
            "{} {:?}",
            file.score,
            file.findings
        );
        assert_eq!(file.severity, Severity::Suspicious);
        assert!(
            file.findings
                .iter()
                .any(|f| f.rule_id == "filename.double_extension")
        );
        assert!(
            file.findings
                .iter()
                .any(|f| f.engine == "pdf" && f.rule_id.contains("malformed"))
        );
    }
    assert_eq!(disk.files[0].hashes, memory.files[0].hashes);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let hash = disk.files[0].hashes.as_ref().unwrap().sha256.clone();
    let database = HashDatabase::new([IocRecord::new(hash, "synthetic exact match")]).unwrap();
    let detected = Scanner::new(ScanConfig::default())
        .unwrap()
        .with_database(database)
        .scan(path)
        .unwrap();
    assert_eq!(detected.files[0].score, 100);
    assert!(
        detected.files[0]
            .findings
            .iter()
            .any(|f| f.rule_id == "db.sha256")
    );
}

#[test]
fn static_binary_network_endpoints_have_disk_memory_parity_and_no_threat_weight() {
    let directory = TestDir::new("iteration25-network");
    let mut bytes = fixtures::pe_minimal();
    // A genuine bounded import descriptor, not a textual API-name marker.
    let optional = 0x80 + 24;
    fixtures::put32(&mut bytes, optional + 104, 0x1100, false);
    fixtures::put32(&mut bytes, optional + 108, 40, false);
    fixtures::put32(&mut bytes, 0x300, 0x1140, false);
    fixtures::put32(&mut bytes, 0x30c, 0x1160, false);
    fixtures::put32(&mut bytes, 0x310, 0x1150, false);
    fixtures::put32(&mut bytes, 0x340, 0x1180, false);
    fixtures::put32(&mut bytes, 0x350, 0x1180, false);
    bytes[0x360..0x36b].copy_from_slice(vigor_scanner::masked_bytes!([
        13, 9, 104, 5, 105, 104, 116, 62, 54, 54, 90
    ]));
    bytes[0x382..0x38a].copy_from_slice(vigor_scanner::masked_bytes!([
        57, 53, 52, 52, 63, 57, 46, 90
    ]));
    let endpoints = vigor_scanner::masked_bytes!([
        50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 63, 34, 59, 55, 42, 54,
        63, 116, 46, 63, 41, 46, 117, 57, 50, 63, 57, 49, 122, 107, 99, 104, 116, 106, 116, 104,
        116, 110, 104, 90
    ]);
    bytes[0x220..0x220 + endpoints.len()].copy_from_slice(endpoints);
    let path = directory.write("inert.exe", &bytes);
    let scanner = Scanner::new(ScanConfig::default()).unwrap();
    let disk = scanner.scan(&path).unwrap();
    let memory = scanner.scan_bytes("inert.exe", &bytes).unwrap();
    assert_eq!(
        disk.files[0].intelligence.iocs,
        memory.files[0].intelligence.iocs
    );
    assert!(
        disk.files[0]
            .intelligence
            .iocs
            .indicators
            .iter()
            .any(|i| i.value
                == vigor_scanner::masked!([
                    50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 63, 34, 59,
                    55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 57, 50, 63, 57, 49
                ]))
    );
    assert!(
        disk.files[0]
            .intelligence
            .iocs
            .indicators
            .iter()
            .any(|i| i.value
                == vigor_scanner::masked!([107, 99, 104, 116, 106, 116, 104, 116, 110, 104]))
    );
    assert_eq!(disk.files[0].score, 0);
    assert!(
        disk.files[0]
            .intelligence
            .format_summary
            .iter()
            .any(|(key, value)| key == "network.imported_api"
                && value
                    == vigor_scanner::masked!([
                        13, 9, 104, 5, 105, 104, 116, 62, 54, 54, 123, 57, 53, 52, 52, 63, 57, 46
                    ]))
    );
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn truncated_primary_read_never_invents_a_shortened_network_endpoint() {
    let directory = TestDir::new("iteration25-ioc-limit");
    let mut bytes = vec![b' '; 4 * 1024 * 1024 + 64];
    let endpoint = vigor_scanner::masked_bytes!([
        50, 46, 46, 42, 41, 96, 117, 117, 47, 42, 62, 59, 46, 63, 41, 116, 63, 34, 59, 55, 42, 54,
        63, 116, 46, 63, 41, 46, 117, 40, 63, 55, 59, 51, 52, 51, 52, 61
    ]);
    let start = 4 * 1024 * 1024 - 20;
    bytes[start..start + endpoint.len()].copy_from_slice(endpoint);
    let path = directory.write("large.bin", &bytes);
    let scanner = Scanner::new(ScanConfig::default()).unwrap();
    let disk = scanner.scan(path).unwrap();
    let memory = scanner.scan_bytes("large.bin", &bytes).unwrap();
    assert_eq!(
        disk.files[0].intelligence.iocs,
        memory.files[0].intelligence.iocs
    );
    assert!(!disk.files[0].intelligence.iocs.complete);
    assert!(disk.files[0].intelligence.iocs.indicators.is_empty());
}

#[test]
fn network_capabilities_require_real_import_modules_and_ignore_ordinals() {
    let module = |dll: &str, names: &[&str]| ImportModule {
        name: dll.into(),
        symbols: names
            .iter()
            .map(|name| ImportSymbol {
                name: ImportName::Name((*name).into()),
                hint: None,
                thunk_rva: 0,
                thunk_offset: 0,
            })
            .chain([ImportSymbol {
                name: ImportName::Ordinal(1),
                hint: None,
                thunk_rva: 0,
                thunk_offset: 0,
            }])
            .collect(),
    };
    let imports = [
        module(
            vigor_scanner::masked!([13, 9, 104, 5, 105, 104, 116, 62, 54, 54]),
            &[
                vigor_scanner::masked!([57, 53, 52, 52, 63, 57, 46]),
                vigor_scanner::masked!([57, 53, 52, 52, 63, 57, 46]),
                vigor_scanner::masked!([41, 63, 52, 62]),
            ],
        ),
        module(
            vigor_scanner::masked!([13, 19, 20, 18, 14, 14, 10, 116, 62, 54, 54]),
            &[vigor_scanner::masked!([
                13, 51, 52, 18, 46, 46, 42, 9, 63, 52, 62, 8, 63, 43, 47, 63, 41, 46
            ])],
        ),
        module(
            vigor_scanner::masked!([53, 40, 62, 51, 52, 59, 40, 35, 116, 62, 54, 54]),
            &[vigor_scanner::masked!([57, 53, 52, 52, 63, 57, 46])],
        ),
        module(
            vigor_scanner::masked!([
                45, 41, 104, 5, 105, 104, 116, 62, 54, 54, 116, 53, 46, 50, 63, 40
            ]),
            &[vigor_scanner::masked!([41, 63, 52, 62])],
        ),
    ];
    let properties = vigor_scanner::system_health::network::imported_network_apis(&imports);
    assert_eq!(properties.len(), 3);
    assert!(
        properties
            .iter()
            .all(|(key, _)| key == "network.imported_api")
    );
    assert!(properties.iter().any(|(_, value)| value
        == vigor_scanner::masked!([
            13, 9, 104, 5, 105, 104, 116, 62, 54, 54, 123, 57, 53, 52, 52, 63, 57, 46
        ])));
    let names: Vec<_> = (0..256).map(|n| format!("function{n}")).collect();
    let refs: Vec<_> = names.iter().map(String::as_str).collect();
    assert_eq!(
        vigor_scanner::system_health::network::imported_network_apis(&[module(
            vigor_scanner::masked!([45, 51, 52, 50, 46, 46, 42, 116, 62, 54, 54]),
            &refs
        )])
        .len(),
        128
    );
}
