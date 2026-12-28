#[path = "../src/parsers/test_support.rs"]
mod format_fixture;
#[allow(dead_code)]
#[path = "support/pe.rs"]
mod pe_fixture;
#[path = "support/rule_cases.rs"]
mod rule_fixtures;
#[path = "support/mod.rs"]
mod support;

use std::{ffi::OsStr, time::Instant};

use support::TestDir;
use vigor_scanner::{
    FileStatus, ScanConfig, Scanner,
    db::{HashDatabase, IocRecord},
    hashes::{FuzzyHasher, StreamingHasher},
    rules::{Condition, HexToken, PatternKind, Rule, RuleSet, builtin_rules},
};

fn scanner() -> Scanner {
    Scanner::new(ScanConfig {
        threads: 2,
        ..ScanConfig::default()
    })
    .unwrap()
}

fn benign_fixtures(dir: &TestDir) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    for index in 0..30 {
        let (extension, content) = match index % 6 {
            0 => (
                "txt",
                format!("Meeting note {index}: review the quarterly plan.\n"),
            ),
            1 => (
                "md",
                format!("# Summary {index}\nAll tasks are on schedule.\n"),
            ),
            2 => ("json", format!(r#"{{"record":{index},"state":"ready"}}"#)),
            3 => (
                "ps1",
                format!("$message = 'Report {index}'\nWrite-Output $message\n"),
            ),
            4 => (
                "py",
                format!("def add_{index}(left, right):\n    return left + right\n"),
            ),
            _ => (
                "js",
                format!("const report{index} = 'ready';\nconsole.log(report{index});\n"),
            ),
        };
        paths.push(dir.write(format!("benign-{index}.{extension}"), content.as_bytes()));
    }

    paths.push(dir.write("clean-pe.exe", &pe_fixture::minimal(false)));
    paths.push(dir.write("clean-elf", &format_fixture::elf_with_symbols()));
    let clean_zip = format_fixture::zip(&[format_fixture::ZipEntry::stored(
        "meeting-notes.txt",
        b"The project review is scheduled for Tuesday.",
    )]);
    paths.push(dir.write("clean-archive.zip", &clean_zip));
    let ordinary = [
        (
            "download.ps1",
            vigor_scanner::masked!([
                19, 52, 44, 53, 49, 63, 119, 13, 63, 56, 8, 63, 43, 47, 63, 41, 46, 122, 125, 50,
                46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54,
                51, 62, 117, 41, 46, 59, 46, 47, 41, 125, 122, 119, 21, 47, 46, 28, 51, 54, 63,
                122, 41, 46, 59, 46, 47, 41, 116, 48, 41, 53, 52
            ]),
        ),
        (
            "decoder.ps1",
            vigor_scanner::masked!([
                126, 56, 35, 46, 63, 41, 122, 103, 122, 1, 25, 53, 52, 44, 63, 40, 46, 7, 96, 96,
                28, 40, 53, 55, 24, 59, 41, 63, 108, 110, 9, 46, 40, 51, 52, 61, 114, 125, 9, 29,
                12, 41, 56, 29, 98, 61, 62, 104, 99, 35, 56, 29, 11, 50, 125, 115
            ]),
        ),
        (
            "enable-protection.ps1",
            vigor_scanner::masked!([
                9, 63, 46, 119, 23, 42, 10, 40, 63, 60, 63, 40, 63, 52, 57, 63, 122, 119, 30, 51,
                41, 59, 56, 54, 63, 8, 63, 59, 54, 46, 51, 55, 63, 23, 53, 52, 51, 46, 53, 40, 51,
                52, 61, 122, 126, 60, 59, 54, 41, 63
            ]),
        ),
        (
            "launch.ps1",
            vigor_scanner::masked!([
                9, 46, 59, 40, 46, 119, 10, 40, 53, 57, 63, 41, 41, 122, 52, 53, 46, 63, 42, 59,
                62, 116, 63, 34, 63
            ]),
        ),
        (
            "comments.ps1",
            vigor_scanner::masked!([
                121, 122, 19, 31, 2, 122, 51, 41, 122, 59, 122, 62, 35, 52, 59, 55, 51, 57, 122,
                63, 34, 63, 57, 47, 46, 51, 53, 52, 122, 59, 54, 51, 59, 41, 80, 13, 40, 51, 46,
                63, 119, 21, 47, 46, 42, 47, 46, 122, 125, 40, 63, 59, 62, 35, 125
            ]),
        ),
        (
            "process.py",
            vigor_scanner::masked!([
                51, 55, 42, 53, 40, 46, 122, 41, 47, 56, 42, 40, 53, 57, 63, 41, 41, 80, 41, 47,
                56, 42, 40, 53, 57, 63, 41, 41, 116, 40, 47, 52, 114, 1, 125, 61, 51, 46, 125, 118,
                122, 125, 41, 46, 59, 46, 47, 41, 125, 7, 115
            ]),
        ),
        (
            "network.py",
            vigor_scanner::masked!([
                51, 55, 42, 53, 40, 46, 122, 40, 63, 43, 47, 63, 41, 46, 41, 80, 40, 63, 43, 47,
                63, 41, 46, 41, 116, 61, 63, 46, 114, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63,
                34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 41, 46, 59, 46, 47,
                41, 125, 115
            ]),
        ),
        (
            "decode.js",
            vigor_scanner::masked!([
                57, 53, 52, 41, 46, 122, 44, 59, 54, 47, 63, 122, 103, 122, 59, 46, 53, 56, 114,
                125, 9, 29, 12, 41, 56, 29, 98, 61, 62, 104, 99, 35, 56, 29, 11, 50, 125, 115, 97,
                122, 57, 53, 52, 41, 53, 54, 63, 116, 54, 53, 61, 114, 44, 59, 54, 47, 63, 115
            ]),
        ),
        (
            "characters.js",
            vigor_scanner::masked!([
                57, 53, 52, 41, 46, 122, 54, 63, 46, 46, 63, 40, 122, 103, 122, 9, 46, 40, 51, 52,
                61, 116, 60, 40, 53, 55, 25, 50, 59, 40, 25, 53, 62, 63, 114, 108, 111, 115, 97,
                122, 57, 53, 52, 41, 46, 122, 45, 53, 40, 62, 103, 125, 50, 63, 54, 54, 53, 125,
                113, 125, 122, 45, 53, 40, 54, 62, 125, 97
            ]),
        ),
        ("unicode.js", "const text = '日本語 😀 café';"),
        (
            "query.bat",
            vigor_scanner::masked!([
                26, 63, 57, 50, 53, 122, 53, 60, 60, 80, 41, 57, 50, 46, 59, 41, 49, 41, 122, 117,
                43, 47, 63, 40, 35, 80, 57, 63, 40, 46, 47, 46, 51, 54, 122, 119, 50, 59, 41, 50,
                60, 51, 54, 63, 122, 40, 63, 42, 53, 40, 46, 116, 46, 34, 46, 122, 9, 18, 27, 104,
                111, 108
            ]),
        ),
        (
            "filesystem.vbs",
            vigor_scanner::masked!([
                9, 63, 46, 122, 60, 41, 53, 122, 103, 122, 25, 40, 63, 59, 46, 63, 21, 56, 48, 63,
                57, 46, 114, 120, 9, 57, 40, 51, 42, 46, 51, 52, 61, 116, 28, 51, 54, 63, 9, 35,
                41, 46, 63, 55, 21, 56, 48, 63, 57, 46, 120, 115
            ]),
        ),
        (
            "upload.php",
            vigor_scanner::masked!([
                55, 53, 44, 63, 5, 47, 42, 54, 53, 59, 62, 63, 62, 5, 60, 51, 54, 63, 114, 126, 5,
                28, 19, 22, 31, 9, 1, 125, 62, 53, 57, 47, 55, 63, 52, 46, 125, 7, 1, 125, 46, 55,
                42, 5, 52, 59, 55, 63, 125, 7, 118, 122, 125, 47, 42, 54, 53, 59, 62, 41, 117, 40,
                63, 42, 53, 40, 46, 116, 42, 62, 60, 125, 115, 97
            ]),
        ),
        (
            "service.txt",
            "ExecStart=/usr/bin/application\nsystemctl enable application",
        ),
        (
            "agent.plist",
            "LaunchAgents org.example ProgramArguments /usr/bin/application",
        ),
        (
            "inventory.txt",
            "Hardware inventory supports VMware and VirtualBox.",
        ),
        (
            "formulas.txt",
            vigor_scanner::masked!([
                13, 31, 24, 9, 31, 8, 12, 19, 25, 31, 114, 122, 18, 3, 10, 31, 8, 22, 19, 20, 17,
                114, 122, 53, 40, 62, 51, 52, 59, 40, 35, 122, 41, 42, 40, 63, 59, 62, 41, 50, 63,
                63, 46, 122, 62, 53, 57, 47, 55, 63, 52, 46, 59, 46, 51, 53, 52
            ]),
        ),
        ("help.html", "<a href='https://203.0.113.7/help'>Help</a>"),
    ];
    for (name, text) in ordinary {
        paths.push(dir.write(name, text.as_bytes()));
    }
    let nested = format_fixture::zip(&[
        format_fixture::ZipEntry::stored("normal.min.js", b"console.log('ready');"),
        format_fixture::ZipEntry::stored(
            "normal.py",
            vigor_scanner::masked_bytes!([
                51, 55, 42, 53, 40, 46, 122, 41, 47, 56, 42, 40, 53, 57, 63, 41, 41, 80, 42, 40,
                51, 52, 46, 114, 125, 40, 63, 59, 62, 35, 125, 115
            ]),
        ),
    ]);
    paths.push(dir.write(
        "nested-benign.zip",
        &format_fixture::zip(&[format_fixture::ZipEntry::deflated("inside.zip", &nested)]),
    ));
    paths.push(dir.write("clean-pe64.exe", &pe_fixture::minimal(true)));
    paths
}

#[derive(Clone)]
enum Detector {
    Finding(&'static str),
    Yara(&'static str),
    ImportedRule(String),
}

struct ThreatFixture {
    name: String,
    bytes: Vec<u8>,
    detector: Detector,
}

fn threat(name: impl Into<String>, bytes: Vec<u8>, rule_id: &'static str) -> ThreatFixture {
    ThreatFixture {
        name: name.into(),
        bytes,
        detector: Detector::Finding(rule_id),
    }
}

fn threats(fuzzy_records: &mut Vec<IocRecord>) -> Vec<ThreatFixture> {
    let mut cases = Vec::new();

    for index in 0..4 {
        let plus = index % 2 == 1;
        let mut bytes = pe_fixture::minimal(plus);
        let table = pe_fixture::section_table(plus);
        let flags = u32::from_le_bytes(bytes[table + 36..table + 40].try_into().unwrap());
        pe_fixture::put32(&mut bytes, table + 36, flags | 0x8000_0000);
        cases.push(threat(
            format!("pe-rwx-{index}.exe"),
            bytes,
            "pe.section.rwx",
        ));
    }

    for index in 0..4 {
        let plus = index % 2 == 1;
        let mut bytes = pe_fixture::minimal(plus);
        for (offset, byte) in bytes[0x200..0x400].iter_mut().enumerate() {
            *byte = (offset as u8).wrapping_add((index * 17) as u8);
        }
        cases.push(threat(
            format!("pe-packed-entropy-{index}.exe"),
            bytes,
            "pe.section.high_entropy",
        ));
    }

    let imports = pe_fixture::with_imports(
        false,
        &[
            (
                "kernel32.dll",
                &[
                    vigor_scanner::masked!([
                        25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13
                    ]),
                    vigor_scanner::masked!([
                        12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34
                    ]),
                    vigor_scanner::masked!([
                        13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                    ]),
                    vigor_scanner::masked!([
                        9, 63, 46, 14, 50, 40, 63, 59, 62, 25, 53, 52, 46, 63, 34, 46
                    ]),
                    vigor_scanner::masked!([8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                ],
            ),
            (
                "ntdll.dll",
                &[vigor_scanner::masked!([
                    20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
                ])],
            ),
        ],
    );
    cases.push(threat(
        "pe-process-hollowing-imports.exe",
        imports,
        "pe.imports.process_hollowing",
    ));

    for index in 0..4 {
        let big = index % 2 == 1;
        let mut bytes = format_fixture::elf(true, big);
        format_fixture::put64(&mut bytes, 0x400 + 64 + 8, 7, big);
        cases.push(threat(
            format!("elf-rwx-{index}.bin"),
            bytes,
            "elf.section.rwx",
        ));
    }

    for index in 0..3 {
        let mut bytes = format_fixture::elf(index % 2 == 1, false);
        for (offset, byte) in bytes[0x200..0x400].iter_mut().enumerate() {
            *byte = (offset as u8).wrapping_add((index * 43) as u8);
        }
        cases.push(threat(
            format!("elf-packed-entropy-{index}.bin"),
            bytes,
            "elf.section.high_entropy",
        ));
    }

    let archive_cases = [
        (
            "zip-hidden-powershell.zip",
            "payload.ps1",
            vigor_scanner::masked_bytes!([
                19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 42,
                59, 35, 54, 53, 59, 62
            ]),
            "script.invoke_expression",
        ),
        (
            "zip-hidden-javascript.zip",
            "assets/view.js",
            vigor_scanner::masked_bytes!([
                63, 44, 59, 54, 114, 125, 41, 35, 52, 46, 50, 63, 46, 51, 57, 122, 60, 51, 34, 46,
                47, 40, 63, 125, 115
            ]),
            "script.eval",
        ),
        (
            "zip-hidden-hta.zip",
            "invoice.hta",
            vigor_scanner::masked_bytes!([
                102, 41, 57, 40, 51, 42, 46, 100, 52, 63, 45, 122, 27, 57, 46, 51, 44, 63, 2, 21,
                56, 48, 63, 57, 46, 114, 125, 13, 9, 57, 40, 51, 42, 46, 116, 9, 50, 63, 54, 54,
                125, 115, 116, 8, 47, 52, 114, 125, 60, 51, 34, 46, 47, 40, 63, 125, 115, 97, 102,
                117, 41, 57, 40, 51, 42, 46, 100
            ]),
            "script.wscript_shell",
        ),
        (
            "zip-document-extension-spoof.zip",
            "invoice.pdf.exe",
            b"synthetic inert member".as_slice(),
            "filename.double_extension",
        ),
        (
            "zip-script-decoder.zip",
            "scripts/loader.ps1",
            vigor_scanner::masked_bytes!([
                19, 31, 2, 122, 114, 1, 25, 53, 52, 44, 63, 40, 46, 7, 96, 96, 28, 40, 53, 55, 24,
                59, 41, 63, 108, 110, 9, 46, 40, 51, 52, 61, 114, 125, 9, 29, 12, 41, 56, 29, 98,
                103, 125, 115, 115
            ]),
            "script.from_base64",
        ),
    ];
    for (archive_name, member_name, content, rule_id) in archive_cases {
        let bytes = format_fixture::zip(&[format_fixture::ZipEntry::stored(member_name, content)]);
        cases.push(threat(archive_name, bytes, rule_id));
    }

    let scripts = [
        (
            vigor_scanner::masked!([
                41, 57, 40, 51, 42, 46, 119, 51, 52, 44, 53, 49, 63, 119, 63, 34, 42, 40, 63, 41,
                41, 51, 53, 52, 116, 42, 41, 107
            ]),
            vigor_scanner::masked_bytes!([
                19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 46,
                63, 34, 46
            ]),
            "script.invoke_expression",
        ),
        (
            "script-base64-decode.ps1",
            vigor_scanner::masked_bytes!([
                19, 31, 2, 122, 114, 1, 25, 53, 52, 44, 63, 40, 46, 7, 96, 96, 28, 40, 53, 55, 24,
                59, 41, 63, 108, 110, 9, 46, 40, 51, 52, 61, 114, 125, 9, 29, 12, 41, 56, 29, 98,
                103, 125, 115, 115
            ]),
            "script.from_base64",
        ),
        (
            "script-remote-download.ps1",
            vigor_scanner::masked_bytes!([
                19, 31, 2, 122, 126, 57, 54, 51, 63, 52, 46, 116, 30, 53, 45, 52, 54, 53, 59, 62,
                9, 46, 40, 51, 52, 61, 114, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55,
                42, 54, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117, 62, 59, 46, 59, 125, 115
            ]),
            "script.download_string",
        ),
        (
            "script-dynamic-eval.js",
            vigor_scanner::masked_bytes!([
                63, 44, 59, 54, 114, 125, 41, 35, 52, 46, 50, 63, 46, 51, 57, 122, 60, 51, 34, 46,
                47, 40, 63, 125, 115
            ]),
            "script.eval",
        ),
        (
            "script-character-codes.js",
            vigor_scanner::masked_bytes!([
                9, 46, 40, 51, 52, 61, 116, 60, 40, 53, 55, 25, 50, 59, 40, 25, 53, 62, 63, 114,
                107, 106, 107, 118, 107, 107, 98, 118, 99, 109, 118, 107, 106, 98, 118, 110, 106,
                115
            ]),
            "script.char_code",
        ),
        (
            "script-process-exec.py",
            vigor_scanner::masked_bytes!([
                51, 55, 42, 53, 40, 46, 122, 41, 47, 56, 42, 40, 53, 57, 63, 41, 41, 80, 63, 34,
                63, 57, 114, 125, 41, 35, 52, 46, 50, 63, 46, 51, 57, 122, 60, 51, 34, 46, 47, 40,
                63, 125, 115, 80
            ]),
            "script.subprocess",
        ),
        (
            "script-scheduled-task.bat",
            vigor_scanner::masked_bytes!([
                26, 63, 57, 50, 53, 122, 53, 60, 60, 80, 41, 57, 50, 46, 59, 41, 49, 41, 122, 117,
                57, 40, 63, 59, 46, 63, 122, 117, 46, 52, 122, 60, 51, 34, 46, 47, 40, 63, 122,
                117, 46, 40, 122, 42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 80
            ]),
            "script.batch_persistence",
        ),
        (
            "script-com-shell.vbs",
            vigor_scanner::masked_bytes!([
                9, 63, 46, 122, 41, 50, 63, 54, 54, 122, 103, 122, 25, 40, 63, 59, 46, 63, 21, 56,
                48, 63, 57, 46, 114, 120, 13, 9, 57, 40, 51, 42, 46, 116, 9, 50, 63, 54, 54, 120,
                115, 80, 41, 50, 63, 54, 54, 116, 8, 47, 52, 114, 120, 60, 51, 34, 46, 47, 40, 63,
                120, 115
            ]),
            "script.vbs_com_object",
        ),
        (
            "script-hta-shell.hta",
            vigor_scanner::masked_bytes!([
                102, 41, 57, 40, 51, 42, 46, 100, 52, 63, 45, 122, 27, 57, 46, 51, 44, 63, 2, 21,
                56, 48, 63, 57, 46, 114, 125, 13, 9, 57, 40, 51, 42, 46, 116, 9, 50, 63, 54, 54,
                125, 115, 116, 8, 47, 52, 114, 125, 60, 51, 34, 46, 47, 40, 63, 125, 115, 97, 102,
                117, 41, 57, 40, 51, 42, 46, 100
            ]),
            "script.wscript_shell",
        ),
    ];
    for (name, bytes, rule_id) in scripts {
        cases.push(threat(name, bytes.to_vec(), rule_id));
    }

    cases.push(threat(
        "invoice\u{202e}fdp.exe",
        b"synthetic inert file with a Unicode filename indicator".to_vec(),
        "filename.unicode_rlo",
    ));

    for index in 0..2 {
        let bytes = format!("prefix VIGOR_SYNTHETIC_STRING_MARKER sample {index}").into_bytes();
        cases.push(ThreatFixture {
            name: format!("yara-string-{index}.dat"),
            bytes,
            detector: Detector::Yara("synthetic_string_marker"),
        });
    }
    for index in 0..2 {
        let bytes = vec![0x56, 0x49, 0x47, index, 0x52, 0x55, 0x4c, 0x45];
        cases.push(ThreatFixture {
            name: format!("yara-hex-{index}.dat"),
            bytes,
            detector: Detector::Yara("synthetic_hex_marker"),
        });
    }

    for index in 0..2 {
        let source = pseudo_random_bytes(40_000, index as u32 + 19);
        let mut digest = StreamingHasher::new();
        digest.update(&source);
        let hashes = digest.finalize();
        let mut fuzzy = FuzzyHasher::new();
        fuzzy.update(&source);
        fuzzy_records.push(IocRecord {
            sha256: hashes.sha256,
            imphash: None,
            fuzzy_hash: Some(fuzzy.finalize()),
            label: format!("synthetic-family-{index}"),
        });

        let mut modified = source;
        let insertion = 12_000 + index * 2_000;
        modified.splice(
            insertion..insertion,
            [0x53, 0x59, 0x4e, 0x54, 0x48, 0x45, 0x54, 0x49, 0x43],
        );
        cases.push(threat(
            format!("fuzzy-family-variant-{index}.bin"),
            modified,
            "db.fuzzy_similarity",
        ));
    }

    for plus in [false, true] {
        let bytes = pe_fixture::with_imports(
            plus,
            &[(
                "kernel32.dll",
                &[
                    vigor_scanner::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
                    vigor_scanner::masked!([
                        12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34
                    ]),
                    vigor_scanner::masked!([
                        13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                    ]),
                    vigor_scanner::masked!([
                        25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62
                    ]),
                ],
            )],
        );
        cases.push(threat(
            format!("remote-thread-{plus}.exe"),
            bytes,
            "pe.imports.remote_thread_injection",
        ));
        let bytes = pe_fixture::with_imports(
            plus,
            &[(
                "ntdll.dll",
                &[
                    vigor_scanner::masked!([
                        20, 46, 25, 40, 63, 59, 46, 63, 9, 63, 57, 46, 51, 53, 52
                    ]),
                    vigor_scanner::masked!([
                        20, 46, 23, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
                    ]),
                    vigor_scanner::masked!([
                        20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53,
                        52
                    ]),
                    vigor_scanner::masked!([
                        20, 46, 25, 40, 63, 59, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
                    ]),
                ],
            )],
        );
        cases.push(threat(
            format!("section-mapping-{plus}.exe"),
            bytes,
            "pe.imports.section_injection",
        ));
        let bytes = pe_fixture::with_imports(
            plus,
            &[
                (
                    "kernel32.dll",
                    &[
                        "OpenProcess",
                        vigor_scanner::masked!([
                            12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34
                        ]),
                        vigor_scanner::masked!([
                            13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                        ]),
                    ],
                ),
                (
                    "ntdll.dll",
                    &[vigor_scanner::masked!([
                        20, 46, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62, 31, 34
                    ])],
                ),
            ],
        );
        cases.push(threat(
            format!("apc-injection-{plus}.exe"),
            bytes,
            "pe.imports.apc_injection",
        ));
    }
    let bidi = '\u{202e}';
    cases.push(threat(
        "unicode-control.ps1",
        format!(
            "{0}{bidi}{1}",
            vigor_scanner::masked!([
                13, 40, 51, 46, 63, 119, 21, 47, 46, 42, 47, 46, 122, 125, 41, 59, 60, 63, 122
            ]),
            vigor_scanner::masked!([
                122, 54, 59, 56, 63, 54, 125, 97, 122, 19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40,
                63, 41, 41, 51, 53, 52, 122, 126, 42, 59, 35, 54, 53, 59, 62
            ])
        )
        .into_bytes(),
        "script.unicode_control_execution",
    ));
    for (name, text, id) in [
        (
            "defender.ps1",
            vigor_scanner::masked!([
                9, 63, 46, 119, 23, 42, 10, 40, 63, 60, 63, 40, 63, 52, 57, 63, 122, 119, 30, 51,
                41, 59, 56, 54, 63, 8, 63, 59, 54, 46, 51, 55, 63, 23, 53, 52, 51, 46, 53, 40, 51,
                52, 61, 122, 126, 46, 40, 47, 63
            ]),
            "script.defender_disable",
        ),
        (
            vigor_scanner::masked!([59, 55, 41, 51, 116, 42, 41, 107]),
            vigor_scanner::masked!([
                27, 55, 41, 51, 15, 46, 51, 54, 41, 122, 59, 55, 41, 51, 19, 52, 51, 46, 28, 59,
                51, 54, 63, 62, 122, 9, 63, 46, 12, 59, 54, 47, 63
            ]),
            "script.amsi_tamper",
        ),
        (
            "comsvcs.cmd",
            vigor_scanner::masked!([
                40, 47, 52, 62, 54, 54, 105, 104, 122, 57, 53, 55, 41, 44, 57, 41, 116, 62, 54, 54,
                118, 122, 23, 51, 52, 51, 30, 47, 55, 42
            ]),
            "script.credential_dump",
        ),
        (
            "concat.ps1",
            vigor_scanner::masked!([
                125, 19, 52, 44, 125, 113, 125, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51,
                53, 52, 125
            ]),
            "script.concatenation",
        ),
        (
            "escaped.js",
            vigor_scanner::masked!([
                125, 6, 34, 108, 111, 6, 34, 109, 108, 6, 34, 108, 107, 6, 34, 108, 57, 6, 34, 104,
                98, 125
            ]),
            "script.char_code",
        ),
        (
            "base64.ps1",
            vigor_scanner::masked!([
                42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 122, 119, 63, 52, 57, 122, 9, 11, 24, 28,
                27, 28, 61, 27, 19, 27, 27, 53, 27, 25, 57, 27, 59, 27, 24, 42, 27, 25, 57, 27, 17,
                11, 27, 103
            ]),
            "script.base64",
        ),
    ] {
        cases.push(threat(name, text.as_bytes().to_vec(), id));
    }
    cases.push(threat(
        "zip-conflicting-names.zip",
        format_fixture::zip(&[
            format_fixture::ZipEntry::stored("readme.txt", b"first"),
            format_fixture::ZipEntry::stored("README.TXT", b"second"),
        ]),
        "archive.conflicting_name",
    ));
    cases.push(threat(
        "zip-stream.zip",
        format_fixture::zip(&[format_fixture::ZipEntry::stored(
            "notes.txt:payload.ps1",
            b"inert",
        )]),
        "archive.alternate_stream",
    ));
    cases.push(threat(
        "zip-executable-disguise.zip",
        format_fixture::zip(&[format_fixture::ZipEntry::stored(
            "invoice.pdf",
            &pe_fixture::minimal(false),
        )]),
        "archive.executable_extension_mismatch",
    ));
    for (rule, atoms) in rule_fixtures::CASES.iter() {
        cases.push(ThreatFixture {
            name: format!("new-rule-{rule}.dat"),
            bytes: atoms.join(" ; ").into_bytes(),
            detector: Detector::Yara(rule),
        });
    }
    cases
}

fn pseudo_random_bytes(length: usize, seed: u32) -> Vec<u8> {
    (0..length)
        .map(|index| {
            let state = (index as u32)
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223 ^ seed.wrapping_mul(0x9e37_79b9));
            (state >> 16) as u8
        })
        .collect()
}

fn yara_rules() -> RuleSet {
    let mut rules = builtin_rules().rules;
    rules.extend(
        RuleSet::compile(vigor_scanner::masked!([
            80, 40, 47, 54, 63, 122, 41, 35, 52, 46, 50, 63, 46, 51, 57, 5, 41, 46, 40, 51, 52, 61,
            5, 55, 59, 40, 49, 63, 40, 122, 33, 80, 122, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122,
            126, 55, 59, 40, 49, 63, 40, 122, 103, 122, 120, 12, 19, 29, 21, 8, 5, 9, 3, 20, 14,
            18, 31, 14, 19, 25, 5, 9, 14, 8, 19, 20, 29, 5, 23, 27, 8, 17, 31, 8, 120, 80, 122,
            122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 55, 59, 40, 49, 63, 40, 80, 39,
            80, 40, 47, 54, 63, 122, 41, 35, 52, 46, 50, 63, 46, 51, 57, 5, 50, 63, 34, 5, 55, 59,
            40, 49, 63, 40, 122, 33, 80, 122, 122, 41, 46, 40, 51, 52, 61, 41, 96, 122, 126, 55,
            59, 40, 49, 63, 40, 122, 103, 122, 33, 122, 111, 108, 122, 110, 99, 122, 110, 109, 122,
            101, 101, 122, 111, 104, 122, 111, 111, 122, 110, 25, 122, 110, 111, 122, 39, 80, 122,
            122, 57, 53, 52, 62, 51, 46, 51, 53, 52, 96, 122, 126, 55, 59, 40, 49, 63, 40, 80, 39,
            80
        ]))
        .unwrap()
        .rules,
    );
    RuleSet::new(rules)
}

fn pattern_anchor_offsets(
    condition: &Condition,
    offsets: &mut std::collections::BTreeMap<String, usize>,
    bytes: &mut Vec<u8>,
) {
    match condition {
        Condition::PatternAt { pattern, offset } => {
            offsets.insert(pattern.clone(), *offset);
        }
        Condition::PatternAtUint32 {
            pattern,
            address: 0x3c,
        } => {
            *bytes = pe_fixture::minimal(false);
            offsets.insert(pattern.clone(), pe_fixture::PE);
        }
        // Alternative format headers (e.g. DEX and ZIP) occupy the same bytes.
        // Choose the first branch and let the real matcher verify the result.
        Condition::Or(left, _) => pattern_anchor_offsets(left, offsets, bytes),
        Condition::And(left, right) => {
            pattern_anchor_offsets(left, offsets, bytes);
            pattern_anchor_offsets(right, offsets, bytes);
        }
        _ => {}
    }
}

fn synthetic_rule_fixture(rule: &Rule) -> Option<Vec<u8>> {
    let mut anchored = std::collections::BTreeMap::new();
    let mut bytes = Vec::new();
    pattern_anchor_offsets(&rule.condition, &mut anchored, &mut bytes);
    let mut patterns: Vec<_> = rule.strings.iter().collect();
    patterns.sort_by_key(|pattern| !anchored.contains_key(&pattern.identifier));

    let mut cursor = bytes.len();
    for pattern in patterns {
        let value = match &pattern.kind {
            PatternKind::Text(text) if text.is_ascii() => {
                if pattern.ascii || !pattern.wide {
                    text.as_bytes().to_vec()
                } else {
                    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
                }
            }
            PatternKind::Text(_) => return None,
            PatternKind::Hex(tokens) => {
                let mut value = Vec::new();
                for token in tokens {
                    match token {
                        HexToken::Byte(byte) => value.push(*byte),
                        HexToken::Wildcard => value.push(0),
                        HexToken::Jump { min, .. } => {
                            value.resize(value.len().saturating_add(*min), 0)
                        }
                    }
                }
                value
            }
        };
        let start = anchored.get(&pattern.identifier).copied().unwrap_or(cursor);
        let end = start.checked_add(value.len())?;
        if bytes.len() < end {
            bytes.resize(end, 0);
        }
        bytes[start..end].copy_from_slice(&value);
        cursor = cursor.max(end.saturating_add(1));
    }
    rule.matches(&bytes).then_some(bytes)
}

fn add_imported_format_cases(cases: &mut Vec<ThreatFixture>, rules: &RuleSet) {
    let formats = [
        ("pdf_phishing", "pdf-phishing.pdf"),
        ("java_malicious", "java-loader.class"),
        ("office_macros", "office-macro.docm"),
        ("cloud_container_abuse", "workload.txt"),
        ("android_dex", "android-loader.dex"),
        ("shellcode_x64", "x64-stub.bin"),
        ("infostealers", "credential-collection.bin"),
        ("rats_c2", "remote-control.bin"),
        ("ransomware_indicators", "ransomware-behavior.bin"),
        ("webshells", "webshell.php"),
        ("lolbins", "living-off-the-land.ps1"),
    ];

    for (category, filename) in formats {
        let (rule, bytes) = rules
            .rules
            .iter()
            .filter(|rule| {
                rule.meta
                    .get("category")
                    .is_some_and(|value| value == category)
            })
            .find_map(|rule| synthetic_rule_fixture(rule).map(|bytes| (rule, bytes)))
            .unwrap_or_else(|| panic!("no synthetic fixture available for {category}"));
        cases.push(ThreatFixture {
            name: filename.to_owned(),
            bytes,
            detector: Detector::ImportedRule(rule.name.clone()),
        });
    }
}

#[test]
fn synthetic_benign_corpus_has_zero_false_positives() {
    let dir = TestDir::new("benchmark-benign");
    let paths = benign_fixtures(&dir);
    assert!(paths.len() >= 53);

    let signatures = builtin_rules();
    for path in &paths {
        let bytes = std::fs::read(path).unwrap();
        let matches = signatures.scan(&bytes);
        assert!(
            matches.is_empty(),
            "built-in signature false positive in {}: {matches:?}",
            path.display()
        );
    }

    let report = scanner().scan(dir.path()).unwrap();
    assert_eq!(report.summary.scanned, paths.len());
    assert_eq!(report.summary.errors, 0);
    assert_eq!(report.summary.skipped, 0);
    let false_positives: Vec<_> = report
        .files
        .iter()
        .filter(|file| file.score != 0 || !file.findings.is_empty())
        .map(|file| format!("{}: {:?}", file.path.display(), file.findings))
        .collect();
    assert!(
        false_positives.is_empty(),
        "benign false positives: {false_positives:#?}"
    );
    println!("benign corpus: {} files, 0 false positives", paths.len());
}

#[test]
fn synthetic_threat_corpus_meets_detection_target_across_engines() {
    let mut records = Vec::new();
    let mut cases = threats(&mut records);
    let yara = yara_rules();
    add_imported_format_cases(&mut cases, &yara);
    assert!(cases.len() >= 69, "expected at least 69 threat fixtures");
    let database = HashDatabase::new(records).unwrap();
    let scanner = scanner().with_database(database);
    let started = Instant::now();
    let mut detected = 0usize;
    let mut missed = Vec::new();
    let mut scanned = 0usize;
    let mut total_bytes = 0u64;

    for case in &cases {
        // Threat indicators stay in memory. Filesystem throughput is measured
        // separately with inert benign data, never decoded threat fixtures.
        let report = scanner.scan_bytes(&case.name, &case.bytes).unwrap();
        assert_eq!(report.summary.scanned, 1, "{}", case.name);
        assert_eq!(report.summary.errors, 0, "{}", case.name);
        assert_eq!(report.summary.skipped, 0, "{}", case.name);
        assert_eq!(report.files.len(), 1, "{}", case.name);
        let verdict = &report.files[0];
        assert_eq!(verdict.path.file_name(), Some(OsStr::new(&case.name)));
        scanned += report.summary.scanned;
        total_bytes += report.summary.bytes_scanned;
        let is_detected = match &case.detector {
            Detector::Finding(rule_id) => {
                verdict.status == FileStatus::Scanned
                    && verdict.score > 0
                    && verdict
                        .findings
                        .iter()
                        .any(|finding| finding.rule_id == *rule_id)
            }
            Detector::Yara(rule_name) => yara
                .rule(rule_name)
                .is_some_and(|rule| rule.matches(&case.bytes)),
            Detector::ImportedRule(rule_name) => yara
                .rule(rule_name)
                .is_some_and(|rule| rule.matches(&case.bytes)),
        };
        if is_detected {
            detected += 1;
        } else {
            missed.push(format!("{}: {:?}", case.name, verdict.findings));
        }
    }
    let elapsed = started.elapsed();

    let percentage = detected * 100 / cases.len();
    assert!(
        percentage == 100,
        "threat detection was {detected}/{} ({percentage}%); missed: {missed:#?}",
        cases.len()
    );
    println!(
        "synthetic threat corpus: {detected}/{} detected ({percentage}%)",
        cases.len()
    );
    assert_eq!(scanned, cases.len());
    let mib_per_second = total_bytes as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    assert!(mib_per_second.is_finite() && mib_per_second > 0.0);
    println!(
        "multi-format memory threat corpus: {mib_per_second:.2} MiB/s ({scanned} files, {total_bytes} bytes in {elapsed:?})"
    );
}

#[test]
fn modular_rulepack_benchmark_reports_positive_mib_per_second() {
    const SIZE: usize = 4 * 1024 * 1024;
    let rules = builtin_rules();
    let bytes = pseudo_random_bytes(SIZE, 0x25a5);

    let started = Instant::now();
    let matches = rules.scan(&bytes);
    let elapsed = started.elapsed();
    let mib_per_second = SIZE as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();

    assert!(mib_per_second.is_finite() && mib_per_second > 0.0);
    println!(
        "{}-rule matcher throughput: {mib_per_second:.2} MiB/s ({SIZE} bytes, {} matches)",
        rules.rules.len(),
        matches.len()
    );
}

#[test]
fn streaming_throughput_benchmark_reports_positive_mib_per_second() {
    const SIZE: usize = 8 * 1024 * 1024;
    let dir = TestDir::new("benchmark-throughput");
    let bytes: Vec<u8> = (0..=255).cycle().take(SIZE).collect();
    let path = dir.write("throughput.bin", &bytes);

    let mut expected_sha256 = None;
    for buffer_size in [64 * 1024, 256 * 1024, 1024 * 1024] {
        let scanner = Scanner::new(ScanConfig {
            threads: 2,
            read_buffer_size: buffer_size,
            ..ScanConfig::default()
        })
        .unwrap();
        let started = Instant::now();
        let report = scanner.scan(&path).unwrap();
        let elapsed = started.elapsed();
        let seconds = elapsed.as_secs_f64();
        let mib_per_second = SIZE as f64 / (1024.0 * 1024.0) / seconds;

        assert_eq!(report.summary.scanned, 1);
        assert_eq!(report.summary.bytes_scanned, SIZE as u64);
        assert!(seconds > 0.0);
        assert!(mib_per_second.is_finite() && mib_per_second > 0.0);
        let sha256 = report.files[0].hashes.as_ref().unwrap().sha256.clone();
        if let Some(expected) = &expected_sha256 {
            assert_eq!(&sha256, expected, "buffer size changed the file hash");
        } else {
            expected_sha256 = Some(sha256);
        }
        println!(
            "scanner throughput: {mib_per_second:.2} MiB/s (buffer {buffer_size} bytes, {SIZE} bytes in {elapsed:?})"
        );
    }
}

#[test]
fn wide_directory_throughput_reports_complete_results() {
    const FILES: usize = 1024;
    const FILE_SIZE: usize = 4096;
    let dir = TestDir::new("benchmark-wide-directory");
    let bytes = vec![b'x'; FILE_SIZE];
    for index in 0..FILES {
        dir.write(format!("branch-{}/file-{index:04}.bin", index % 32), &bytes);
    }

    let started = Instant::now();
    let report = scanner().scan(dir.path()).unwrap();
    let elapsed = started.elapsed();
    let total_bytes = (FILES * FILE_SIZE) as u64;
    let mib_per_second = total_bytes as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();

    assert_eq!(report.summary.scanned, FILES);
    assert_eq!(report.summary.bytes_scanned, total_bytes);
    assert_eq!(report.summary.errors, 0);
    assert_eq!(report.summary.skipped, 0);
    assert!(mib_per_second.is_finite() && mib_per_second > 0.0);
    println!(
        "wide-directory scan: {mib_per_second:.2} MiB/s ({FILES} files, {total_bytes} bytes in {elapsed:?})"
    );
}

#[test]
fn wide_archive_throughput_reports_complete_member_inspection() {
    const MEMBERS: usize = 1000;
    let dir = TestDir::new("benchmark-wide-archive");
    let entries: Vec<_> = (0..MEMBERS)
        .map(|index| {
            format_fixture::ZipEntry::stored(
                format!("documents/folder-{}/note-{index:04}.txt", index % 32),
                b"ordinary synthetic note",
            )
        })
        .collect();
    let inner_archive = format_fixture::zip(&entries);
    let archive = format_fixture::zip(&[format_fixture::ZipEntry::stored(
        "nested/inner.zip",
        &inner_archive,
    )]);
    let path = dir.write("wide.zip", &archive);

    let started = Instant::now();
    let report = scanner().scan(path).unwrap();
    let elapsed = started.elapsed();
    let mib_per_second = archive.len() as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();

    assert_eq!(report.summary.scanned, 1);
    assert_eq!(report.summary.bytes_scanned, archive.len() as u64);
    assert_eq!(report.summary.errors, 0);
    assert_eq!(report.files[0].score, 0);
    assert!(report.files[0].findings.is_empty());
    assert!(mib_per_second.is_finite() && mib_per_second > 0.0);
    println!(
        "wide nested-archive scan: {mib_per_second:.2} MiB/s ({MEMBERS} inner members, {} bytes in {elapsed:?})",
        archive.len()
    );
}
