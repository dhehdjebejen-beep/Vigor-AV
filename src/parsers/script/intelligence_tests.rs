use super::tests::encode;
use super::*;
use crate::parsers::{
    deflate::crc32,
    test_support::{DYNAMIC, FIXED, ZipEntry, dynamic_data, stored_deflate, zip},
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn gzip_with(bytes: &[u8], compressed: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    out.extend_from_slice(compressed);
    out.extend_from_slice(&crc32(bytes).to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out
}
fn gzip(bytes: &[u8]) -> Vec<u8> {
    gzip_with(bytes, &stored_deflate(bytes))
}

#[test]
fn base64_gzip_hex_xor_base64_chain_recovers_commands_and_iocs() {
    let payload = crate::masked_bytes!([
        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 125, 50, 46, 46,
        42, 41, 96, 117, 117, 104, 106, 105, 116, 106, 116, 107, 107, 105, 116, 109, 117, 42, 59,
        35, 54, 53, 59, 62, 125
    ]);
    let encoded = encode(payload);
    let cipher: Vec<_> = encoded.bytes().map(|b| b ^ 0xa7).collect();
    let literal = format!("'{}' -bxor 0xa7", hex(&cipher));
    let source = format!("$blob='{}'", encode(&gzip(literal.as_bytes())));
    let a = ScriptAnalyzer::analyze(source.as_bytes(), "ps1");
    assert!(a.complete, "{:?}", a.findings);
    assert_eq!(a.decoded_layers, 5);
    for id in [
        "script.base64",
        "script.gzip",
        "script.hex",
        "script.xor",
        "script.invoke_expression",
    ] {
        assert!(
            a.findings.iter().any(|f| f.rule_id == id),
            "{id}: {:?}",
            a.findings
        );
    }
    assert_eq!(a.ips, ["203.0.113.7"]);
    assert!(a.findings.iter().all(|f| f.offset.is_none()));
    assert!(a.iocs.iter().all(|i| i.offset.is_none()));
    assert!(a.decoded_sources.iter().any(|s| s.as_bytes() == payload));
}

#[test]
fn byte_array_xor_forms_are_static_and_language_independent() {
    for (lang, payload) in [
        (
            "ps1",
            crate::masked!([
                19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 46,
                63, 34, 46
            ]),
        ),
        (
            "js",
            crate::masked!([
                63, 44, 59, 54, 114, 125, 42, 59, 35, 54, 53, 59, 62, 125, 115
            ]),
        ),
        (
            "py",
            crate::masked!([
                63, 34, 63, 57, 114, 125, 42, 59, 35, 54, 53, 59, 62, 125, 115
            ]),
        ),
    ] {
        let numbers = payload
            .bytes()
            .map(|b| (b ^ 37).to_string())
            .collect::<Vec<_>>()
            .join(",");
        let source = match lang {
            "ps1" => format!("[byte[]]@({numbers}) | ForEach-Object {{ $_ -bxor 37 }}"),
            "js" => format!("[{numbers}].map(b => b ^ 37)"),
            _ => format!("bytes(b ^ 37 for b in [{numbers}])"),
        };
        let a = ScriptAnalyzer::analyze(source.as_bytes(), lang);
        assert!(a.complete, "{source}: {:?}", a.findings);
        assert!(
            a.findings.iter().any(|f| f.rule_id == "script.xor"),
            "{source}: {:?}",
            a.findings
        );
        assert!(a.decoded_sources.iter().any(|s| s == payload));
    }
}

#[test]
fn hex_bytes_and_utf16_payloads_rescan_and_unrelated_literals_stay_separate() {
    let payload = crate::masked!([
        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 46, 63, 34,
        46
    ]);
    let wide: Vec<_> = payload.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for bytes in [payload.as_bytes(), wide.as_slice()] {
        let a = ScriptAnalyzer::analyze(format!("'{}'", hex(bytes)).as_bytes(), "ps1");
        assert!(a.findings.iter().any(|f| f.rule_id == "script.hex"));
    }
    let source = b"'496e766f'; '6b652d45787072657373696f6e'";
    assert_eq!(ScriptAnalyzer::analyze(source, "ps1").score, 0);
    for source in [
        "'0123456789abcdef0'",
        "[999,0x100,23]",
        "[0xGG,11]",
        "'0123456789abcdef' ^ 256",
        "'0123456789abcdef' ^ -1",
    ] {
        let a = ScriptAnalyzer::analyze(source.as_bytes(), "js");
        assert_eq!(a.score, 0, "{source}: {:?}", a.findings);
    }
}

#[test]
fn benign_encoding_chains_do_not_add_threat_scores() {
    let cipher: Vec<_> = b"Write-Output 'hello world'"
        .iter()
        .map(|b| b ^ 0xd3)
        .collect();
    let literal = format!("'{}' -bxor 0xd3", hex(&cipher));
    let source = format!("$payload='{}'", encode(&gzip(literal.as_bytes())));
    let a = ScriptAnalyzer::analyze(source.as_bytes(), "ps1");
    assert!(a.complete);
    assert_eq!(a.score, 0, "{:?}", a.findings);
    assert!(a.findings.is_empty());
    assert!(
        a.decoded_sources
            .iter()
            .any(|s| s == "Write-Output 'hello world'")
    );
    let encrypted: Vec<_> = crate::masked_bytes!([
        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 46, 63, 34,
        46
    ])
    .iter()
    .map(|b| b ^ 0xb3)
    .collect();
    for source in [
        format!("'{}'; $unrelated=3 -bxor 179", hex(&encrypted)),
        format!("# '{}' -bxor 179", hex(&encrypted)),
    ] {
        assert_eq!(ScriptAnalyzer::analyze(source.as_bytes(), "ps1").score, 0);
    }
}

#[test]
fn gzip_validates_optional_headers_crc_size_and_concatenated_members() {
    let data = b"hello hello hello!";
    let fixed = gzip_with(data, FIXED);
    assert_eq!(gzip::decode(&fixed, data.len()).unwrap(), data);
    let dynamic = dynamic_data();
    assert_eq!(
        gzip::decode(&gzip_with(&dynamic, DYNAMIC), dynamic.len()).unwrap(),
        dynamic
    );
    let mut named = fixed[..10].to_vec();
    named[3] = 2 | 4 | 8 | 16;
    named.extend_from_slice(&[3, 0, 1, 2, 3]);
    named.extend_from_slice(b"payload.ps1\0synthetic\0");
    named.extend_from_slice(&(crc32(&named) as u16).to_le_bytes());
    named.extend_from_slice(&fixed[10..]);
    assert_eq!(gzip::decode(&named, data.len()).unwrap(), data);
    for at in [3, 10, 38, named.len() - 8, named.len() - 4] {
        let mut bad = named.clone();
        bad[at] ^= 1;
        assert!(gzip::decode(&bad, data.len()).is_err(), "offset {at}");
    }
    let mut joined = fixed.clone();
    joined.extend_from_slice(&gzip(b" tail"));
    assert_eq!(
        gzip::decode(&joined, data.len() + 5).unwrap(),
        b"hello hello hello! tail"
    );
    joined.push(0);
    assert!(gzip::decode(&joined, 100).is_err());
    let empty = gzip(b"");
    assert!(gzip::decode(&empty.repeat(16), 0).is_ok());
    assert_eq!(
        gzip::decode(&empty.repeat(17), 0).unwrap_err().kind,
        crate::parsers::AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn malformed_and_overexpanding_gzip_are_explicit_and_never_score_by_themselves() {
    let mut corrupt = gzip(b"ordinary data");
    let trailer = corrupt.len() - 8;
    corrupt[trailer] ^= 1;
    for bytes in [&corrupt[..], &corrupt[..12]] {
        let a = ScriptAnalyzer::analyze(format!("'{}'", encode(bytes)).as_bytes(), "ps1");
        assert!(!a.complete);
        assert_eq!(a.score, 0, "{:?}", a.findings);
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "script.decode.malformed")
        );
    }
    // A forged small ISIZE cannot allow inflation past the actual byte budget.
    let mut bomb = gzip(&vec![b'A'; MAX_DECODED_BYTES + 1]);
    let end = bomb.len();
    bomb[end - 4..].fill(0);
    let a = ScriptAnalyzer::analyze(format!("'{}'", encode(&bomb)).as_bytes(), "ps1");
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.analysis.limit")
    );
    assert!(a.decoded_sources.iter().map(String::len).sum::<usize>() <= MAX_DECODED_BYTES);
    // Exercise the inflater output guard independently of encoded-input size.
    assert_eq!(
        gzip::decode(&gzip(b"abcdef"), 5).unwrap_err().kind,
        crate::parsers::AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn nested_archive_scripts_inherit_chain_detection_and_incompleteness() {
    let script = format!(
        "'{}'",
        encode(&gzip(crate::masked_bytes!([
            19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 46, 63,
            34, 46
        ])))
    );
    let a = crate::parsers::archive::ArchiveInspector::analyze(&zip(&[ZipEntry::stored(
        "nested.ps1",
        script.as_bytes(),
    )]))
    .unwrap();
    assert!(a.complete);
    assert!(a.findings.iter().any(|f| f.rule_id == "script.gzip"));
    let script = format!("'{}'", encode(&gzip(b"").repeat(17)));
    let a = crate::parsers::archive::ArchiveInspector::analyze(&zip(&[ZipEntry::stored(
        "nested.ps1",
        script.as_bytes(),
    )]))
    .unwrap();
    assert!(!a.complete);
    assert_eq!(a.score, 0);
}

#[test]
fn gzip_truncations_and_deterministic_mutations_never_panic() {
    let original = gzip(b"ordinary synthetic text");
    for end in 0..original.len() {
        let _ = gzip::decode(&original[..end], 1024);
    }
    for seed in 0..1024usize {
        let mut data = original.clone();
        let at = seed % data.len();
        data[at] ^= (seed / data.len() + 1) as u8;
        let _ = gzip::decode(&data, 1024);
        let source = format!("'{}'", encode(&data));
        let a = ScriptAnalyzer::analyze(source.as_bytes(), "ps1");
        assert!(a.findings.len() <= MAX_FINDINGS);
        assert!(a.decoded_sources.iter().map(String::len).sum::<usize>() <= MAX_DECODED_BYTES);
    }
}
