use super::*;

#[test]
fn bare_iocs_support_all_dot_markers_ports_and_protocol_relative_authorities() {
    let source = "🌐 endpoint==MiXeD(.)invalid[:]8443/path?q=decoy.invalid //cdn{.}invalid/asset@decoy2.invalid 203{.}0(.)113[.]8 [2001:db8::8][:]443 root.invalid. user@same.invalid";
    let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    for (kind, value, raw) in [
        (IocKind::Domain, "mixed.invalid", "MiXeD"),
        (IocKind::Domain, "cdn.invalid", "cdn"),
        (IocKind::Ipv4, "203.0.113.8", "203"),
        (IocKind::Ipv6, "2001:db8::8", "2001"),
        (IocKind::Domain, "root.invalid", "root"),
        (IocKind::Domain, "same.invalid", "same"),
    ] {
        let ioc = result
            .iocs
            .iter()
            .find(|ioc| ioc.kind == kind && ioc.value == value)
            .unwrap_or_else(|| panic!("missing {value}: {:?}", result.iocs));
        assert_eq!(ioc.offset, Some(source.find(raw).unwrap() as u64));
    }
    assert!(!result.iocs.iter().any(|ioc| ioc.value.starts_with("decoy")));
    assert!(result.complete);
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn invalid_bare_authorities_and_separate_fragments_cannot_fabricate_hosts() {
    for source in [
        "bad.invalid:65536",
        "bad.invalid[:]-1",
        "bad.invalid:+80",
        "bad.invalid:garbage",
        "[2001:db8::8]suffix",
        "[2001:db8::8]:65536",
        "[2001:db8::8",
        "'one' '.' 'invalid'",
        "one(.) invalid",
        "one{.} invalid",
        "999{.}999{.}999{.}999",
        "one..invalid",
        "-one.invalid",
    ] {
        let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
        assert!(result.iocs.is_empty(), "{source}: {:?}", result.iocs);
        assert_eq!(result.score, 0);
    }
}

#[test]
fn richer_iocs_preserve_decoded_provenance_deduplication_and_shared_bounds() {
    let source = "wss[:]//channel[.]invalid/socket(a) //bare(.)invalid/path [2001:db8::46][:]8443";
    let direct = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    let decoded = ScriptAnalyzer::analyze(
        encode(source.as_bytes()).as_bytes(),
        ScriptLanguage::Unknown,
    );
    for expected in &direct.iocs {
        let actual = decoded
            .iocs
            .iter()
            .find(|ioc| ioc.kind == expected.kind && ioc.value == expected.value)
            .unwrap();
        assert!(actual.offset.is_none());
    }
    assert_eq!(direct.score, 0);
    assert_eq!(decoded.score, 0);
    let source = format!(
        "{} last{{.}}invalid",
        "same(.)invalid same{.}invalid same[.]invalid ".repeat(300)
    );
    let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    assert!(result.complete);
    assert_eq!(result.iocs.len(), 2);
    let source = (0..MAX_IOCS + 1)
        .map(|i| format!("host{i}(.)invalid "))
        .collect::<String>();
    let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    assert!(!result.complete);
    assert_eq!(result.iocs.len(), MAX_IOCS);
    assert_eq!(result.score, 0);
    assert_eq!(
        result
            .findings
            .iter()
            .filter(|f| f.rule_id == "script.analysis.limit")
            .count(),
        1
    );
}

#[test]
fn email_iocs_normalize_domains_preserve_provenance_and_share_limits() {
    let source = "'Ops.Team+alerts@EXAMPLE.invalid', mailto:desk@example.invalid; https://user@accounts.invalid/path; bad..local@example.invalid user@@example.invalid Ops.Team+alerts@example.invalid.";
    let direct = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    let emails: Vec<_> = direct
        .iocs
        .iter()
        .filter(|ioc| ioc.kind == IocKind::Email)
        .collect();
    assert_eq!(
        emails
            .iter()
            .map(|ioc| ioc.value.as_str())
            .collect::<Vec<_>>(),
        ["Ops.Team+alerts@example.invalid", "desk@example.invalid"]
    );
    assert_eq!(
        emails[0].offset,
        Some(source.find("Ops.Team").unwrap() as u64)
    );
    assert_eq!(emails[1].offset, Some(source.find("desk@").unwrap() as u64));
    assert!(direct.complete);
    assert_eq!(direct.score, 0);

    let encoded = encode(source.as_bytes());
    let decoded =
        ScriptAnalyzer::analyze(format!("'{encoded}'").as_bytes(), ScriptLanguage::Unknown);
    for email in emails {
        let recovered = decoded
            .iocs
            .iter()
            .find(|ioc| ioc.kind == IocKind::Email && ioc.value == email.value)
            .unwrap();
        assert_eq!(recovered.offset, None);
    }

    let many = (0..MAX_IOCS + 1)
        .map(|index| format!("user{index}@host.invalid "))
        .collect::<String>();
    let bounded = ScriptAnalyzer::analyze(many.as_bytes(), ScriptLanguage::Unknown);
    assert!(!bounded.complete);
    assert!(bounded.iocs.len() <= MAX_IOCS);
}

#[test]
fn richer_iocs_survive_every_prefix_and_deterministic_utf8_mutation() {
    let source = "🌐 wss[:]//u@host[.]invalid/a(b)[c] //bare{.}invalid/path [2001:db8::46][:]443";
    for end in 0..=source.len() {
        let result = ScriptAnalyzer::analyze(&source.as_bytes()[..end], ScriptLanguage::Unknown);
        assert!(result.iocs.len() <= MAX_IOCS);
        if !source.is_char_boundary(end) {
            assert!(result.iocs.iter().all(|ioc| ioc.offset.is_none()));
        }
    }
    for index in 0..source.len() {
        let mut bytes = source.as_bytes().to_vec();
        bytes[index] ^= 0xff;
        let result = ScriptAnalyzer::analyze(&bytes, ScriptLanguage::Unknown);
        assert!(result.iocs.len() <= MAX_IOCS);
        assert!(result.iocs.iter().all(|ioc| ioc.offset.is_none()));
    }
}

#[test]
fn defanged_bare_hosts_ipv6_and_userinfo_keep_exact_offsets_without_affecting_scores() {
    let source = "é 🌐 endpoint='HXXPS[:]//same.invalid@MiXeD[.]invalid[:]8443/a[.]b?q=[.]' same.invalid@same.invalid [::1] [2001:db8::3]:443 203[.]0[.]113[.]9 bare[.]invalid";
    let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    let expect = |kind, value: &str, at: usize| {
        let ioc = result
            .iocs
            .iter()
            .find(|ioc| ioc.kind == kind && ioc.value == value)
            .unwrap_or_else(|| panic!("missing {value}: {:?}", result.iocs));
        assert_eq!(ioc.offset, Some(at as u64), "{value}");
    };
    expect(
        IocKind::Url,
        "https://same.invalid@MiXeD.invalid:8443/a[.]b?q=[.]",
        source.find("HXXPS").unwrap(),
    );
    expect(
        IocKind::Domain,
        "mixed.invalid",
        source.find("MiXeD").unwrap(),
    );
    expect(
        IocKind::Domain,
        "same.invalid",
        source.rfind("same.invalid").unwrap(),
    );
    expect(IocKind::Ipv6, "::1", source.find("::1").unwrap());
    expect(IocKind::Ipv6, "2001:db8::3", source.find("2001").unwrap());
    expect(IocKind::Ipv4, "203.0.113.9", source.find("203").unwrap());
    expect(
        IocKind::Domain,
        "bare.invalid",
        source.find("bare").unwrap(),
    );
    assert!(result.complete);
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());

    let mut wide = vec![0xff, 0xfe];
    wide.extend(source.encode_utf16().flat_map(u16::to_le_bytes));
    let transformed = ScriptAnalyzer::analyze(&wide, ScriptLanguage::Unknown);
    assert_eq!(transformed.iocs.len(), result.iocs.len());
    assert!(transformed.iocs.iter().all(|ioc| ioc.offset.is_none()));
}

#[test]
fn ioc_count_and_value_limits_are_explicit_unscored_and_duplicate_aware() {
    for source in [
        (0..MAX_IOCS + 1)
            .map(|index| format!("host{index}.invalid "))
            .collect::<String>(),
        format!(
            "https://host.invalid/{} https://last.invalid",
            "x".repeat(4096)
        ),
    ] {
        let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
        assert!(!result.complete);
        assert!(result.iocs.len() <= MAX_IOCS);
        assert!(
            result
                .iocs
                .iter()
                .all(|ioc| ioc.value.len() <= super::super::network::MAX_URL_BYTES)
        );
        assert_eq!(result.score, 0);
        assert_eq!(
            result
                .findings
                .iter()
                .filter(|finding| finding.rule_id == "script.analysis.limit")
                .count(),
            1
        );
    }
    let source = format!(
        "{} https://last.invalid",
        "https://same.invalid ".repeat(300)
    );
    let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    assert!(result.complete);
    assert_eq!(result.urls.len(), 2);
    assert_eq!(result.iocs.len(), 4);
    let source = (0..MAX_IOCS)
        .map(|index| format!("host{index}.invalid "))
        .collect::<String>();
    assert!(ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown).complete);
}

pub(super) fn encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for shift in [18, 12, 6, 0] {
            out.push(ALPHABET[((n >> shift) & 63) as usize] as char);
        }
        for i in 0..3 - chunk.len() {
            let at = out.len() - 1 - i;
            out.replace_range(at..at + 1, "=");
        }
    }
    out
}

#[test]
fn malformed_unicode_escapes_and_utf16_never_panic() {
    for source in [r"\xé", r"\x1€", r"\u12💣", r"\u€", "😀[char]é", "'é'+'😀'"] {
        let analysis = ScriptAnalyzer::analyze(source.as_bytes(), "js");
        assert_eq!(analysis.score, 0, "{source}: {:?}", analysis.findings);
    }
    for bytes in [
        &b"\xff\xfe\x01"[..],
        &b"\xfe\xff\xd8\0"[..],
        &[0xff, 0, 0x80],
    ] {
        ScriptAnalyzer::analyze(bytes, "ps1");
    }
}

#[test]
fn escapes_rescan_whole_literals_without_joining_unrelated_strings() {
    let benign = br#"const a='\x49'; const b='\x45'; const c='\x58';"#;
    assert_eq!(ScriptAnalyzer::analyze(benign, "js").score, 0);
    let a = ScriptAnalyzer::analyze(
        crate::masked_bytes!([
            126, 42, 59, 35, 54, 53, 59, 62, 103, 125, 6, 34, 110, 99, 31, 2, 122, 126, 46, 63, 34,
            46, 125
        ]),
        "ps1",
    );
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.invoke_expression")
    );
    assert!(a.findings.iter().any(|f| f.rule_id == "script.char_code"));
    assert!(a.findings.iter().all(|f| f.offset.is_none()));
    let benign = crate::masked_bytes!([
        57, 53, 52, 41, 46, 122, 54, 51, 46, 63, 40, 59, 54, 103, 125, 6, 6, 34, 110, 99, 31, 2,
        125, 97
    ]);
    assert_eq!(ScriptAnalyzer::analyze(benign, "js").score, 0);
}

#[test]
fn routine_scripts_urls_decoding_and_comments_are_not_threats() {
    for (language, source) in [
        (
            "ps1",
            crate::masked!([
                19, 52, 44, 53, 49, 63, 119, 13, 63, 56, 8, 63, 43, 47, 63, 41, 46, 122, 125, 50,
                46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54,
                51, 62, 117, 41, 46, 59, 46, 47, 41, 125, 122, 119, 21, 47, 46, 28, 51, 54, 63,
                122, 41, 46, 59, 46, 47, 41, 116, 48, 41, 53, 52
            ]),
        ),
        (
            "ps1",
            crate::masked!([
                126, 56, 35, 46, 63, 41, 122, 103, 122, 1, 25, 53, 52, 44, 63, 40, 46, 7, 96, 96,
                28, 40, 53, 55, 24, 59, 41, 63, 108, 110, 9, 46, 40, 51, 52, 61, 114, 125, 9, 29,
                12, 41, 56, 29, 98, 61, 62, 104, 99, 35, 56, 29, 11, 50, 125, 115
            ]),
        ),
        (
            "ps1",
            crate::masked!([
                9, 46, 59, 40, 46, 119, 10, 40, 53, 57, 63, 41, 41, 122, 52, 53, 46, 63, 42, 59,
                62, 116, 63, 34, 63
            ]),
        ),
        (
            "ps1",
            crate::masked!([
                9, 63, 46, 119, 23, 42, 10, 40, 63, 60, 63, 40, 63, 52, 57, 63, 122, 119, 30, 51,
                41, 59, 56, 54, 63, 8, 63, 59, 54, 46, 51, 55, 63, 23, 53, 52, 51, 46, 53, 40, 51,
                52, 61, 122, 126, 60, 59, 54, 41, 63
            ]),
        ),
        (
            "ps1",
            crate::masked!([
                121, 122, 19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122,
                126, 46, 63, 34, 46, 80, 102, 121, 122, 19, 31, 2, 122, 126, 46, 63, 34, 46, 122,
                121, 100, 80, 13, 40, 51, 46, 63, 119, 21, 47, 46, 42, 47, 46, 122, 125, 40, 63,
                59, 62, 35, 125
            ]),
        ),
        (
            "py",
            crate::masked!([
                51, 55, 42, 53, 40, 46, 122, 41, 47, 56, 42, 40, 53, 57, 63, 41, 41, 80, 41, 47,
                56, 42, 40, 53, 57, 63, 41, 41, 116, 40, 47, 52, 114, 1, 125, 61, 51, 46, 125, 118,
                122, 125, 41, 46, 59, 46, 47, 41, 125, 7, 115
            ]),
        ),
        (
            "py",
            "import requests\nresponse = requests.get('https://example.invalid/status')",
        ),
        (
            "py",
            crate::masked!([
                121, 122, 63, 34, 63, 57, 114, 56, 59, 41, 63, 108, 110, 116, 56, 108, 110, 62, 63,
                57, 53, 62, 63, 114, 125, 9, 29, 12, 41, 56, 29, 98, 61, 62, 104, 99, 35, 56, 29,
                11, 50, 125, 115, 115, 80, 42, 40, 51, 52, 46, 114, 125, 40, 63, 59, 62, 35, 125,
                115
            ]),
        ),
        (
            "js",
            "const bytes = atob('SGVsbG8gd29ybGQh'); console.log(bytes);",
        ),
        (
            "js",
            crate::masked!([
                57, 53, 52, 41, 46, 122, 54, 63, 46, 46, 63, 40, 122, 103, 122, 9, 46, 40, 51, 52,
                61, 116, 60, 40, 53, 55, 25, 50, 59, 40, 25, 53, 62, 63, 114, 108, 111, 115, 97,
                122, 57, 53, 52, 41, 46, 122, 45, 53, 40, 62, 122, 103, 122, 125, 50, 63, 54, 54,
                53, 125, 122, 113, 122, 125, 122, 45, 53, 40, 54, 62, 125, 97
            ]),
        ),
        ("js", r"const letter = '\u0041'; const face = '\x42';"),
        (
            "js",
            crate::masked!([
                117, 117, 122, 63, 44, 59, 54, 114, 125, 46, 63, 34, 46, 125, 115, 80, 117, 112,
                122, 63, 44, 59, 54, 114, 59, 46, 53, 56, 114, 125, 46, 63, 34, 46, 125, 115, 115,
                122, 112, 117, 122, 57, 53, 52, 41, 53, 54, 63, 116, 54, 53, 61, 114, 125, 40, 63,
                59, 62, 35, 125, 115, 97
            ]),
        ),
        (
            "cmd",
            crate::masked!([
                26, 63, 57, 50, 53, 122, 53, 60, 60, 80, 41, 57, 50, 46, 59, 41, 49, 41, 122, 117,
                43, 47, 63, 40, 35, 80, 57, 63, 40, 46, 47, 46, 51, 54, 122, 119, 50, 59, 41, 50,
                60, 51, 54, 63, 122, 40, 63, 42, 53, 40, 46, 116, 46, 34, 46, 122, 9, 18, 27, 104,
                111, 108
            ]),
        ),
        (
            "vbs",
            crate::masked!([
                9, 63, 46, 122, 60, 41, 53, 122, 103, 122, 25, 40, 63, 59, 46, 63, 21, 56, 48, 63,
                57, 46, 114, 120, 9, 57, 40, 51, 42, 46, 51, 52, 61, 116, 28, 51, 54, 63, 9, 35,
                41, 46, 63, 55, 21, 56, 48, 63, 57, 46, 120, 115
            ]),
        ),
        ("html", "<a href='https://203.0.113.7/help'>Help</a>"),
    ] {
        let a = ScriptAnalyzer::analyze(source.as_bytes(), language);
        assert_eq!(a.score, 0, "{language}: {source}: {:?}", a.findings);
        assert!(a.findings.is_empty(), "{source}: {:?}", a.findings);
        assert!(a.complete, "{source}");
    }
}

#[test]
fn aliases_and_fallback_patterns_match_at_identifier_boundaries() {
    let a = ScriptAnalyzer::analyze(
        crate::masked_bytes!([
            19, 31, 2, 122, 126, 57, 53, 62, 63, 97, 122, 9, 46, 59, 40, 46, 119, 10, 40, 53, 57,
            63, 41, 41, 122, 52, 53, 46, 63, 42, 59, 62
        ]),
        "ps1",
    );
    for rule in ["script.invoke_expression", "script.process_launch"] {
        assert!(a.findings.iter().any(|f| f.rule_id == rule), "{rule}");
    }
    let a = ScriptAnalyzer::analyze(
        crate::masked_bytes!([
            63, 34, 63, 57, 114, 40, 63, 43, 47, 63, 41, 46, 41, 116, 61, 63, 46, 114, 125, 50, 46,
            46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54, 51, 62,
            125, 115, 116, 46, 63, 34, 46, 115
        ]),
        "py",
    );
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.network_client")
    );
    assert!(a.findings.iter().any(|f| f.rule_id == "script.python_exec"));
    let a = ScriptAnalyzer::analyze(b"const iexplorer = 'ready'; const evaluation = 1;", "js");
    assert_eq!(a.score, 0);
}

#[test]
fn bidi_controls_require_an_execution_primitive_and_comments_are_ignored() {
    let control = '\u{202e}';
    let suspicious = format!(
        "{0}{control}{1}",
        crate::masked!([
            13, 40, 51, 46, 63, 119, 21, 47, 46, 42, 47, 46, 122, 125, 41, 59, 60, 63, 122
        ]),
        crate::masked!([
            122, 46, 63, 34, 46, 125, 97, 122, 19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41,
            41, 51, 53, 52, 122, 126, 57, 53, 62, 63
        ])
    );
    let a = ScriptAnalyzer::analyze(suspicious.as_bytes(), "ps1");
    assert!(
        a.findings
            .iter()
            .any(|finding| finding.rule_id == "script.unicode_control_execution")
    );
    assert!(
        a.findings
            .iter()
            .filter(|finding| finding.rule_id == "script.unicode_control_execution")
            .all(|finding| finding.offset.is_none())
    );

    let control_only = format!("Write-Output 'safe {control} text'");
    assert_eq!(
        ScriptAnalyzer::analyze(control_only.as_bytes(), "ps1").score,
        0
    );
    let execution_only = crate::masked!([
        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 57, 53, 62,
        63
    ]);
    assert!(
        ScriptAnalyzer::analyze(execution_only.as_bytes(), "ps1")
            .findings
            .iter()
            .all(|finding| finding.rule_id != "script.unicode_control_execution")
    );

    let comment = format!(
        "{0}{control}{1}",
        crate::masked!([121, 122, 50, 51, 62, 62, 63, 52, 122]),
        crate::masked!([
            122, 19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 57,
            53, 62, 63, 80, 13, 40, 51, 46, 63, 119, 21, 47, 46, 42, 47, 46, 122, 40, 63, 59, 62,
            35
        ])
    );
    assert!(
        ScriptAnalyzer::analyze(comment.as_bytes(), "ps1")
            .findings
            .iter()
            .all(|finding| finding.rule_id != "script.unicode_control_execution")
    );
}

#[test]
fn deobfuscated_commands_and_iocs_have_no_original_byte_offsets() {
    let payload = crate::masked_bytes!([
        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 125, 50, 46, 46,
        42, 41, 96, 117, 117, 104, 106, 105, 116, 106, 116, 107, 107, 105, 116, 109, 117, 42, 59,
        35, 54, 53, 59, 62, 125
    ]);
    let source = format!("$payload='{}'", encode(payload));
    let a = ScriptAnalyzer::analyze(source.as_bytes(), "ps1");
    assert!(a.findings.iter().any(|f| f.rule_id == "script.base64"));
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.invoke_expression")
    );
    assert!(a.findings.iter().all(|f| f.offset.is_none()));
    assert!(a.iocs.iter().all(|ioc| ioc.offset.is_none()));
    let wide: Vec<u8> = payload.iter().flat_map(|&b| [b, 0]).collect();
    let a = ScriptAnalyzer::analyze(&wide, "ps1");
    assert!(a.score > 0);
    assert!(a.findings.iter().all(|f| f.offset.is_none()));
    assert!(a.iocs.iter().all(|ioc| ioc.offset.is_none()));
}

#[test]
fn concatenation_groups_reset_and_recovered_commands_are_rescanned() {
    let source = crate::masked_bytes!([
        125, 19, 52, 44, 125, 113, 125, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52,
        125, 97, 122, 125, 50, 63, 54, 54, 53, 125, 113, 125, 45, 53, 40, 54, 62, 125, 97, 122,
        125, 63, 125, 113, 125, 44, 59, 54, 114, 125
    ]);
    let a = ScriptAnalyzer::analyze(source, "ps1");
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.concatenation")
    );
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.invoke_expression")
    );
    assert!(a.findings.iter().any(|f| f.rule_id == "script.eval"));
    assert!(a.decoded_sources.iter().any(|s| s
        == crate::masked!([
            19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52
        ])));
    assert!(a.decoded_sources.iter().any(|s| s == "helloworld"));
}

#[test]
fn strong_behavior_combinations_require_all_indicators() {
    for (source, rule) in [
        (
            crate::masked!([
                9, 63, 46, 119, 23, 42, 10, 40, 63, 60, 63, 40, 63, 52, 57, 63, 122, 119, 30, 51,
                41, 59, 56, 54, 63, 8, 63, 59, 54, 46, 51, 55, 63, 23, 53, 52, 51, 46, 53, 40, 51,
                52, 61, 122, 126, 46, 40, 47, 63
            ]),
            "script.defender_disable",
        ),
        (
            crate::masked!([
                1, 27, 55, 41, 51, 15, 46, 51, 54, 41, 7, 122, 59, 55, 41, 51, 19, 52, 51, 46, 28,
                59, 51, 54, 63, 62, 122, 9, 63, 46, 12, 59, 54, 47, 63
            ]),
            "script.amsi_tamper",
        ),
        (
            crate::masked!([
                40, 47, 52, 62, 54, 54, 105, 104, 122, 57, 53, 55, 41, 44, 57, 41, 116, 62, 54, 54,
                118, 122, 23, 51, 52, 51, 30, 47, 55, 42
            ]),
            "script.credential_dump",
        ),
        (
            crate::masked!([
                19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 57,
                54, 51, 63, 52, 46, 116, 30, 53, 45, 52, 54, 53, 59, 62, 9, 46, 40, 51, 52, 61,
                114, 125, 50, 46, 46, 42, 41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51,
                52, 44, 59, 54, 51, 62, 125, 115
            ]),
            "script.download_execute",
        ),
    ] {
        let a = ScriptAnalyzer::analyze(source.as_bytes(), "ps1");
        assert!(
            a.findings.iter().any(|f| f.rule_id == rule),
            "{source}: {:?}",
            a.findings
        );
    }
    let a = ScriptAnalyzer::analyze(
        crate::masked_bytes!([
            9, 63, 46, 119, 23, 42, 10, 40, 63, 60, 63, 40, 63, 52, 57, 63, 122, 119, 30, 51, 41,
            59, 56, 54, 63, 8, 63, 59, 54, 46, 51, 55, 63, 23, 53, 52, 51, 46, 53, 40, 51, 52, 61,
            122, 126, 60, 59, 54, 41, 63
        ]),
        "ps1",
    );
    assert_eq!(a.score, 0);
}

#[test]
fn recursive_depth_candidate_and_input_limits_are_explicit_and_bounded() {
    let mut text = crate::masked!([
        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 46, 63, 34,
        46
    ])
    .to_owned();
    for _ in 0..MAX_DECODE_DEPTH + 1 {
        text = encode(text.as_bytes());
    }
    let a = ScriptAnalyzer::analyze(text.as_bytes(), "ps1");
    assert!(!a.complete);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.analysis.limit")
    );
    assert!(a.decoded_layers <= MAX_DECODE_DEPTH);

    let text = (0..MAX_TRANSFORMS + 20)
        .map(|i| encode(format!("Write-Output 'message {i}'").as_bytes()))
        .collect::<Vec<_>>()
        .join(";");
    let a = ScriptAnalyzer::analyze(text.as_bytes(), "ps1");
    assert!(!a.complete);
    assert_eq!(a.score, 0);
    assert!(a.decoded_sources.len() <= MAX_TRANSFORMS);
    assert!(a.decoded_sources.iter().map(String::len).sum::<usize>() <= MAX_DECODED_BYTES);
    assert!(a.findings.len() <= MAX_FINDINGS);

    let mut bytes = vec![b' '; MAX_SCRIPT_BYTES];
    assert!(ScriptAnalyzer::analyze(&bytes, "ps1").complete);
    bytes.push(b' ');
    let a = ScriptAnalyzer::analyze(&bytes, "ps1");
    assert!(!a.complete);
    assert_eq!(a.score, 0);
}

#[test]
fn rejects_invalid_base64_padding_and_accepts_unpadded_payloads() {
    for text in [
        "SGVsbG8gd29ybGQh====",
        "SGVs=bG8gd29ybGQh",
        "SGVsbG8gd29ybGR=",
    ] {
        assert!(decode::decode_base64(text).is_none(), "{text}");
    }
    let encoded = encode(crate::masked_bytes!([
        19, 52, 44, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 122, 126, 46, 63, 34,
        46
    ]));
    let a = ScriptAnalyzer::analyze(encoded.trim_end_matches('=').as_bytes(), "ps1");
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "script.invoke_expression")
    );
}

#[test]
fn deterministic_script_mutations_never_panic_or_exceed_output_budgets() {
    let original = crate::masked!([
        170, 197, 194, 218, 122, 125, 6, 34, 153, 243, 125, 122, 125, 1, 57, 50, 59, 40, 7, 109,
        105, 113, 1, 57, 50, 59, 40, 7, 108, 99, 113, 1, 57, 50, 59, 40, 7, 98, 98, 125, 122, 125,
        19, 52, 44, 125, 113, 125, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 125
    ])
    .as_bytes();
    for seed in 0..2048usize {
        let mut bytes = original.to_vec();
        let at = seed.wrapping_mul(17) % bytes.len();
        bytes[at] = seed as u8;
        bytes.truncate((seed % bytes.len()) + 1);
        let a = ScriptAnalyzer::analyze(&bytes, "ps1");
        assert!(a.findings.len() <= MAX_FINDINGS);
        assert!(a.iocs.len() <= MAX_IOCS);
    }
}

#[test]
fn maps_script_extensions_case_insensitively() {
    assert_eq!(
        ScriptLanguage::from_path("ps1"),
        Some(ScriptLanguage::PowerShell)
    );
    assert_eq!(
        ScriptLanguage::from_path("x.PS1"),
        Some(ScriptLanguage::PowerShell)
    );
    assert_eq!(
        ScriptLanguage::from_path("x.hta"),
        Some(ScriptLanguage::Hta)
    );
    assert_eq!(ScriptLanguage::from_path("x.txt"), None);
}

#[test]
fn detects_commands_iocs_and_entropy() {
    let source = crate::masked_bytes!([
        19, 31, 2, 122, 114, 20, 63, 45, 119, 21, 56, 48, 63, 57, 46, 122, 20, 63, 46, 116, 13, 63,
        56, 25, 54, 51, 63, 52, 46, 115, 116, 30, 53, 45, 52, 54, 53, 59, 62, 9, 46, 40, 51, 52,
        61, 114, 125, 50, 46, 46, 42, 41, 96, 117, 117, 104, 106, 105, 116, 106, 116, 107, 107,
        105, 116, 109, 117, 59, 116, 42, 41, 107, 125, 115, 97, 122, 126, 34, 103, 125, 59, 0, 99,
        123, 43, 10, 104, 26, 22, 55, 109, 121, 44, 8, 110, 126, 49, 14, 98, 127, 45, 2, 107, 4,
        52, 24, 108, 124, 57, 30, 105, 112, 63, 28, 106, 114, 61, 18, 111, 115, 48, 17, 98, 113,
        47, 12, 104, 103, 41, 3, 109, 101, 32, 11, 110, 125
    ]);
    let result = ScriptAnalyzer::analyze(source, "ps1");
    assert!(result.score > 0);
    assert!(result.urls.iter().any(|u| u.starts_with("https://")));
    assert_eq!(result.ips, vec!["203.0.113.7"]);
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "script.download_string")
    );
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "script.string_entropy")
    );
}

#[test]
fn extracts_normalized_defanged_urls_domains_and_both_ip_families() {
    let source = "endpoint=HXXPS[://]User@Host[.]invalid/a 203.0.113.6 [2001:db8::7] docs.invalid cdn.invalid:8443/path";
    let result = ScriptAnalyzer::analyze(source.as_bytes(), ScriptLanguage::Unknown);
    let find = |kind, value: &str| {
        result
            .iocs
            .iter()
            .find(|ioc| ioc.kind == kind && ioc.value == value)
            .unwrap_or_else(|| panic!("missing IOC {value}: {:?}", result.iocs))
    };
    let url = find(IocKind::Url, "https://User@Host.invalid/a");
    assert_eq!(url.offset, Some(source.find("HXXPS").unwrap() as u64));
    assert!(
        result
            .iocs
            .iter()
            .any(|ioc| { ioc.kind == IocKind::Domain && ioc.value == "host.invalid" })
    );
    assert!(
        result
            .iocs
            .iter()
            .any(|ioc| { ioc.kind == IocKind::Domain && ioc.value == "docs.invalid" })
    );
    assert!(
        result
            .iocs
            .iter()
            .any(|ioc| { ioc.kind == IocKind::Domain && ioc.value == "cdn.invalid" })
    );
    assert!(
        result
            .iocs
            .iter()
            .any(|ioc| { ioc.kind == IocKind::Ipv4 && ioc.value == "203.0.113.6" })
    );
    assert!(
        result
            .iocs
            .iter()
            .any(|ioc| { ioc.kind == IocKind::Ipv6 && ioc.value == "2001:db8::7" })
    );
}

#[test]
fn recursively_decodes_base64_payload() {
    let source = crate::masked_bytes!([
        42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 122, 119, 63, 52, 57, 122, 9, 11, 24, 28, 27, 28,
        61, 27, 19, 27, 27, 53, 27, 25, 57, 27, 59, 27, 24, 42, 27, 25, 57, 27, 17, 11, 27, 103
    ]);
    let result = ScriptAnalyzer::analyze(source, ScriptLanguage::PowerShell);
    assert_eq!(result.decoded_layers, 1);
    assert!(
        result
            .decoded_sources
            .iter()
            .any(|s| s.contains(crate::masked!([19, 31, 2])))
    );
    assert!(result.findings.iter().any(|f| f.rule_id == "script.base64"));
}

#[test]
fn finds_char_codes_and_concatenation_without_execution() {
    let source = crate::masked_bytes!([
        1, 57, 50, 59, 40, 7, 106, 34, 110, 99, 113, 1, 57, 50, 59, 40, 7, 106, 34, 110, 111, 113,
        1, 57, 50, 59, 40, 7, 106, 34, 111, 98, 97, 122, 125, 19, 52, 44, 125, 113, 125, 53, 49,
        63, 125, 113, 125, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53, 52, 125, 97, 122, 9, 46, 40,
        51, 52, 61, 116, 60, 40, 53, 55, 25, 50, 59, 40, 25, 53, 62, 63, 114, 107, 106, 106, 118,
        107, 107, 107, 118, 107, 107, 99, 118, 107, 107, 106, 115
    ]);
    let result = ScriptAnalyzer::analyze(source, "ps1");
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "script.char_code")
    );
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "script.concatenation")
    );
}

#[test]
fn benign_source_has_no_suspicious_findings() {
    let result = ScriptAnalyzer::analyze(b"print('hello world')\n", "py");
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn wave3_html_evidence_requires_active_elements_and_same_script() {
    for (source, id) in [
        (
            crate::masked!([
                102, 41, 57, 40, 51, 42, 46, 100, 52, 63, 45, 122, 24, 54, 53, 56, 114, 1, 59, 46,
                53, 56, 114, 44, 59, 54, 47, 63, 115, 7, 115, 102, 117, 41, 57, 40, 51, 42, 46,
                100
            ]),
            "html.blob_delivery",
        ),
        (
            crate::masked!([
                102, 41, 57, 40, 51, 42, 46, 100, 15, 8, 22, 116, 57, 40, 63, 59, 46, 63, 21, 56,
                48, 63, 57, 46, 15, 8, 22, 114, 56, 59, 41, 63, 108, 110, 115, 102, 117, 41, 57,
                40, 51, 42, 46, 100
            ]),
            "html.blob_delivery",
        ),
        (
            crate::masked!([
                102, 41, 57, 40, 51, 42, 46, 100, 52, 59, 44, 51, 61, 59, 46, 53, 40, 116, 55, 41,
                9, 59, 44, 63, 21, 40, 21, 42, 63, 52, 24, 54, 53, 56, 114, 59, 46, 53, 56, 114,
                44, 59, 54, 47, 63, 115, 115, 102, 117, 41, 57, 40, 51, 42, 46, 100
            ]),
            "html.blob_delivery",
        ),
        (
            crate::masked!([
                102, 27, 122, 30, 21, 13, 20, 22, 21, 27, 30, 122, 50, 40, 63, 60, 103, 125, 62,
                59, 46, 59, 124, 121, 111, 98, 97, 46, 63, 34, 46, 117, 42, 54, 59, 51, 52, 118,
                63, 34, 59, 55, 42, 54, 63, 125, 100, 34, 102, 117, 59, 100
            ]),
            "html.data_download",
        ),
        (
            crate::masked!([
                102, 55, 63, 46, 59, 122, 57, 53, 52, 46, 63, 52, 46, 103, 125, 106, 97, 122, 15,
                8, 22, 103, 62, 59, 46, 59, 96, 46, 63, 34, 46, 117, 42, 54, 59, 51, 52, 118, 63,
                34, 59, 55, 42, 54, 63, 125, 122, 50, 46, 46, 42, 119, 63, 43, 47, 51, 44, 103, 8,
                63, 60, 40, 63, 41, 50, 100
            ]),
            "html.data_refresh",
        ),
        (
            crate::masked!([
                102, 55, 63, 46, 59, 122, 50, 46, 46, 42, 119, 63, 43, 47, 51, 44, 103, 40, 63, 60,
                40, 63, 41, 50, 122, 57, 53, 52, 46, 63, 52, 46, 103, 125, 107, 97, 50, 46, 46, 42,
                41, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54, 51, 62, 117,
                125, 100
            ]),
            "html.web_refresh",
        ),
        (
            crate::masked!([
                102, 41, 44, 61, 122, 53, 52, 54, 53, 59, 62, 103, 125, 63, 34, 59, 55, 42, 54, 63,
                114, 115, 125, 100, 102, 117, 41, 44, 61, 100
            ]),
            "html.svg_active",
        ),
        (
            crate::masked!([
                102, 41, 44, 61, 100, 102, 41, 57, 40, 51, 42, 46, 100, 63, 34, 59, 55, 42, 54, 63,
                114, 115, 102, 117, 41, 57, 40, 51, 42, 46, 100, 102, 117, 41, 44, 61, 100
            ]),
            "html.svg_active",
        ),
    ] {
        let result = ScriptAnalyzer::analyze(source.as_bytes(), "html");
        assert!(
            result.findings.iter().any(|f| f.rule_id == id),
            "{id} {result:?}"
        );
    }
    for source in [
        crate::masked!([
            102, 123, 119, 119, 122, 102, 41, 44, 61, 122, 53, 52, 54, 53, 59, 62, 103, 125, 63,
            34, 59, 55, 42, 54, 63, 114, 115, 125, 100, 122, 119, 119, 100
        ]),
        crate::masked!([
            102, 41, 57, 40, 51, 42, 46, 100, 59, 46, 53, 56, 114, 44, 59, 54, 47, 63, 115, 102,
            117, 41, 57, 40, 51, 42, 46, 100, 102, 41, 57, 40, 51, 42, 46, 100, 52, 63, 45, 122,
            24, 54, 53, 56, 114, 115, 102, 117, 41, 57, 40, 51, 42, 46, 100
        ]),
        crate::masked!([
            102, 41, 57, 40, 51, 42, 46, 122, 46, 35, 42, 63, 103, 125, 59, 42, 42, 54, 51, 57, 59,
            46, 51, 53, 52, 117, 48, 41, 53, 52, 125, 100, 59, 46, 53, 56, 114, 44, 59, 54, 47, 63,
            115, 122, 52, 63, 45, 122, 24, 54, 53, 56, 114, 115, 102, 117, 41, 57, 40, 51, 42, 46,
            100
        ]),
        crate::masked!([
            102, 41, 57, 40, 51, 42, 46, 100, 117, 112, 122, 59, 46, 53, 56, 114, 44, 59, 54, 47,
            63, 115, 122, 112, 117, 52, 63, 45, 122, 24, 54, 53, 56, 114, 115, 102, 117, 41, 57,
            40, 51, 42, 46, 100
        ]),
        "<svg><path/></svg>",
    ] {
        let result = ScriptAnalyzer::analyze(source.as_bytes(), "html");
        assert!(
            !result
                .findings
                .iter()
                .any(|f| f.rule_id.starts_with("html.")),
            "{result:?}"
        );
    }
}

#[test]
fn wave3_staging_recovers_nested_automation_as_data() {
    for extension in ["hta", "wsf"] {
        let result = ScriptAnalyzer::analyze(
            crate::masked!([
                102, 41, 57, 40, 51, 42, 46, 100, 120, 12, 48, 28, 21, 59, 55, 20, 46, 56, 18, 62,
                49, 11, 32, 12, 15, 3, 15, 62, 13, 57, 104, 16, 30, 11, 2, 12, 12, 56, 54, 0, 107,
                9, 106, 31, 99, 10, 11, 103, 103, 120, 102, 117, 41, 57, 40, 51, 42, 46, 100
            ])
            .as_bytes(),
            extension,
        );
        assert!(
            result.decoded_layers >= 2
                && result
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "script.staged_shell"),
            "{result:?}"
        );
    }
}
