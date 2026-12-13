use super::*;
use crate::parsers::test_support::deep::{dex, xor};
use crate::parsers::test_support::{ZipEntry, zip};

fn with_invocations(bytes: &[u8], indexes: &[u16]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let old_data_off = u32le(&bytes, 108) as usize;
    let string_off = u32le(&bytes, 60) as usize;
    let string_count = u32le(&bytes, 56) as usize;
    bytes.splice(old_data_off..old_data_off, vec![0; 32]);
    for index in 0..string_count {
        let pointer = u32le(&bytes, string_off + index * 4);
        bytes[string_off + index * 4..string_off + index * 4 + 4]
            .copy_from_slice(&(pointer + 32).to_le_bytes());
    }
    let data_off = old_data_off + 32;
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    let code_off = bytes.len();
    for value in [0u16, 0, 0, 0] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&((indexes.len() * 3 + 1) as u32).to_le_bytes());
    for index in indexes {
        bytes.extend_from_slice(&0x71u16.to_le_bytes());
        bytes.extend_from_slice(&index.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
    }
    bytes.extend_from_slice(&0x000eu16.to_le_bytes());
    let class_data_off = bytes.len();
    bytes.extend_from_slice(&[0, 0, 1, 0, 0, 1]);
    let mut remaining = code_off as u32;
    while remaining >= 0x80 {
        bytes.push((remaining as u8 & 0x7f) | 0x80);
        remaining >>= 7;
    }
    bytes.push(remaining as u8);

    let class_off = old_data_off;
    let method_off = u32le(&bytes, 92) as usize;
    let class_index = u32::from(u16le(&bytes, method_off));
    bytes[class_off..class_off + 4].copy_from_slice(&class_index.to_le_bytes());
    bytes[class_off + 4..class_off + 8].copy_from_slice(&1u32.to_le_bytes());
    bytes[class_off + 8..class_off + 12].copy_from_slice(&0u32.to_le_bytes());
    bytes[class_off + 20..class_off + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[class_off + 24..class_off + 28].copy_from_slice(&(class_data_off as u32).to_le_bytes());
    let file_size = bytes.len() as u32;
    let data_size = (bytes.len() - data_off) as u32;
    bytes[32..36].copy_from_slice(&file_size.to_le_bytes());
    bytes[96..100].copy_from_slice(&1u32.to_le_bytes());
    bytes[100..104].copy_from_slice(&(class_off as u32).to_le_bytes());
    bytes[104..108].copy_from_slice(&data_size.to_le_bytes());
    bytes[108..112].copy_from_slice(&(data_off as u32).to_le_bytes());
    bytes
}

fn android_manifest(permissions: &[&str]) -> String {
    let mut manifest =
        String::from("<manifest xmlns:android='http://schemas.android.com/apk/res/android'>");
    for permission in permissions {
        manifest.push_str("<uses-permission android:name='");
        manifest.push_str(permission);
        manifest.push_str("'/>");
    }
    manifest.push_str("</manifest>");
    manifest
}

pub(super) fn loading_methods() -> Vec<(String, String)> {
    vec![
        (
            xor(&[
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 25, 54,
                59, 41, 41, 22, 53, 59, 62, 63, 40, 97,
            ]),
            xor(&[102, 51, 52, 51, 46, 100]),
        ),
        (
            xor(&[
                22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23,
                63, 46, 50, 53, 62, 97,
            ]),
            xor(&[51, 52, 44, 53, 49, 63]),
        ),
    ]
}

#[test]
fn dynamic_loading_uses_resolved_methods_and_needs_corroboration() {
    let methods = loading_methods();
    for missing in 0..=methods.len() {
        let references: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, (o, n))| (o.as_str(), n.as_str()))
            .collect();
        let a = DexAnalyzer::analyze(&dex(&references, &[])).unwrap();
        assert!(a.complete);
        assert_eq!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "dex.api.dynamic_loader"),
            missing == methods.len()
        );
        if missing < methods.len() {
            assert_eq!(a.score, 0);
            assert!(a.findings.is_empty());
        }
    }
    let mut spoofed = methods.clone();
    spoofed[0].0 = crate::masked!([
        22, 60, 51, 34, 46, 47, 40, 63, 117, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63,
        40, 97
    ])
    .into();
    let references: Vec<_> = spoofed
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect();
    assert_eq!(
        DexAnalyzer::analyze(&dex(&references, &[])).unwrap().score,
        0
    );
    let literals: Vec<_> = methods
        .iter()
        .flat_map(|(o, n)| [o.as_str(), n.as_str()])
        .collect();
    let a = DexAnalyzer::analyze(&dex(&[], &literals)).unwrap();
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
}

#[test]
fn webview_file_origin_bridge_needs_all_three_method_roles() {
    let settings = xor(&[
        22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 9, 63, 46,
        46, 51, 52, 61, 41, 97,
    ]);
    let view = xor(&[
        22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 12, 51, 63,
        45, 97,
    ]);
    let methods = [
        (
            settings.as_str(),
            xor(&[
                41, 63, 46, 16, 59, 44, 59, 9, 57, 40, 51, 42, 46, 31, 52, 59, 56, 54, 63, 62,
            ]),
        ),
        (
            settings.as_str(),
            xor(&[
                41, 63, 46, 27, 54, 54, 53, 45, 15, 52, 51, 44, 63, 40, 41, 59, 54, 27, 57, 57, 63,
                41, 41, 28, 40, 53, 55, 28, 51, 54, 63, 15, 8, 22, 41,
            ]),
        ),
        (view.as_str(), xor(&[54, 53, 59, 62, 15, 40, 54])),
    ];
    for missing in 0..=methods.len() {
        let references: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != missing)
            .map(|(_, (owner, name))| (*owner, name.as_str()))
            .collect();
        let analysis = DexAnalyzer::analyze(&dex(&references, &[])).unwrap();
        assert_eq!(
            analysis
                .findings
                .iter()
                .any(|finding| finding.rule_id == "dex.api.webview_bridge"),
            missing == methods.len()
        );
        if missing < methods.len() {
            assert_eq!(analysis.score, 0);
        } else {
            assert_webview_apk_parity(&dex(&references, &[]), "apk.dex.api.webview_bridge");
        }
    }
    let literals: Vec<_> = methods
        .iter()
        .flat_map(|(owner, name)| [*owner, name.as_str()])
        .collect();
    let analysis = DexAnalyzer::analyze(&dex(&[], &literals)).unwrap();
    assert_eq!(analysis.score, 0);
    assert!(analysis.findings.is_empty());
}

#[test]
fn device_admin_capability_is_owner_qualified_and_permission_correlated() {
    let owner = xor(&[
        22, 59, 52, 62, 40, 53, 51, 62, 117, 59, 42, 42, 117, 59, 62, 55, 51, 52, 117, 30, 63, 44,
        51, 57, 63, 10, 53, 54, 51, 57, 35, 23, 59, 52, 59, 61, 63, 40, 97,
    ]);
    let wipe = xor(&[45, 51, 42, 63, 30, 59, 46, 59]);
    let lock = xor(&[54, 53, 57, 49, 20, 53, 45]);
    let methods = [
        (owner.as_str(), wipe.as_str()),
        (owner.as_str(), lock.as_str()),
    ];

    let full = methods.to_vec();
    let standalone = DexAnalyzer::analyze(&dex(&full, &[])).unwrap();
    assert!(
        standalone
            .findings
            .iter()
            .any(|finding| { finding.rule_id == "dex.api.device_admin_control" })
    );

    let permission = crate::masked!([
        59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 56, 51, 52,
        62, 5, 62, 63, 44, 51, 57, 63, 5, 59, 62, 55, 51, 52
    ]);
    for (has_permission, references, expected) in [
        (false, full.clone(), false),
        (true, Vec::new(), false),
        (true, full.clone(), true),
    ] {
        let manifest = if has_permission {
            android_manifest(&[permission])
        } else {
            android_manifest(&[])
        };
        let package = zip(&[
            ZipEntry::stored("AndroidManifest.xml", manifest.as_bytes()),
            ZipEntry::stored("classes.dex", &dex(&references, &[])),
        ]);
        let result = DexAnalyzer::analyze(&package).unwrap();
        assert_eq!(
            result
                .findings
                .iter()
                .any(|finding| { finding.rule_id == "dex.permission.device_admin_control" }),
            expected
        );
        if references.is_empty() {
            assert_eq!(result.score, 0);
        }
    }

    let lookalike = xor(&[
        22, 60, 51, 34, 46, 47, 40, 63, 117, 59, 42, 42, 117, 59, 62, 55, 51, 52, 117, 30, 63, 44,
        51, 57, 63, 10, 53, 54, 51, 57, 35, 23, 59, 52, 59, 61, 63, 40, 97,
    ]);
    let negative = DexAnalyzer::analyze(&dex(&[(lookalike.as_str(), wipe.as_str())], &[])).unwrap();
    assert_eq!(negative.score, 0);
    assert!(negative.findings.is_empty());
}

#[test]
fn accessibility_network_abuse_requires_all_three_method_roles() {
    let methods = [
        (
            xor(&[
                22, 59, 52, 62, 40, 53, 51, 62, 117, 59, 57, 57, 63, 41, 41, 51, 56, 51, 54, 51,
                46, 35, 41, 63, 40, 44, 51, 57, 63, 117, 27, 57, 57, 63, 41, 41, 51, 56, 51, 54,
                51, 46, 35, 9, 63, 40, 44, 51, 57, 63, 97,
            ]),
            xor(&[
                61, 63, 46, 8, 53, 53, 46, 19, 52, 27, 57, 46, 51, 44, 63, 13, 51, 52, 62, 53, 45,
            ]),
        ),
        (
            xor(&[
                22, 59, 52, 62, 40, 53, 51, 62, 117, 44, 51, 63, 45, 117, 59, 57, 57, 63, 41, 41,
                51, 56, 51, 54, 51, 46, 35, 117, 27, 57, 57, 63, 41, 41, 51, 56, 51, 54, 51, 46,
                35, 20, 53, 62, 63, 19, 52, 60, 53, 97,
            ]),
            xor(&[42, 63, 40, 60, 53, 40, 55, 27, 57, 46, 51, 53, 52]),
        ),
        (
            xor(&[22, 48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 97]),
            xor(&[53, 42, 63, 52, 25, 53, 52, 52, 63, 57, 46, 51, 53, 52]),
        ),
    ];
    for missing in 0..=methods.len() {
        let references: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, (o, n))| (o.as_str(), n.as_str()))
            .collect();
        let a = DexAnalyzer::analyze(&dex(&references, &[])).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "dex.api.accessibility_control"),
            missing == methods.len()
        );
        if missing < methods.len() {
            assert_eq!(a.score, 0);
            assert!(a.findings.is_empty());
        }
    }
}

#[test]
fn invalid_type_method_and_prototype_references_are_explicit() {
    let methods = loading_methods();
    let references: Vec<_> = methods
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect();
    let original = dex(&references, &[]);
    let types = u32le(&original, 68) as usize;
    let method = u32le(&original, 92) as usize;
    for (offset, width) in [(types, 4), (method, 2), (method + 2, 2), (method + 4, 4)] {
        let mut b = original.clone();
        b[offset..offset + width].fill(0xff);
        assert_eq!(
            DexAnalyzer::analyze(&b).unwrap_err().kind,
            AnalysisErrorKind::Malformed
        );
    }
    let mut many = original.clone();
    many[88..92].copy_from_slice(&65_536u32.to_le_bytes());
    assert_eq!(
        DexAnalyzer::analyze(&many).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn overlapping_string_references_have_an_aggregate_decode_budget() {
    let text = "z".repeat(4096);
    let literals = vec![text.as_str(); 2200];
    let b = dex(&[], &literals);
    assert_eq!(
        DexAnalyzer::analyze(&b).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    assert!(uleb(&[0xff, 0xff, 0xff, 0xff, 0x7f], 0).is_none());
}

#[test]
fn dex_truncations_and_mutations_never_panic() {
    let methods = loading_methods();
    let references: Vec<_> = methods
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect();
    let b = dex(&references, &[]);
    for end in 0..b.len() {
        let _ = DexAnalyzer::analyze(&b[..end]);
    }
    for at in 0..b.len() {
        let mut mutated = b.clone();
        mutated[at] ^= 0xff;
        let _ = DexAnalyzer::analyze(&mutated);
    }
}

#[test]
fn repeated_long_method_names_have_an_aggregate_resolution_budget() {
    let methods = vec![("Lfixture/Tool;", "run"); 129];
    let long_name = "z".repeat(65_536);
    let mut bytes = dex(&methods, &[&long_name]);
    let table = u32le(&bytes, 92) as usize;
    let name_index = (methods.len() * 2 + 1) as u32;
    for index in 0..methods.len() {
        bytes[table + index * 8 + 4..table + index * 8 + 8]
            .copy_from_slice(&name_index.to_le_bytes());
    }
    let error = DexAnalyzer::analyze(&bytes).unwrap_err();
    assert_eq!(error.kind, AnalysisErrorKind::LimitExceeded);
    assert!(error.message.contains("method text"));
}

#[test]
fn apk_expansion_ratio_and_stored_size_disagreement_are_explicit() {
    use crate::parsers::test_support::{ZipEntry, zip};
    let original = zip(&[ZipEntry::stored("AndroidManifest.xml", b"<manifest/>")]);
    let mut ratio = original.clone();
    ratio[22..26].copy_from_slice(&1_000_000u32.to_le_bytes());
    assert_eq!(
        DexAnalyzer::analyze(&ratio).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    let mut mismatch = original;
    mismatch[22..26].copy_from_slice(&12u32.to_le_bytes());
    assert_eq!(
        DexAnalyzer::analyze(&mismatch).unwrap_err().kind,
        AnalysisErrorKind::Malformed
    );
}

#[test]
fn duplicate_apk_manifest_or_dex_members_are_incomplete_and_never_merge_metadata() {
    let code = dex(&[], &[]);
    let duplicate_manifests = zip(&[
        ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
        ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
        ZipEntry::stored("classes.dex", &code),
    ]);
    let result = DexAnalyzer::analyze(&duplicate_manifests).unwrap();
    assert!(!result.complete);
    assert!(result.permissions.is_empty());
    assert_eq!(result.score, 0);
    assert!(
        result
            .findings
            .iter()
            .any(|finding| { finding.rule_id == "dex.apk.ambiguous_manifest" })
    );

    let duplicate_dex = zip(&[
        ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
        ZipEntry::stored("classes.dex", &code),
        ZipEntry::stored("classes.dex", &code),
    ]);
    let result = DexAnalyzer::analyze(&duplicate_dex).unwrap();
    assert!(!result.complete);
    assert_eq!(result.score, 0);
    assert!(
        result
            .findings
            .iter()
            .any(|finding| { finding.rule_id == "dex.apk.duplicate_dex_member" })
    );
}

#[test]
fn networked_sms_requires_both_qualified_method_roles() {
    let owner = xor(&[
        22, 59, 52, 62, 40, 53, 51, 62, 117, 46, 63, 54, 63, 42, 50, 53, 52, 35, 117, 9, 55, 41,
        23, 59, 52, 59, 61, 63, 40, 97,
    ]);
    let send = xor(&[41, 63, 52, 62, 14, 63, 34, 46, 23, 63, 41, 41, 59, 61, 63]);
    let methods = [
        (owner.as_str(), send.as_str()),
        ("Ljava/net/URL;", "openConnection"),
    ];
    for missing in 0..=methods.len() {
        let references: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, m)| *m)
            .collect();
        let a = DexAnalyzer::analyze(&dex(&references, &[])).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "dex.api.sms_network"),
            missing == methods.len()
        );
        if missing < methods.len() {
            assert_eq!(a.score, 0);
        }
    }
}

#[test]
fn apk_interception_requires_each_permission_and_code_evidence_and_clears_member_offsets() {
    use crate::parsers::test_support::{ZipEntry, zip};
    let methods = loading_methods();
    let references: Vec<_> = methods
        .iter()
        .map(|(o, n)| (o.as_str(), n.as_str()))
        .collect();
    let sms = crate::masked!([
        59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 8, 31, 27,
        30, 5, 9, 23, 9
    ]);
    let accessibility = crate::masked!([
        59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 24, 19, 20,
        30, 5, 27, 25, 25, 31, 9, 9, 19, 24, 19, 22, 19, 14, 3, 5, 9, 31, 8, 12, 19, 25, 31
    ]);
    for missing in 0..=3 {
        let mut permissions = Vec::new();
        if missing != 0 {
            permissions.push(sms);
        }
        if missing != 1 {
            permissions.push(accessibility);
        }
        let manifest = android_manifest(&permissions);
        let code = dex(if missing == 2 { &[] } else { &references }, &[]);
        let apk = zip(&[
            ZipEntry::stored("AndroidManifest.xml", manifest.as_bytes()),
            ZipEntry::deflated("classes.dex", &code),
        ]);
        let a = DexAnalyzer::analyze(&apk).unwrap();
        assert!(a.complete);
        assert_eq!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "dex.apk.credential_interception"),
            missing == 3
        );
        assert!(a.findings.iter().all(|f| f.offset.is_none()));
        if missing == 2 {
            assert_eq!(a.score, 0);
            assert!(a.findings.is_empty());
        }
    }
}

#[test]
fn apk_persistent_installer_needs_boot_install_and_runtime_execution_roles() {
    let runtime = (
        xor(&[
            22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63, 97,
        ]),
        xor(&[63, 34, 63, 57]),
    );
    let boot_name = crate::masked!([
        59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 8, 31, 25,
        31, 19, 12, 31, 5, 24, 21, 21, 14, 5, 25, 21, 23, 10, 22, 31, 14, 31, 30
    ]);
    let install_name = crate::masked!([
        59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 8, 31, 11,
        15, 31, 9, 14, 5, 19, 20, 9, 14, 27, 22, 22, 5, 10, 27, 25, 17, 27, 29, 31, 9
    ]);
    for missing in 0..3 {
        let mut permissions = Vec::new();
        if missing != 0 {
            permissions.push(boot_name);
        }
        if missing != 1 {
            permissions.push(install_name);
        }
        let manifest = android_manifest(&permissions);
        let references = if missing == 2 {
            Vec::new()
        } else {
            vec![(runtime.0.as_str(), runtime.1.as_str())]
        };
        let code = dex(&references, &[]);
        let package = zip(&[
            ZipEntry::stored("AndroidManifest.xml", manifest.as_bytes()),
            ZipEntry::stored("classes.dex", &code),
        ]);
        let result = DexAnalyzer::analyze(&package).unwrap();
        assert!(
            !result
                .findings
                .iter()
                .any(|f| f.rule_id == "dex.permission.persistent_installer")
        );
    }

    let manifest = android_manifest(&[boot_name, install_name]);
    let code = dex(&[(runtime.0.as_str(), runtime.1.as_str())], &[]);
    let package = zip(&[
        ZipEntry::stored("AndroidManifest.xml", manifest.as_bytes()),
        ZipEntry::deflated("classes.dex", &code),
    ]);
    let result = DexAnalyzer::analyze(&package).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "dex.permission.persistent_installer")
    );

    let ordinary = zip(&[
        ZipEntry::stored("AndroidManifest.xml", manifest.as_bytes()),
        ZipEntry::stored("classes.dex", &dex(&[], &[])),
    ]);
    let result = DexAnalyzer::analyze(&ordinary).unwrap();
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn tls_native_bridge_needs_each_owner_qualified_role_and_has_real_table_offsets() {
    use crate::parsers::test_support::deep::tls_bridge_methods;
    let methods = tls_bridge_methods();
    for missing in 0..=methods.len() {
        let refs: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, (o, n))| (o.as_str(), n.as_str()))
            .collect();
        let bytes = dex(&refs, &[]);
        let result = DexAnalyzer::analyze(&bytes).unwrap();
        assert!(result.complete);
        let finding = result
            .findings
            .iter()
            .find(|f| f.rule_id == "dex.api.webview_tls_bridge");
        assert_eq!(finding.is_some(), missing == methods.len());
        if let Some(finding) = finding {
            let table = u32::from_le_bytes(bytes[92..96].try_into().unwrap());
            assert_eq!(finding.offset, Some(u64::from(table)));
            assert_eq!(result.dangerous_apis.len(), 3);
            assert_webview_apk_parity(&bytes, "apk.dex.api.webview_tls_bridge");
        } else {
            assert_eq!(result.score, 0);
            assert!(result.findings.is_empty());
        }
    }
    for changed in 0..methods.len() {
        let mut methods = methods.clone();
        methods[changed].0 = "Lfixture/Lookalike;".to_owned();
        let refs: Vec<_> = methods
            .iter()
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .collect();
        assert_eq!(DexAnalyzer::analyze(&dex(&refs, &[])).unwrap().score, 0);
    }
    let literals: Vec<_> = methods
        .iter()
        .flat_map(|(o, n)| [o.as_str(), n.as_str()])
        .collect();
    assert_eq!(DexAnalyzer::analyze(&dex(&[], &literals)).unwrap().score, 0);
}

#[test]
fn code_item_invocations_distinguish_used_apis_from_constant_pool_only() {
    let class_loader = xor(&[
        22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 62, 63, 40, 97,
    ]);
    let reflective = xor(&[
        22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63, 46,
        50, 53, 62, 97,
    ]);
    let decoder = xor(&[
        22, 59, 52, 62, 40, 53, 51, 62, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110, 97,
    ]);
    let runtime = xor(&[
        22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63, 97,
    ]);
    let roles = [
        loading_methods()[0].clone(),
        (class_loader, xor(&[54, 53, 59, 62, 25, 54, 59, 41, 41])),
        (reflective, xor(&[51, 52, 44, 53, 49, 63])),
        (decoder, xor(&[62, 63, 57, 53, 62, 63])),
        (runtime, xor(&[63, 34, 63, 57])),
    ];
    let references: Vec<_> = roles
        .iter()
        .map(|(owner, name)| (owner.as_str(), name.as_str()))
        .collect();
    let pool_only = DexAnalyzer::analyze(&dex(&references, &[])).unwrap();
    assert!(
        !pool_only
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("dex.bytecode."))
    );

    let called = with_invocations(&dex(&references, &[]), &[0, 1, 2, 3, 4]);
    let analysis = DexAnalyzer::analyze(&called).unwrap();
    for rule in [
        "dex.bytecode.process_execution",
        "dex.bytecode.dynamic_loader",
        "dex.bytecode.encoded_loader",
    ] {
        assert!(
            analysis
                .findings
                .iter()
                .any(|finding| finding.rule_id == rule),
            "missing {rule}: {:?}",
            analysis.findings
        );
    }

    let missing = with_invocations(&dex(&references, &[]), &[0, 1]);
    let analysis = DexAnalyzer::analyze(&missing).unwrap();
    assert!(
        !analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "dex.bytecode.dynamic_loader")
    );
    assert!(
        !analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "dex.bytecode.encoded_loader")
    );

    let mut bad_index = with_invocations(&dex(&references, &[]), &[0]);
    let code_off = {
        let class_data = u32le(&bad_index, u32le(&bad_index, 100) as usize + 24) as usize;
        let (_, p) = uleb(&bad_index, class_data + 4).unwrap();
        let (_, p) = uleb(&bad_index, p).unwrap();
        uleb(&bad_index, p).unwrap().0 as usize
    };
    bad_index[code_off + 18..code_off + 20].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(DexAnalyzer::analyze(&bad_index).is_err());
}

fn assert_webview_apk_parity(code: &[u8], rule: &str) {
    let standalone = DexAnalyzer::analyze(code).unwrap();
    let apk = zip(&[
        ZipEntry::stored("AndroidManifest.xml", b"<manifest/>"),
        ZipEntry::deflated("classes.dex", code),
        ZipEntry::deflated("classes2.dex", code),
    ]);
    let packaged = DexAnalyzer::analyze(&apk).unwrap();
    assert!(packaged.complete);
    assert_eq!(packaged.score, 35);
    assert_eq!(packaged.score, standalone.score);
    assert_eq!(packaged.findings.len(), 1);
    assert_eq!(packaged.findings[0].rule_id, rule);
    assert_eq!(packaged.findings[0].offset, None);
}
