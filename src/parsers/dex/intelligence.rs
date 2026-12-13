use super::{DexAnalysis, add_finding};

/// Return findings that require actual invoke instructions from parsed code
/// items, rather than declarations in method_ids alone.
pub(super) fn invocation_findings(
    methods: &[super::DexMethod],
    invoked: &[u32],
    table_offset: u64,
) -> Vec<(&'static str, u8, u64, &'static str)> {
    let find = |owner: &[u8], name: &[u8]| {
        let owner = decode(owner);
        let name = decode(name);
        methods.iter().enumerate().find(|(index, method)| {
            invoked.binary_search(&(*index as u32)).is_ok()
                && method.class_name.as_deref() == Some(owner.as_str())
                && method.name.as_deref() == Some(name.as_str())
        })
    };
    let runtime_exec = find(
        &[
            22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63, 97,
        ],
        &[63, 34, 63, 57],
    );
    let loader = find(
        &[
            22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 25, 54, 59,
            41, 41, 22, 53, 59, 62, 63, 40, 97,
        ],
        &[102, 51, 52, 51, 46, 100],
    );
    let class_load = find(
        &[
            22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 62, 63, 40,
            97,
        ],
        &[54, 53, 59, 62, 25, 54, 59, 41, 41],
    );
    let reflection_invoke = find(
        &[
            22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63,
            46, 50, 53, 62, 97,
        ],
        &[51, 52, 44, 53, 49, 63],
    );
    let decoder = find(
        &[
            22, 59, 52, 62, 40, 53, 51, 62, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110, 97,
        ],
        &[62, 63, 57, 53, 62, 63],
    );

    let mut findings = Vec::new();
    if let Some((index, _)) = runtime_exec {
        findings.push((
            "dex.bytecode.process_execution",
            25,
            table_offset + index as u64 * 8,
            "A validated DEX code item invokes the owner-qualified runtime process API; this is static call evidence and was not executed",
        ));
    }
    if let (Some((index, _)), Some(_)) = (loader, reflection_invoke) {
        findings.push((
            "dex.bytecode.dynamic_loader",
            35,
            table_offset + index as u64 * 8,
            "Validated DEX code items invoke a dynamic loader, class resolution and reflective invocation APIs; this is static capability evidence, not proof of a successful load",
        ));
    }
    if let (Some((index, _)), Some(_), Some(_)) = (loader, class_load, decoder) {
        findings.push((
            "dex.bytecode.encoded_loader",
            35,
            table_offset + index as u64 * 8,
            "Validated DEX code items invoke encoded-byte decoding, a dynamic loader and class resolution APIs; no data flow or execution is inferred",
        ));
    }
    findings
}

pub(super) fn inspect_methods(result: &mut DexAnalysis, table_offset: u64) {
    let find = |owner: &[u8], name: &[u8]| {
        let owner = decode(owner);
        let name = decode(name);
        result.methods.iter().position(|m| {
            m.class_name.as_deref() == Some(&owner) && m.name.as_deref() == Some(&name)
        })
    };
    let loader = find(
        &[
            22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 25, 54, 59,
            41, 41, 22, 53, 59, 62, 63, 40, 97,
        ],
        &[102, 51, 52, 51, 46, 100],
    );
    let load_class = find(
        &[
            22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63,
            40, 97,
        ],
        &[54, 53, 59, 62, 25, 54, 59, 41, 41],
    );
    let invoke = find(
        &[
            22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63,
            46, 50, 53, 62, 97,
        ],
        &[51, 52, 44, 53, 49, 63],
    );
    let memory_loader = find(
        &[
            22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 19, 52, 23, 63, 55, 53,
            40, 35, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40, 97,
        ],
        &[102, 51, 52, 51, 46, 100],
    );
    let base64_decode = find(
        &[
            22, 59, 52, 62, 40, 53, 51, 62, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110, 97,
        ],
        &[62, 63, 57, 53, 62, 63],
    );
    let execute = find(
        &[
            22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63, 97,
        ],
        &[63, 34, 63, 57],
    );
    let sms = find(
        &[
            22, 59, 52, 62, 40, 53, 51, 62, 117, 46, 63, 54, 63, 42, 50, 53, 52, 35, 117, 9, 55,
            41, 23, 59, 52, 59, 61, 63, 40, 97,
        ],
        &[41, 63, 52, 62, 14, 63, 34, 46, 23, 63, 41, 41, 59, 61, 63],
    );
    let accessibility = find(
        &[
            22, 59, 52, 62, 40, 53, 51, 62, 117, 59, 57, 57, 63, 41, 41, 51, 56, 51, 54, 51, 46,
            35, 41, 63, 40, 44, 51, 57, 63, 117, 27, 57, 57, 63, 41, 41, 51, 56, 51, 54, 51, 46,
            35, 9, 63, 40, 44, 51, 57, 63, 97,
        ],
        &[
            61, 63, 46, 8, 53, 53, 46, 19, 52, 27, 57, 46, 51, 44, 63, 13, 51, 52, 62, 53, 45,
        ],
    );
    let actions = find(
        &[
            22, 59, 52, 62, 40, 53, 51, 62, 117, 44, 51, 63, 45, 117, 59, 57, 57, 63, 41, 41, 51,
            56, 51, 54, 51, 46, 35, 117, 27, 57, 57, 63, 41, 41, 51, 56, 51, 54, 51, 46, 35, 20,
            53, 62, 63, 19, 52, 60, 53, 97,
        ],
        &[42, 63, 40, 60, 53, 40, 55, 27, 57, 46, 51, 53, 52],
    );
    let network = find(
        &[22, 48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 97],
        &[53, 42, 63, 52, 25, 53, 52, 52, 63, 57, 46, 51, 53, 52],
    );
    let admin_owner = [
        22, 59, 52, 62, 40, 53, 51, 62, 117, 59, 42, 42, 117, 59, 62, 55, 51, 52, 117, 30, 63, 44,
        51, 57, 63, 10, 53, 54, 51, 57, 35, 23, 59, 52, 59, 61, 63, 40, 97,
    ];
    let wipe_data = find(&admin_owner, &[45, 51, 42, 63, 30, 59, 46, 59]);
    let lock_now = find(&admin_owner, &[54, 53, 57, 49, 20, 53, 45]);
    let device_admin = wipe_data.or(lock_now);
    let web_settings = &[
        22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 9, 63, 46,
        46, 51, 52, 61, 41, 97,
    ];
    let javascript_enabled = find(
        web_settings,
        &[
            41, 63, 46, 16, 59, 44, 59, 9, 57, 40, 51, 42, 46, 31, 52, 59, 56, 54, 63, 62,
        ],
    );
    let universal_file_access = find(
        web_settings,
        &[
            41, 63, 46, 27, 54, 54, 53, 45, 15, 52, 51, 44, 63, 40, 41, 59, 54, 27, 57, 57, 63, 41,
            41, 28, 40, 53, 55, 28, 51, 54, 63, 15, 8, 22, 41,
        ],
    );
    let webview_load = find(
        &[
            22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 12, 51,
            63, 45, 97,
        ],
        &[54, 53, 59, 62, 15, 40, 54],
    );
    let tls_proceed = find(
        &[
            22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 9, 41, 54, 31, 40,
            40, 53, 40, 18, 59, 52, 62, 54, 63, 40, 97,
        ],
        &[42, 40, 53, 57, 63, 63, 62],
    );
    let native_bridge = result.methods.iter().position(|m| {
        m.class_name.as_deref()
            == Some(crate::masked!([
                22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 12,
                51, 63, 45, 97
            ]))
            && m.name.as_deref()
                == Some(crate::masked!([
                    59, 62, 62, 16, 59, 44, 59, 41, 57, 40, 51, 42, 46, 19, 52, 46, 63, 40, 60, 59,
                    57, 63
                ]))
    });
    let dexfile_owner = crate::masked!([
        22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 28, 51, 54, 63,
        97
    ]);
    let webview_post = find(
        &[
            22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 12, 51,
            63, 45, 97,
        ],
        &[42, 53, 41, 46, 15, 40, 54],
    );
    if let (Some(index), Some(_), Some(_)) = (webview_post, tls_proceed, native_bridge) {
        add_finding(
            result,
            "dex.api.webview_tls_post",
            35,
            Some(table_offset + index as u64 * 8),
            "WebView form posting coexists with certificate-error continuation and a native JavaScript bridge; method references establish capabilities, not observed behavior",
        );
    }
    let dexfile_load = result.methods.iter().position(|m| {
        m.class_name.as_deref() == Some(dexfile_owner) && m.name.as_deref() == Some("loadDex")
    });
    let dexfile_class = result.methods.iter().position(|m| {
        m.class_name.as_deref() == Some(dexfile_owner) && m.name.as_deref() == Some("loadClass")
    });
    if let (Some(index), Some(_), Some(_)) = (dexfile_load, dexfile_class, base64_decode) {
        add_finding(
            result,
            "dex.api.encoded_dexfile_loader",
            35,
            Some(table_offset + index as u64 * 8),
            "DEX-file loading and class resolution coexist with encoded-byte decoding references; this is a capability correlation, not proof of data flow",
        );
    }
    if let (Some(index), Some(_), Some(_)) = (memory_loader, base64_decode, load_class) {
        add_finding(
            result,
            "dex.api.encoded_memory_loader",
            35,
            Some(table_offset + index as u64 * 8),
            "In-memory DEX loader construction coexists with encoded-byte decoding and class loading references; this does not establish execution or data flow",
        );
    }
    if let (Some(index), Some(_), Some(_)) = (tls_proceed, native_bridge, webview_load) {
        add_finding(
            result,
            "dex.api.webview_tls_bridge",
            35,
            Some(table_offset + index as u64 * 8),
            "A WebView combines certificate-error continuation, a native JavaScript bridge and URL-loading method references",
        );
    }
    if let Some(index) = execute {
        add_finding(
            result,
            "dex.api.runtime_exec",
            30,
            Some(table_offset + index as u64 * 8),
            "A method reference resolves to the runtime process execution API",
        );
    }
    if let Some(index) = loader.filter(|_| load_class.is_some() || invoke.is_some()) {
        add_finding(
            result,
            "dex.api.dynamic_loader",
            30,
            Some(table_offset + index as u64 * 8),
            "Dynamic code-loader construction accompanies class loading or reflective invocation",
        );
    }
    if let (Some(index), Some(_)) = (sms, network) {
        add_finding(
            result,
            "dex.api.sms_network",
            25,
            Some(table_offset + index as u64 * 8),
            "SMS sending and outbound network connection method references occur together",
        );
    }
    if let (Some(index), Some(_), Some(_)) = (accessibility, actions, network) {
        add_finding(
            result,
            "dex.api.accessibility_control",
            30,
            Some(table_offset + index as u64 * 8),
            "Accessibility tree acquisition and UI action methods accompany outbound network access",
        );
    }
    if let Some(index) = device_admin {
        add_finding(
            result,
            "dex.api.device_admin_control",
            15,
            Some(table_offset + index as u64 * 8),
            "A method reference resolves to a device-administrator lock or data-wipe API",
        );
    }
    if let (Some(index), Some(_), Some(_)) =
        (javascript_enabled, universal_file_access, webview_load)
    {
        add_finding(
            result,
            "dex.api.webview_bridge",
            35,
            Some(table_offset + index as u64 * 8),
            "A WebView combines JavaScript, universal file-origin access and URL loading APIs",
        );
    }
    for index in [
        execute,
        loader,
        load_class,
        invoke,
        sms,
        accessibility,
        actions,
        network,
        device_admin,
        javascript_enabled,
        universal_file_access,
        webview_load,
        tls_proceed,
        native_bridge,
        memory_loader,
        base64_decode,
        dexfile_load,
        dexfile_class,
        webview_post,
    ]
    .into_iter()
    .flatten()
    {
        let method = &result.methods[index];
        if let (Some(owner), Some(name)) = (&method.class_name, &method.name)
            && !result.findings.is_empty()
        {
            let api = format!("{owner}->{name}");
            if !result.dangerous_apis.contains(&api) {
                result.dangerous_apis.push(api);
            }
        }
    }
}

pub(super) fn inspect_permissions(result: &mut DexAnalysis) {
    let sms = result
        .permissions
        .iter()
        .any(|p| p == "read_sms" || p == "send_sms");
    let accessibility = result
        .permissions
        .iter()
        .any(|p| p == "bind_accessibility_service");
    let code = result.findings.iter().any(|f| {
        matches!(
            f.rule_id.as_str(),
            "apk.dex.api.dynamic_loader"
                | "apk.dex.api.encoded_memory_loader"
                | "apk.dex.api.sms_network"
                | "apk.dex.api.accessibility_control"
        )
    });
    if sms && accessibility && code {
        add_finding(
            result,
            "dex.permission.sms",
            15,
            None,
            "SMS permission accompanies accessibility privileges and a corroborating code capability",
        );
        add_finding(
            result,
            "dex.permission.accessibility",
            15,
            None,
            "Accessibility privileges accompany SMS access and a corroborating code capability",
        );
        add_finding(
            result,
            "dex.apk.credential_interception",
            25,
            None,
            "APK combines SMS and accessibility privileges with loading, messaging or UI-control code",
        );
    }

    let boot_receiver = result
        .permissions
        .iter()
        .any(|permission| permission == "receive_boot_completed");
    let package_install = result
        .permissions
        .iter()
        .any(|permission| permission == "request_install_packages");
    let runtime_exec = result
        .findings
        .iter()
        .any(|finding| finding.rule_id.ends_with("dex.api.runtime_exec"));
    if boot_receiver && package_install && runtime_exec {
        add_finding(
            result,
            "dex.permission.persistent_installer",
            30,
            None,
            "Boot-time activation and package-install permission accompany a process-execution capability",
        );
    }

    let device_admin_permission = result.permissions.iter().any(|permission| {
        permission
            == crate::masked!([
                56, 51, 52, 62, 5, 62, 63, 44, 51, 57, 63, 5, 59, 62, 55, 51, 52
            ])
    });
    let device_admin_code = result
        .findings
        .iter()
        .any(|finding| finding.rule_id.ends_with("dex.api.device_admin_control"));
    if device_admin_permission && device_admin_code {
        add_finding(
            result,
            "dex.permission.device_admin_control",
            20,
            None,
            "APK requests device-administrator privileges and references a lock or data-wipe control API",
        );
    }
}

fn decode(encoded: &[u8]) -> String {
    encoded.iter().map(|b| char::from(b ^ 0x5a)).collect()
}
