//! Corroborated static script capabilities and behavior combinations.
use super::{ScriptAnalysis, ScriptLanguage, push_finding, token_offset};
use std::collections::HashSet;

pub(super) fn analyze_commands(result: &mut ScriptAnalysis, text: &str, offset_base: usize) {
    let lower = text.to_ascii_lowercase();
    let mut patterns: Vec<(&str, &str, u8, &str)> = vec![
        (
            "invoke_expression",
            crate::masked!([
                51, 52, 44, 53, 49, 63, 119, 63, 34, 42, 40, 63, 41, 41, 51, 53, 52
            ]),
            18,
            "PowerShell evaluates dynamically constructed code",
        ),
        (
            "invoke_expression",
            crate::masked!([51, 63, 34]),
            14,
            crate::masked!([
                10, 53, 45, 63, 40, 9, 50, 63, 54, 54, 122, 19, 31, 2, 122, 59, 54, 51, 59, 41,
                122, 63, 44, 59, 54, 47, 59, 46, 63, 41, 122, 59, 122, 41, 46, 40, 51, 52, 61, 122,
                59, 41, 122, 57, 53, 62, 63
            ]),
        ),
        (
            "download_string",
            crate::masked!([62, 53, 45, 52, 54, 53, 59, 62, 41, 46, 40, 51, 52, 61]),
            16,
            "Downloads remote script content directly into a process",
        ),
        (
            "download_file",
            crate::masked!([62, 53, 45, 52, 54, 53, 59, 62, 60, 51, 54, 63]),
            12,
            "Downloads a remote file from script",
        ),
        (
            "web_request",
            crate::masked!([
                51, 52, 44, 53, 49, 63, 119, 45, 63, 56, 40, 63, 43, 47, 63, 41, 46
            ]),
            10,
            "PowerShell performs a web request",
        ),
        (
            "encoded_command",
            crate::masked!([119, 63, 52, 57, 53, 62, 63, 62, 57, 53, 55, 55, 59, 52, 62]),
            18,
            "PowerShell encoded command switch is present",
        ),
        (
            "encoded_command",
            "-enc ",
            14,
            "PowerShell abbreviated encoded command switch is present",
        ),
        (
            "from_base64",
            crate::masked!([
                60, 40, 53, 55, 56, 59, 41, 63, 108, 110, 41, 46, 40, 51, 52, 61
            ]),
            12,
            "Script explicitly decodes a Base64 payload",
        ),
        (
            "process_launch",
            crate::masked!([
                52, 63, 45, 119, 53, 56, 48, 63, 57, 46, 122, 52, 63, 46, 116, 45, 63, 56, 57, 54,
                51, 63, 52, 46
            ]),
            12,
            "PowerShell creates a network-capable WebClient",
        ),
        (
            "process_launch",
            crate::masked!([41, 46, 59, 40, 46, 119, 42, 40, 53, 57, 63, 41, 41]),
            8,
            "Script launches another process",
        ),
        (
            crate::masked!([40, 47, 52, 62, 54, 54, 105, 104]),
            crate::masked!([40, 47, 52, 62, 54, 54, 105, 104]),
            15,
            crate::masked!([
                22, 21, 22, 24, 51, 52, 41, 122, 40, 47, 52, 62, 54, 54, 105, 104, 122, 51, 52, 44,
                53, 57, 59, 46, 51, 53, 52, 122, 51, 41, 122, 42, 40, 63, 41, 63, 52, 46
            ]),
        ),
        (
            crate::masked!([40, 63, 61, 41, 44, 40, 105, 104]),
            crate::masked!([40, 63, 61, 41, 44, 40, 105, 104]),
            15,
            crate::masked!([
                22, 21, 22, 24, 51, 52, 41, 122, 40, 63, 61, 41, 44, 40, 105, 104, 122, 51, 52, 44,
                53, 57, 59, 46, 51, 53, 52, 122, 51, 41, 122, 42, 40, 63, 41, 63, 52, 46
            ]),
        ),
        (
            crate::masked!([55, 41, 50, 46, 59]),
            crate::masked!([55, 41, 50, 46, 59]),
            15,
            "HTA execution utility invocation is present",
        ),
        (
            crate::masked!([57, 63, 40, 46, 47, 46, 51, 54, 5, 62, 63, 57, 53, 62, 63]),
            crate::masked!([57, 63, 40, 46, 47, 46, 51, 54]),
            12,
            crate::masked!([
                57, 63, 40, 46, 47, 46, 51, 54, 122, 57, 59, 52, 122, 62, 63, 57, 53, 62, 63, 122,
                53, 40, 122, 41, 46, 59, 61, 63, 122, 42, 59, 35, 54, 53, 59, 62, 41
            ]),
        ),
        (
            crate::masked!([56, 51, 46, 41, 59, 62, 55, 51, 52]),
            crate::masked!([56, 51, 46, 41, 59, 62, 55, 51, 52]),
            12,
            crate::masked!([
                24, 19, 14, 9, 27, 62, 55, 51, 52, 122, 57, 59, 52, 122, 46, 40, 59, 52, 41, 60,
                63, 40, 122, 42, 59, 35, 54, 53, 59, 62, 41
            ]),
        ),
        (
            "shadow_copy_delete",
            crate::masked!([
                44, 41, 41, 59, 62, 55, 51, 52, 122, 62, 63, 54, 63, 46, 63, 122, 41, 50, 59, 62,
                53, 45, 41
            ]),
            18,
            "Shadow copies are deleted, a ransomware indicator",
        ),
        (
            crate::masked!([45, 41, 57, 40, 51, 42, 46, 5, 41, 50, 63, 54, 54]),
            crate::masked!([45, 41, 57, 40, 51, 42, 46, 116, 41, 50, 63, 54, 54]),
            14,
            "Windows Script Host shell access is requested",
        ),
        (
            "activex",
            crate::masked!([59, 57, 46, 51, 44, 63, 34, 53, 56, 48, 63, 57, 46]),
            14,
            "ActiveX can instantiate powerful COM objects",
        ),
        (
            "eval",
            crate::masked!([63, 44, 59, 54, 114]),
            12,
            "Dynamic eval execution is present",
        ),
        (
            "function_constructor",
            "new function(",
            12,
            "JavaScript constructs executable code dynamically",
        ),
        ("atob", "atob(", 8, "JavaScript Base64 decoding is present"),
        (
            crate::masked!([41, 47, 56, 42, 40, 53, 57, 63, 41, 41]),
            crate::masked!([41, 47, 56, 42, 40, 53, 57, 63, 41, 41]),
            10,
            "Python imports process execution facilities",
        ),
        (
            "os_system",
            crate::masked!([53, 41, 116, 41, 35, 41, 46, 63, 55]),
            12,
            "Python executes a shell command",
        ),
        (
            "python_exec",
            crate::masked!([63, 34, 63, 57, 114]),
            12,
            "Python dynamic execution is present",
        ),
        (
            "python_eval",
            crate::masked!([63, 44, 59, 54, 114]),
            10,
            "Python dynamic evaluation is present",
        ),
        (
            crate::masked!([56, 59, 41, 63, 108, 110, 5, 62, 63, 57, 53, 62, 63]),
            crate::masked!([
                56, 59, 41, 63, 108, 110, 116, 56, 108, 110, 62, 63, 57, 53, 62, 63
            ]),
            10,
            "Python decodes a Base64 payload",
        ),
        (
            "network_client",
            "urllib.request",
            8,
            "Python performs an outbound web request",
        ),
        (
            "network_client",
            "requests.get",
            8,
            "Python performs an outbound web request",
        ),
        (
            "char_obfuscation",
            "strreverse",
            8,
            "String reversal is commonly used to hide commands",
        ),
        (
            "char_obfuscation",
            "chr(",
            7,
            "Character-code construction is present",
        ),
    ];
    if matches!(result.language, ScriptLanguage::Batch) {
        patterns.extend([
            (
                "batch_powershell",
                "powershell",
                12,
                "Batch script launches PowerShell",
            ),
            (
                "batch_command",
                crate::masked!([57, 55, 62, 116, 63, 34, 63]),
                8,
                "Batch script launches another command interpreter",
            ),
            (
                "batch_persistence",
                crate::masked!([41, 57, 50, 46, 59, 41, 49, 41]),
                12,
                "Batch script creates or modifies a scheduled task",
            ),
            (
                "batch_persistence",
                "reg add",
                10,
                "Batch script modifies the registry",
            ),
        ]);
    }
    if matches!(result.language, ScriptLanguage::Hta | ScriptLanguage::Html) {
        patterns.extend([
            (
                "hta_shell",
                crate::masked!([45, 41, 57, 40, 51, 42, 46, 116, 41, 50, 63, 54, 54]),
                16,
                "HTA requests a Windows Script Host shell",
            ),
            (
                "hta_execute",
                "window.execscript",
                14,
                "HTA executes script text dynamically",
            ),
        ]);
    }
    if matches!(result.language, ScriptLanguage::VbScript) {
        patterns.extend([
            (
                "vbs_com_object",
                "createobject(",
                12,
                "VBScript creates a COM automation object",
            ),
            (
                "vbs_shell_execute",
                ".run(",
                12,
                "VBScript invokes a shell/process method",
            ),
        ]);
    }
    let execution = [
        crate::masked!([
            51, 52, 44, 53, 49, 63, 119, 63, 34, 42, 40, 63, 41, 41, 51, 53, 52
        ]),
        crate::masked!([51, 63, 34]),
        crate::masked!([63, 44, 59, 54, 114]),
        crate::masked!([63, 34, 63, 57, 114]),
        "new function(",
        "window.execscript",
    ]
    .iter()
    .any(|p| token_offset(&lower, p).is_some());
    let encoded_launch = (lower.contains("powershell") || lower.contains("pwsh"))
        && [
            "-enc ",
            crate::masked!([119, 63, 52, 57, 53, 62, 63, 62, 57, 53, 55, 55, 59, 52, 62]),
        ]
        .iter()
        .any(|p| lower.contains(p));
    let shell_chain = lower.contains(crate::masked!([
        45, 41, 57, 40, 51, 42, 46, 116, 41, 50, 63, 54, 54
    ])) && [
        ".run(",
        ".run ",
        ".shellexecute",
        crate::masked!([59, 57, 46, 51, 44, 63, 34, 53, 56, 48, 63, 57, 46]),
    ]
    .iter()
    .any(|p| lower.contains(p));
    let task_create = lower.contains(crate::masked!([41, 57, 50, 46, 59, 41, 49, 41]))
        && lower.contains("/create")
        && lower.contains("/tr");
    let run_key = lower.contains("reg add")
        && lower.contains(crate::masked!([
            57, 47, 40, 40, 63, 52, 46, 44, 63, 40, 41, 51, 53, 52, 6, 40, 47, 52
        ]));
    let remote_lolbin = lower.contains("http")
        && [
            crate::masked!([55, 41, 50, 46, 59]),
            crate::masked!([40, 63, 61, 41, 44, 40, 105, 104]),
            "-urlcache",
            "/transfer",
        ]
        .iter()
        .any(|p| lower.contains(p));
    let contextual =
        execution || encoded_launch || shell_chain || task_create || run_key || remote_lolbin;
    let mut emitted = HashSet::new();
    for (rule, pattern, score, explanation) in patterns {
        if emitted.contains(rule) {
            continue;
        }
        let standalone = matches!(
            rule,
            "invoke_expression"
                | "eval"
                | "python_exec"
                | "python_eval"
                | "function_constructor"
                | "shadow_copy_delete"
        );
        if !standalone && !contextual {
            continue;
        }
        if rule == "python_eval" && result.language != ScriptLanguage::Python {
            continue;
        }
        if rule == "eval" && result.language == ScriptLanguage::Python {
            continue;
        }
        if rule == "batch_persistence" && !task_create && !run_key {
            continue;
        }
        if let Some(offset) = token_offset(&lower, pattern) {
            emitted.insert(rule);
            push_finding(
                result,
                &format!("script.{rule}"),
                score,
                Some(offset_base.saturating_add(offset) as u64),
                explanation.to_owned(),
            );
        }
    }
    for (id, needles, explanation) in [
        (
            "script.defender_disable",
            &[
                crate::masked!([
                    41, 63, 46, 119, 55, 42, 42, 40, 63, 60, 63, 40, 63, 52, 57, 63
                ]),
                crate::masked!([
                    119, 62, 51, 41, 59, 56, 54, 63, 40, 63, 59, 54, 46, 51, 55, 63, 55, 53, 52,
                    51, 46, 53, 40, 51, 52, 61
                ]),
                "$true",
            ][..],
            "Script requests disabling real-time protection",
        ),
        (
            "script.amsi_tamper",
            &[
                crate::masked!([59, 55, 41, 51, 47, 46, 51, 54, 41]),
                crate::masked!([59, 55, 41, 51, 51, 52, 51, 46, 60, 59, 51, 54, 63, 62]),
                "setvalue",
            ][..],
            crate::masked!([
                8, 63, 60, 54, 63, 57, 46, 51, 53, 52, 122, 57, 50, 59, 52, 61, 63, 41, 122, 59,
                52, 122, 27, 23, 9, 19, 122, 51, 52, 51, 46, 51, 59, 54, 51, 32, 59, 46, 51, 53,
                52, 122, 60, 51, 63, 54, 62
            ]),
        ),
        (
            "script.credential_dump",
            &[
                crate::masked!([40, 47, 52, 62, 54, 54, 105, 104]),
                "comsvcs.dll",
                "minidump",
            ][..],
            "COM service DLL minidump command combination",
        ),
        (
            "script.download_execute",
            &[
                crate::masked!([62, 53, 45, 52, 54, 53, 59, 62, 41, 46, 40, 51, 52, 61]),
                crate::masked!([
                    51, 52, 44, 53, 49, 63, 119, 63, 34, 42, 40, 63, 41, 41, 51, 53, 52
                ]),
            ][..],
            "Remote content is combined with dynamic execution",
        ),
    ] {
        if needles.iter().all(|p| token_offset(&lower, p).is_some()) {
            push_finding(
                result,
                id,
                35,
                lower.find(needles[0]).map(|n| n as u64),
                explanation.into(),
            );
        }
    }
}
