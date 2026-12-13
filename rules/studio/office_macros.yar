// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_office_autoopen_vba_shell : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic VBA entry point with a shell automation reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "AutoOpen" ascii nocase
        $signal_b = "WScript.Shell" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_document_open_vba_shell : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a document-open event with a shell automation reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Document_Open" ascii nocase
        $signal_b = "WScript.Shell" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_workbook_open_vba_shell : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a workbook-open event with a shell automation reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Workbook_Open" ascii nocase
        $signal_b = "WScript.Shell" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_autoopen_vba_wmi : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic VBA entry point with a WMI automation reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "AutoOpen" ascii nocase
        $signal_b = "GetObject(\"winmgmts:\")" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_document_open_vba_download : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a document-open event with an HTTP request object."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Document_Open" ascii nocase
        $signal_b = "MSXML2.XMLHTTP" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_autoopen_vba_filewrite : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic VBA entry point with filesystem creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "AutoOpen" ascii nocase
        $signal_b = "CreateTextFile(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_document_open_vba_hidden : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a document-open event with hidden-window configuration."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Document_Open" ascii nocase
        $signal_b = "WindowStyle = 0" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_shell_command_window : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a VBA shell call with a hidden command-window option."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "VBA.Shell" ascii nocase
        $signal_b = "vbHide" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_wscript_run_hidden : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a WScript shell host with hidden-window configuration."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "CreateObject(\"WScript.Shell\")" ascii nocase
        $signal_b = "vbHide" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_powershell_encoded : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a VBA process-launch method with an encoded-command option."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Shell(" ascii nocase
        $signal_b = "-EncodedCommand" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_urldownload_stream : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an Office HTTP request object with stream-based file output."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "MSXML2.XMLHTTP" ascii nocase
        $signal_b = "ADODB.Stream" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_autoclose_shell : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic close event with a shell automation reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Document_Close" ascii nocase
        $signal_b = "WScript.Shell" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_autorun_wmi : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic run entry with a WMI process-creation reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Workbook_Activate" ascii nocase
        $signal_b = "Win32_Process" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_registry_runkey : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic document event with a Run-key registry path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Document_Open" ascii nocase
        $signal_b = "CurrentVersion\\Run" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_scheduled_task_create : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic workbook event with task-scheduler creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Workbook_Open" ascii nocase
        $signal_b = "schtasks /create" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_template_startup_path : office_macros windows attack_t1137_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a startup template path with an automatic macro entry point."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1137.001"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "STARTUP\\" ascii nocase
        $signal_b = "AutoExec" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_global_template_macro : office_macros windows attack_t1137_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a global template reference with an automatic macro entry point."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1137.001"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Normal.dotm" ascii nocase
        $signal_b = "AutoOpen" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_macro_base64_decode : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates VBA macro code with Base64 decoding behavior."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "CreateObject(\"MSXML2.DOMDocument\")" ascii nocase
        $signal_b = "nodeTypedValue" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_macro_character_rebuild : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates automatic VBA execution with character-code string rebuilding."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Document_Open" ascii nocase
        $signal_b = "ChrW(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_macro_array_join : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic macro with joined string fragments."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Workbook_Open" ascii nocase
        $signal_b = "Join(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_macro_shell_execute : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic macro with a shell execute API reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "AutoOpen" ascii nocase
        $signal_b = "ShellExecute" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_macro_createprocess : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a document-open event with a process creation API reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Document_Open" ascii nocase
        $signal_b = "CreateProcessA" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_macro_virtualalloc : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic macro with executable memory allocation API text."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "AutoOpen" ascii nocase
        $signal_b = "VirtualAlloc" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_vba_macro_writeprocessmemory : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic macro with remote process memory writing API text."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "Document_Open" ascii nocase
        $signal_b = "WriteProcessMemory" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_ddeauto_command_field : office_macros windows attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a DDEAUTO field with a command-interpreter reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "DDEAUTO" ascii nocase
        $signal_b = "cmd.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_dde_command_field : office_macros windows attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a DDE field with a command-interpreter reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "DDE " ascii nocase
        $signal_b = "cmd.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_ddeauto_powershell_field : office_macros windows attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a DDEAUTO field with a PowerShell host reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "DDEAUTO" ascii nocase
        $signal_b = "powershell.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_ddeauto_hidden_switch : office_macros windows attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a DDEAUTO field with hidden-window command options."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "DDEAUTO" ascii nocase
        $signal_b = "/c start /min" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_field_hyperlink_template : office_macros windows attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a field-code hyperlink with a remote template reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "HYPERLINK" ascii nocase
        $signal_b = "INCLUDEPICTURE" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_template_remote_path : office_macros windows attack_t1137_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a remote template path with an automatic document event."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "office_macros"
        mitre_attack = "T1137.001"
        false_positive_guardrail = "Signed business templates and migration tools can contain macros or fields; review the document source, signature, and user interaction context."
    strings:
        $signal_a = "https://" ascii nocase
        $signal_b = "Document_Open" ascii nocase
    condition:
        $signal_a and $signal_b
}
